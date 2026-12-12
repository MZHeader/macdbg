import unittest
from unittest.mock import MagicMock, Mock

import lldb

from macdbg.core.session_controller import log_trace_stop

from macdbg.core.tracer import Tracer


class CallerFilterTests(unittest.TestCase):
    def test_peer_user_breakpoint_remains_visible_during_tracing(self):
        def at(tid, bid):
            thread = Mock()
            thread.GetThreadID.return_value = tid
            thread.GetStopReason.return_value = lldb.eStopReasonBreakpoint
            thread.GetStopReasonDataCount.return_value = 2
            thread.GetStopReasonDataAtIndex.side_effect = (bid, 1).__getitem__
            return thread
        tracing, user = at(9, 5), at(12, 6)
        dbg = Mock(process=MagicMock())
        dbg.process.__iter__.return_value = [tracing, user]
        dbg.process.GetSelectedThread.return_value = tracing
        dbg.process.GetStopID.return_value = 3
        dbg.in_user_step.return_value = False
        dbg.target.FindBreakpointByID.return_value.IsHardware.return_value = False
        tracer = Tracer()
        tracer._bp_to_name[5] = 'write'
        tracer.hit_from = Mock(return_value=Mock(category='FILE', call='write', details={'tid':9}))
        emit = Mock()
        self.assertFalse(log_trace_stop(dbg, tracer, emit))
        dbg.process.SetSelectedThread.assert_called_once_with(user)
        emit.assert_called_once_with('FILE', 'write', {'tid':9,'stop_id':3})
        user.GetStopReason.return_value = lldb.eStopReasonSignal
        user.GetStopReasonDataAtIndex.side_effect = (16,).__getitem__
        signals = dbg.process.GetUnixSignals.return_value
        for should_stop in (True, False):
            signals.GetShouldStop.return_value = should_stop
            self.assertEqual(log_trace_stop(dbg, tracer, emit), not should_stop)
            signals.GetShouldStop.assert_called_with(16)

    def test_unwind_failure_is_not_classified_as_system_noise(self):
        tracer = Tracer()
        tracer._exec_name = 'go_fixture'
        frame = Mock()
        thread = frame.GetThread.return_value
        thread.GetNumFrames.return_value = 1
        self.assertFalse(tracer._caller_is_noise(frame))
        thread.GetNumFrames.return_value = 2
        thread.GetFrameAtIndex.return_value.IsValid.return_value = False
        self.assertFalse(tracer._caller_is_noise(frame))

    def test_known_system_only_caller_is_still_filtered(self):
        tracer = Tracer()
        tracer._exec_name = 'fixture'
        frame = Mock()
        thread = frame.GetThread.return_value
        thread.GetNumFrames.return_value = 2
        module = thread.GetFrameAtIndex.return_value.GetModule.return_value
        module.GetFileSpec.return_value.GetFilename.return_value = 'libsystem_c.dylib'
        self.assertTrue(tracer._caller_is_noise(frame))
        module.GetFileSpec.return_value.GetFilename.return_value = 'fixture'
        self.assertFalse(tracer._caller_is_noise(frame))
