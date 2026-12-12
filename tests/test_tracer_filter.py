import unittest
from unittest.mock import MagicMock, Mock

import lldb

from macdbg.core.session_controller import log_trace_stop

from macdbg.core.tracer import Tracer


class CallerFilterTests(unittest.TestCase):
    def test_return_after_thread_migration_preserves_both_thread_ids(self):
        tracer = Tracer()
        tracer.returns = Mock()
        entry = {'name': 'write', 'category': 'FILE', 'args': [], 'details': {'tid': 41}}
        tracer.returns.consume.return_value = [{'invocation': 7, 'payload': entry}]
        tracer.network = Mock()
        thread = Mock()
        thread.GetThreadID.return_value = 42
        thread.GetFrameAtIndex.return_value.FindRegister.return_value.GetValueAsUnsigned.return_value = 1
        hit, = tracer.return_hits(thread, Mock())
        self.assertEqual(hit.details['tid'], 42)
        self.assertEqual(hit.details['entry_tid'], 41)
        self.assertEqual(hit.details['invocation'], 7)
        self.assertEqual(entry['details'], {'tid': 41})

    def test_peers_at_trace_sites_are_annotated_once_without_synthetic_hits(self):
        def thread(tid, reason, pc):
            t = Mock()
            t.GetThreadID.return_value = tid
            t.GetStopReason.return_value = reason
            t.GetFrameAtIndex.return_value.GetPC.return_value = pc
            t.GetStopReasonDataCount.return_value = 2
            t.GetStopReasonDataAtIndex.side_effect = (5, 1).__getitem__
            return t

        first = thread(1, lldb.eStopReasonBreakpoint, 0x1000)
        second = thread(2, lldb.eStopReasonBreakpoint, 0x1000)
        other = thread(6, lldb.eStopReasonNone, 0x2000)
        other.GetFrameAtIndex.return_value.GetFunctionName.return_value = 'read'
        dbg = Mock(process=MagicMock())
        dbg.process.__iter__.return_value = [
            first, second, thread(3, lldb.eStopReasonNone, 0x1000),
            thread(4, lldb.eStopReasonNone, 0x1004),
            thread(5, lldb.eStopReasonInvalid, 0x1000), other]
        dbg.process.GetSelectedThread.return_value = first
        dbg.process.GetStopID.return_value = 11
        tracer = Tracer()
        tracer._bp_to_name[5] = 'write'
        tracer._bp_to_name[7] = 'read'
        tracer.hit_from = Mock(return_value=Mock(category='FILE', call='write', details={}))
        events = []
        self.assertTrue(log_trace_stop(dbg, tracer, lambda *args: events.append(args[2])))
        self.assertEqual(tracer.hit_from.call_count, 2)
        peers = [{'tid': 3, 'pc': '0x1000'}, {'tid': 6, 'pc': '0x2000'}]
        self.assertEqual(events, [{'stop_id': 11, 'unconfirmed_threads': peers}, {'stop_id': 11}])
        location = dbg.target.FindBreakpointByID.return_value.FindLocationByAddress
        location.assert_called_once_with(0x2000)
        location.return_value.IsEnabled.return_value = False
        events.clear()
        self.assertTrue(log_trace_stop(dbg, tracer, lambda *args: events.append(args[2])))
        self.assertEqual(events[0]['unconfirmed_threads'], peers[:1])
        dbg.process.SetSelectedThread.assert_not_called()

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
