"""Failure and abort cases that do not require terminating a real process."""
import unittest
from unittest.mock import Mock

import lldb
from macdbg.core.exit_watch import ExitWatch
from macdbg.core.breakpoints import hook_status
from macdbg.core.tracer import Tracer


class InspectionStopTests(unittest.TestCase):
    def test_deferred_and_partially_resolved_sites_are_distinct(self):
        bp = Mock()
        bp.GetNumLocations.return_value = 0
        bp.GetNumResolvedLocations.return_value = 0
        self.assertEqual(hook_status(bp, 'fixture')['state'], 'pending')
        bp.GetNumLocations.return_value = 3
        bp.GetNumResolvedLocations.return_value = 2
        self.assertEqual(hook_status(bp, 'fixture'), {
            'state': 'partial', 'name': 'fixture', 'locations': 3, 'resolved': 2})

    def test_abort_has_no_exit_status_argument(self):
        dbg = Mock()
        dbg.process.GetState.return_value = lldb.eStateStopped
        dbg.process.GetStopID.return_value = 42
        dbg.process_call_context.return_value = {'pc': 0x1000, 'tid': 3, 'pid': 5}
        dbg.backtrace.return_value = [(0, 0x1000, 'abort', 'libsystem_c.dylib')]
        dbg.entry_plan.bp = None
        thread = dbg.process.GetSelectedThread.return_value
        thread.GetStopReason.return_value = lldb.eStopReasonBreakpoint
        thread.GetStopReasonDataCount.return_value = 2
        thread.GetStopReasonDataAtIndex.side_effect = (8, 1).__getitem__
        watch = ExitWatch(dbg)
        watch.ids = {8: 'abort'}
        watch.enabled = True
        self.assertTrue(watch.observe())
        self.assertNotIn('requested_code', watch.hit)
        self.assertEqual(watch.hit['symbol'], 'abort')
        thread.GetFrameAtIndex.assert_not_called()
        self.assertFalse(watch.observe())
        dbg.delete_breakpoint.assert_called_once_with(8)

    def test_partial_install_rolls_back_just_its_own_breakpoints(self):
        dbg = Mock()
        first, failed = Mock(), Mock()
        first.GetID.return_value = 15
        failed.IsValid.return_value = False
        dbg.target.BreakpointCreateByName.side_effect = [first, failed]
        watch = ExitWatch(dbg)
        with self.assertRaisesRegex(RuntimeError, 'exit breakpoint'):
            watch.arm()
        dbg.delete_breakpoint.assert_called_once_with(15)
        self.assertFalse(watch.enabled)
        self.assertFalse(watch.ids)

    def test_query_pause_rejects_unrelated_presets_before_mutation(self):
        tracer = Tracer()
        tracer.configure(preset='environment', pause_on_query=True)
        for args in ({'preset': 'file', 'pause_on_query': True},
                     {'preset': 'environment', 'pause_on_query': 'false'}):
            with self.assertRaises(ValueError):
                tracer.configure(**args)
            self.assertTrue(tracer.pause_on_query)
            self.assertEqual(tracer.hooks, tracer.PRESETS['environment'])
