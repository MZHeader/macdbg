"""Real ARM64 stops at ordinary environment reads and voluntary process exits."""
import json
import os
import queue
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from GUI.server.engine import Engine
from macdbg.agent.session import AgentSession
from macdbg.core import state
from .support import AGENT, FIXTURE_DIR, _json_run

WORKFLOW = FIXTURE_DIR / 'workflow_fixture'


class AnalysisStopTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='md-stops-', dir='/private/tmp')
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        override = patch.object(state, 'STATE_DIR', directory.name)
        override.start()
        self.addCleanup(override.stop)

    def session(self, mode, *, binary=WORKFLOW, stage='entry', pause=False):
        session = AgentSession(str(binary), [mode], stop_at=stage)
        self.addCleanup(session.shutdown, False)
        session.pause_on_exit = pause
        session.dbg.launch_options['environment'] = {'MACDBG_FIXTURE_KEY': 'private-marker'}
        boot = session.start()
        self.assertEqual(boot.get('event'), 'stop', boot)
        return session

    def resume(self, session):
        result = session.dispatch('continue', {'timeout': 10})
        self.assertTrue(result['ok'], result)
        return result

    def test_exit_is_opt_in_and_the_original_code_survives(self):
        s = self.session('exit')
        self.assertEqual(self.resume(s)['exit']['code'], 37)
        self.assertEqual(s.dispatch('restart', {})['event'], 'stop')
        result = s.dispatch('exit_watch', {'enabled': True})
        self.assertTrue(result['enabled'], result)
        self.assertFalse(result['unresolved'])
        self.assertFalse(s.dispatch('breakpoint_list', {})['breakpoints'])
        bid = next(iter(s.dbg.exit_watch.ids))
        self.assertFalse(s.dispatch('breakpoint_delete', {'bp_id': bid})['ok'])
        stop = self.resume(s)['stop']
        self.assertEqual(stop['reason'], 'before_exit')
        self.assertEqual(stop['symbol'], 'exit')
        self.assertEqual(stop['requested_code'], 37)
        self.assertEqual(stop['caller'], stop['call_site'] + 4)
        self.assertEqual(s.dispatch('backtrace', {})['frames'][1]['function'], 'main')
        self.assertEqual(self.resume(s)['exit']['code'], 37)
        self.assertEqual(s.dispatch('restart', {})['event'], 'stop')
        self.assertFalse(s.cmd_status()['exit_watch']['triggered'])
        self.assertEqual(self.resume(s)['stop']['requested_code'], 37)
        self.assertFalse(s.dispatch('exit_watch', {'enabled': False})['enabled'])
        self.assertEqual(s.dispatch('restart', {})['event'], 'stop')
        self.assertFalse(s.cmd_status()['exit_watch']['triggered'])
        self.assertEqual(self.resume(s)['exit']['code'], 37)

    def test_unwatched_early_exit_preserves_output_and_can_retry_at_loader(self):
        s = AgentSession(str(WORKFLOW), ['io'])
        self.addCleanup(s.shutdown, False)
        s.dbg.launch_options['environment'] = {'MACDBG_TEST_EARLY_EXIT':'1'}
        first = s.start()
        self.assertEqual(first['event'], 'exited', first)
        first_path = s.dbg.run.directory / 'sample.json'
        ended = json.loads(first_path.read_text())['ended']
        second = s.dispatch('restart', {})
        self.assertEqual(json.loads(first_path.read_text())['ended'], ended)
        for result in (first, second):
            self.assertTrue(result['exit']['exited_before_entry'])
            self.assertEqual(result['exit']['code'], 23)
            self.assertEqual(result['console'].count('EARLY_EXIT_FIXTURE'), 1)
        self.assertNotEqual(first['exit']['run_id'], second['exit']['run_id'])
        status = s.dispatch('status', {})
        self.assertTrue(status['exited_before_entry'])
        self.assertEqual(status['exit_code'], 23)
        self.assertFalse(s.dispatch('restart', {'at_loader':True, 'run_id':first['exit']['run_id']})['ok'])
        self.assertEqual(s.dbg.run.id, second['exit']['run_id'])
        retry = s.dispatch('restart', {'at_loader':True, 'run_id':status['run_id']})
        self.assertEqual(retry['event'], 'stop', retry)
        self.assertTrue(s.cmd_status()['before_initializers'])
        self.assertFalse(s.cmd_status()['exited_before_entry'])
        self.assertIsNone(s.cmd_status()['exit_code'])
        self.assertTrue(s.dispatch('exit_watch', {'enabled':True})['ok'])
        self.assertEqual(self.resume(s)['stop']['requested_code'], 23)

    def test_hook_coverage_distinguishes_missing_and_disabled_sites(self):
        s = self.session('io', pause=True)
        self.assertTrue(s.dispatch('tracer_enable', {'hooks':['getenv']})['ok'])
        target = s.dbg.target
        trace_id = next(iter(s.tracer._bp_to_name))
        def trace():
            return s.dispatch('tracer_config', {})['active_hooks'][0]
        self.assertEqual(trace()['state'], 'ready')
        self.assertEqual(trace()['lldb_hits'], 0)
        target.FindBreakpointByID(trace_id).GetLocationAtIndex(0).SetEnabled(False)
        self.assertEqual(trace()['state'], 'disabled')
        self.assertEqual(trace()['resolved'], 0)
        self.assertEqual(trace()['locations'], 1)
        target.BreakpointDelete(trace_id)
        self.assertEqual(trace()['state'], 'missing')
        self.assertIsNone(trace()['lldb_hits'])
        by_name = {name: bid for bid, name in s.dbg.exit_watch.ids.items()}
        target.FindBreakpointByID(by_name['exit']).SetEnabled(False)
        target.BreakpointDelete(by_name['abort'])
        hooks = {row['name']: row['state'] for row in s.cmd_status()['exit_watch']['hooks']}
        self.assertEqual(hooks['exit'], 'disabled')
        self.assertEqual(hooks['abort'], 'missing')
        self.assertEqual(hooks['_exit'], 'ready')

    def test_disable_preserves_user_breakpoints_and_does_not_persist_internal_ones(self):
        s = self.session('io', pause=True)
        pc = s.dbg.pc()
        user = s.dispatch('breakpoint_toggle', {'addr': pc+4})
        self.assertTrue(user['ok'], user)
        self.assertTrue(s.dispatch('save', {})['ok'])
        self.assertEqual(len(state.load_for(str(WORKFLOW)).breakpoints), 1)
        self.assertFalse(s.dispatch('exit_watch', {'enabled': False})['enabled'])
        self.assertEqual(self.resume(s)['stop']['pc'], pc+4)
        self.assertEqual(self.resume(s)['exit']['code'], 0)

    def test_quick_and_immediate_exits_keep_the_requested_status(self):
        for mode, name, code in [('immediate', '_Exit', 38), ('quick', 'quick_exit', 39)]:
            with self.subTest(mode=mode):
                s = self.session(mode, pause=True)
                stop = self.resume(s)['stop']
                self.assertEqual(stop['symbol'], name)
                self.assertEqual(stop['requested_code'], code)
                self.assertEqual(self.resume(s)['exit']['code'], code)

    def test_cli_captures_initializer_and_rearms_on_restart(self):
        env = dict(os.environ, MACDBG_STATE_DIR=str(self.directory))
        def cli(*args):
            return _json_run([AGENT, *args], env=env)
        self.addCleanup(cli, 'stop', 'early')
        start = cli('start', '--session', 'early', '--pause-on-exit',
                    '--env', 'MACDBG_TEST_EARLY_EXIT=1', WORKFLOW)
        self.assertTrue(start['ok'], start)
        for result in (start['boot'], cli('cmd', 'early', 'restart')):
            stop = result['stop']
            self.assertEqual(stop['reason'], 'before_exit')
            self.assertEqual(stop['symbol'], '_exit')
            self.assertEqual(stop['requested_code'], 23)
            self.assertEqual(stop['caller_module'], WORKFLOW.name)
            self.assertTrue(stop['before_entry'])
            self.assertEqual(stop['exit_frames'][1]['function'], 'initializer')
        self.assertEqual(cli('cmd', 'early', 'backtrace')['frames'][1]['function'], 'initializer')
        self.assertEqual(cli('cmd', 'early', 'continue', '--timeout', '10')['exit']['code'], 23)
        saved = cli('cmd', 'early', 'investigation', '--json', '{"operation":"export"}')
        exported = Path(saved['path']) / 'activity.jsonl'
        events = [json.loads(line) for line in exported.read_text().splitlines()]
        stop = next(event for event in events if event.get('reason') == 'before_exit')
        self.assertEqual(stop['exit_frames'][1]['function'], 'initializer')
        self.assertLessEqual(len(stop['exit_frames']), 12)

    def test_loader_watch_resolves_and_stops_once_after_normal_main_return(self):
        s = self.session('io', stage='loader', pause=True)
        self.assertTrue(s.cmd_status()['before_initializers'])
        entry = s.dispatch('continue_to_entry', {'timeout': 10})
        self.assertEqual(entry['stop']['function'], 'main')
        self.assertFalse(s.cmd_status()['exit_watch']['unresolved'])
        self.assertEqual(self.resume(s)['stop']['requested_code'], 0)
        self.assertEqual(self.resume(s)['exit']['code'], 0)

    def test_loader_to_entry_preserves_an_earlier_exit(self):
        s = AgentSession(str(WORKFLOW), [], stop_at='loader')
        self.addCleanup(s.shutdown, False)
        s.dbg.launch_options['environment'] = {'MACDBG_TEST_EARLY_EXIT':'1'}
        self.assertEqual(s.start()['event'], 'stop')
        self.assertTrue(s.dispatch('exit_watch', {'enabled':True})['ok'])
        stop = s.dispatch('continue_to_entry', {'timeout':10})['stop']
        self.assertTrue(stop['before_entry'])
        self.assertEqual(stop['requested_code'], 23)
        self.assertEqual(self.resume(s)['exit']['code'], 23)

    def test_query_pauses_are_direct_and_do_not_change_the_result(self):
        s = self.session('queries', pause=True)
        config = s.dispatch('tracer_enable', {'preset':'environment', 'pause_on_query': True})
        self.assertTrue(config['ok'], config)
        for symbol in ('getenv', 'uname', 'getppid', 'sysctlbyname'):
            stop = self.resume(s)['stop']
            self.assertEqual(stop['reason'], 'environment_query')
            self.assertEqual(stop['symbol'], symbol)
            self.assertEqual(stop['caller_module'], WORKFLOW.name)
            self.assertEqual(stop['call_site']+4, stop['caller'])
        exit_stop = self.resume(s)
        self.assertEqual(exit_stop['stop']['reason'], 'before_exit')
        end = self.resume(s)
        self.assertEqual(end['exit']['code'], 0)
        self.assertIn('QUERIES_COMPLETE', exit_stop['console']+end['console'])
        trace = s.dispatch('trace_hits', {})['hits']
        self.assertNotIn('private-marker', json.dumps(trace))
        self.assertTrue(any(row.get('call_site') for row in trace))
        self.assertEqual(sum(row.get('reason')=='environment_query'
                             for row in s.dbg.analysis_events.snapshot()['hits']), 4)

    def test_locale_and_timezone_observation_keeps_values_private(self):
        s = self.session('preferences', binary=FIXTURE_DIR / 'environment_fixture')
        names = ['CFLocaleCopyCurrent', 'CFLocaleCopyPreferredLanguages', 'CFTimeZoneCopySystem']
        self.assertTrue(s.dispatch('tracer_enable', {'hooks': names, 'pause_on_query': True})['ok'])
        for name in names:
            stop = self.resume(s)['stop']
            self.assertEqual(stop['symbol'], name)
            self.assertEqual(stop['reason'], 'environment_query')
        result = self.resume(s)
        self.assertIn('PREFERENCES_COMPLETE',result['console'])
        self.assertEqual(result['exit']['code'], 0)

    def test_gui_startup_exit_can_be_inspected_and_does_not_leak_to_next_target(self):
        e = Engine(None, [])
        e.start()
        self.addCleanup(e.shutdown)
        result = e.command('open_target', {'path': str(WORKFLOW), 'setup': ['pause_on_exit'],
                                          'environment': 'MACDBG_TEST_EARLY_EXIT=1'})
        self.assertTrue(result['ok'], result)
        snapshot = e._run_sync(e._build_state)
        self.assertEqual(snapshot['stop']['reason'], 'before_exit')
        self.assertEqual(snapshot['stop']['requested_code'], 23)
        self.assertEqual(snapshot['backtrace'][1][2], 'initializer')
        self.assertFalse(snapshot['breakpoint_details']['rows'])
        self.assertTrue(snapshot['trace_status']['defenses']['exit_watch']['triggered'])
        self.assertTrue(e.command('open_target', {'path': str(WORKFLOW), 'args':['exit']})['ok'])
        self.assertFalse(e._run_sync(e._build_state)['trace_status']['defenses']['pause_on_exit'])
        events = e.subscribe()
        e.command('cont', {})
        deadline = time.monotonic()+10
        while time.monotonic()<deadline:
            try:
                event = events.get(timeout=0.5)
            except queue.Empty:
                continue
            if event.get('process_state')=='exited':
                self.assertEqual(event['exit_code'], 37)
                return
        self.fail('The second launch did not exit normally.')
