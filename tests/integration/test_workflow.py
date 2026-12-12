import contextlib
import json
import os
from pathlib import Path
import queue
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import lldb
from GUI.server.engine import Engine
from macdbg.core import state
from macdbg.core.address import resolve
from .support import AgentProcess, FIXTURE_DIR, ROOT, run_core_probe

FIXTURE = FIXTURE_DIR / "workflow_fixture"


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="md-workflow-", dir="/private/tmp")
        self.addCleanup(self.scratch.cleanup)
        self.directory = Path(self.scratch.name)
        state_patch = patch.object(state, "STATE_DIR", str(self.directory))
        state_patch.start()
        self.addCleanup(state_patch.stop)
        self.env = {"MACDBG_STATE_DIR": str(self.directory), "PYTHONDONTWRITEBYTECODE": "1"}

    @contextlib.contextmanager
    def gui(self, mode="io"):
        engine = Engine(str(FIXTURE), [mode])
        engine.start()
        events = engine.subscribe()
        try:
            self.until(events, lambda e: e.get("t") == "state" and e.get("pc"))
            yield engine, events
        finally:
            engine.shutdown()

    def until(self, events, predicate, timeout=15):
        deadline = time.monotonic() + timeout
        tail = []
        while time.monotonic() < deadline:
            try:
                event = events.get(timeout=0.25)
            except queue.Empty:
                continue
            tail.append(event)
            if predicate(event):
                return event
        self.fail("Missing event: {!r}".format(tail[-3:]))

    def sync(self, engine, name, args=None):
        engine.command(name, args or {})
        return engine._run_sync(lambda: None)

    def test_classic_exec_pending_decision_blocks_every_resume_path(self):
        with self.gui("exec") as (engine, events):
            self.sync(engine, "defense", {"key": "exec_sandbox"})
            self.sync(engine, "defense", {"key": "exec_interactive"})
            engine.command("cont", {})
            prompt = self.until(events, lambda e: e.get("t") == "prompt")
            self.assertEqual(prompt["name"], "system")
            context = engine._decision_context
            self.assertEqual(prompt["caller"], context["caller"] - 4)
            self.assertTrue(engine._run_sync(engine.dbg._is_call_at, prompt["caller"]))
            pc = engine._run_sync(engine.dbg.pc)
            for command, args in (("cont", {}), ("step_in", {}), ("step_over", {}),
                                  ("step_out", {}), ("run_to", {"addr": pc + 4}),
                                  ("run_cmd", {"cmd": "c"}), ("run_cmd", {"cmd": "run"})):
                with self.subTest(command=command, args=args):
                    self.sync(engine, command, args)
                    self.assertEqual(engine._run_sync(engine.dbg.pc), pc)
                    self.assertIsNotNone(engine._pending_exec)
            with self.assertRaisesRegex(RuntimeError, "decision is pending"):
                engine._run_sync(engine.dbg.cont)
            ok, _, error = engine._run_sync(engine.dbg.handle_command, "script print('UNEXPECTED')")
            self.assertFalse(ok)
            self.assertIn("decision is pending", error)
            engine.command("decide_exec", {"decision": "fake", "token": prompt["token"]})
            exited = self.until(events, lambda e: e.get("process_state") == "exited")
            self.assertEqual(exited["exit_code"], 0)
            self.assertIsNone(exited["pending_decision"])

    def test_breakpoints_autosave_restore_and_survive_target_replacement(self):
        with self.gui() as (engine, events):
            address = engine._run_sync(resolve, engine.dbg, "workflow_marker")[0]["addr"]
            self.sync(engine, "toggle_bp", {"addr": address})
            path = Path(engine.dbg.state.file_path())
            stored = json.loads(path.read_text())
            self.assertEqual(stored["breakpoints"][0]["addr"], address)
            self.sync(engine, "open_target", {"path": str(FIXTURE), "args": ["io"]})
            rows = engine._run_sync(lambda: engine.dbg.breakpoints(engine._hidden_bp_ids()))
            self.assertEqual(len(rows), 1, rows)
            engine.command("cont", {})
            stopped = self.until(events, lambda e: e.get("process_state") == "stopped" and e.get("pc") == int(address, 16))
            self.assertEqual(stopped["pc"], int(address, 16))
        with self.gui() as (engine, events):
            rows = engine._run_sync(lambda: engine.dbg.breakpoints(engine._hidden_bp_ids()))
            self.assertEqual(len(rows), 1, rows)

    def test_exit_snapshot_has_terminal_state_and_restart_action(self):
        with self.gui() as (engine, events):
            engine.command("cont", {})
            exited = self.until(events, lambda e: e.get("process_state") == "exited")
            self.assertEqual(exited["exit_code"], 0)
            self.assertFalse(exited["exited_before_entry"])
            self.assertTrue(exited["can_restart"])
            self.assertFalse(exited["running"])
            self.assertEqual(exited["target"], str(FIXTURE))
            self.assertTrue(exited["triple"].startswith("arm64"))
            for key in ("threads", "backtrace", "registers", "disasm"):
                self.assertEqual(exited[key], [])

    def test_restart_publishes_early_exit_and_uses_new_run_for_loader_retry(self):
        with self.gui() as (engine, events):
            result = engine.command('open_target', {
                'path': str(FIXTURE), 'environment':'MACDBG_TEST_EARLY_EXIT=1'})
            self.assertTrue(result['ok'], result)
            first = self.until(events, lambda e: e.get('exited_before_entry'))
            engine.command('restart', {})
            second = self.until(events, lambda e: e.get('exited_before_entry')
                                and e['run_id'] != first['run_id'])
            self.assertEqual(second['exit_code'], 23)
            self.assertNotEqual(first['process_id'], second['process_id'])
            rows = [r for r in second['analysis_events']['hits'] if 'exit_code' in r]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['pid'], second['process_id'])
            self.assertEqual(rows[0]['exit_code'], 23)
            self.sync(engine, 'restart', {'at_loader':True, 'run_id':first['run_id']})
            self.assertEqual(engine.dbg.run.id, second['run_id'])
            engine.command('restart', {'at_loader':True, 'run_id':second['run_id']})
            loader = self.until(events, lambda e: e.get('before_initializers'))
            self.assertNotEqual(loader['run_id'], second['run_id'])
            self.assertEqual(loader['process_state'], 'stopped')

    def test_rejected_target_preserves_active_process_and_launch_settings(self):
        intel = self.directory / "intel"
        source = self.directory / "empty.c"
        source.write_text("int main(void) { return 0; }\n")
        subprocess.run(["clang", "-arch", "x86_64", str(source), "-o", str(intel)], check=True)
        malformed = self.directory / "malformed"
        malformed.write_text("invalid executable\n")
        malformed.chmod(0o700)
        with self.gui() as (engine, events):
            before = engine._run_sync(engine._build_state)
            for path, message in ((intel, "x86_64"), (malformed, "CreateTarget"),
                                  (FIXTURE_DIR / "SysctlHost.dylib", "entry point")):
                result = engine.command("open_target", {"path": str(path), "stop_at": "loader",
                                                        "environment": "NEW_SETTING=yes"})
                self.assertFalse(result["ok"], result)
                self.assertIn(message, result["error"])
            self.assertFalse(engine.command("attach", {"pid": 0x7fffffff})["ok"])
            after = engine._run_sync(engine._build_state)
            for key in ("target", "process_id", "stop_id", "pc", "run_id"):
                self.assertEqual(before[key], after[key], key)
            self.assertEqual(engine.dbg.launch_stop, "entry")
            self.assertEqual(engine.dbg.launch_options["environment"], {})
            self.assertEqual(engine._run_sync(engine.dbg.dbg.GetNumTargets), 1)
            engine.command("cont", {})
            self.until(events, lambda e: e.get("process_state") == "exited")

    def test_startup_error_is_replayed_and_recents_failure_does_not_skip_setup(self):
        engine = Engine(str(self.directory / "missing"), [])
        engine.start()
        self.addCleanup(engine.shutdown)
        engine._run_sync(lambda: None)
        events = engine.subscribe()
        state = self.until(events, lambda e: e.get("t") == "state")
        self.assertIn("executable", state["startup_error"])
        self.assertFalse(state["can_restart"])
        with patch.object(engine.workspace.preferences, "remember", side_effect=OSError("read only")):
            result = engine.command("open_target", {
                "path": str(FIXTURE), "args": ["exec"], "setup": ["exec_sandbox", "exec_interactive"]})
        self.assertTrue(result["ok"], result)
        restored = engine._run_sync(engine._build_state)
        self.assertIsNone(restored["startup_error"])
        engine.command("cont", {})
        prompt = self.until(events, lambda e: e.get("t") == "prompt")
        self.assertEqual(prompt["name"], "system")
        engine.command("decide_exec", {"decision": "block", "token": prompt["token"]})
        self.assertEqual(self.until(events, lambda e: e.get("process_state") == "exited")["exit_code"], 255)

    def test_late_exit_does_not_finalize_replacement_run(self):
        from macdbg.core.events import StopEvent
        with self.gui() as (engine, events):
            old = engine._run_sync(engine._build_state)
            opened = engine.command("open_target", {"path": str(FIXTURE)})
            self.assertTrue(opened["ok"], opened)
            for pid in (0, old["process_id"]):
                engine._run_sync(engine._on_stop_event, StopEvent(lldb.eStateExited, "exited", pid))
            self.assertNotEqual(engine.dbg.run.id, old["run_id"])
            self.assertNotIn("process exited", (engine.dbg.run.directory / "console.log").read_text())
            engine.command("cont", {})
            self.until(events, lambda e: e.get("process_state") == "exited")

    def test_agent_refuses_intel_and_selects_arm64_from_universal(self):
        source = self.directory / "empty.c"
        source.write_text("int main(void) { return 0; }\n")
        intel, universal = self.directory / "intel", self.directory / "universal"
        subprocess.run(["clang", "-arch", "x86_64", str(source), "-o", str(intel)], check=True)
        subprocess.run(["lipo", "-create", str(intel), str(FIXTURE), "-output", str(universal)], check=True)
        with self.assertRaisesRegex(AssertionError, "x86_64"):
            with AgentProcess(intel, "io", env=self.env):
                self.fail("an unsupported target reached the entry stop")
        with AgentProcess(universal, "io", env=self.env) as agent:
            self.assertEqual(agent.boot["boot"]["event"], "stop")
            self.assertIn("WORKFLOW_COMPLETE", agent.continue_to_exit()["console"])

    def test_timed_resume_requires_wait_and_interrupt_delivers_a_real_stop(self):
        with AgentProcess(FIXTURE, "wait", env=self.env) as agent:
            result = agent.cmd("continue", {"timeout": 0}, timeout=5)
            self.assertEqual(result.get("event"), "running", result)
            status = agent.cmd("status")
            self.assertTrue(status["awaiting_event"])
            self.assertIsNone(status["pc"])
            for command, args in [('registers', {}), ('write_register', {'name': 'x0', 'value': 3}),
                                  ('instruction', {}), ('graph', {}), ('references', {}),
                                  ('symbols', {}), ('extract_strings', {}),
                                  ('backtrace', {}), ('disasm', {}), ('set_pc', {'addr': 0})]:
                self.assertIn('wait', agent.cmd(command, args)['error'])
            self.assertIn("wait", agent.cmd("step_in")["error"])
            self.assertTrue(agent.cmd("interrupt")["ok"])
            stopped = agent.cmd("wait", {"timeout": 5})
            self.assertEqual(stopped.get("event"), "stop", stopped)
            status = agent.cmd("status")
            self.assertFalse(status["awaiting_event"])
            self.assertEqual(status["pc"], stopped["stop"]["pc"])

    def test_cli_navigation_and_image_pages_preserve_the_stop(self):
        with AgentProcess(FIXTURE, 'io', env=self.env) as agent:
            before = agent.cmd('status')
            info = agent.cmd('instruction')
            self.assertTrue(info['live'])
            self.assertEqual(info['addr'], before['pc'])
            self.assertEqual(info['location']['kind'], 'target')
            page = agent.cmd('symbols', {'query': 'WORKFLOW_MARKER', 'limit': 1})
            symbol, = page['rows']
            self.assertEqual(symbol['name'], 'workflow_marker')
            static = agent.cmd('instruction', {'addr': 'workflow_fixture!workflow_marker'})
            self.assertFalse(static['live'])
            self.assertEqual(static['addr'], symbol['addr'])
            refs = agent.cmd('references', {'address': 'workflow_marker', 'expected_address': symbol['addr']})
            self.assertTrue(refs['coverage_complete'], refs)
            self.assertTrue(any(r['target'] == symbol['addr'] and r['mn'] == 'bl' for r in refs['rows']))
            graph = agent.cmd('graph', {'addr': '$pc', 'limit': '0x10'})
            self.assertEqual(graph['next'], 64)
            following = agent.cmd('graph', {'address': 'main', 'limit': 16, 'offset': graph['next']})
            self.assertEqual(following['previous'], graph['offset'])
            self.assertEqual(following['blocks'][0]['addr'], graph['start'] + 64)
            strings = agent.cmd('extract_strings')['strings']
            self.assertGreater(len(strings), 2)
            first = agent.cmd('extract_strings', {'limit': 2})
            self.assertFalse(first['complete'])
            last = agent.cmd('extract_strings', {'offset': first['next'], 'limit': len(strings)-2})
            self.assertEqual(first['strings'] + last['strings'], strings)
            self.assertTrue(last['complete'])
            self.assertIsNone(last['next'])
            search = agent.cmd('extract_strings', {'query': 'workflow_complete', 'limit': 1})
            self.assertEqual([s['text'] for s in search['strings']], ['WORKFLOW_COMPLETE'])
            self.assertEqual(agent.cmd('instruction')['stop_id'], info['stop_id'])
            self.assertEqual(agent.cmd('status')['pc'], before['pc'])
            self.assertEqual(agent.continue_to_exit()['exit']['code'], 0)
            for name in ('instruction', 'symbols', 'references', 'graph'):
                self.assertFalse(agent.cmd(name)['ok'], name)

    def test_navigation_resolves_symbols_and_register_offsets_without_executing(self):
        with self.gui() as (engine, events):
            pc = engine._run_sync(engine.dbg.pc)
            values = engine.command("resolve_address", {"expression": "$pc + 4"})
            self.assertEqual(values["result"][0]["addr"], hex(pc + 4))
            symbol = engine.command("resolve_address", {"expression": "workflow_marker"})
            self.assertEqual(len(symbol["result"]), 1, symbol)
            self.sync(engine, "follow_disasm", {"addr": symbol["result"][0]["addr"]})
            self.assertEqual(engine._run_sync(engine.dbg.pc), pc)
            failed = engine.command("resolve_address", {"expression": "system(\"echo no\")"})
            self.assertFalse(failed["ok"])
            self.assertEqual(engine._run_sync(engine.dbg.pc), pc)
            for expression in ("-1", "0x10000000000000000"):
                self.assertFalse(engine.command("resolve_address", {"expression": expression})["ok"])

    def test_disassembly_stays_aligned_and_includes_the_requested_instruction(self):
        with AgentProcess(FIXTURE, "io", env=self.env) as agent:
            pc = agent.boot["boot"]["stop"]["pc"]
            for count in (1, 3, 11, 4096):
                result = agent.cmd("disasm", {"addr": hex(pc), "count": count})
                self.assertTrue(result["ok"], result)
                rows = result["instructions"]
                self.assertLessEqual(len(rows), count)
                self.assertEqual([row["addr"] for row in rows if row["is_pc"]], [pc])
                self.assertTrue(all(row["addr"] % 4 == 0 for row in rows))
            for args in ({"addr": pc+1}, {"count": 0}, {"count": 2**32}):
                self.assertFalse(agent.cmd("disasm", args)["ok"])

    def test_strings_are_delivered_once_and_replayed_on_reconnect(self):
        with self.gui() as (engine, events):
            initial = self.until(events, lambda e: e.get("t") == "strings_snapshot" and e["rows"])
            self.assertTrue(any("WORKFLOW_COMPLETE" in r[3] for r in initial["rows"]))
            state = engine._run_sync(engine._build_state)
            self.assertNotIn("strings", state)
            self.assertEqual(initial["run_id"], state["run_id"])
            replay = engine.subscribe()
            try:
                self.assertEqual(self.until(replay, lambda e: e.get("t") == "strings_snapshot"), initial)
            finally:
                engine.unsubscribe(replay)
            engine.command("restart", {})
            next_run = self.until(events, lambda e: e.get("t") == "strings_snapshot"
                                  and e["run_id"] != initial["run_id"])
            self.assertEqual(next_run["rows"], initial["rows"])

    def test_trace_and_console_are_replayed_to_a_late_subscriber(self):
        with self.gui() as (engine, events):
            self.sync(engine, "trace_toggle")
            engine.command("cont", {})
            self.until(events, lambda e: e.get("process_state") == "exited")
            replay = engine.subscribe()
            try:
                trace = self.until(replay, lambda e: e.get("t") == "trace_snapshot")
                self.assertGreaterEqual(trace["total"], 4)
                self.assertEqual(len(Path(trace["path"]).read_text().splitlines()), trace["total"])
                self.assertTrue(trace["hits"][0]["caller"])
                self.assertGreater(trace["hits"][0]["pid"], 0)
                console = self.until(replay, lambda e: e.get("t") == "console_snapshot")
                text = "\n".join(row["text"] for row in console["rows"])
                self.assertIn("launched ", text)
                self.assertIn("WORKFLOW_COMPLETE", text)
            finally:
                engine.unsubscribe(replay)

    def test_coalesced_output_is_drained_before_exit(self):
        expected = "A" * 131072 + "END-OF-FIXTURE"
        with AgentProcess(FIXTURE, "output", env=self.env) as agent:
            result = agent.continue_to_exit()
            self.assertEqual(result.get("event"), "exited")
            self.assertEqual(result["console"].count(expected), 1)
        with self.gui("output") as (engine, events):
            engine.command("cont", {})
            self.until(events, lambda e: e.get("process_state") == "exited")
            log = (engine.dbg.run.directory / "console.log").read_text()
            self.assertEqual(log.count(expected), 1)
            self.assertLess(log.index("END-OF-FIXTURE"), log.index("process exited"))
            text = "".join(row["text"] for row in engine._console_history)
            self.assertEqual(text.count(expected), 1)

    def test_environment_trace_records_query_names_without_variable_values(self):
        env = {**self.env, "MACDBG_FIXTURE_KEY": "test-value-not-for-the-trace"}
        with AgentProcess(FIXTURE, "queries", env=env) as agent:
            enabled = agent.cmd("tracer_enable", {"preset": "environment"})
            self.assertTrue(enabled["ok"], enabled)
            result = agent.continue_to_exit()
            self.assertEqual(result.get("event"), "exited", result)
            self.assertIn("QUERIES_COMPLETE", result["console"])
            rows = agent.cmd("trace_hits")["hits"]
            calls = {row["call"] for row in rows}
            self.assertIn('getenv("MACDBG_FIXTURE_KEY")', calls)
            self.assertIn('sysctlbyname("kern.ostype")', calls)
            self.assertIn("uname(…)", calls)
            self.assertIn("getppid()", calls)
            self.assertNotIn(env["MACDBG_FIXTURE_KEY"], json.dumps(rows))

    def test_memory_scan_cancellation_leaves_target_stopped(self):
        with self.gui() as (engine, events):
            pc = engine._run_sync(engine.dbg.pc)
            with self.assertRaisesRegex(InterruptedError, "cancelled"):
                engine._run_sync(lambda: engine.dbg.memory_search(b"needle", scope="all", cancelled=lambda: True))
            self.assertEqual(engine._run_sync(engine.dbg.pc), pc)

    def test_loader_stop_can_protect_constructor_ptrace(self):
        result = run_core_probe('''
            import json, os
            from macdbg.agent.session import AgentSession
            from tests.integration.test_workflow import FIXTURE
            os.environ['MACDBG_TEST_EARLY_PTRACE'] = '1'
            s = AgentSession(str(FIXTURE), ['io'], stop_at='loader')
            s.dbg.launch_options['environment']['MACDBG_TEST_EARLY_PTRACE'] = os.environ['MACDBG_TEST_EARLY_PTRACE']
            try:
                boot = s.start()
                assert boot['event'] == 'stop', boot
                assert s.cmd_status()['before_initializers']
                assert s.dispatch('defense_enable', {'name':'anti_ptrace'})['ok']
                result = s.dispatch('continue', {'timeout':10})
                print(json.dumps(result))
            finally:
                s.shutdown(save=False)
        ''')
        self.assertEqual(result["event"], "exited", result)
        self.assertEqual(result["exit"]["code"], 0, result)
        self.assertIn("blocked ptrace", result["console"])

    def test_loader_syscall_hooks_resolve_without_leaking_user_breakpoints(self):
        result = run_core_probe('''
            import json, os
            from macdbg.agent.session import AgentSession
            from tests.integration.test_workflow import FIXTURE
            os.environ['MACDBG_TEST_EARLY_PTRACE'] = 'syscall'
            s = AgentSession(str(FIXTURE), ['io'], stop_at='loader')
            s.dbg.launch_options['environment']['MACDBG_TEST_EARLY_PTRACE'] = os.environ['MACDBG_TEST_EARLY_PTRACE']
            try:
                assert s.start()['event'] == 'stop'
                assert s.dispatch('defense_enable', {'name':'anti_ptrace'})['ok']
                result = s.dispatch('continue', {'timeout':10})
                result['saved_user_bps'] = len(s.dbg.snapshot_user_breakpoints(s._hidden_bp_ids()))
                print(json.dumps(result))
            finally:
                s.shutdown(save=False)
        ''')
        self.assertEqual(result['event'], 'exited', result)
        self.assertEqual(result['exit']['code'], 0, result)
        self.assertIn('via syscall()', result['console'])
        self.assertEqual(result['saved_user_bps'], 0)

    def test_fstat_is_decoded_as_a_descriptor(self):
        with AgentProcess(FIXTURE, "io", env=self.env) as agent:
            self.assertTrue(agent.cmd("tracer_enable")["ok"])
            result = agent.continue_to_exit()
            self.assertEqual(result["exit"]["code"], 0, result)
            rows = agent.cmd("trace_hits")["hits"]
            calls = [row["call"] for row in rows]
            self.assertTrue(any(call.startswith("fstat(fd=") for call in calls), calls)
            self.assertFalse(any('stat("<unreadable>")' in call for call in calls), calls)

    def test_headless_exec_and_fork_choices_resume_after_explicit_decision(self):
        for mode, defense, decision in (("exec", "exec_sandbox", "fake"), ("fork", "fork_identity", "child")):
            with self.subTest(mode=mode), AgentProcess(FIXTURE, mode, env=self.env) as agent:
                self.assertTrue(agent.cmd("defense_enable", {"name": defense})["ok"])
                self.assertTrue(agent.cmd(mode + "_mode", {"interactive": True})["ok"])
                stopped = agent.continue_to_exit()
                self.assertEqual(stopped["event"], "pending_decision", stopped)
                self.assertFalse(agent.cmd("continue", {"timeout": 1})["ok"])
                result = agent.cmd("decide_" + mode, {"decision": decision})
                self.assertEqual(result["event"], "exited", result)
                self.assertEqual(result["exit"]["code"], 0, result)
                if mode == "fork":
                    self.assertIn("BENIGN_CHILD_PATH", result["console"])
                else:
                    self.assertNotIn("BENIGN_EXECUTED", result["console"])

    def test_shipped_interposer_preserves_modes_errno_and_invalid_pointer_errors(self):
        def run(path, interpose):
            env = os.environ.copy()
            if interpose:
                env.update(DYLD_INSERT_LIBRARIES=str(ROOT / "macdbg/native/interpose.dylib"),
                           MACDBG_TRACE_OUT=str(self.directory / "trace.tsv"))
            return subprocess.run([str(FIXTURE), "create", str(path)], env=env,
                                  capture_output=True, text=True, timeout=10)
        baseline = run(self.directory / "baseline", False)
        traced = run(self.directory / "traced", True)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        self.assertEqual(traced.returncode, 0, traced.stderr)
        self.assertEqual(traced.stdout, baseline.stdout)
        self.assertIn("mode=0600", traced.stdout)
        self.assertIn("\topen\t", (self.directory / "trace.tsv").read_text())


if __name__ == "__main__":
    unittest.main()
