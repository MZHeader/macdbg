"""Compare the public displays with LLDB commands on the same stopped process."""
import re
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from GUI.server.engine import Engine
from GUI.server.workspace import Workspace
from macdbg.agent.session import AgentSession
from macdbg.core import investigation, state
from macdbg.core.macho import MachO
from .support import FIXTURE_DIR


class LLDBParityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='md-parity-', dir='/private/tmp')
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        storage = patch.object(state, 'STATE_DIR', tmp.name)
        storage.start()
        self.addCleanup(storage.stop)

    def session(self, name, pid=None):
        agent = AgentSession(None if pid else str(FIXTURE_DIR / name), [], attach_pid=pid)
        self.addCleanup(agent.shutdown, False)
        result = agent.start()
        self.assertTrue(result['ok'], result)
        return agent

    def test_register_bank_and_images_match_lldb_commands(self):
        s = self.session('register_fixture')
        ws = Workspace(s.dbg, s._hidden_bp_ids)
        ws.command('breakpoint_save', {'expression': 'reg_unknown'})
        self.assertEqual(s.dispatch('continue', {'timeout':10})['event'], 'stop')
        ok, output, error = s.dbg.handle_command('register read --all')
        self.assertTrue(ok, error)
        expected = dict(re.findall(r'^\s*(\w+)\s*=\s*(\{[^\n]+\}|\S+)', output, re.M))
        rows = {r['name']:r['value'] for r in s.cmd_registers()['registers']}
        for name in ['x'+str(i) for i in range(29)] + ['fp','lr','sp','pc','cpsr','d0','s1','v0','v2']:
            with self.subTest(name=name):
                value = expected[name]
                if value.startswith('{'):
                    value = value.replace('0x', '')
                self.assertEqual(rows[name], value)
        ok, output, error = s.dbg.handle_command('image list -h -f')
        self.assertTrue(ok, error)
        images = {path:int(addr,16) for addr, path in
                  re.findall(r'^\[\s*\d+\]\s+(0x[\da-fA-F]+)\s+(.+)$', output, re.M)}
        self.assertIn(str(FIXTURE_DIR / 'register_fixture'), images)
        modules = s.dispatch('modules', {})['modules']
        self.assertEqual({m['path']:m['base'] for m in modules if m['base']}, images)

    def test_dump_and_agent_match_lldb_memory_read_at_the_same_stop(self):
        s = self.session('register_fixture')
        ws = Workspace(s.dbg, s._hidden_bp_ids)
        ws.command('breakpoint_save', {'expression':'reg_unknown'})
        self.assertEqual(s.dispatch('continue', {'timeout':10})['event'], 'stop')
        for name, count in [('pc', 16), ('sp', 64), ('x0', 32), ('x1', 8),
                            ('x2', 8), ('x3', 16), ('x7', 8), ('x8', 8)]:
            with self.subTest(name=name):
                # Let LLDB independently parse the register expression.
                output = self.directory / (name + '.bin')
                result = s.dispatch('raw', {'command':
                    f'memory read -b -o {output} -s 1 -c {count} ${name}'})
                self.assertTrue(result['ok'], result)
                expected = output.read_bytes()
                self.assertEqual(len(expected), count)
                dump = ws.command('dump', {'address':'$'+name, 'size':count})
                self.assertEqual(bytes(dump['bytes']), expected)
                read = s.dispatch('read_memory', {'addr':dump['addr'], 'size':count})
                self.assertEqual(read['hex'], expected.hex())
                if name in ('x1','x2','x8'):
                    self.assertEqual(int(dump['annotations'][0]['value'],16),
                                     int.from_bytes(expected, 'little'))

    def test_load_address_to_file_bytes_after_attach(self):
        path = FIXTURE_DIR / 'workflow_fixture'
        child = subprocess.Popen([str(path), 'wait'])
        self.addCleanup(child.wait, 10)
        self.addCleanup(child.terminate)
        s = self.session(None, child.pid)
        ws = Workspace(s.dbg, s._hidden_bp_ids)
        binary = MachO(path.read_bytes())
        for name in ('main', 'workflow_marker'):
            addr = ws.address(f'{path}!{name}')
            loc = investigation.location(s.dbg, addr)
            self.assertEqual(investigation.resolve_location(s.dbg, loc), addr)
            offset = binary.file_offset(int(loc['unslid'],16), 4)
            self.assertEqual(s.dbg.read_memory(addr, 4), binary.data[offset:offset+4])
            self.assertEqual(ws.address(name+'+0X04'), addr+4)
        self.assertEqual(s.dbg.process.GetProcessID(), child.pid)

    def test_signed_load_previews_match_completed_instructions(self):
        s = self.session('register_fixture')
        ws = Workspace(s.dbg, s._hidden_bp_ids)
        ws.command('breakpoint_save', {'expression':'reg_signed'})
        self.assertEqual(s.dispatch('continue', {'timeout':10})['event'], 'stop')
        for mnemonic, names in [('ldrsb',['x12']), ('ldrsh',['w12']),
                                ('ldpsw',['x12','x13']), ('ldrsw',['x12']), ('adr',['x12'])]:
            info = ws.code.info(s.dbg.pc())
            self.assertEqual(info['mn'], mnemonic)
            self.assertEqual(s.dispatch('step_in', {'timeout':10})['event'], 'stop')
            for reg in names:
                value = int.from_bytes(ws.register_bytes(reg),'little')
                expected = f'{reg} ← {value:#x}' if mnemonic == 'adr' else f'→ {reg} = {value:#x}'
                self.assertIn(expected, ' '.join(info['lines']))

    def test_gui_shows_every_location_of_a_logical_breakpoint(self):
        e = Engine(str(FIXTURE_DIR / 'ui_fixture'), [])
        e.start()
        self.addCleanup(e.shutdown)
        def setup():
            bp = e.dbg.target.BreakpointCreateByRegex('^ui_(load|branch|marker)$')
            self.assertGreater(bp.GetNumLocations(), 1)
            bp.GetLocationAtIndex(1).SetEnabled(False)
            return {loc.GetLoadAddress():loc.IsEnabled() for loc in bp}
        sites = e._run_sync(setup)
        st = e._run_sync(e._build_state)
        self.assertEqual({row['addr']:row['bp_on'] for row in st['disasm'] if row['bp']}, sites)
        self.assertFalse(e.command('toggle_bp', {'addr':next(iter(sites))})['ok'])
        self.assertEqual(len(e._run_sync(e.workspace.breakpoints)['rows'][0]['locations']), len(sites))

    def test_invalid_addresses_do_not_become_pending_symbol_breakpoints(self):
        s = self.session('ui_fixture')
        ws = Workspace(s.dbg, s._hidden_bp_ids)
        for expression in ('0x10000000000000000', '0', '0x123', '-5', '$v1', '$sp',
                           'ui_buffer', 'not_loaded+4'):
            with self.subTest(expression=expression), self.assertRaises(ValueError):
                ws.command('breakpoint_save', {'expression':expression})
        self.assertEqual(ws.breakpoints()['rows'], [])
        result = ws.command('breakpoint_save', {'expression':'not_loaded'})
        self.assertEqual(result['rows'][0]['resolved'], 0)
        self.assertEqual(s.dispatch('breakpoint_list', {})['breakpoints'][0]['locations'], [])

    def test_headless_selected_frame_does_not_relabel_live_pc(self):
        s = self.session('investigation_fixture')
        ws = Workspace(s.dbg, s._hidden_bp_ids)
        ws.command('breakpoint_save', {'expression':'investigation_ready'})
        stop = s.dispatch('continue', {'timeout':10})['stop']
        caller = s.dispatch('backtrace', {})['frames'][1]['pc']
        self.assertTrue(s.dispatch('raw', {'command':'frame select 1'})['ok'])
        for command in ('status', 'registers', 'disasm'):
            result = s.dispatch(command, {})
            self.assertEqual(result['frame_index'], 1)
            self.assertEqual(result['frame_pc'], caller)
            if command != 'registers':
                self.assertEqual(result['pc'], stop['pc'])
        self.assertTrue(any(row['addr'] == caller and not row['is_pc']
                            for row in result['instructions']))

    def test_console_caller_follow_and_live_pc_are_separate(self):
        e = Engine(str(FIXTURE_DIR / 'investigation_fixture'), [])
        e.start()
        self.addCleanup(e.shutdown)
        pc = e._run_sync(e.workspace.address,'investigation_ready')
        e._run_sync(e._c_toggle_bp, {'addr':pc})
        events = e.subscribe()
        e.command('cont', {})
        while events.get(timeout=10).get('pc') != pc:
            pass
        def console(command):
            e._run_sync(e._c_run_cmd, {'cmd':command})
            return e._run_sync(e._build_state)
        caller = console('frame select 1')
        self.assertEqual(caller['frame_index'], 1)
        self.assertEqual(caller['pc'], pc)
        self.assertEqual(caller['stop']['pc'], pc)
        self.assertEqual(caller['disasm_center'], int(caller['backtrace'][1][1], 16))
        _, listing, _ = e._run_sync(e.dbg.handle_command, 'thread list')
        threads = {int(tid, 16):int(index) for index,tid in
                   re.findall(r'thread #(\d+): tid = (0x[\da-f]+)', listing)}
        self.assertEqual({int(t[0]): t[1] for t in caller['threads']}, threads)
        self.assertEqual(console('register read pc')['frame_index'], 1)
        for action in ('dump', 'instruction', 'references'):
            response = e.command('workspace', dict(action=action,address='$pc',size=4))
            self.assertTrue(response['ok'], response)
            result = response['result']
            actual = int(result['address'],16) if action=='references' else result['addr']
            self.assertEqual(actual, caller['disasm_center'])
        self.assertFalse(e.command('workspace', dict(action='references', address='$pc',
                                                     expected_address=hex(pc)))['ok'])
        self.assertEqual(console('frame select 0')['frame_index'], 0)
        console('frame select 1')
        e._run_sync(e._c_snap_pc, {})
        st = e._run_sync(e._build_state)
        self.assertEqual(st['frame_index'], 0)
        self.assertIsNone(st['disasm_center'])
        self.assertFalse(e.command('follow_disasm', {'addr':pc+1})['ok'])
        self.assertIsNone(e._disasm_follow)
