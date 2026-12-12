"""Compare the GUI and agent with known values and real ARM64 loads."""
import tempfile
import unittest
from unittest.mock import patch

from GUI.server.snapshot import regs_json
from GUI.server.workspace import Workspace
from macdbg.agent.session import AgentSession
from macdbg.core import state
from macdbg.core.registers import collect
from .support import FIXTURE_DIR


class RegisterDisplayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='md-regtest-', dir='/private/tmp')
        self.addCleanup(tmp.cleanup)
        storage = patch.object(state, 'STATE_DIR', tmp.name)
        storage.start()
        self.addCleanup(storage.stop)
        self.session = AgentSession(str(FIXTURE_DIR / 'register_fixture'),
                                    ['two words', 'Café "example"'])
        self.addCleanup(self.session.shutdown, False)
        self.assertTrue(self.session.start()['ok'])
        self.dbg = self.session.dbg
        self.ws = Workspace(self.dbg, self.session._hidden_bp_ids)

    def stop_at(self, symbol):
        if self.dbg.pc() != self.ws.address(symbol):
            self.ws.command('breakpoint_save', {'expression': symbol})
            result = self.session.dispatch('continue', {'timeout': 10})
            self.assertEqual(result['event'], 'stop', result)
        self.assertEqual(self.dbg.pc(), self.ws.address(symbol))
        gui = self.ws.command('instruction', {'address': symbol})
        agent = self.session.dispatch('instruction', {})
        self.assertTrue(agent['ok'], agent)
        self.assertEqual({k: agent[k] for k in gui}, gui)
        return gui

    def test_program_entry_argument_vector(self):
        regs = {r['name']: r for r in self.session.cmd_registers()['registers']}
        self.assertEqual(int(regs['x0']['value'], 0), 3)
        argv = int(regs['x1']['value'], 0)
        args = self.ws.dump(argv, 4 * 8)['annotations']
        self.assertIn('"two words"', args[1]['text'])
        self.assertIn(r'"Café \"example\""', args[2]['text'])
        self.assertEqual(args[3]['value'], '0x0')

    def test_register_bytes_flags_and_pointer_chains(self):
        info = self.stop_at('reg_unknown')
        rows = self.session.cmd_registers()['registers']
        agent = {row['name']: row for row in rows}
        gui = {r['name']: r for r in regs_json(collect(
            self.dbg.frame(), {}, self.dbg.read_memory, self.dbg.target))}
        for name in ('x0', 'x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7', 'x8',
                     'w10', 'pc', 'fp', 'lr', 'sp', 'cpsr', 's1', 'd0', 'v0', 'v2'):
            with self.subTest(register=name):
                self.assertEqual(gui[name]['value'], agent[name]['value'])
                self.assertEqual(gui[name]['annot'], agent[name]['annotation'])
                raw = self.ws.register_bytes(name)
                value = gui[name]['value']
                if name.startswith('v'):
                    self.assertEqual(bytes.fromhex(value.strip('{}')), raw)
                elif name in ('s1', 'd0'):
                    self.assertEqual(float(value), -1.5 if name == 's1' else 3.25)
                else:
                    self.assertEqual(int(value, 0), int.from_bytes(raw, 'little'))
        self.assertEqual(gui['cpsr']['annot'], 'nZCv')
        self.assertEqual(gui['x5']['value'], '0x1122334455667788')
        self.assertEqual(gui['x6']['value'], '0xffffffffffffffff')
        self.assertEqual(gui['w10']['value'], '0xffffffff')
        self.assertEqual(self.ws.register_bytes('v2'), b'\xa5' * 16)
        self.assertEqual(len(info['call_registers']), 8)
        self.assertNotIn('arguments', info)
        self.assertEqual(info['call_registers'][5]['value'], '0x1122334455667788')
        self.assertEqual(info['call_registers'][6]['value'], '0xffffffffffffffff')
        self.assertEqual(info['call_registers'][4], {'register': 'x4', 'value': '0x0', 'preview': '',
                                                     'text': 'x4 = 0x0', 'zero': True})
        for i in range(3):
            row = gui[f'x{i}']
            self.assertEqual(row['string'], 'Register "demo" text')
            self.assertIn('text_reg', row['annot'])
            self.assertIn(row['annot'], info['call_registers'][i]['text'])
        self.assertEqual(gui['x3']['string'], 'Café Héllo')
        self.assertIn('(cycle)', gui['x8']['annot'])
        stack = self.ws.dump(self.dbg.sp() + 16, 16)['annotations']
        self.assertEqual([s['text'] for s in stack], [gui['x0']['annot'], gui['x1']['annot']])
        self.assertEqual(self.session.dispatch('continue', {'timeout': 10})['exit']['code'], 0)

    def test_load_widths_and_signed_indices_match_the_cpu(self):
        cases = (
            ('reg_sxtw', 7, 1, {'w13': 0x11}),
            ('reg_scaled', 0, 8, {'x13': 0x1122334455667788}),
            ('reg_pair', 0, 8, {'x12': 0x55667788, 'x13': 0x11223344}),
            ('reg_nopair', 0, 16, {'x12': 0x1122334455667788, 'x13': 0}),
            ('reg_byte', 0, 1, {'v3': 0x88}),
            ('reg_half', 0, 2, {'v3': 0x7788}),
        )
        for symbol, delta, width, expected in cases:
            info = self.stop_at(symbol)
            address = self.ws.address('$x7') + delta
            self.assertEqual(info['links'][0]['addr'], hex(address))
            self.assertEqual(info['lines'][1], 'Memory: ' + self.dbg.read_memory(address, width).hex(' '))
            self.assertEqual(info['memory']['size'], width)
            self.assertTrue(info['memory']['complete'])
            self.assertEqual(info['memory']['hex'], self.dbg.read_memory(address, width).hex())
            self.assertEqual(self.session.dispatch('step_in', {'timeout': 10})['event'], 'stop')
            for reg, value in expected.items():
                self.assertEqual(int.from_bytes(self.ws.register_bytes(reg), 'little'), value, symbol)

    def test_known_call_labels_and_static_selection(self):
        self.assertFalse(self.ws.command('instruction', {'address': 'reg_named'})['live'])
        info = self.stop_at('reg_named')
        self.assertNotIn('call_registers', info)
        self.assertEqual([(a['name'], a['register']) for a in info['arguments']],
                         [('left', 'x0'), ('right', 'x1')])
        for arg in info['arguments']:
            self.assertEqual(int(arg['value'], 16), self.ws.address('$' + arg['register']))
        self.assertIn('Café Héllo', info['arguments'][1]['preview'])
        lines = info['lines']
        self.assertIn('strcmp', lines[0])
        self.assertIn('left (x0)', lines[1])
        self.assertIn('text_reg', lines[1])
        self.assertIn('right (x1)', lines[2])
        self.assertIn('Café Héllo', lines[2])
