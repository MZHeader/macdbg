"""ARM64 address and graph regressions, including LLDB's own disassembly."""
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

import lldb

from macdbg.core.code_flow import reference_candidates
from macdbg.core.code_navigation import CodeNavigation, blocks_for
from macdbg.core.disasm import DisasmRow, _annotate_pairs, _branch_target, _evaluate_condition


def rows(*instructions):
    return [dict(addr=0x1000 + i*4, mn=mn, ops=ops) for i, (mn, ops) in enumerate(instructions)]


class ReferenceAccuracyTests(unittest.TestCase):
    def test_graph_starts_on_the_selected_page_and_can_return_to_offset_zero(self):
        db = Mock()
        db.pc.return_value = 0x1000
        fn = db.target.ResolveLoadAddress.return_value.GetFunction.return_value
        fn.GetStartAddress.return_value.GetLoadAddress.return_value = 0x1000
        fn.GetEndAddress.return_value.GetLoadAddress.return_value = 0x1084
        nav = CodeNavigation(db)
        nav.instructions = lambda start, count: [
            dict(addr=start + 4*i, mn='nop', ops='') for i in range(count)]
        graph = nav.graph(0x107c, 16)
        self.assertEqual((graph['previous'], graph['offset'], graph['next']), (0, 64, 128))
        self.assertEqual(graph['blocks'][0]['instructions'][-1]['addr'], 0x107c)
        first = nav.graph(0x107c, 16, graph['previous'])
        self.assertIsNone(first['previous'])
        self.assertEqual(first['next'], graph['offset'])
        last = nav.graph(0x107c, 16, graph['next'])
        self.assertIsNone(last['next'])
        self.assertTrue(last['truncated'])
        self.assertEqual(last['previous'], graph['offset'])
        self.assertIn('0x1080', last['coverage'])
        with self.assertRaises(ValueError):
            nav.graph(0x107c, 16, 132)

    def test_lldb_addresses_in_a_relocated_local_image(self):
        # Resolve against the loaded image rather than assuming a Mach-O base.
        with tempfile.TemporaryDirectory(prefix='md-refs-', dir='/private/tmp') as directory:
            source = Path(directory) / 'table.S'
            image = Path(directory) / 'table'
            source.write_text("""
.text
.globl _main
_main:
    adrp x8, _table@PAGE
    add x8, x8, _table@PAGEOFF
    ldrh w0, [x8, #6]
    strb w0, [x8, #3]
    ldp x0, x1, [x8], #16
    stp x0, x1, [x8, #-16]!
    mov w0, #0
    ret
.data
.p2align 3
.globl _table
_table:
    .quad 1, 2
""")
            subprocess.run(['clang', '-arch', 'arm64', str(source), '-o', str(image)], check=True)
            debugger = lldb.SBDebugger.Create()
            try:
                target = debugger.CreateTarget(str(image))
                module = target.GetModuleAtIndex(0)
                self.assertTrue(target.SetModuleLoadAddress(module, 0x4000).Success())
                nav = CodeNavigation(SimpleNamespace(target=target, read_memory=None))
                self.assertEqual(nav.module().GetUUIDString(), module.GetUUIDString())
                table = next(row['addr'] for row in nav.symbols('table')['rows'] if row['name']=='table')
                for offset, expected in ((6, ['ldrh']), (3, ['strb']), (8, ['ldp', 'stp'])):
                    result = nav.references(table + offset)
                    self.assertTrue(result['coverage_complete'])
                    self.assertEqual([r['mn'] for r in result['rows']], expected)
            finally:
                lldb.SBDebugger.Destroy(debugger)

    def test_w_overflow_signed_literals_and_alias_clobbers(self):
        refs = reference_candidates(rows(('mov', 'w8, #-0x1'), ('add', 'w8, w8, #1'),
                                         ('add', 'x9, x8, #0x30')))
        self.assertEqual([r['target'] for r in refs], [0, 0x30])
        for clobber in ('ldp', 'ldnp', 'ldpsw'):
            code = rows(('mov', 'x30, #0x4000'), (clobber, 'x0, lr, [sp]'), ('br', 'x30'))
            self.assertEqual(reference_candidates(code), [])
        code = rows(('adrp', 'x9, 5'), ('nop', ''), ('ldr', 'x0, [x9]'))
        self.assertEqual(reference_candidates(code[:1] + code[2:]), [])
        code = rows(('adrp', 'x8, 0x100012000'), ('add', 'w1, w8, #0x20'))
        listing = [DisasmRow(r['addr'], b'', r['mn'], r['ops'], '', False) for r in code]
        _annotate_pairs(listing, lambda *_: b'test pointer\0', None)
        self.assertIn('= 0x12020 ', listing[-1].inline_hint)
        self.assertEqual(reference_candidates(code)[0]['target'], 0x12020)

    def test_incoming_edges_end_address_propagation(self):
        code = rows(('cbz', 'w0, 0x1008'), ('adrp', 'x8, 0x1234000'),
                    ('add', 'x8, x8, #0x18'))
        self.assertEqual([r['target'] for r in reference_candidates(code)], [0x1008])
        listing = [DisasmRow(r['addr'], b'', r['mn'], r['ops'], '', False) for r in code]
        _annotate_pairs(listing, lambda *_: b'wrong hint\0', None)
        self.assertEqual(listing[-1].inline_hint, '')

    def test_call_and_indirect_destinations_start_graph_blocks(self):
        code = rows(('bl', '0x3000'), ('mov', 'x0, #1'), ('nop', ''), ('br', 'x9'))
        blocks, edges = blocks_for(code, {(0x100c, 0x1008)})
        self.assertEqual([b['addr'] for b in blocks], [0x1000, 0x1004, 0x1008])
        self.assertIn((0x1000, 0x3000, 'call'), [(e['from'], e['to'], e['kind']) for e in edges])
        self.assertTrue(any(e['to']==0x1008 and e['source']=='observed single step' for e in edges))
        inferred = [{'addr':0x100c, 'target':0x1008, 'kind':'inferred indirect target from current bytes'}]
        _, edges = blocks_for(code, inferred=inferred)
        targets = [e for e in edges if e['kind']=='indirect']
        self.assertEqual(len(targets), 1)
        self.assertTrue(targets[0]['source'].startswith('inferred'))

    def test_unresolved_bit_index_is_not_a_jump_destination(self):
        self.assertIsNone(_branch_target('w8, #0x4, unavailable'))
        self.assertEqual(_branch_target('w8, #0x4, 0x1100'), 0x1100)
        for name in ('b.nv', 'b.al'):
            self.assertTrue(_evaluate_condition(DisasmRow(0x1000, b'', name, '0x1100', '', True), None))
            _, edges = blocks_for(rows((name, '0x1100'), ('nop', '')))
            self.assertEqual([e['to'] for e in edges], [0x1100])

    def test_module_path_disambiguates_identical_filenames(self):
        def module(path):
            return Mock(GetFileSpec=lambda: lldb.SBFileSpec(path))
        a, b = module('/example/a/tool'), module('/example/b/tool')
        target = Mock(module_iter=lambda: iter((a,b)))
        target.FindModule.return_value = b
        nav = CodeNavigation(SimpleNamespace(target=target))
        self.assertIs(nav.module(), b)
        self.assertIs(nav.module('/example/a/tool'), a)
        with self.assertRaisesRegex(ValueError, 'Ambiguous module'):
            nav.module('tool')

    def test_unknown_graph_bounds_and_caller_frame_are_explicit(self):
        db = Mock()
        db.pc.return_value = 0x1000
        db.frame.return_value.GetFrameID.return_value = 0
        db.frame.return_value.GetPC.return_value = 0x1000
        address = db.target.ResolveLoadAddress.return_value
        address.GetFunction.return_value.IsValid.return_value = False
        address.GetSymbol.return_value.IsValid.return_value = False
        section = address.GetSection.return_value
        section.GetLoadAddress.return_value = 0x1000
        section.GetByteSize.return_value = 8
        nav = CodeNavigation(db)
        nav.instructions = Mock(return_value=rows(('b.nv', '0x1100'), ('ret', '')))
        graph = nav.graph(0x1000, allow_live=False)
        nav.instructions.assert_called_once_with(0x1000, 2)
        self.assertTrue(graph['truncated'])
        self.assertIn('Unknown function boundary', graph['coverage'])
        self.assertNotIn('active', graph['edges'][0])
        self.assertTrue(nav.graph(0x1000)['edges'][0]['active'])
