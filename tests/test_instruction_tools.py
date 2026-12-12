import unittest
from unittest.mock import Mock

import lldb

from macdbg.core.arm64_operands import memory_access
from macdbg.core.assembly import assemble, relative_instruction
from macdbg.core.code_flow import reference_candidates
from macdbg.core.debugger import Debugger, StepError, _CallStep
from macdbg.core.disasm import DisasmRow, _annotate_pairs, _draw_branch_gutter
from macdbg.core.patch_export import normalized
from macdbg.core.state import Patch


class InstructionToolsTests(unittest.TestCase):
    def test_return_hint_cannot_outlive_the_exact_call_stop(self):
        d = Debugger.__new__(Debugger)
        d.process = Mock()
        d.process.GetUniqueID.return_value = 1
        d.process.GetStopID.return_value = 8
        d.analysis_cloak = Mock(enabled=False)
        d._process_cloak_step_stop = Mock()
        d._run_execution = Mock()
        thread = d.process.GetSelectedThread.return_value
        thread.GetThreadID.return_value = 2
        thread.GetStopReason.return_value = lldb.eStopReasonPlanComplete
        thread.GetSelectedFrame.return_value.GetFrameID.return_value = 0
        frame, caller = Mock(), Mock()
        caller.IsValid.return_value = False
        thread.GetFrameAtIndex.side_effect = [frame, caller].__getitem__
        frame.GetSP.return_value = 0x8000
        frame.GetPC.return_value = 0x2000
        lr = frame.FindRegister.return_value
        lr.GetValueAsUnsigned.return_value = 0x1004
        call = _CallStep(1, 2, 7, 0x8000, 0x1004)
        self.assertTrue(d._just_entered_call(thread, call))
        for field, changed in ((d.process.GetUniqueID, 9), (d.process.GetStopID, 11),
                               (thread.GetThreadID, 4), (frame.GetSP, 0x8010),
                               (lr.GetValueAsUnsigned, 0x3004), (frame.GetPC, 0x2004),
                               (thread.GetStopReason, lldb.eStopReasonBreakpoint),
                               (thread.GetSelectedFrame.return_value.GetFrameID, 1)):
            with self.subTest(field=field):
                original = field.return_value
                field.return_value = changed
                d._entered_call = (call, 0x2000)
                with self.assertRaisesRegex(StepError, 'known caller'):
                    d.step_out()
                d._run_execution.assert_not_called()
                field.return_value = original

    def test_rejected_lldb_step_cancels_the_wait(self):
        d = Debugger.__new__(Debugger)
        d._step_active = True
        d._run_execution = lambda run: run()
        def reject(over, error):
            error.SetErrorString('No thread plan')
        with self.assertRaisesRegex(StepError, 'No thread plan'):
            d._run_thread_plan(reject, False)
        self.assertFalse(d.in_user_step())

    def test_gutter_prioritizes_short_branches_and_keeps_both_endpoints(self):
        rows = [DisasmRow(0x1000 + 4*i, b'', 'b', '0x1014', '', False)
                for i in range(6)]
        _draw_branch_gutter(rows)
        self.assertEqual([r.gutter for r in rows], ['    ', '    ', '┐   ', '│┐  ', '││┐ ', '└└└▶'])
        _draw_branch_gutter(rows, width=2)
        self.assertEqual([r.gutter for r in rows], ['  ', '  ', '  ', '  ', '┐ ', '└▶'])

    def test_static_hints_use_only_known_offsets_and_respect_writeback(self):
        def hint(*instructions):
            ops = [('adrp', 'x8, 0x100008000'), *instructions]
            rows = [DisasmRow(0x100000000+i*4, b'', mn, args, '', False)
                    for i, (mn, args) in enumerate(ops)]
            _annotate_pairs(rows, lambda *_: b'fixture\0', None)
            return rows[-1].inline_hint
        self.assertEqual(hint(('ldr', 'x0, [x8], #8')), 'load @ 0x100008000  "fixture"')
        self.assertIn('0x100008010', hint(('ldr', 'x0, [x8, #16]!')))
        self.assertIn('0x100009000', hint(('add', 'x0, x8, #1, lsl #12')))
        for op in ('ldr', 'add'):
            arg = 'x0, [x8, x3, lsl #3]' if op == 'ldr' else 'x0, x8, x3, lsl #3'
            self.assertEqual(hint((op, arg)), '')
        for barrier in (('mov', 'w8, #1'), ('bl', '0x100002000')):
            self.assertEqual(hint(barrier, ('ldr', 'x0, [x8, #16]')), '')

    def test_memory_addressing_sign_extension_pairs_and_postindex(self):
        regs={'x0':'0x1000','x1':'0xffffffff'}
        self.assertEqual(memory_access('ldr','x2, [x0, w1, sxtw #3]',regs)['address'],'0xff8')
        self.assertEqual(memory_access('stp','q0, q1, [x0], #32',regs)['size'],32)
        self.assertEqual(memory_access('stp','q0, q1, [x0, #-32]!',regs)['address'],'0xfe0')
        self.assertIsNone(memory_access('stxr','w2, x3, [x0]',regs))

    def test_structure_transfers_use_memory_size_and_reject_guesses(self):
        regs = {'x0': 0x4000}
        for op, operands, size in (
                ('ld1', '{v31.8b, v0.8b}, [x0]', 16),
                ('ld2r.4s', '{v1, v2}, [x0], #8', 8),
                ('st4.h', '{v0, v1, v2, v3}[7], [x0], x3', 8),
                ('ld1.d', '{v1}[1], [x0]', 8)):
            with self.subTest(op=op):
                access = memory_access(op, operands, regs)
                self.assertEqual((access['address'], access['size']), ('0x4000', size))
        for op, operands in (
                ('ld2.16b', '{v0}, [x0]'), ('ld1r.4s', '{v0, v1}, [x0]'),
                ('ld1.d', '{v0}[2], [x0]'), ('ld1r.b', '{v0}[1], [x0]'),
                ('st1.8b', '{v0}, [x0], #16'), ('ld1.4s', '{v0, v3}, [x0]'),
                ('ld1', '{v0.8b, v1.16b}, [x0]'), ('ld1b', '{z1.b}, p1/z, [x0]'),
                ('ldar', 'x1, [x0, #8]'), ('ldaxr', 'x1, [x0]'),
                ('ldadd', 'x1, x2, [x0]'), ('stlr', 'x1, [x4]')):
            with self.subTest(op=op, operands=operands):
                self.assertIsNone(memory_access(op, operands, regs))

    def test_post_index_with_unknown_register_discards_the_old_base(self):
        rows = [{'addr': 0x10, 'mn': 'adrp', 'ops': 'x0, 0x8000'},
                {'addr': 0x14, 'mn': 'nop', 'ops': ''},
                {'addr': 0x18, 'mn': 'ld1.16b', 'ops': '{v0}, [x0], x1'},
                {'addr': 0x1c, 'mn': 'ldar', 'ops': 'x3, [x0]'}]
        self.assertEqual([r['target'] for r in reference_candidates(rows)], [0x8000])
        rows[1].update(mn='mov', ops='x1, #0x10')
        self.assertEqual([r['target'] for r in reference_candidates(rows)], [0x8000, 0x8010])

    def test_nonadjacent_address_references_and_unknown_writes(self):
        rows=[{'addr':0x1000,'mn':'adrp','ops':'x8, 0x4000'},
              {'addr':0x1004,'mn':'nop','ops':''},
              {'addr':0x1008,'mn':'add','ops':'x9, x8, #0x30'},
              {'addr':0x100c,'mn':'br','ops':'x9'}]
        refs=reference_candidates(rows)
        self.assertEqual([r['target'] for r in refs],[0x4030,0x4030])
        rows[1]={'addr':0x1004,'mn':'eor','ops':'x8, x0, x1'}
        self.assertFalse(reference_candidates(rows))
        rows[1]={'addr':0x1004,'mn':'bl','ops':'0x9000'}
        self.assertEqual([r['target'] for r in reference_candidates(rows)],[0x9000])

    def test_assembly_relative_ranges_and_directive_rejection(self):
        self.assertEqual(assemble('start:\nmov w0, #1\nb start',0x1000).hex(),'20008052ffffff17')
        with self.assertRaises(ValueError): assemble('.include "somewhere"',0x1000)
        with self.assertRaises(ValueError): relative_instruction('b','0x2000',0x1000,1<<40)
        with self.assertRaises(ValueError): relative_instruction('tbz','w0, #32, 0x1004',0x1000,0x1004)

    def test_overlapping_patches_keep_original_bytes_and_remove_noops(self):
        rows=normalized([Patch(0x1000,b'ABCD',b'1234'),Patch(0x1001,b'23',b'BC')])
        self.assertEqual([(r['address'],bytes(r['original']),bytes(r['new'])) for r in rows],[(0x1000,b'A',b'1'),(0x1003,b'D',b'4')])
