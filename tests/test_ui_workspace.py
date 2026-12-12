import tempfile
import unittest

import lldb

from GUI.server.workspace import Preferences
from macdbg.core.code_navigation import blocks_for, CodeNavigation
from macdbg.core.pointer_preview import preview_address
from unittest import mock


class WorkspaceUnitTests(unittest.TestCase):
    def test_image_pagination_marks_only_real_overflow_and_ignores_stale_runs(self):
        from GUI.server.engine import Engine
        engine = Engine.__new__(Engine)
        engine.dbg = mock.Mock()
        engine.dbg.run.id = 'current'
        engine._strings_live, engine._string_scan = [], {}
        engine._emit = mock.Mock()
        rows = [(0x10000 + i*8, f'row {i}', 'ASCII') for i in range(4001)]
        engine.dbg.extract_strings.return_value = rows
        engine._extract_bin_strings('current')
        page = engine._strings_snapshot()
        self.assertEqual(len(page['rows']), 4000)
        self.assertEqual(page['image_page']['next'], 4000)
        engine.dbg.extract_strings.return_value = rows[4000:]
        engine._c_image_strings({'run_id': 'current', 'offset': 4000})
        page = engine._strings_snapshot()
        self.assertEqual(page['image_page']['previous'], 0)
        self.assertIsNone(page['image_page']['next'])
        self.assertEqual(page['rows'][0][3], 'row 4000')
        engine._c_image_strings({'run_id': 'old', 'offset': 0})
        self.assertEqual(engine._strings_snapshot(), page)
        engine.dbg.extract_strings.return_value = rows[:4000]
        engine._extract_bin_strings('current')
        self.assertIsNone(engine._strings_snapshot()['image_page']['next'])
        engine._reset_locations()
        engine.dbg.run.id = 'replacement'
        engine._extract_bin_strings('current')
        self.assertEqual(engine._strings_snapshot()['rows'], [])
        self.assertEqual(engine._strings_snapshot()['image_page'], {})
        engine.dbg.extract_strings.return_value = [(0x810000, 'row 0', 'ASCII')]
        engine._extract_bin_strings('replacement')
        self.assertEqual(engine._strings_snapshot()['rows'][0][1], '0x810000')

    def test_find_distinguishes_literal_text_from_hex(self):
        from GUI.server.engine import Engine
        for query, expected in [('a', b'a'), ('ab', b'ab'), ('TeXT:ab cd', b'ab cd'),
                                ('text: a ', b' a '), ('41 42', b'AB'), ('0x4142', b'AB'),
                                ('0x41 42', b'AB'), ('0xF', b'\x0f'), ('0xzz', None)]:
            self.assertEqual(Engine._parse_needle(query), expected, query)

    def test_partial_memory_write_restores_the_unchanged_range(self):
        from macdbg.core.debugger import Debugger
        dbg = Debugger.__new__(Debugger)
        dbg.process = mock.Mock()
        dbg.process.GetState.return_value = lldb.eStateStopped
        memory = bytearray(b'ABCD')
        dbg.process.ReadMemory.side_effect = lambda addr, size, error: bytes(memory[:size])
        def write(addr, data, error):
            count = 2 if data == b'WXYZ' else len(data)
            memory[:count] = data[:count]
            return count
        dbg.process.WriteMemory.side_effect = write
        ok, reason = dbg.write_memory(0x10000, b'WXYZ')
        self.assertFalse(ok)
        self.assertIn('partial write', reason)
        self.assertEqual(memory, b'ABCD')
        self.assertEqual(dbg.process.WriteMemory.call_count, 2)

    def test_call_context_keeps_raw_values_without_fabricating_arguments(self):
        debugger = mock.Mock()
        debugger.process.GetState.return_value = lldb.eStateStopped
        frame = debugger.frame.return_value
        frame.GetPC.return_value = 0x1000
        frame.GetFrameID.return_value = 0
        frame.FindRegister.side_effect = lambda key: mock.Mock(
            GetValueAsUnsigned=lambda error: 0x1f070034 if key == 'x0' else 0)
        navigation = CodeNavigation(debugger)
        navigation.preview = mock.Mock(return_value='')
        row = dict(addr=0x1000, mn='bl', ops='0x2000', comment='dyld3::kdebug_trace_dyld_marker')
        navigation.instructions = mock.Mock(return_value=[row])
        info = navigation.info(0x1000)
        self.assertEqual(info['lines'], ['Call: '+row['comment']])
        self.assertEqual(len(info['call_registers']), 8)
        self.assertEqual([r['text'] for r in info['call_registers'] if not r['zero']],
                         ['x0 = 0x1f070034'])
        navigation.preview.assert_any_call(0x1f070034)
        self.assertNotIn(mock.call(0), navigation.preview.call_args_list)
        row['comment'] = 'open'
        known = navigation.info(0x1000)
        self.assertIn('O_RDONLY', ' '.join(known['lines']))
        self.assertIn('flags (w1) = 0x0', known['lines'])
        self.assertIn('Open flags: O_RDONLY', known['lines'])
        self.assertNotIn('call_registers', known)
        row['comment'] = 'Reader::read(int)'
        self.assertIn('call_registers', navigation.info(0x1000))
        self.assertFalse(navigation.info(0x1000, allow_live=False)['live'])

    def test_indirect_call_masks_int_arguments_and_does_not_follow_a_length(self):
        debugger = mock.Mock()
        debugger.process.GetState.return_value = lldb.eStateStopped
        frame = debugger.frame.return_value
        frame.GetPC.return_value = 0x1000
        frame.GetFrameID.return_value = 0
        values = dict(x16=0x14000, x0=0x12345678ffffffff, x1=0x20000, x2=0x30000)
        frame.FindRegister.side_effect = lambda name: mock.Mock(
            GetValueAsUnsigned=lambda error: values[name])
        nav = CodeNavigation(debugger)
        nav.instructions = mock.Mock(return_value=[
            dict(addr=0x1000, mn='blr', ops='x16', comment='')])
        nav.preview = mock.Mock(side_effect={0x14000:'read', 0x20000:'buffer'}.__getitem__)
        info = nav.info(0x1000)
        lines = info['lines']
        self.assertEqual(info['arguments'][0], {'name': 'fd', 'register': 'w0',
                                               'value': '0xffffffff', 'preview': '(-1)'})
        self.assertEqual(info['arguments'][2]['preview'], '')
        self.assertIn('fd (w0) = 0xffffffff (-1)', lines)
        self.assertIn('buffer (x1) = 0x20000 buffer', lines)
        self.assertIn('length (x2) = 0x30000', lines)

    def test_signed_branch_keeps_raw_value_and_links_only_to_lldb_code(self):
        d = mock.Mock()
        d.process.GetState.return_value = lldb.eStateStopped
        d.process.FixAddress.return_value = 0x100000100
        section = d.target.ResolveLoadAddress.return_value.GetSection.return_value
        section.GetSectionType.return_value = lldb.eSectionTypeCode
        frame = d.frame.return_value
        frame.GetPC.return_value = 0x1000
        frame.GetFrameID.return_value = 0
        raw = 0xf321000100000100
        frame.FindRegister.return_value.GetValueAsUnsigned.return_value = raw
        nav = CodeNavigation(d)
        nav.preview = mock.Mock(return_value='')
        row = dict(addr=0x1000, mn='blraa', ops='x8, x9', comment='')
        nav.instructions = mock.Mock(return_value=[row])
        info = nav.info(0x1000)
        self.assertIn(hex(raw), info['lines'][0])
        self.assertEqual(info['target_value'], hex(raw))
        self.assertEqual(info['target'], '0x100000100')
        self.assertEqual(info['links'][0]['addr'], '0x100000100')
        self.assertEqual(info['target_register'], 'x8')
        self.assertFalse(nav.observed)
        row.update(mn='retab', ops='')
        self.assertEqual(nav.info(0x1000)['target_register'], 'lr')
        section.GetSectionType.return_value = lldb.eSectionTypeData
        self.assertFalse(nav.info(0x1000)['links'])
        d.process.FixAddress = None
        self.assertFalse(nav.info(0x1000)['links'])
        self.assertFalse(nav.info(0x1000, allow_live=False)['links'])

    def test_short_reads_and_unavailable_registers_are_not_values(self):
        debugger = mock.Mock()
        debugger.process.GetState.return_value = lldb.eStateStopped
        frame = debugger.frame.return_value
        frame.GetPC.return_value = 0x1000
        frame.GetFrameID.return_value = 0
        frame.FindRegister.return_value.GetValueAsUnsigned.return_value = 0x10000
        nav = CodeNavigation(debugger)
        nav.instructions = mock.Mock(return_value=[
            dict(addr=0x1000, mn='ldr', ops='x0, [x1]', comment='')])
        for data, message in ((b'', 'unreadable'), (b'\x01\x02', 'partial read (2/8 bytes)')):
            debugger.read_memory.return_value = data
            info = nav.info(0x1000)
            lines = info['lines']
            self.assertFalse(info['memory']['complete'])
            self.assertEqual(info['memory']['bytes_read'], len(data))
            self.assertEqual(info['memory']['hex'], data.hex())
            self.assertIn(message, lines[-1])
            self.assertFalse(any(s.startswith('Value:') for s in lines))

        def unavailable(error):
            error.SetErrorString('no register context')
            return 0
        frame.FindRegister.return_value.GetValueAsUnsigned.side_effect = unavailable
        debugger.read_memory.reset_mock()
        self.assertFalse(nav.info(0x1000)['links'])
        debugger.read_memory.assert_not_called()

    def test_pointer_preview_is_bounded_and_only_copies_complete_strings(self):
        def read(address, size):
            return (address + 8).to_bytes(8, 'little')
        reader = mock.Mock(side_effect=read)
        preview_address(0x10000, None, reader)
        self.assertEqual(reader.call_count, 3)
        self.assertEqual(preview_address(0x10000, None, lambda *_: b'').text, '')
        long = preview_address(0x10000, None, lambda *_: b'a' * 64)
        self.assertTrue(long.text.endswith('…'))
        self.assertIsNone(long.string)
        self.assertIsNone(preview_address(0x10000, None, lambda *_: b'broken\xff\0').string)
        text = 'sample "a"\n次'
        self.assertEqual(preview_address(0x10000, None, lambda *_: text.encode()+b'\0').string, text)

    def test_location_distinguishes_system_image_library_and_unresolved(self):
        from GUI.server.snapshot import code_location
        d=mock.Mock()
        resolved=d.target.ResolveLoadAddress.return_value
        image=resolved.GetModule.return_value
        spec=mock.MagicMock()
        image.GetFileSpec.return_value=spec
        spec.__str__.return_value='/usr/lib/dyld'
        fn=resolved.GetFunction.return_value
        fn.GetName.return_value='bootstrap'
        fn.GetStartAddress.return_value.GetLoadAddress.return_value=0x1000
        loc=code_location(d,0x1010)
        self.assertEqual((loc['kind'],loc['symbol'],loc['offset']),('system','bootstrap','0x10'))
        spec.__str__.return_value='/Users/analyst/Shared.dylib'
        self.assertEqual(code_location(d,0x1010)['kind'],'library')
        d.target.GetExecutable.return_value=image.GetFileSpec.return_value
        self.assertEqual(code_location(d,0x1010)['kind'],'target')
        image.IsValid.return_value=False
        d.process.GetMemoryRegionInfo.return_value.Success.return_value=False
        self.assertEqual(code_location(d,0x1010)['kind'],'unknown')

    def test_short_reference_decode_does_not_claim_complete_coverage(self):
        navigation=CodeNavigation(mock.Mock())
        section=mock.Mock()
        section.GetLoadAddress.return_value=0x1000;section.GetByteSize.return_value=1024
        navigation.module=lambda _name:mock.Mock(FindSection=lambda _:mock.Mock(FindSubSection=lambda _:section))
        navigation.instructions=mock.Mock(return_value=[{'addr':0x1000,'mn':'nop','ops':''}])
        result=navigation.references(0x2000)
        self.assertTrue(result['complete'])
        self.assertFalse(result['coverage_complete'])
        self.assertIn('remaining bytes were not examined',result['coverage'])

    def test_reference_paging_keeps_an_adrp_pair_crossing_the_boundary(self):
        navigation = CodeNavigation(mock.Mock())
        section = mock.Mock()
        section.GetLoadAddress.return_value=0x1000;section.GetByteSize.return_value=65548
        navigation.module=lambda _name:mock.Mock(FindSection=lambda _:mock.Mock(FindSubSection=lambda _:section))
        navigation.instructions=mock.Mock(return_value=[
            {'addr':0x10ffc,'mn':'adrp','ops':'x8, 2'},
            {'addr':0x11000,'mn':'add','ops':'x0, x8, #0x30'}])
        result=navigation.references(0x12030,offset=65536)
        self.assertEqual(result['rows'][0]['addr'],0x11000)
        self.assertEqual(navigation.instructions.call_args.args[0],0x10c00)

    def test_preferences_and_launches_survive_a_new_server_instance(self):
        with tempfile.TemporaryDirectory(prefix='md-ui-prefs-',dir='/private/tmp') as directory:
            first = Preferences(directory)
            first.data['appearance']=first.appearance({'collapsed':True,'hide_bytes':True,'other':42})
            first.update({'ui_zoom':120,'show_shortcuts':True,'font_size':16,'left_percent':70,'shortcuts':{'run_to':'F4'}})
            first.remember({'path':'/tmp/benign fixture','args_text':'"two words"','name':'Local fixture','setup':['exec_sandbox','exec_interactive']},preset=True)
            second = Preferences(directory)
            self.assertEqual(second.data['appearance'],{'collapsed':True,'hide_bytes':True})
            self.assertEqual(second.data['settings']['ui_zoom'],120)
            for invalid in (0, 115, 160, True):
                with self.assertRaises(ValueError):
                    second.update({'ui_zoom':invalid})
            self.assertTrue(second.data['settings']['show_shortcuts'])
            self.assertEqual(second.data['launches'][0]['setup'],['exec_sandbox','exec_interactive'])
            self.assertEqual(second.data['settings']['font_size'],16)
            self.assertEqual(second.data['settings']['shortcuts']['run_to'],'F4')
            self.assertEqual(second.data['launches'][0]['args_text'],'"two words"')
            with self.assertRaises(ValueError): second.update({'font_size':1000})
            self.assertEqual(second.data['settings']['font_size'],16)

    def test_graph_keeps_conditional_edges_and_labels_unknown_indirect_targets(self):
        rows = [{'addr':0x1000,'mn':'cbz','ops':'x0, 0x100c'},
                {'addr':0x1004,'mn':'br','ops':'x1'},
                {'addr':0x1008,'mn':'ret','ops':''},
                {'addr':0x100c,'mn':'ret','ops':''}]
        blocks,edges = blocks_for(rows)
        self.assertEqual(len(blocks),4)
        self.assertTrue(any(e['to']==0x100c and e['kind']=='taken' for e in edges))
        self.assertTrue(any(e['to']==0x1004 and e['kind']=='fallthrough' for e in edges))
        self.assertTrue(any(e['source']=='unresolved' and e['to'] is None for e in edges))
        _,edges = blocks_for(rows,{(0x1004,0x2000)})
        self.assertTrue(any(e['source']=='observed single step' and e['to']==0x2000 for e in edges))
