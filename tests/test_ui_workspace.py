import tempfile
import unittest

import lldb

from GUI.server.workspace import Preferences
from macdbg.core.code_navigation import blocks_for, CodeNavigation
from unittest import mock


class WorkspaceUnitTests(unittest.TestCase):
    def test_call_context_keeps_raw_values_without_fabricating_arguments(self):
        debugger = mock.Mock()
        debugger.process.GetState.return_value = lldb.eStateStopped
        frame = debugger.frame.return_value
        frame.GetPC.return_value = 0x1000
        frame.FindRegister.side_effect = lambda key: mock.Mock(
            GetValueAsUnsigned=lambda: 0x1f070034 if key == 'x0' else 0)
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
        self.assertIn('flags (x1) = 0x0', known['lines'])
        self.assertNotIn('call_registers', known)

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
