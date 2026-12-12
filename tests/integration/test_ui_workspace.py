import tempfile
import unittest
from unittest.mock import patch

from GUI.server.workspace import Workspace
from macdbg.agent.session import AgentSession
from macdbg.core import state
from .support import FIXTURE_DIR


class WorkspaceIntegrationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='md-ui-test-',dir='/private/tmp')
        self.addCleanup(directory.cleanup)
        override = patch.object(state,'STATE_DIR',directory.name); override.start(); self.addCleanup(override.stop)
        self.session = AgentSession(str(FIXTURE_DIR/'ui_fixture'),[])
        self.assertTrue(self.session.start()['ok'])
        self.addCleanup(self.session.shutdown,False)
        self.ws = Workspace(self.session.dbg,self.session._hidden_bp_ids)

    def test_instruction_context_and_static_selection_are_distinct(self):
        self.ws.command('breakpoint_save',{'expression':'ui_load','kind':'hardware'})
        self.assertEqual(self.session.dispatch('continue',{'timeout':10})['event'],'stop')
        address = self.session.dbg.pc()
        info = self.ws.command('instruction',{'address':hex(address)})
        self.assertTrue(info['live'])
        self.assertTrue(any('1122334455667788' in line for line in info['lines']),info)
        self.assertFalse(self.ws.command('instruction',{'address':hex(address+4)})['live'])

    def test_invalid_execution_locations_do_not_move_or_resume(self):
        dbg = self.session.dbg
        pc = dbg.pc()
        self.assertFalse(dbg.run_to_address(self.ws.address('ui_buffer'))[0])
        self.assertFalse(dbg.run_to_address(pc + 1)[0])
        self.assertFalse(self.session.dispatch('set_pc', {'addr': pc + 1})['ok'])
        self.assertEqual(dbg.pc(), pc)
        dest = self.ws.address('ui_marker')
        self.assertTrue(dbg.run_to_address(dest)[0])
        stop = self.session.dispatch('wait', {'timeout': 10})
        self.assertEqual(stop['event'], 'stop', stop)
        self.assertEqual(dbg.pc(), dest)

    def test_pc_edits_require_executable_memory_and_can_be_undone(self):
        pc = self.session.dbg.pc()
        data = self.ws.address('ui_buffer') & ~3
        for address in (0, pc+1, data):
            for cmd, args in (('set_pc', {'addr':address}),
                              ('write_register', {'name':'pc', 'value':address})):
                self.assertFalse(self.session.dispatch(cmd, args)['ok'])
                self.assertEqual(self.session.dbg.pc(), pc)
            with self.assertRaises(ValueError):
                self.ws.command('edit_register', {'name':'pc', 'value':address})
            self.assertEqual(self.session.dbg.pc(), pc)
            self.assertFalse(self.ws.history()['can_undo'])
        self.ws.command('edit_register', {'name':'pc', 'value':pc+4})
        self.assertEqual(self.session.dbg.pc(), pc + 4)
        self.ws.command('undo', {})
        self.assertEqual(self.session.dbg.pc(), pc)

    def test_agent_and_gui_writes_agree_on_the_entire_register(self):
        for name, expected in (('w8', 5), ('w8', -1), ('w29', 7), ('w30', 9)):
            parent = 'x' + name[1:]
            original = self.ws.register_bytes(parent)
            args = dict(name=name, value=expected)
            # The host can canonicalize high address bits in fp and lr.
            self.ws.command('edit_register', {'name':parent, 'value':'0x123455667788'})
            self.ws.command('edit_register', args)
            via_gui = self.ws.register_bytes(parent)
            self.ws.command('undo', {})
            result = self.session.dispatch('write_register', args)
            self.assertTrue(result['ok'], result)
            self.assertEqual(self.ws.register_bytes(parent), via_gui)
            self.assertEqual(int.from_bytes(via_gui, 'little'), expected & 0xffffffff)
            self.assertFalse(self.session.dispatch('write_register', dict(args, value=1<<32))['ok'])
            self.assertEqual(self.ws.register_bytes(parent), via_gui)
            self.ws.command('edit_register', {'name':parent, 'value':int.from_bytes(original, 'little')})

    def test_unrepresentable_register_edit_never_leaves_a_partial_value(self):
        for name in ('fp', 'lr'):
            original = int.from_bytes(self.ws.register_bytes(name), 'little')
            requested = 0x1122334455667788
            result = self.session.dispatch('write_register', {'name': name, 'value': requested})
            actual = int.from_bytes(self.ws.register_bytes(name), 'little')
            # Either the host retained the whole value or the edit was rolled back.
            self.assertEqual(actual, requested if result['ok'] else original, result)
            if result['ok']:
                self.ws.command('edit_register', {'name': name, 'value': original})

    def test_memory_ranges_and_partial_reads_are_explicit(self):
        address = self.ws.address('ui_buffer')
        read = self.session.dispatch('read_memory', {'addr': address, 'size': 8})
        self.assertTrue(read['complete'])
        self.assertEqual(read['bytes_read'], 8)
        for addr, size in ((-1, 10), (2**64 - 1, 2), (address, -1), (address, 2**32)):
            self.assertFalse(self.session.dispatch('read_memory', {'addr': addr, 'size': size})['ok'])
        with patch.object(self.session.dbg, 'read_memory', return_value=b'abc'):
            partial = self.session.dispatch('read_memory', {'addr': address, 'size': 8})
            self.assertFalse(partial['complete'])
            self.assertEqual(partial['bytes_read'], 3)
            edit = self.session.dispatch('write_memory', {'addr': address, 'hex': '00000000'})
            self.assertFalse(edit['ok'])
        self.assertEqual(self.session.dbg.read_memory(address, 8).hex(), read['hex'])

    def test_edit_dialog_cannot_write_to_a_new_stop_or_thread(self):
        dbg = self.session.dbg
        context = dict(run_id=dbg.run.id, stop_id=dbg.process.GetStopID(),
                       thread_id=str(dbg.process.GetSelectedThread().GetThreadID()))
        edit = dict(context, address='ui_buffer', hex='45')
        for stale in (dict(run_id='old'), dict(thread_id='0'), dict(stop_id=-1)):
            with self.assertRaisesRegex(ValueError, 'changed'):
                self.ws.command('edit_memory', {**edit, **stale})
        self.ws.command('edit_memory', edit)
        self.assertEqual(self.session.dispatch('step_in', {'timeout':5})['event'], 'stop')
        with self.assertRaisesRegex(ValueError, 'changed'):
            self.ws.command('edit_register', dict(context, name='x0', value='5'))
        with self.assertRaisesRegex(ValueError, 'changed'):
            self.ws.command('undo', context)

    def test_same_stop_memory_change_invalidates_a_preview(self):
        original = self.ws.dump(self.ws.address('ui_buffer'), 1)['bytes']
        self.ws.command('edit_memory', {'address':'ui_buffer', 'hex':'41'})
        with self.assertRaisesRegex(ValueError, 'changed'):
            self.ws.command('edit_memory', {'address':'ui_buffer', 'hex':'42',
                                            'expected':bytes(original).hex()})
        self.assertEqual(self.session.dbg.read_memory(self.ws.address('ui_buffer'),1), b'A')
        self.ws.command('undo', {})

    def test_stale_edit_controls_do_not_modify_another_stop(self):
        from GUI.server.engine import Engine
        engine = Engine(str(FIXTURE_DIR / 'workflow_fixture'), ['io'])
        engine.start()
        self.addCleanup(engine.shutdown)
        state = engine._run_sync(engine._build_state)
        old = dict(run_id=state['run_id'], thread_id=state['thread_id'], stop_id=state['stop_id']-1)
        for action, args in [('flip_flag', dict(reg='cpsr', bit=28)),
                             ('set_pc', dict(addr=state['pc']+4)),
                             ('write_reg', dict(name='x0', value=17))]:
            result = engine.command(action, dict(old, **args))
            self.assertFalse(result['ok'], result)
            self.assertIn('changed', result['error'])
        current = dict(old, stop_id=state['stop_id'])
        self.assertFalse(engine.command('flip_flag', dict(current, reg='x0', bit=28))['ok'])
        self.assertFalse(engine.command('set_pc', dict(current, addr=state['pc']+1))['ok'])
        self.assertFalse(engine._run_sync(engine.workspace.history)['can_undo'])
        self.assertTrue(engine.command('set_pc', dict(current, addr=state['pc']+4))['ok'])
        self.assertTrue(engine.command('workspace', dict(current, action='undo'))['ok'])
        self.assertEqual(engine._run_sync(engine.dbg.pc), state['pc'])

    def test_view_navigation_keeps_pc_and_rejects_stale_stops(self):
        from GUI.server.engine import Engine
        e = Engine(str(FIXTURE_DIR/'ui_fixture'), [])
        e.start()
        self.addCleanup(e.shutdown)
        before = e._run_sync(e._build_state)
        self.assertEqual(before['code_location']['kind'], 'target')
        self.assertEqual(before['code_location']['symbol'], 'main')
        dest = e._run_sync(e.workspace.address, 'ui_marker')
        memory = e._run_sync(e.workspace.address, 'ui_buffer')
        args = dict(center=dest, memory=memory, token=1, run_id=before['run_id'], stop_id=before['stop_id'])
        self.assertTrue(e.command('restore_view', args)['ok'])
        after = e._run_sync(e._build_state)
        self.assertEqual(after['pc'], before['pc'])
        self.assertEqual(after['code_location']['symbol'], 'ui_marker')
        self.assertEqual(after['memory']['follow'], memory)
        self.assertFalse(e.command('restore_view', dict(args, run_id='other'))['ok'])
        self.assertFalse(e.command('restore_view', dict(args, stop_id=0))['ok'])
        self.assertEqual(e._run_sync(e.dbg.pc), before['pc'])

    def test_editor_preserves_settings_and_hardware_type_and_protects_internal_hooks(self):
        result = self.ws.command('breakpoint_save',{'expression':'ui_marker','kind':'hardware','condition':'$x0 == 0','commands':['register read x0'],'ignore':2})
        bp = result['rows'][0]
        self.assertEqual(bp['kind'],'hardware');self.assertEqual(bp['condition'],'$x0 == 0')
        self.assertEqual(bp['commands'],['register read x0']);self.assertEqual(bp['ignore'],2)
        self.ws.command('breakpoint_save',{**bp,'enabled':False})
        self.assertFalse(self.ws.breakpoints()['rows'][0]['enabled'])
        converted = self.ws.command('breakpoint_save',{**bp,'kind':'software','enabled':True})
        self.assertEqual(converted['rows'][0]['kind'],'software')
        self.session.dispatch('defense_enable',{'name':'anti_ptrace'})
        with self.assertRaises(ValueError):
            self.ws.command('breakpoint_delete',{'id':self.session.dbg.anti_ptrace_bp_id})
        self.ws.command('breakpoints_clear',{})
        self.assertTrue(self.session.dbg.target.FindBreakpointByID(self.session.dbg.anti_ptrace_bp_id).IsValid())

    def test_memory_and_register_undo_do_not_reverse_execution(self):
        self.ws.command('edit_memory',{'address':'ui_buffer','hex':'414243'})
        self.assertEqual(self.ws.command('dump',{'address':'ui_buffer','size':3})['bytes'],[65,66,67])
        self.ws.command('undo',{})
        self.ws.command('edit_register',{'name':'x0','value':'0x1122334455667788'})
        self.ws.command('edit_register',{'name':'w0','value':'5'})
        self.assertEqual(self.session.dbg.frame().FindRegister('x0').GetValueAsUnsigned(),5)
        self.ws.command('undo',{})
        self.assertEqual(self.session.dbg.frame().FindRegister('x0').GetValueAsUnsigned(),0x1122334455667788)
        self.ws.command('undo',{})
        self.assertEqual(bytes(self.ws.command('dump',{'address':'ui_buffer','size':3})['bytes']),b'edi')
        self.assertFalse(self.session.dbg.state.patches)
        original = self.session.dbg.frame().FindRegister('x8').GetValueAsUnsigned()
        self.ws.command('edit_register',{'name':'x8','value':'123'})
        self.ws.command('undo',{})
        self.assertEqual(self.session.dbg.frame().FindRegister('x8').GetValueAsUnsigned(),original)
        self.ws.command('edit_memory',{'address':'ui_buffer','hex':'414243'})
        self.session.dispatch('step_in',{'timeout':10})
        with self.assertRaises(ValueError): self.ws.command('undo',{})

    def test_watchpoint_symbols_references_and_graph(self):
        watches = self.ws.command('watchpoint_save',{'address':'ui_watched','size':8,'access':'write'})['watchpoints']
        self.assertEqual(len(watches),1)
        symbols = self.ws.command('symbols',{'query':'ui_branch'})['rows']
        self.assertTrue(symbols)
        address = symbols[0]['addr']
        graph = self.ws.command('graph',{'address':hex(address)})
        self.assertGreaterEqual(len(graph['blocks']),3)
        self.assertTrue(any(e['kind']=='taken' for e in graph['edges']))
        refs = self.ws.command('references',{'address':hex(address)})
        self.assertTrue(refs['rows'],refs)
        stopped = self.session.dispatch('continue',{'timeout':10})
        self.assertEqual(stopped['stop']['reason'],'watchpoint',stopped)

    def test_indirect_graph_edges_require_an_observed_single_step(self):
        self.ws.command('breakpoint_save',{'expression':'ui_indirect','kind':'hardware'})
        self.assertEqual(self.session.dispatch('continue',{'timeout':10})['event'],'stop')
        source = self.session.dbg.pc()
        before = self.ws.code.graph(source)
        self.assertTrue(any(edge['source']=='unresolved' for edge in before['edges']))
        destination = self.session.dbg.frame().FindRegister('x0').GetValueAsUnsigned()
        info = self.session.dispatch('instruction', {})
        self.assertEqual(info['target'], hex(destination))
        self.assertEqual(info['target_value'], hex(destination))
        self.assertEqual(self.session.dispatch('graph', {})['edges'], before['edges'])
        self.ws.code.arm_observation()
        self.assertEqual(self.session.dispatch('step_in',{'timeout':10})['event'],'stop')
        self.ws.code.observe_stop()
        graph = self.ws.code.graph(source)
        self.assertTrue(any(e['to']==destination and e['source']=='observed single step' for e in graph['edges']),graph)
        after = self.session.dispatch('graph', {'addr': source})
        self.assertEqual(after['edges'], graph['edges'])
        self.assertTrue(self.session.dispatch('restart', {})['ok'])
        fresh = self.session.dispatch('graph', {'addr': 'ui_indirect'})
        self.assertNotEqual(fresh['run_id'], after['run_id'])
        self.assertEqual(fresh['edges'], before['edges'])

    def test_headless_navigation_rejects_invalid_arguments_without_moving_pc(self):
        d = self.session.dbg
        stop = d.process.GetStopID(), d.pc()
        for cmd, args in (
                ('instruction', {'address': '$pc+1'}), ('instruction', {'addr': True}),
                ('instruction', {'addr': '0x4'}), ('graph', {'addr': '0x4'}),
                ('instruction', {'addr': 'main', 'address': 'ui_load'}),
                ('instruction', {'addr': 'unresolved_name'}), ('instruction', {'addr': 1 << 64}),
                ('instruction', {'addr': 'some_function()'}), ('graph', {'offset': -1}),
                ('graph', {'limit': 16385}), ('graph', {'limit': True}),
                ('symbols', {'module': 'no-such-image'}), ('symbols', {'query': 23}),
                ('symbols', {'limit': 0}), ('symbols', {'offset': -1}),
                ('references', {'offset': 1}), ('references', {'expected_address': d.pc()+4}),
                ('extract_strings', {'limit': 0}), ('extract_strings', {'limit': 4001}),
                ('extract_strings', {'query': 2}), ('extract_strings', {'offset': -1}),
                ('extract_strings', {'offset': 1 << 64}), ('extract_strings', {'limt': 1})):
            with self.subTest(cmd=cmd, args=args):
                result = self.session.dispatch(cmd, args)
                self.assertFalse(result['ok'])
                self.assertNotIn('internal error', result['error'])
                self.assertEqual((d.process.GetStopID(), d.pc()), stop)

    def test_watchpoint_editor_can_change_range_and_access(self):
        watch = self.ws.command('watchpoint_save',{'address':'ui_buffer','size':1,'access':'write'})['watchpoints'][0]
        result = self.ws.command('watchpoint_save',{'id':watch['id'],'address':'ui_watched','size':8,'access':'access'})
        self.assertEqual(len(result['watchpoints']),1)
        self.assertEqual(result['watchpoints'][0]['size'],8)
        self.assertEqual(result['watchpoints'][0]['access'],'access')

    def test_vector_and_float_register_edits_are_verified_and_undoable(self):
        original = self.ws.register_bytes('v0')
        self.ws.command('edit_register',{'name':'v0','value':'{'+' '.join(['0x5a']*16)+'}'})
        self.assertEqual(self.ws.register_bytes('v0'),b'\x5a'*16)
        self.ws.command('undo',{})
        self.assertEqual(self.ws.register_bytes('v0'),original)
        self.ws.command('edit_register',{'name':'s0','value':'1.0'})
        self.assertEqual(self.ws.register_bytes('s0'),b'\x00\x00\x80\x3f')
        self.ws.command('undo',{})
        self.assertEqual(self.ws.register_bytes('v0'),original)

    def test_undo_code_edit_restores_integrity_readiness(self):
        address=self.session.dbg.pc()
        original=self.session.dbg.read_memory(address,4)
        self.ws.command('edit_memory',{'address':hex(address),'hex':'1f2003d5'})
        self.ws.command('undo',{})
        self.assertEqual(self.session.dbg.read_memory(address,4),original)
        self.assertFalse(self.session.dbg.state.patches)
        enabled=self.session.dispatch('defense_enable',{'name':'analysis_cloak'})
        self.assertTrue(enabled['ok'],enabled)
