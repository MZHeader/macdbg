"""End-to-end regressions using only disposable local ARM64 fixtures."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from GUI.server.engine import Engine
from GUI.server.workspace import Workspace
from macdbg.agent.session import AgentSession
from macdbg.core import state
from macdbg.core.patch_export import PatchExporter, patch_id
from .support import FIXTURE_DIR


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='md-investigation-', dir='/private/tmp')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        storage = patch.object(state, 'STATE_DIR', temp.name)
        storage.start()
        self.addCleanup(storage.stop)

    def session(self, executable='ui_fixture', args=None):
        s = AgentSession(str(FIXTURE_DIR / executable), args or [])
        self.addCleanup(s.shutdown, False)
        result = s.start()
        self.assertTrue(result['ok'], result)
        return s

    def command(self, session, cmd, **args):
        result = session.dispatch(cmd, args)
        self.assertTrue(result['ok'], result)
        return result

    def test_restart_identity_and_failed_boot_preserve_state(self):
        target = self.root/'copy'
        shutil.copy2(FIXTURE_DIR/'workflow_fixture', target)
        s = self.session(target)
        pid = s.dbg.process.GetProcessID()
        self.command(s, 'breakpoint_toggle', addr=s.dbg.pc()+4)
        self.command(s, 'save')
        target.chmod(0o600)
        b = AgentSession(str(target), [])
        try:
            self.assertFalse(b.start()['ok'])
        finally:
            b.shutdown()
        self.assertEqual(len(state.load_for(str(target)).breakpoints), 1)
        shutil.copy2(FIXTURE_DIR/'ui_fixture', self.root/'replacement')
        os.replace(self.root/'replacement', target)
        self.assertFalse(s.dispatch('restart', {})['ok'])
        self.assertEqual(pid, s.dbg.process.GetProcessID())
        self.assertEqual(s.cmd_status()['process_state'], 'stopped')

    def test_scan_and_launch_environment(self):
        s = AgentSession(str(FIXTURE_DIR/'investigation_fixture'), [])
        self.addCleanup(s.shutdown, False)
        s.dbg.launch_options.update(cwd=str(self.root), environment={'EXPLICIT_TEST':'private-value'})
        with patch.dict(os.environ, REVIEW_DUMMY='dummy'):
            self.assertTrue(s.start()['ok'])
        ws = Workspace(s.dbg, s._hidden_bp_ids)
        self.command(s, 'breakpoint_toggle', addr=ws.address('investigation_ready'))
        result = self.command(s, 'continue', timeout=10)
        self.assertEqual(result['event'], 'stop')
        address = s.dbg.frame().FindRegister('x0').GetValueAsUnsigned()
        search = self.command(s, 'memory_search', needle_ascii='ReviewHeap-000992')
        self.assertIn(hex(address), search['hits'])
        self.assertEqual(self.command(s, 'memory_search', needle_ascii='abc', budget_bytes=1)['bytes_scanned'], 1)
        strings = self.command(s, 'scan_live_strings')['strings']
        self.assertIn(address, [row['addr'] for row in strings])
        self.assertEqual(self.command(s, 'memory_search', needle_ascii='ReviewHeap', addr=address, size=5)['hits'], [])
        self.assertNotIn('private-value', json.dumps(s.dbg.run.info))
        result['console'] += self.command(s, 'continue', timeout=10)['console']
        self.assertIn('marker=0 explicit=1 cwd='+str(self.root), result['console'])

    def test_page_boundary_preserves_the_full_readable_prefix_and_scan_gap(self):
        s = self.session('investigation_fixture', ['boundary'])
        ws = Workspace(s.dbg, s._hidden_bp_ids)
        self.command(s, 'breakpoint_toggle', addr=ws.address('boundary_ready'))
        self.assertEqual(self.command(s, 'continue', timeout=10)['event'], 'stop')
        addr, next_page = ws.address('x0'), ws.address('x1')
        marker = b'LAST12_BYTES\0'
        for n in range(1, len(marker) + 1):
            read = self.command(s, 'read_memory', addr=addr+len(marker)-n, size=64)
            self.assertEqual(read['bytes_read'], n)
            self.assertEqual(bytes.fromhex(read['hex']), marker[-n:])
            self.assertFalse(read['complete'])
        dump = ws.dump(addr, 64)
        self.assertFalse(dump['complete'])
        self.assertEqual(bytes(dump['bytes']), marker)
        self.assertEqual(ws.code.preview(addr), '"LAST12_BYTES"')
        self.assertFalse(s.dispatch('write_memory', dict(addr=addr, hex='41' * 14))['ok'])
        self.assertEqual(s.dbg.read_memory(addr, len(marker)), marker)
        size = next_page - addr + 14
        result = self.command(s, 'memory_search', needle_hex=b'BYTES\0RESUMED'.hex(), addr=addr, size=size)
        self.assertEqual(result['hits'], [])
        self.assertEqual(result['bytes_scanned'], len(marker) + 14)
        self.assertEqual(result['coverage']['requested_bytes'], size)
        self.assertEqual(result['coverage']['reason'], 'partial')
        self.assertEqual(self.command(s, 'continue', timeout=10)['exit']['code'], 0)

    def test_unicode_image_strings_point_to_the_exact_stored_bytes(self):
        s = self.session('investigation_fixture')
        found = self.command(s, 'extract_strings')['strings']
        for text, encoding, codec in [('Wide-東京 😀', 'utf16', 'utf-16-le'),
                                     ('UTF-8 München ✓', 'utf8', 'utf-8')]:
            row = next(item for item in found if item['text'] == text)
            self.assertEqual(row['encoding'], encoding)
            payload = (text+'\0').encode(codec)
            self.assertEqual(s.dbg.read_memory(row['addr'], len(payload)), payload)
            live = self.command(s, 'scan_live_strings', addr=row['addr'], size=len(payload),
                                encoding=encoding, min_len=5)
            self.assertIn(row, live['strings'])

    def test_concurrent_identical_writes_are_distinct_observations(self):
        s = self.session('investigation_fixture', ['parallel'])
        base = Workspace(s.dbg, s._hidden_bp_ids).address('trace_values')
        self.command(s, 'tracer_enable', hooks=['write'])
        self.assertEqual(self.command(s, 'continue', timeout=20)['exit']['code'], 0)
        writes = [r for r in self.command(s, 'trace_hits')['hits']
                  if r.get('symbol') == 'write' and r['argument_registers']['x2'] == '0x1']
        self.assertEqual(len({r['tid'] for r in writes}), 4)
        self.assertTrue(all(r['stop_id'] > 0 for r in writes))
        self.assertEqual(sorted(int(r['argument_registers']['x1'], 16) - base for r in writes),
                         list(range(32)))

    def test_stale_bindings_and_patches(self):
        s = self.session()
        ws = Workspace(s.dbg, s._hidden_bp_ids)
        self.command(s,'tracer_enable',hooks=['read'],bindings=[
            dict(kind='write',address=ws.address('ui_marker'),name='passive')])
        self.command(s,'offline_network',rules=[{'host':'local.invalid'}])
        addr = ws.address('ui_buffer')
        self.command(s,'write_memory',addr=addr,hex='45')
        first = s.dbg.run.id
        token = patch_id(s.dbg,s.dbg.state.patches[0])
        s.dbg.write_memory(addr,b'Z',track=False)
        self.assertFalse(s.dispatch('patch_action',dict(operation='revert',run_id=first,token=token))['ok'])
        self.assertEqual(s.dbg.read_memory(addr,1),b'Z')
        self.command(s,'restart')
        self.assertFalse(s.tracer.bindings or s.tracer._binding_bps)
        self.assertTrue(s.dbg.restart_warnings)
        self.assertFalse(s.dbg.state.patches)
        self.assertFalse(s.dispatch('patch_action',dict(operation='revert',run_id=first,token=token))['ok'])
        self.command(s,'patch_action',operation='reapply',run_id=s.dbg.run.id)
        self.assertEqual(s.dbg.read_memory(addr,1),b'E')
        self.command(s,'patch_action',operation='revert',run_id=s.dbg.run.id,
                     token=patch_id(s.dbg,s.dbg.state.patches[0]))
        self.command(s,'write_memory',addr=addr+3,hex='54')
        self.assertEqual(len(PatchExporter(s.dbg).manifest()['patches']),1)

    def test_decision_export_and_comparison(self):
        s = self.session('workflow_fixture',['exec'])
        self.command(s,'defense_enable',name='exec_sandbox')
        self.command(s,'exec_mode',interactive=True)
        self.command(s,'tracer_enable',hooks=['system'])
        self.assertEqual(self.command(s,'continue',timeout=10)['event'],'pending_decision')
        saved = self.command(s,'dump_exec')
        self.command(s,'decide_exec',decision='block',timeout=10)
        events = [e for e in self.command(s,'analysis_events')['hits'] if e['category']=='PROCESS']
        self.assertEqual([r['decision'] for r in events],['Pending','Payload saved','block'])
        self.assertEqual(len({r['decision_id'] for r in events}),1)
        folder = Path(self.command(s,'investigation',operation='export')['path'])
        self.assertEqual((folder/events[-1]['artifact']).read_bytes(),Path(saved['path']).read_bytes())
        self.assertIn('Blocked',(folder/'activity.jsonl').read_text())
        self.assertIn('system',(folder/'api-trace.jsonl').read_text())
        for file in json.loads((folder/'manifest.json').read_text())['files']:
            self.assertEqual(hashlib.sha256((folder/file['path']).read_bytes()).hexdigest(),file['sha256'])
        left = s.dbg.run.id
        self.command(s,'restart')
        result = self.command(s,'investigation',operation='compare',left=left,right=s.dbg.run.id)
        self.assertTrue(any(row['outcome']=='Blocked' for row in result['changes']))

    def test_notes_history_and_attach(self):
        s = self.session()
        a = s.dbg.pc()
        self.command(s,'investigation',operation='annotate',kind='bookmark',address=a,text='Entry')
        path = self.command(s,'investigation',operation='notes_export')['path']
        self.command(s,'investigation',operation='annotate',kind='bookmark',address=a,text='')
        self.assertTrue(self.command(s,'investigation',operation='notes_import',path=path)['notes'])
        trace = s.dbg.instruction_trace
        trace.start()
        self.command(s,'step_in',timeout=8)
        trace.stop()
        self.assertEqual(self.command(s,'investigation',operation='history_address',
                                      path=trace.path,index=1)['address'],hex(a))
        with subprocess.Popen([str(FIXTURE_DIR/'workflow_fixture'),'wait']) as p:
            t = AgentSession(attach_pid=p.pid)
            try:
                self.assertTrue(t.start()['ok'])
                self.assertTrue(t.dbg.state.sha256)
                self.assertTrue(self.command(t,'save')['path'])
                self.assertNotEqual(t.dbg._dumps_dir(),s.dbg._dumps_dir())
                t.dbg.instruction_trace.open(trace.path)
                self.assertFalse(t.dispatch('investigation',dict(operation='history_address',
                    path=trace.path,index=1))['ok'])
            finally:
                t.shutdown(False)
                p.terminate()

    def test_memory_diff_export_and_headless_edits(self):
        s = self.session()
        addr = Workspace(s.dbg,s._hidden_bp_ids).address('ui_buffer')
        snapshot = self.command(s,'memory_snapshot',addr=addr,size=32)
        self.command(s,'write_memory',addr=addr,hex='414243')
        self.command(s,'write_register',name='x8',value='0x42')
        result = self.command(s,'memory_export',id=snapshot['id'])
        saved = json.loads(Path(result['path']).read_text())
        self.assertEqual(bytes.fromhex(saved['original_hex'])[:3],b'edi')
        self.assertEqual(bytes.fromhex(saved['current_hex'])[:3],b'ABC')
        self.assertEqual(saved['changed_bytes'],3)
        events = self.command(s,'analysis_events')['hits']
        self.assertEqual(len([e for e in events if e['category']=='EDIT']),2)

    def test_gui_context_and_search_reset(self):
        e = Engine(str(FIXTURE_DIR/'investigation_fixture'),[])
        e.start()
        self.addCleanup(e.shutdown)
        addr = e._run_sync(e.workspace.address,'investigation_ready')
        e._run_sync(e._c_toggle_bp,{'addr':addr})
        q = e.subscribe()
        e.command('cont',{})
        while True:
            item = q.get(timeout=8)
            if item.get('t')=='state' and item['pc']==addr:
                break
        self.assertGreater(len(item['threads']),1)
        tid = item['thread_id']
        args = dict(run_id=item['run_id'],stop_id=item['stop_id'],tid=tid,frame=1)
        self.assertTrue(e.command('inspect_context',args)['ok'])
        view = e._run_sync(e._build_state)
        self.assertEqual(view['frame_index'],1)
        self.assertEqual(view['pc'],addr)
        self.assertFalse(view['instruction_info']['live'])
        instruction = e.command('workspace', {'action': 'instruction', 'address': hex(addr)})
        self.assertFalse(instruction['result']['live'])
        viewed_pc = next(row['value'] for row in view['registers'] if row['name'] == 'pc')
        resolved = e.command('resolve_address', {'expression': '$pc'})
        self.assertEqual(int(resolved['result'][0]['addr'], 16), int(viewed_pc, 16))
        self.assertNotEqual(int(viewed_pc, 16), addr)
        other = next(row[0] for row in item['threads'] if row[0]!=tid)
        self.assertTrue(e.command('inspect_context',dict(args,tid=other,frame=0))['ok'])
        self.assertEqual(e._run_sync(e._build_state)['thread_id'],other)
        e._run_sync(e._c_search,{'text':'ReviewHeap-000992'})
        self.assertTrue(e._search_hits)
        e._run_sync(e._c_open_target,{'path':str(FIXTURE_DIR/'ui_fixture')})
        self.assertFalse(e._search_hits)
        self.assertFalse(e.command('inspect_context',args)['ok'])

    def test_next_hit_rechecks_changed_memory_in_the_same_stop(self):
        engine = Engine(str(FIXTURE_DIR/'ui_fixture'), [])
        engine.start()
        self.addCleanup(engine.shutdown)
        base = engine._run_sync(engine.workspace.address, 'ui_buffer')
        engine._run_sync(engine.workspace.edit_memory, base, b'ab ab ab')
        engine._run_sync(engine._c_search, {'text':'ab','addr':base,'size':8})
        self.assertEqual(engine._search_hits, [base, base+3, base+6])
        engine._run_sync(engine.workspace.edit_memory, base+3, b'xx')
        engine._run_sync(engine._c_search, {'text':''})
        self.assertEqual(engine._mem_follow, base+6)
        self.assertEqual(engine._search_hits, [base, base+6])
        engine._run_sync(engine.workspace.edit_memory, base, b'xxxxxxxx')
        engine._run_sync(engine._c_search, {'text':''})
        self.assertFalse(engine._search_hits)
