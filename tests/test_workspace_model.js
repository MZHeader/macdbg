'use strict';
const assert = require('node:assert/strict');
const model = require('../GUI/web/workspace-model.js');

assert.equal(model.hexAddress('0xfedcba9876543211'), '0xfedcba9876543211');
assert.equal(model.hexAddress('18446744073709551615'), '0xffffffffffffffff');
assert.equal(model.hexAddress(0x100000424), '0x100000424');
assert.equal(model.hexAddress(Number.MAX_SAFE_INTEGER + 1), 'unavailable');
assert.equal(model.hexAddress(null), '');

const unconfirmed = {tid:12, unconfirmed_threads:[{tid:14,pc:'0x10008'}]};
assert.equal(model.matchesTraceResult({entry:unconfirmed}, 'gaps'), true);
assert.equal(model.matchesTraceResult({entry:{},result:unconfirmed}, 'gaps'), true);
assert.equal(model.matchesTraceResult({entry:{unconfirmed_threads:[]}}, 'gaps'), false);

{
  const blocks = Array.from({length:16384}, (_,addr) => ({addr,instructions:[{}]}));
  const edges = blocks.slice(0,-2).map(b => ({from:b.addr,to:b.addr+1}));
  edges.push({from:1,to:null},{from:1,to:20000},{from:2,to:0});
  const layout = model.graphLayout({blocks,edges});
  assert.equal(layout.positions.size, blocks.length);
  assert.deepEqual(layout.outgoing.get(1).map(e => e.to), [2,null,20000]);
  assert.equal(layout.positions.get(2).y, 290);
  assert.ok(layout.positions.get(16383).y > layout.positions.get(16382).y);
  assert.equal(layout.height, 40+135*blocks.length);
  const fork = model.graphLayout({blocks:blocks.slice(0,3),edges:[{from:0,to:2},{from:0,to:1}]},true);
  assert.equal(fork.positions.get(1).y, fork.positions.get(2).y);
  assert.ok(fork.positions.get(1).x < fork.positions.get(2).x);
  assert.equal(fork.positions.get(0).h, 65);
}

const interrupted={outcome:'interrupted',thread:41,registers:{x0:'0x1'}};
assert.deepEqual(model.historyRegisters(interrupted),[{name:'x0',before:'0x1',after:null,changed:false}]);
assert.equal(model.historyRegisters({...interrupted,after_thread:42})[0].after,null);
assert.equal(model.historyRegisters({...interrupted,after_thread:41,changes:{}})[0].after,'0x1');
const measured={...interrupted,outcome:'stepped',after_thread:41,changes:{
  x0:{before:'0x1',after:'0x0'}, x1:{before:null,after:'0x33'}
}};
assert.deepEqual(model.historyRegisters(measured),[
  {name:'x0',before:'0x1',after:'0x0',changed:true},
  {name:'x1',before:null,after:'0x33',changed:false}
]);
assert.equal(model.historyRegisters({...measured,changes:{x0:{before:'0x1',after:null}}})[0].after,null);

assert.deepEqual(model.parseHex('0x414243'), [65,66,67]);
assert.deepEqual(model.parseHex('41 42 43'), [65,66,67]);
assert.throws(()=>model.parseHex('123'));
assert.throws(()=>model.parseHex('zz'));
assert.equal(model.typed(Array(8).fill(255),'u64')[0].value,'18446744073709551615');
const memory = {addr:0x1000,bytes:Array.from({length:24},(_,i)=>i)};
assert.equal(model.pointerAt(memory,0x1000),'0x0706050403020100');
assert.equal(model.pointerAt(memory,0x1008),'0x0f0e0d0c0b0a0908');
assert.equal(model.pointerAt(memory,0x100f),'0x161514131211100f');
assert.equal(model.pointerAt(memory,0x1011),null);
assert.equal(model.pointerAt(memory,0xfff),null);
assert.equal(model.pointerAt(null,0x1000),null);
const delayed = {addr:0x1000,request:3,data:memory,history:[0x1000],index:0,scroll:250};
assert.equal(model.matchesDump(delayed,3,memory),true);
model.historyPush(delayed,0x1100);
assert.equal(delayed.data,null);
assert.equal(delayed.scroll,0);
assert.equal(model.matchesDump(delayed,3,memory),false);
assert.equal(model.matchesDump(delayed,4,memory),false);
assert.equal(model.matchesDump(delayed,4,{addr:0x1100}),true);
// Stale follow events must not push another tab's address into our history.
const follow={memory:{follow:0x8000},follow_slot:1,follow_token:3};
assert.equal(model.followDestination(follow,1,3,0x1000),0x8000);
assert.equal(model.followDestination(follow,0,3,0x1000),null);
assert.equal(model.followDestination(follow,1,4,0x1000),null);
assert.equal(model.followDestination({memory:follow.memory},0,4,0x8000),null);
assert.equal(model.followDestination({memory:{follow:0x9400}},0,4,0x8000),0x9400);
const pageState={run_id:'test',stop_id:6,thread_id:'10',frame_index:0};
const queryKey=model.pageKey(pageState,'/A/common','$pc');
for(const delta of [{run_id:'test2'},{stop_id:7},{thread_id:'11'},{frame_index:1},{pc:0x8000}])
  assert.notEqual(model.pageKey({...pageState,...delta},'/A/common','$pc'),queryKey);
assert.notEqual(model.pageKey(pageState,'/B/common','$pc'),queryKey);
assert.notEqual(model.pageKey(pageState,'/A/common','$sp'),queryKey);
assert.equal(model.selectionFocus({addr:0x10,size:4},0x13),0x10);
assert.equal(model.selectionFocus({addr:0x10,size:4},0x10),0x13);
const words=model.typed(model.encodeUtf16('a🙂C'),'utf16');
for(const text of ['a🙂C','\uFEFFtext','東京'])
  assert.equal(model.decodeUtf16Edit(model.encodeUtf16(text)),text);
for(const bytes of [[0],[0,0],[0,0xd8],[10,0],[13,0]])
  assert.equal(model.decodeUtf16Edit(bytes),null);
assert.deepEqual(model.typedSelection(words,0x100,0x100),{addr:0x100,size:2,anchor:0x100,focus:0x100});
const emoji=model.typedSelection(words,0x100,0x100,null,1);
assert.deepEqual(emoji,{addr:0x102,size:4,anchor:0x102,focus:0x102});
const reverse=model.typedSelection(words,0x100,emoji.focus,emoji.anchor,-1);
assert.deepEqual(reverse,{addr:0x100,size:6,anchor:0x102,focus:0x100});
assert.equal(model.selectionFocus(reverse,reverse.anchor),reverse.focus);
assert.equal(model.typedSelection(words,0x100,emoji.focus,0x100,1).size,8);
assert.equal(model.typedSelection([],0x100,0x100),null);
const pointers=model.typed(memory.bytes,'pointers');
assert.equal(model.typedSelection(pointers,0x1000,0x1007,null,1).addr,0x1008);
assert.equal(model.typedSelection(pointers,0x1000,0x1010,0x1000).size,24);
const liveLoad = {
  process_state:'stopped',frame_index:0,pc:8,
  disasm:[{addr:8,ops:[['x0','op-reg'],['#0x10','op-imm']]},
          {addr:12,ops:[['#0x3','op-imm'],['0x1234','op-hex']]}],
  instruction_info:{addr:8,live:true,links:[{addr:0x10008,pane:'memory'}]},
  registers:[{name:'x0',value:'0xfedcba9876543211'},{name:'fp',value:'0x1122334455'}]
};
assert.equal(model.operandAddress(liveLoad,8),0x10008);
assert.equal(model.operandAddress(liveLoad,8,'w0'),'0x76543211');
assert.equal(model.operandAddress(liveLoad,8,'x0'),'0xfedcba9876543211');
assert.equal(model.operandAddress(liveLoad,8,'w29'),'0x22334455');
assert.equal(model.operandAddress(liveLoad,12),'0x1234');
assert.equal(model.operandAddress(liveLoad,12,'x0'),null);
assert.equal(model.operandAddress({...liveLoad,frame_index:1},8),null);
assert.equal(model.operandAddress({...liveLoad,process_state:'running'},8,'w0'),null);
const branch = {...liveLoad, instruction_info: {addr:8,live:true,target_register:'x0',
  links:[{addr:'0x100000200',pane:'disasm'}]}};
assert.equal(model.operandAddress(branch,8),'0x100000200');
assert.equal(model.operandAddress(branch,8,'x0'),'0x100000200');
assert.equal(model.operandAddress(branch,8,'fp'),'0x1122334455');
branch.instruction_info.links = [];
assert.equal(model.operandAddress(branch,8,'x0'),null);
assert.equal(model.typed([0,0,128,63],'f32')[0].value,'1');
assert.equal(model.typed([65,0],'utf16')[0].value,'A');
assert.deepEqual(model.encodeUtf16('🙂'),[0x3d,0xd8,0x42,0xde]);
assert.equal(model.typed(model.encodeUtf16('🙂'),'utf16')[0].value,'🙂');
assert.deepEqual(model.range(99,110,100,8),{addr:100,size:8});
const dump={history:[],index:-1,addr:null};
[1,2,3].forEach(a=>model.historyPush(dump,a));
dump.index=1;model.historyPush(dump,4);
assert.deepEqual(dump.history,[1,2,4]);
assert.equal(dump.addr,4);
assert(model.matches({key:'p',metaKey:true},'Mod+P'));
assert(model.matches({key:'F9',ctrlKey:true},model.X64_KEYS.step_out));
assert(!model.matches({key:'F9'},model.X64_KEYS.step_out));
assert(model.matches({key:'y',metaKey:true},model.bindings().trace_scope));
assert(model.matches({key:'k',ctrlKey:true},model.bindings().trace_clear));
const oldProfile=model.bindings({console:'Meta+K'});
assert.equal(oldProfile.console,'Meta+K');
assert.equal(oldProfile.trace_clear,'');
for (const key of ['+','=']) assert.equal(model.zoomShortcut({metaKey:true,key}),1);
for (const key of ['-','_']) assert.equal(model.zoomShortcut({metaKey:true,key}),-1);
assert.equal(model.zoomShortcut({metaKey:true,key:'0'}),0);
assert.strictEqual(model.zoomShortcut({key:'+'}),null);
assert.strictEqual(model.zoomShortcut({metaKey:true,altKey:true,key:'-'}),null);
assert.equal(model.zoomLevel(100,1),110);
assert.equal(model.zoomLevel(70,-1),70);
assert.equal(model.zoomLevel(150,1),150);
assert.equal(model.zoomLevel(130,0),100);

// Interleaved calls can return in a different order. Keep the raw events intact.
const entry = {epoch:'first',pid:42,tid:1,invocation:5,phase:'entry',call:'open("a")'};
const nested = {...entry,invocation:6,call:'open("b")'};
const failed = {...nested,phase:'return',return_value:-1,errno:2,errno_name:'ENOENT'};
const zero = {...entry,phase:'return',return_value:0};
const trace = [entry,nested,failed,zero].map(Object.freeze);
const calls = model.traceCalls(trace);
assert.deepEqual(calls,[{entry,result:zero},{entry:nested,result:failed}]);
assert.equal(model.traceResult(calls[0]).label,'→ 0');
assert.equal(model.traceResult(calls[1]).label,'→ -1 · ENOENT');
assert(model.matchesTraceResult(calls[1],'error'));
assert(model.matchesTraceResult(calls[1],'returned'));
assert(!model.matchesTraceResult(calls[0],'error'));
assert.equal(model.traceCalls([entry,{...zero,pid:43}]).length,2);
assert.equal(model.traceCalls([entry,{...zero,epoch:'second'}]).length,2);
assert.equal(model.traceCalls([{...entry,invocation:null},{...zero,invocation:null}]).length,2);
assert.equal(model.traceCalls([zero])[0].entry,null);
assert(model.matchesTraceResult(model.traceCalls([entry])[0],'missing'));
assert(!model.matchesTraceResult(model.traceCalls([{phase:'capture-end'}])[0],'missing'));
assert(model.matchesTraceResult({entry:{return_status:'unavailable'}},'unavailable'));
assert.equal(model.traceResult({result:{return_value:null}}).label,'Returned');
const trail = model.navigationTrail(3);
const locations = ['cpu','trace','activity','strings','memory'].map(view=>({view}));
locations.slice(0,4).forEach(item=>trail.push(item));
assert.equal(trail.back.length,3);
assert.equal(trail.move(-2,locations[4]),locations[2]);
assert.equal(trail.move(1,locations[2]),locations[3]);
trail.push(locations[3]);
assert.equal(trail.forward.length,0);
trail.reset();
assert.equal(trail.move(-1,locations[4]),null);

const registers=['pc','lr','sp','fp','x0','x7','x8','x18','x19','x28','w9','cpsr','v0','fpsr','extra'].map(name=>({name}));
const groups=model.registerGroups(registers,['pc','sp']);
const byName=Object.fromEntries(groups.map(group=>[group.label,group.rows.map(row=>row.name)]));
assert.deepEqual(byName.Execution,['lr','fp']);
assert.deepEqual(byName.Arguments,['x0','x7']);
assert.deepEqual(byName['Callee-saved'],['x19','x28']);
assert.deepEqual(byName['32-bit aliases'],['w9']);
assert.deepEqual(byName.Flags,['cpsr']);
assert.deepEqual(byName['SIMD / floating point'],['v0','fpsr']);
assert.equal(groups.flatMap(group=>group.rows).length,registers.length-2);
const styled=model.codeStyles([
  {addr:4,mn:'cbz',ops:[['x0, 0x10']]},
  {addr:8,mn:'nop'}, {addr:12,mn:'nop'}, {addr:16,mn:'mov'},
  {addr:20,mn:'nop',func:'another'}
]);
assert(styled[1].includes('padding-insn'));
assert(styled[2].includes('block-alt'));
assert.equal(styled[3],'');
assert.equal(styled[4],'');
const loader={process_state:'stopped',before_initializers:true};
assert.equal(model.stopSummary(loader),'Loader · before initializers');
assert.equal(model.stopSummary({...loader,pending_decision:'exec'}),'Awaiting exec decision');
assert.equal(model.stopSummary({process_state:'stopped',at_entry:true}),'Program entry');
assert.equal(model.stopSummary({process_state:'stopped',stop:{reason:'breakpoint',bp_id:3,loc_id:1}}),'Breakpoint #3.1');
assert.equal(model.stopSummary({process_state:'exited',exit_code:0}),'Exited · code 0');
assert(model.stopSummary({process_state:'stopped',stop:{reason:'exception',text:'[stop] EXC_BAD_ACCESS'}}).includes('EXC_BAD_ACCESS'));
console.log('Workspace model tests passed');
