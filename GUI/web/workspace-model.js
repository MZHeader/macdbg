(function (root) {
  'use strict';
  const ACTION_INFO = {
    trace_scope: ['Cycle trace caller filter', 'Mod+Y'],
    trace_clear: ['Clear API trace', 'Mod+K'],
    time_machine: ['Instruction History', ''],
    record_instructions: ['Record instructions', ''],
    assemble: ['Assemble at selection', ''],
    environment: ['Process Settings', ''],
    run: ['Run / continue', 'F9'],
    step_in: ['Step into', 'F7'],
    step_over: ['Step over', 'F8'],
    step_out: ['Step out', 'F6'],
    pause: ['Pause target', 'Mod+B'],
    restart: ['Restart target', 'Mod+R'],
    open: ['Open target', 'F3'],
    toggle_bp: ['Toggle breakpoint', 'F2'],
    run_to: ['Run to selection', 'F4'],
    follow: ['Follow selected operand', 'Enter'],
    snap_pc: ['Return to current PC', 'F5'],
    back: ['Previous view or location', 'Alt+Left'],
    forward: ['Next view or location', 'Alt+Right'],
    comment: ['Add / edit comment', ';'],
    find: ['Find text / bytes in memory', 'Mod+F'],
    goto: ['Go to address or symbol', 'Mod+G'],
    trace: ['Toggle API Trace', 'Mod+T'],
    defenses: ['Analysis Setup', 'Mod+D'],
    graph: ['Graph selected function', 'G'],
    references: ['Find references / callers', 'X'],
    symbols: ['Search symbols', ''],
    watchpoint: ['Break on write / memory access', ''],
    breakpoint_editor: ['Add conditional breakpoint', ''],
    snapshot: ['Snapshot selected buffer and strings', ''],
    compare: ['Compare memory with snapshot', ''],
    undo: ['Undo last UI edit', 'Mod+Z'],
    console: ['Toggle LLDB console', 'Mod+`'],
    lldb_palette: ['LLDB command palette', ''],
    recent: ['Recent targets and launch profiles', ''],
    focus: ['Focus panel / restore layout', 'Mod+Shift+F'],
    sidebar: ['Toggle sidebar', 'Mod+Shift+B'],
    settings: ['Workspace and shortcut settings', ''],
    actions: ['Command Palette', 'Mod+P'],
  };
  const DEFAULT_KEYS = Object.fromEntries(Object.entries(ACTION_INFO)
    .filter(([, definition]) => definition[1])
    .map(([name, definition]) => [name, definition[1]]));
  const X64_KEYS = {...DEFAULT_KEYS,step_out:'Mod+F9'};
  function bindings(saved = {}) {
    const result = {...DEFAULT_KEYS,...saved};
    const equivalents = binding => binding.startsWith('Mod+')
      ? ['Meta+'+binding.slice(4),'Ctrl+'+binding.slice(4)] : [binding];
    const claimed = new Set(Object.values(saved).flatMap(equivalents));
    for (const [name, binding] of Object.entries(DEFAULT_KEYS)) {
      if (!(name in saved) && equivalents(binding).some(key => claimed.has(key))) result[name] = '';
    }
    return result;
  }
  function hex(bytes) { return bytes.map(b => b.toString(16).padStart(2,'0')).join(' '); }
  function hexAddress(value) {
    if (value == null || value === '') return '';
    if (typeof value === 'string' && /^(?:0x[0-9a-f]+|\d+)$/i.test(value)) {
      return '0x' + BigInt(value).toString(16);
    }
    if (!Number.isSafeInteger(value)) return 'unavailable';
    return (value < 0 ? '-0x' : '0x') + Math.abs(value).toString(16);
  }
  function parseHex(text) {
    const value = text.trim().replace(/^0x/i,'').replace(/\s/g,'');
    if (!value || value.length % 2 || !/^[\da-f]+$/i.test(value)) throw new Error('Enter complete hexadecimal bytes, for example 41 42 43.');
    return value.match(/../g).map(v => parseInt(v,16));
  }
  function range(anchor,focus,base,length) {
    if (!length) return null;
    const a = Math.max(base,Math.min(base+length-1,anchor));
    const b = Math.max(base,Math.min(base+length-1,focus));
    return {addr:Math.min(a,b),size:Math.abs(a-b)+1};
  }
  function historyPush(model,address) {
    if (model.history[model.index] !== address) {
      model.history = model.history.slice(0,model.index+1).concat(address).slice(-100);
      model.index = model.history.length-1;
    }
    if (model.addr !== address) {
      model.data = null;
      model.scroll = 0;
      model.request = (model.request || 0) + 1;
    }
    model.addr = address;
  }
  function selectionFocus(selection, anchor) {
    const end = selection.addr + selection.size - 1;
    return anchor > selection.addr ? selection.addr : end;
  }
  function typedSelection(rows, base, focus, anchor=null, step=0) {
    // UTF-16 rows can span either two or four bytes. Use the row bounds for
    // clicks, shift-selection and arrow keys so a selection never splits one.
    const index=rows.findIndex(r=>r.offset<=focus-base && focus-base<r.offset+r.size);
    if(index<0)return null;
    const to=rows[Math.max(0,Math.min(rows.length-1,index+step))];
    const from=anchor==null ? to : rows.find(r=>r.offset===anchor-base);
    if(!from)return null;
    const start=Math.min(from.offset,to.offset);
    return {addr:base+start,size:Math.max(from.offset+from.size,to.offset+to.size)-start,
            anchor:base+from.offset,focus:base+to.offset};
  }
  function matchesDump(model, request, result) {
    return model.request === request && result?.addr === model.addr;
  }
  function followDestination(next, activeSlot, token, previous) {
    const addr=next.memory?.follow;
    if (!Number.isSafeInteger(addr) || addr<0 || addr===previous) return null;
    // Search and restore events are untagged. A tab navigation belongs only
    // to the slot and request that initiated it.
    if ((next.follow_slot!=null || next.follow_token!=null) &&
        (next.follow_slot!==activeSlot || next.follow_token!==token)) return null;
    return addr;
  }
  function pageKey(state, module, input) {
    return JSON.stringify([state.run_id,state.stop_id,state.thread_id,state.frame_index,state.pc,module,input]);
  }
  function pointerAt(dump, address) {
    if (!dump) return null;
    const offset = address - dump.addr;
    if (!Number.isSafeInteger(offset) || offset < 0 || offset + 8 > dump.bytes.length) return null;
    return '0x' + hex(dump.bytes.slice(offset, offset+8).reverse()).replaceAll(' ', '');
  }
  function historyRegisters(record) {
    const before = record.registers || {}, changes = record.changes || {};
    const observed = record.after_thread == null
      ? record.outcome === 'stepped' : record.after_thread === record.thread;
    const names = new Set([...Object.keys(before),...Object.keys(changes)]);
    return Array.from(names, name => {
      const change = changes[name];
      const after = observed ? (change ? change.after : before[name]) : null;
      return {name, before:before[name] ?? null, after:after ?? null,
              changed:!!change && observed && before[name] != null && after != null};
    });
  }
  // Index each edge once. Walking the entire edge list for every block
  // stalls the UI on the largest graph page.
  function graphLayout({blocks, edges}, overview = false) {
    const outgoing = new Map(blocks.map(block => [block.addr, []]));
    for (const edge of edges) outgoing.get(edge.from)?.push(edge);
    const levels = new Map(), queue = [], groups = [];
    if (blocks.length) {
      levels.set(blocks[0].addr, 0);
      queue.push(blocks[0].addr);
    }
    for (let i = 0; i < queue.length; i++) {
      const from = queue[i];
      for (const {to} of outgoing.get(from)) {
        if (!outgoing.has(to) || levels.has(to)) continue;
        levels.set(to, levels.get(from) + 1);
        queue.push(to);
      }
    }
    // Keep address order within a level and put disconnected blocks last.
    for (const block of blocks) {
      const level = levels.get(block.addr);
      if (level != null) (groups[level] ??= []).push(block);
    }
    for (const block of blocks) {
      if (!levels.has(block.addr)) groups.push([block]);
    }
    const positions = new Map();
    let width = 800, y = 20;
    for (const group of groups) {
      let rowHeight = 0;
      group.forEach((block, i) => {
        const h = overview ? 65 : Math.min(320, 60 + block.instructions.length * 20);
        positions.set(block.addr, {x:30 + i * 390, y, w:330, h});
        rowHeight = Math.max(rowHeight, h);
      });
      width = Math.max(width, group.length * 390);
      y += rowHeight + 55;
    }
    return {positions, outgoing, width, height:y + 20};
  }

  function operandAddress(state, addr, selected) {
    if (state?.process_state !== 'stopped') return null;
    const row = state.disasm.find(r=>r.addr === addr);
    if (!row) return null;
    const live = state.frame_index === 0 && addr === state.pc;
    const info = state.instruction_info;
    const context = live && info?.live && info.addr === addr;
    if (!selected) {
      // An immediate inside brackets is an offset, never a jump destination.
      const direct = row.ops.filter(([,cls])=>cls==='op-hex').at(-1);
      if (direct) return direct[0];
      if (context) {
        return info.links.find(link => link.pane === 'memory' || link.pane === 'disasm')?.addr ?? null;
      }
      return null;
    }
    if (/^0x[0-9a-f]+$/i.test(selected)) return selected;
    if (!live || !/^(?:[wx]\d+|fp|lr|sp)$/.test(selected)) return null;
    if (context && selected === info.target_register) {
      return info.links.find(link => link.pane === 'disasm')?.addr ?? null;
    }
    const key = selected.replace(/^w/,'x');
    const name = ({x29:'fp',x30:'lr'})[key] || key;
    const value = state.registers.find(r=>r.name === name || r.name === key)?.value;
    if (!value || !/^0x[0-9a-f]+$/i.test(value)) return null;
    return selected.startsWith('w') ? '0x'+BigInt.asUintN(32,BigInt(value)).toString(16) : value;
  }
  function typed(bytes,format) {
    const data = Uint8Array.from(bytes), view = new DataView(data.buffer);
    const size = {pointers:8,u32:4,u64:8,f32:4,f64:8,utf16:2}[format] || 1;
    const rows = [];
    for (let offset=0; offset+size<=bytes.length; offset+=size) {
      let value;
      if (format==='pointers') value='0x'+view.getBigUint64(offset,true).toString(16).padStart(16,'0');
      else if (format==='u64') value=view.getBigUint64(offset,true).toString();
      else if (format==='u32') value=String(view.getUint32(offset,true));
      else if (format==='f64') value=String(view.getFloat64(offset,true));
      else if (format==='f32') value=String(view.getFloat32(offset,true));
      else if (format==='utf16') {
        const word=view.getUint16(offset,true),low=offset+4<=bytes.length?view.getUint16(offset+2,true):0;
        if(word>=0xd800&&word<=0xdbff&&low>=0xdc00&&low<=0xdfff){rows.push({offset,size:4,value:String.fromCodePoint(0x10000+(word-0xd800)*1024+low-0xdc00)});offset+=2;continue;}
        value=word===0?'␀':word<32?'·':word>=0xd800&&word<=0xdfff?'U+'+word.toString(16)+' (unpaired)':String.fromCharCode(word);
      }
      else value=bytes[offset].toString(16).padStart(2,'0');
      rows.push({offset,size,value});
    }
    return rows;
  }
  function zoomShortcut(e) {
    if (!e.metaKey || e.ctrlKey || e.altKey || e.isComposing) return null;
    if (e.key === '+' || e.key === '=') return 1;
    if (e.key === '-' || e.key === '_') return -1;
    if (e.key === '0') return 0;
    return null;
  }
  function zoomLevel(percent, step) {
    return step === 0 ? 100 : Math.max(70, Math.min(150, percent + step * 10));
  }
  function keyName(e) {
    const aliases={ArrowLeft:'Left',ArrowRight:'Right',ArrowUp:'Up',ArrowDown:'Down',' ':'Space',Escape:'Esc'};
    let key=aliases[e.key] || e.key;
    if (key.length===1 && /[a-z]/i.test(key)) key=key.toUpperCase();
    return [e.ctrlKey?'Ctrl':'',e.metaKey?'Meta':'',e.altKey?'Alt':'',e.shiftKey && key!==';'?'Shift':'',key].filter(Boolean).join('+');
  }
  function encodeUtf16(text) {
    const bytes=[];for(let i=0;i<text.length;i++){const value=text.charCodeAt(i);bytes.push(value&255,value>>8);}return bytes;
  }
  function decodeUtf16Edit(bytes) {
    // A text input cannot preserve newlines, an unpaired surrogate or a
    // hidden NUL. Let the editor fall back to exact bytes in those cases.
    try {
      const text=new TextDecoder('utf-16le',{fatal:true,ignoreBOM:true}).decode(Uint8Array.from(bytes));
      return /[\0\r\n]/.test(text) ? null : text;
    } catch { return null; }
  }
  function matches(e,binding) {
    const actual=keyName(e);
    return actual===binding || (binding.includes('Mod+') && (actual===binding.replace('Mod+','Meta+') || actual===binding.replace('Mod+','Ctrl+')));
  }
  // Pair before filtering or paging. An event can outlive its partner in the
  // bounded trace window. Never infer a match from a symbol, thread or time.
  function traceCalls(rows) {
    const pending = new Map(), calls = [];
    for (const row of rows) {
      const key = row.epoch && row.pid != null && row.invocation != null
        ? JSON.stringify([row.epoch,row.pid,row.invocation]) : null;
      const returned = row.phase === 'return';
      if (returned && key && pending.has(key)) {
        pending.get(key).result = row;
        pending.delete(key);
        continue;
      }
      const call = {entry:returned ? null : row, result:returned ? row : null};
      calls.push(call);
      if (key && row.phase === 'entry') pending.set(key,call);
    }
    return calls;
  }
  function traceResult({entry,result}) {
    if (result) {
      const error = result.errno != null ? ' · '+(result.errno_name || 'errno '+result.errno) : '';
      const value = result.return_value == null ? 'Returned' : '→ '+result.return_value;
      return {kind:error ? 'error' : 'returned', label:value+error};
    }
    if (entry.return_error || entry.return_status === 'unavailable') return {kind:'unavailable',label:'Unavailable'};
    if (entry.phase && entry.phase !== 'entry') return {kind:'other',label:'—'};
    return {kind:'entry',label:'Entry only'};
  }
  function matchesTraceResult(call, filter) {
    if (filter === 'all') return true;
    if (filter === 'gaps') return !!(call.entry?.unconfirmed_threads?.length || call.result?.unconfirmed_threads?.length);
    if (filter === 'returned') return !!call.result;
    const kind = traceResult(call).kind;
    if (filter === 'missing') return kind === 'entry' || kind === 'unavailable';
    return kind === filter;
  }
  function stopSummary(st) {
    if (st.process_state==='exited') return 'Exited · code '+st.exit_code;
    if (st.process_state!=='stopped') return st.process_state==='none' ? 'Open a target or attach to a process' : st.process_state;
    if (st.pending_decision) return 'Awaiting '+st.pending_decision+' decision';
    if (st.before_initializers) return 'Loader · before initializers';
    if (st.at_entry) return 'Program entry';
    const stop=st.stop || {};
    if (stop.reason==='breakpoint') return 'Breakpoint #'+stop.bp_id+'.'+stop.loc_id;
    if (stop.reason==='watchpoint') return 'Watchpoint #'+stop.wp_id;
    if (stop.reason==='step') return 'Step complete';
    return (stop.text || 'Paused').replace(/^\[stop\] /,'');
  }
  function navigationTrail(limit=100) {
    const back=[], forward=[];
    return {
      back, forward,
      reset(){ back.length=forward.length=0; },
      push(item) {
        back.push(item);
        if(back.length>limit) back.shift();
        forward.length=0;
      },
      move(delta, current) {
        const from=delta<0?back:forward, to=delta<0?forward:back;
        if(!Number.isInteger(delta) || !delta || Math.abs(delta)>from.length) return null;
        for(let i=0;i<Math.abs(delta);i++) {
          to.push(current);
          current=from.pop();
        }
        return current;
      }
    };
  }
  function registerGroups(registers, pinned) {
    const groups = ['Execution','Arguments','General purpose','Callee-saved','SIMD / floating point','Flags','32-bit aliases','Other']
      .map(label=>({label,rows:[]}));
    for(const row of registers) {
      const name=row.name.toLowerCase();
      if (pinned.includes(row.name)) continue;
      const index=/^(pc|sp|fp|lr|x29|x30|rip|rsp|rbp)$/.test(name)?0:
        /^x[0-7]$/.test(name)?1:/^x(19|2[0-8])$/.test(name)?3:
        /^(?:[vsdhbq]\d+|fpsr|fpcr)$/.test(name)?4:
        /^(cpsr|rflags|eflags|nzcv)$/.test(name)?5:
        /^w\d+$/.test(name)?6:/^(x\d+|r\w+)$/.test(name)?2:7;
      groups[index].rows.push(row);
    }
    return groups.filter(group=>group.rows.length);
  }
  function codeStyles(rows) {
    const starts = new Set();
    for (const row of rows) {
      if (!/^(b(?:\..+)?|[ct]bn?z)$/.test(row.mn)) continue;
      const operand = row.ops.map(([text])=>text).join('').match(/0x[\da-f]+/gi);
      if (operand) starts.add(Number(operand[operand.length-1]));
    }
    let alternate=false;
    return rows.map((row,index)=>{
      const prev=rows[index-1],next=rows[index+1];
      if(row.func) alternate=false;
      else if(prev && (starts.has(row.addr) || /^(b(?:\..+)?|br(?:a[ab]z?)?|[ct]bn?z|ret\w*|eret|brk)$/.test(prev.mn))) alternate=!alternate;
      const padding=(row.mn==='nop' || (row.mn==='udf' && row.bytes==='00 00 00 00')) &&
        (prev?.mn===row.mn || next?.mn===row.mn);
      return (alternate?' block-alt':'')+(padding?' padding-insn':'');
    });
  }
  const api={hexAddress,graphLayout,stopSummary,navigationTrail,registerGroups,codeStyles,traceCalls,traceResult,matchesTraceResult,zoomShortcut,zoomLevel,bindings,ACTION_INFO,DEFAULT_KEYS,X64_KEYS,hex,parseHex,range,historyPush,historyRegisters,pointerAt,operandAddress,selectionFocus,typedSelection,matchesDump,followDestination,pageKey,typed,keyName,matches,encodeUtf16,decodeUtf16Edit};
  if (typeof module!=='undefined' && module.exports) module.exports=api;
  else root.MacdbgWorkspaceModel=api;
})(typeof window!=='undefined'?window:globalThis);
