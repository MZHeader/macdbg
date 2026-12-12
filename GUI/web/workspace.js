/* CPU workspace and analysis tools. The small bridge keeps debugger commands
 * and existing dialogs in app.js; this module owns interaction state. */
(function () {
  'use strict';
  window.MacdbgWorkspace = {
    create(u) {
      const M=window.MacdbgWorkspaceModel, $=s=>document.querySelector(s), $$=s=>Array.from(document.querySelectorAll(s));
      const esc=u.esc, hx=u.hx;
      const call=(action,args={})=>u.cmdSync('workspace',{action,...args});
      let settings={}, recent=[], launches=[], view='cpu', activeDump=0, state=null, infoRequest=0, stackRequest=0, symbolRequest=0;
      let selectedOperand=null, selection=null, anchor=null, dragging=false, lastFollow=null, refreshTimer=null, baselineId=null, comparisonId=null, comparisonRequest=0;
      let symbols=[], symbolNext=0, references=[], referenceNext=0, graph=null, overview=false;
      const dumps=Array.from({length:4},()=>({addr:null,history:[],index:-1,data:null,request:0,scroll:0}));
      const keys=()=>M.bindings(settings.shortcuts);
      const paused=()=>state && state.process_state==='stopped';
      const editContext=({run_id,stop_id,thread_id})=>({run_id,stop_id,thread_id});
      const shell=window.MacdbgShell.create({
        ...u, capture, restore, save:patch=>call('appearance',patch),
        shortcut:name=>(keys()[name]||'').replace('Mod+','⌘')
      });
      const advanced=window.MacdbgAdvanced.create({...u,showView,paused,historical:shell.historical,address:()=>address(),toast:text=>toast(text),dialog,button});
      const investigation=window.MacdbgInvestigation({...u,paused,address:()=>address(),dialog,button});
      const address=()=>u.selected()==null ? (state && (state.disasm_center==null?state.pc:state.disasm_center)) : u.selected();
      function toast(text, duration=4500) {
        let node=$('.workspace-toast'); if (node) node.remove();
        node=document.createElement('div');node.className='workspace-toast';node.textContent=text;document.body.appendChild(node);
        setTimeout(()=>node.remove(),duration);
      }
      function dialog(title,html) {
        const content=document.createElement('div');content.innerHTML=html;
        const result=u.analysisDialog(title,content);
        const error=document.createElement('div');error.className='m-error';result.body.appendChild(error);
        result.error=message=>{error.textContent=message;};
        return result;
      }
      function button(parent,label,action,cls='btn') {
        const b=document.createElement('button');b.className=cls;b.textContent=label;b.onclick=action;parent.appendChild(b);return b;
      }
      async function saveSettings(patch) {
        const result=await call('preferences',patch);
        if (result) {settings=result.settings;recent=result.recent;launches=result.launches;applySettings();}
      }
      let zoom = 100, zoomTimer;
      function applyZoom(percent) {
        zoom = percent;
        document.documentElement.style.setProperty('--ui-scale', String(zoom / 100));
        const label = $('#zoom-level');
        if (label) label.textContent = zoom + '%';
      }
      function zoomBy(step) {
        applyZoom(M.zoomLevel(zoom, step));
        requestAnimationFrame(()=>u.recenter());
        toast('Zoom ' + zoom + '%', 900);
        clearTimeout(zoomTimer);
        zoomTimer = setTimeout(() => call('preferences',{ui_zoom:zoom}), 150);
      }
      function applySettings() {
        const root=document.documentElement.style;
        root.setProperty('--workspace-font',(settings.font_size||13)+'px');
        root.setProperty('--cpu-left',(settings.left_percent||65)+'%');
        root.setProperty('--cpu-top',(settings.top_percent||60)+'%');
        root.setProperty('--console-height',(settings.console_height||180)+'px');
        $('.panel-console').classList.toggle('open',!!settings.console_open);
        $('#console-toggle').textContent=settings.console_open?'Hide console':'Show console';
        u.setPins(settings.pinned_registers||['pc','sp','lr','x16']);
        $('#dump-format').value=(settings.dump_formats||['hex','hex','hex','hex'])[activeDump];
        const actions = new Map(ACTIONS.map(action => [action[0], action]));
        const aliases = {cont:'run', interrupt:'pause', trace_toggle:'trace'};
        const bindings = keys();
        const shortcut = name => (bindings[name] || '').replace('Mod+', '⌘');
        $$('[data-act]').forEach(control => {
          const name = aliases[control.dataset.act] || control.dataset.act;
          if (actions.has(name)) control.title = [actions.get(name)[1],shortcut(name)].filter(Boolean).join(' · ');
        });
        $('#cmd').placeholder = ['LLDB command','↑/↓ history','Tab complete',shortcut('actions') && shortcut('actions')+' commands'].filter(Boolean).join(' · ');
        $('#actions-button').textContent = ['Command Palette',shortcut('actions')].filter(Boolean).join(' ');
        $('#goto').placeholder = ['Go to address / symbol / expression…',shortcut('goto')].filter(Boolean).join('  ');
        $('#defense-summary').title = ['Analysis Setup',shortcut('defenses')].filter(Boolean).join(' · ');
        $('#keybar').classList.toggle('hidden',!settings.show_shortcuts);
        const quick = ['step_in','step_over','step_out','run','pause','toggle_bp','run_to','snap_pc','actions','console','undo'];
        $('#keybar').innerHTML = quick.filter(name => bindings[name]).map(name =>
          `<button class="kb" data-quick="${name}"><span class="kb-key">${esc(shortcut(name))}</span>${esc(actions.get(name)[1])}</button>`).join('');
        $$('[data-quick]').forEach(button => button.onclick = actions.get(button.dataset.quick)[2]);
        requestAnimationFrame(()=>u.recenter());
        decorateTables();
      }
      let restoring=null, serial=0, followToken=0;
      function capture(name) {
        if (name==='history') return {record:advanced.capture()};
        if (name==='graph') return {graphAddress:graph?.address ?? address(), graphOffset:graph?.offset,
          graphLimit:$('#graph-limit').value, overview, zoom:$('#graph-zoom').value};
        if (name==='symbols') return {symbolPage:symbolNext,symbolQuery};
        if (name==='references') return {referenceNext,referenceQuery};
        if (name!=='cpu') return u.captureTool(name);
        return {
          run:state?.run_id, center:state?.disasm_center ?? null, selected:u.selected(),
          dump:activeDump, memory:dumps[activeDump].addr, selection:selection && {...selection},
          anchor, memoryScroll:$('#memory').scrollTop, stop:state?.stop_id,
          thread:state?.thread_id, frame:state?.frame_index
        };
      }
      function restore(item) {
        if(item.record)advanced.restore(item.record);
        u.restoreTool(item);
        showView(item.view,'restore');
        if(!paused())return;
        if(item.view==='graph'){
          overview=item.overview;
          $('#graph-zoom').value=item.zoom;
          $('#graph-zoom').oninput();
          $('#graph-limit').value=item.graphLimit;
          loadGraph(item.graphOffset,item.graphAddress).then(()=>shell.restoreScroll(item));
        }
        if(item.view==='symbols'){
          if(item.symbolPage===symbolNext && item.symbolQuery===symbolQuery) shell.restoreScroll(item);
          else loadSymbols(false).then(()=>shell.restoreScroll(item));
        }
        if(item.view==='references' && item.referenceQuery!==referenceQuery) {
          if(item.referenceQuery && item.referenceQuery===referenceKey())
            loadReferences(false).then(()=>shell.restoreScroll(item));
          else clearReferences();
        }
        if(item.view!=='cpu' || item.run!==state.run_id)return;
        // Never interpret stale anonymous addresses or byte selections at a later stop.
        if(item.stop!==state.stop_id || item.thread!==state.thread_id || item.frame!==state.frame_index) {
          refreshDump();
          refreshStack();
          toast('The stop, thread or frame changed. Showing the current CPU state.');
          return;
        }
        ++followToken;
        const token=++serial;
        restoring={item,token};
        u.cmdSync('restore_view',{run_id:item.run,stop_id:item.stop,thread_id:item.thread,frame_index:item.frame,
          token,center:item.center,memory:item.memory})
          .then(result=>{if(!result && restoring?.token===token)restoring=null;});
      }
      function showView(name,mode='view') {
        if(name==='analysis')name='activity';
        if(!shell.enter(name,mode))return;
        restoring=null;
        view=name;
        if(name==='runs')investigation.refresh();
        if(name==='strings')u.renderStrings();
        if(name==='modules')u.renderModules();
        if (name === 'regions' && paused()) u.refreshRegions();
        $('#cpu-workspace').classList.toggle('hidden',name!=='cpu');
        $('#tool-workspace').classList.toggle('hidden',name==='cpu');
        $$('.tabbody > [id^="tb-"]').forEach(p=>p.classList.toggle('hidden',p.id!=='tb-'+name));
        if(name==='symbols' && mode!=='restore')loadSymbols(false);
        if(name==='graph' && mode!=='restore') loadGraph();
        if(name==='references' && state && !$('#reference-address').value) $('#reference-address').value=hx(address());
        if(name==='cpu' && paused() && mode==='view') {
          refreshDump();
          refreshStack();
          if(comparisonId) compare(comparisonId,false);
        }
        decorateTables();
        advanced.show(name);
        if(name==='activity') u.refreshActivity();
        if(name==='trace') u.rebuildTrace();
      }
      function setConsole(open) {
        settings.console_open=open;
        applySettings();
        saveSettings({console_open:open});
        if (open) {
          $('#console').scrollTop=$('#console').scrollHeight;
          $('#cmd').focus();
        }
      }
      function renderSession(st) {
        const idle=['none','invalid','exited','detached'].includes(st.process_state);
        $('#cpu-workspace').classList.toggle('idle',idle);
        $('#session-summary').classList.toggle('hidden',!idle);
        if (!idle) return;
        const actions=$('#session-actions'), facts=$('#session-facts');
        actions.replaceChildren();
        facts.replaceChildren();
        const fact=(label,value)=>{
          if (!value) return;
          const dt=document.createElement('dt'), dd=document.createElement('dd');
          dt.textContent=label;
          dd.textContent=value;
          dd.className='mono';
          facts.append(dt,dd);
        };
        const ended=['exited','detached'].includes(st.process_state);
        const title=st.exited_before_entry ? 'Exited before the entry stop · code '+st.exit_code :
          st.process_state==='exited' ? 'Process exited with code '+st.exit_code : 'Process detached';
        $('#session-heading').textContent=st.startup_error ? 'Could not start debugging' : ended ? title : 'Start debugging';
        $('#session-detail').textContent=st.startup_error || st.target ||
          'Open an ARM64 executable or attach to a running process. Use an isolated Mac or VM for untrusted targets.';
        if (st.can_restart && st.exited_before_entry) {
          const retry=button(actions,'Restart at loader',()=>u.cmd('restart',{at_loader:true,run_id:st.run_id}),'btn primary');
          retry.title='Start a new run with the same arguments and pause before initializers';
        }
        if (st.can_restart) button(actions,'Restart',()=>u.doAct('restart'),st.exited_before_entry?'btn':'btn primary');
        if (st.run_id) {
          button(actions,'Activity Timeline',()=>showView('activity'));
          button(actions,'View console',()=>setConsole(true));
        }
        button(actions,'Open target…',u.chooseTarget,st.can_restart?'btn':'btn primary');
        if (!ended) {
          button(actions,'Attach…',()=>u.doAct('attach'));
          button(actions,'Recent targets…',openRecent);
        }
        fact('Architecture',st.triple);
        fact('SHA-256',st.sample_hash);
        if (st.run_id) fact('Run',st.run_id);
      }
      function selectDump(slot, viaTab=false) {
        if (!paused() || !Number.isInteger(slot) || slot<0 || slot>=dumps.length) return;
        restoring=null;
        if(viaTab && activeDump!==slot)shell.enter('cpu','tab');
        if(dumps[activeDump].data)dumps[activeDump].scroll=$('#memory').scrollTop;
        activeDump=slot;
        $$('#mem-tabs .tab').forEach((t,i)=>t.classList.toggle('active',i===slot));
        selection=null;anchor=null;selectedOperand=null;
        $('#dump-format').value=(settings.dump_formats||['hex','hex','hex','hex'])[activeDump];
        const model=dumps[slot];
        if(model.addr==null) M.historyPush(model,state.pc);
        // An edit in another tab may have changed this range at the same stop.
        model.data=null;
        ++model.request;
        renderDump();
        u.cmd('follow_mem',{...editContext(state),frame_index:state.frame_index,addr:model.addr,
          slot,token:++followToken});
      }
      function followMemory(value,slot=activeDump) {
        if(!paused()){toast('Pause the target to follow live memory.');return;}
        if(!Number.isSafeInteger(Number(value))||Number(value)<0){toast('Tagged or noncanonical pointer — resolve its address before following it.');return;}
        showView('cpu','jump');
        const model=dumps[slot];M.historyPush(model,Number(value));selection=null;anchor=null;
        selectDump(slot);
      }
      async function refreshDump() {
        const index=activeDump, model=dumps[index];
        if(!paused() || model.addr==null || view!=='cpu')return;
        const request=++model.request;
        const result=await call('dump',{address:hx(model.addr),size:512});
        if(request!==model.request || !paused())return;
        model.data=M.matchesDump(model,request,result)?result:null;
        if(index!==activeDump)return;
        if(selection && (!model.data || selection.addr<result.addr ||
            selection.addr+selection.size>result.addr+result.bytes.length))selection=anchor=null;
        renderDump();
      }
      function changedByte(addr) {
        return ((state.edit_history||{}).edits||[]).some(e=>e.kind==='memory' && addr>=e.address && addr<e.address+e.after.length/2);
      }
      function renderDump() {
        const model=dumps[activeDump],data=model.data;
        $('#dump-back').disabled=model.index<=0;$('#dump-forward').disabled=model.index>=model.history.length-1;
        if(document.activeElement!==$('#mem-addr'))$('#mem-addr').value=hx(model.addr);
        $('#dump-edit').disabled=!paused() || !data?.bytes.length;
        if(!data){
          $('#memory').replaceChildren();
          $('#mem-follow-info').textContent='';
          $('#dump-selection').textContent='';
          return;
        }
        const format=$('#dump-format').value,width=+(state.memory?.width||16);
        let html='';
        if(format==='hex') {
          for(let offset=0;offset<data.bytes.length;offset+=width) {
            const bytes=data.bytes.slice(offset,offset+width),addr=data.addr+offset;
            const hex=bytes.map((b,i)=>`<span class="byte-cell${changedByte(addr+i)?' modified':''}" data-byte="${addr+i}">${b.toString(16).padStart(2,'0')}</span>`).join(' ');
            const ascii=bytes.map((b,i)=>`<span class="ascii-cell" data-byte="${addr+i}" data-ascii-cell="1">${esc(b>=32&&b<127?String.fromCharCode(b):'.')}</span>`).join('');
            html+=`<div class="hrow" data-addr="${addr}" data-hex="${M.hex(bytes)}" data-ascii="${esc(bytes.map(b=>b>=32&&b<127?String.fromCharCode(b):'.').join(''))}"><span class="h-addr">${hx(addr)}</span><span class="h-hex">${hex}</span><span class="h-ascii">${ascii}</span></div>`;
          }
        } else {
          html=M.typed(data.bytes,format).map(row=>{
            const annotation=data.annotations.find(a=>a.offset===row.offset);
            return `<div class="hrow typed-row" data-addr="${data.addr+row.offset}" data-hex="${M.hex(data.bytes.slice(row.offset,row.offset+row.size))}" data-byte="${data.addr+row.offset}" data-size="${row.size}"><span class="c-addr">${hx(data.addr+row.offset)}</span><span ${format==='pointers'?`data-pointer="${esc(row.value)}" class="operand-link"`:''}>${esc(row.value)}</span><span class="c-str">${esc(annotation&&format==='pointers'?annotation.text:'')}</span></div>`;
          }).join('');
        }
        const empty=data.bytes.length ? 'No complete value in this format. Choose Hex + ASCII to inspect the available bytes.' : 'Memory is unreadable.';
        $('#memory').innerHTML=html || '<div class="empty-note">'+empty+'</div>';
        $('#dump-edit').disabled=!paused() || !html;
        $('#memory').scrollTop=model.scroll;
        const match=state.memory?.follow===model.addr ? state.memory.search : '';
        $('#mem-follow-info').textContent=[match, data.bytes.length+' bytes', data.complete?'':'partial read'].filter(Boolean).join(' · ');
        selectionInfo();
      }
      function selectionInfo() {
        $$('#memory [data-byte]').forEach(cell=>cell.classList.toggle('selected',!!selection && +cell.dataset.byte>=selection.addr && +cell.dataset.byte<selection.addr+selection.size));
        $('#dump-selection').textContent=selection?`${hx(selection.addr)} · ${selection.size} byte${selection.size===1?'':'s'} selected · double-click or type hex to edit`:'Click a byte; Shift-click or drag to select a range.';
      }
      function chooseByte(addr,extend=false,step=0) {
        const data=dumps[activeDump].data;if(!data)return;
        const format=$('#dump-format').value;
        if(format==='hex') {
          const focus=Math.max(data.addr,Math.min(data.addr+data.bytes.length-1,addr+step));
          if(!extend || anchor==null)anchor=focus;
          selection=M.range(anchor,focus,data.addr,data.bytes.length);
        } else {
          const span=M.typedSelection(M.typed(data.bytes,format),data.addr,addr,extend?anchor:null,Math.sign(step));
          if(!span)return;
          anchor=span.anchor;
          selection={addr:span.addr,size:span.size};
          if(step)$('#memory [data-byte="'+span.focus+'"]')?.scrollIntoView({block:'nearest'});
        }
        selectionInfo();
      }
      function copySelection() {
        const data=dumps[activeDump].data;if(!selection||!data)return false;
        u.copy(M.hex(data.bytes.slice(selection.addr-data.addr,selection.addr-data.addr+selection.size)));return true;
      }
      async function editSelection(mode='hex') {
        const data=dumps[activeDump].data;if(!data || !paused())return;
        const context=editContext(state);
        if(!selection)chooseByte(data.addr);
        if(!selection)return;
        const range=selection,bytes=data.bytes.slice(range.addr-data.addr,range.addr-data.addr+range.size);
        const decoded=mode==='utf16'?M.decodeUtf16Edit(bytes):null;
        const binary=(mode==='ascii'&&bytes.some(b=>b<32||b>126)) || (mode==='utf16'&&decoded==null);
        if(binary)mode='hex';
        const value=mode==='hex'?M.hex(bytes):decoded??String.fromCharCode(...bytes);
        const text=await u.promptDialog({title:'Edit '+range.size+' selected byte(s) · '+hx(range.addr),value,hint:(binary?'Binary bytes selected; displaying hex. ':'')+'Writes from the selected address. Undo is available until the target executes again.'});
        if(text===null||text===value)return;
        try {
          let output;
          if(mode==='hex')output=M.parseHex(text);
          else if(mode==='utf16')output=M.encodeUtf16(text);
          else output=Array.from(new TextEncoder().encode(text));
          const start=range.addr-data.addr;
          const expected=M.hex(data.bytes.slice(start,start+output.length));
          await call('edit_memory',{...context,address:hx(range.addr),hex:M.hex(output),expected});
        } catch(e){toast(e.message);}
      }
      function inlineByte(cell,firstKey) {
        if(cell.querySelector('input') || !paused() || !dumps[activeDump].data)return;
        const context=editContext(state);
        const addr=+cell.dataset.byte, ascii=!!cell.dataset.asciiCell;
        const data=dumps[activeDump].data;
        const original=data.bytes[addr-data.addr];
        if(original==null)return;
        const input=document.createElement('input');input.className='inline-byte';input.maxLength=ascii?1:2;
        const placeholder=ascii && (original<32 || original>126);
        input.value=firstKey||(placeholder?'':cell.textContent);
        if(placeholder)input.placeholder='·';
        cell.textContent='';cell.appendChild(input);input.focus();if(!firstKey)input.select();
        let done=false;
        const commit=async()=>{if(done)return;done=true;try{
          if(!input.value){renderDump();return;}
          const bytes=ascii?Array.from(new TextEncoder().encode(input.value)):M.parseHex(input.value);
          if(bytes.length!==1)throw new Error('Inline editing accepts one byte. Use Edit selection for longer text.');
          if(bytes[0]===original){renderDump();return;}
          if(!await call('edit_memory',{...context,address:hx(addr),hex:M.hex(bytes),expected:M.hex([original])}))renderDump();
        }catch(e){toast(e.message);renderDump();}};
        input.onkeydown=e=>{e.stopPropagation();if(e.key==='Enter'){e.preventDefault();commit();}if(e.key==='Escape'){done=true;renderDump();}};
        input.onblur=()=>{if(!done){done=true;renderDump();}};
      }
      async function refreshStack() {
        if(view!=='cpu')return;
        if(!paused() || !state.sp){$('#stack').replaceChildren();return;}
        const request=++stackRequest,sp=state.sp,pid=state.process_id;
        const result=await call('dump',{address:hx(sp),size:256});
        if(request!==stackRequest || state.process_id!==pid || !paused())return;
        if(!result || result.addr!==state.sp){$('#stack').replaceChildren();return;}
        $('#stack').innerHTML=result.annotations.map(r=>`<div class="stack-row${r.offset===0?' at-sp':''}"><span class="dim">SP+${hx(r.offset)}</span><span class="c-addr">${hx(sp+r.offset)}</span><span data-follow="${esc(r.value)}" class="c-addr">${esc(r.value)}</span><span class="stack-symbol c-str" title="${esc(r.text)}">${esc(r.text)}</span></div>`).join('')||'<div class="empty-note">Stack unreadable.</div>';
        $$('#stack [data-follow]').forEach(node=>node.ondblclick=()=>{u.cmd('follow_disasm',{addr:node.dataset.follow});});
      }
      let expandedCall = null;
      function renderInfo(info) {
        shell.location(info?.location || state.code_location);
        const useful=info && info.has_context!==false;
        $('#instruction-info').classList.toggle('hidden',!useful);
        if(!useful){$('#instruction-info').replaceChildren();return;}
        $('#instruction-info').innerHTML=`<div class="info-heading">${info.live?'Live at PC':'Static selection'} · ${hx(info.addr)} ${esc((info.mn||'')+' '+(info.ops||''))}</div><div class="info-lines">${(info.lines||[]).map(line=>`<span title="${esc(line)}">${esc(line)}</span>`).join('')}</div><div class="info-links">${(info.links||[]).map((link,i)=>`<button class="mini" data-info-link="${i}">${esc(link.label)}</button>`).join('')}</div>`;
        const panel = $('#instruction-info');
        const call = info.lines?.find(line => line.startsWith('Call: '));
        if (call && info.links?.length === 1 && info.mn === 'bl') {
          // The call name itself follows the target. Don't repeat long symbols.
          const label = Array.from(panel.querySelectorAll('.info-lines span')).find(n => n.textContent === call);
          const link = panel.querySelector('[data-info-link]');
          link.textContent = call.replace(/\(.*\)$/, '()');
          link.title = call + ' · Follow in disassembly';
          if (info.call_registers) {
            label.remove();
            panel.querySelector('.info-heading').append(link);
          } else {
            label.replaceWith(link);
          }
        }
        const registers = info.call_registers || [];
        if (registers.length) {
          const key = [state.run_id,state.stop_id,state.thread_id,info.addr].join('/');
          const values = document.createElement('div');
          values.className = 'info-lines call-registers';
          const toggle = button(values, '', () => {
            expandedCall = expandedCall === key ? null : key;
            draw();
          }, 'mini');
          toggle.title = 'Raw ARM64 registers. The call signature is unknown.';
          const nonzero = registers.filter(r => !r.zero);
          function draw() {
            const open = expandedCall === key;
            const shown = open ? registers : nonzero.slice(0,3);
            toggle.textContent = open ? 'Collapse' : 'Show x0–x7';
            toggle.setAttribute('aria-expanded', String(open));
            values.replaceChildren(toggle,...shown.map(r => {
              const span = document.createElement('span');
              span.textContent = span.title = r.text;
              return span;
            }));
          }
          draw();
          panel.append(values);
        }
        $$('#instruction-info [data-info-link]').forEach(b=>b.onclick=()=>{const link=info.links[+b.dataset.infoLink];if(link.pane==='memory')followMemory(link.addr);else u.cmd('follow_disasm',{addr:link.addr});});
      }
      async function selected(addr) {
        selectedOperand=null;
        if(!paused())return;
        if(addr===state.pc && !state.disasm_center){++infoRequest;renderInfo(state.instruction_info);return;}
        const request=++infoRequest,result=await call('instruction',{address:hx(addr)});
        if(request===infoRequest)renderInfo(result);
      }
      function operand(node) {selectedOperand=node.textContent.trim();$$('#disasm .operand-link').forEach(n=>n.classList.toggle('selected',n===node));}
      function followOperand() {
        if(!paused())return;
        const value=M.operandAddress(state,address(),selectedOperand);
        if(value!=null) {
          if(!selectedOperand && state.instruction_info?.links.some(l=>l.pane==='memory' && l.addr===value))followMemory(value);
          else u.cmd('follow_disasm',{addr:value});
          return;
        }
        toast('Select a branch address or a live register operand to follow.');
      }
      function renderBreakpoints() {
        $('#bp-hardware').checked=!!state?.trace_status?.defenses?.hw_bps;
        $('#bp-hardware').disabled=!paused();
        const details=state?.breakpoint_details;
        if(!details){
          $('#bp-table').replaceChildren();
          $('#wp-table').replaceChildren();
          $('#breakpoint-budget').textContent='Pause a target to inspect breakpoints.';
          return;
        }
        const h=details.hardware||{};$('#breakpoint-budget').textContent=h.capacity?`Instruction hardware slots: ${h.used}/${h.capacity} · data watchpoints have a separate pool`:'';
        $('#bp-table').innerHTML='<thead><tr><th>ID</th><th>Type</th><th>Enabled</th><th>Hits</th><th>Location</th><th>Condition</th><th>Actions</th></tr></thead><tbody>'+details.rows.map(r=>`<tr data-bpid="${r.id}" data-addr="${r.locations.length?r.locations[0].addr:''}"><td>${r.id}</td><td>${esc(r.kind)}</td><td>${r.enabled?'✓':'—'}</td><td>${r.hits}</td><td>${esc(r.locations.map(l=>l.label).join(', ')||'Pending symbol')}</td><td>${esc(r.condition)}</td><td>${r.commands.length} command(s)${r.one_shot?' · one-shot':''}</td></tr>`).join('')+'</tbody>';
        $('#wp-table').innerHTML='<thead><tr><th>ID</th><th>Address</th><th>Bytes</th><th>Access</th><th>Enabled</th><th>Hits</th><th>Condition</th></tr></thead><tbody>'+details.watchpoints.map(w=>`<tr data-wpid="${w.id}"><td>${w.id}</td><td>${hx(w.addr)}</td><td>${w.size}</td><td>${esc(w.access)}</td><td>${w.enabled?'✓':'—'}</td><td>${w.hits}</td><td>${esc(w.condition)}</td></tr>`).join('')+'</tbody>';
        $$('#bp-table [data-bpid]').forEach(row=>row.ondblclick=e=>{e.stopImmediatePropagation();editBreakpoint(details.rows.find(r=>r.id===+row.dataset.bpid));});
        $$('#wp-table [data-wpid]').forEach(row=>row.ondblclick=()=>editWatchpoint(details.watchpoints.find(w=>w.id===+row.dataset.wpid)));
      }
      function editBreakpoint(row=null) {
        const r=row||{expression:hx(address()||0),kind:(state?.trace_status.defenses.analysis_cloak || state?.trace_status.defenses.hw_bps)?'hardware':'software',enabled:true,ignore:0,condition:'',commands:[]};
        const dlg=dialog(row?'Edit breakpoint #'+row.id:'Add breakpoint',`<div class="form-grid"><label class="wide">Address or symbol<input class="m-input" id="bp-expression" value="${esc(r.expression)}" ${row?'readonly':''}/></label><label>Type<select class="m-input" id="bp-kind"><option value="software">Software</option><option value="hardware">Hardware</option></select></label><label>Ignore first N hits<input class="m-input" id="bp-ignore" type="number" min="0" value="${r.ignore}"/></label><label class="wide">Condition<input class="m-input" id="bp-condition" value="${esc(r.condition)}" placeholder="$x0 == 0"/></label><label class="wide">Commands when hit<textarea class="m-input" id="bp-commands" placeholder="One LLDB command per line">${esc(r.commands.join('\n'))}</textarea></label><label><input type="checkbox" id="bp-enabled" ${r.enabled?'checked':''}/> Enabled</label><label><input type="checkbox" id="bp-once" ${r.one_shot?'checked':''}/> One-shot</label></div><p class="m-hint">${row?`Hit count: ${r.hits} · ${r.resolved} resolved location(s)`:'Symbols may remain pending until their module loads.'}</p>`);
        $('#bp-kind').value=r.kind;
        button(dlg.foot,'Save',async()=>{const result=await call('breakpoint_save',{id:r.id,expression:$('#bp-expression').value,kind:$('#bp-kind').value,ignore:+$('#bp-ignore').value,condition:$('#bp-condition').value,commands:$('#bp-commands').value.split('\n').filter(s=>s.trim()),enabled:$('#bp-enabled').checked,one_shot:$('#bp-once').checked});if(result)u.closeModal();else dlg.error('The breakpoint was not saved. See the error message for details.');},'btn primary');
        if(row)button(dlg.foot,'Delete',async()=>{if(await call('breakpoint_delete',{id:r.id}))u.closeModal();},'btn danger');
      }
      function editWatchpoint(row=null) {
        const r=row||{addr:selection?selection.addr:(dumps[activeDump].addr||address()||0),size:8,access:'write',enabled:true,condition:''};
        const dlg=dialog(row&&row.id?'Edit watchpoint #'+row.id:'Break on memory access',`<div class="form-grid"><label class="wide">Address or symbol<input class="m-input" id="wp-address" value="${hx(r.addr)}"/></label><label>Size<select class="m-input" id="wp-size">${[1,2,4,8].map(n=>`<option>${n}</option>`).join('')}</select></label><label>Access<select class="m-input" id="wp-access"><option value="write">Write</option><option value="read">Read</option><option value="access">Read or write</option></select></label><label class="wide">Condition<input class="m-input" id="wp-condition" value="${esc(r.condition)}"/></label><label><input type="checkbox" id="wp-enabled" ${r.enabled?'checked':''}/> Enabled</label></div><p class="m-hint">Address must be aligned to the selected size. Allocation failures leave the target stopped.</p>`);
        $('#wp-size').value=String(r.size);$('#wp-access').value=r.access;
        button(dlg.foot,'Save',async()=>{if(await call('watchpoint_save',{id:r.id,address:$('#wp-address').value,size:+$('#wp-size').value,access:$('#wp-access').value,condition:$('#wp-condition').value,enabled:$('#wp-enabled').checked}))u.closeModal();else dlg.error('Watchpoint not saved. Check alignment, available slots, and the error message.');},'btn primary');
        if(row&&row.id)button(dlg.foot,'Delete',async()=>{if(await call('watchpoint_delete',{id:r.id}))u.closeModal();},'btn danger');
      }
      function renderHistory() {
        const history=(state.edit_history||{});$('#undo-edit').disabled=!history.can_undo;
        $('#edit-table').innerHTML='<thead><tr><th>Change</th><th>Before</th><th>After</th><th>Stop</th></tr></thead><tbody>'+(history.edits||[]).slice().reverse().map(e=>`<tr><td>${esc(e.kind==='memory'?hx(e.address):e.name)}</td><td>${esc(e.before)}</td><td>${esc(e.after)}</td><td>${e.stop}</td></tr>`).join('')+'</tbody>';
      }
      function undo() {if(paused())return call('undo',editContext(state));}
      function updateSnapshots() {
        const menu=$('#memory-snapshots'), snapshots=state.memory_analysis?.snapshots || [];
        menu.disabled=!paused();
        const group=menu.querySelector('optgroup');
        group.hidden=!snapshots.length;
        if (!snapshots.some(s=>s.id===baselineId)) baselineId=snapshots.at(-1)?.id ?? null;
        group.replaceChildren(...snapshots.map(s=>new Option('#'+s.id+' · '+s.label+' · '+hx(s.addr)+' · '+s.size+' B',s.id)));
        menu.options[0].textContent=snapshots.length?'Snapshots ('+snapshots.length+')':'Snapshots';
        menu.value='';
      }
      async function snapshot() {
        const model=dumps[activeDump];
        if(!paused()||model.addr==null){toast('Pause the target and open memory first.');return;}
        const size=selection?.size ?? 256, addr=selection?.addr ?? model.addr;
        const result=await u.analysis('memory_snapshot',{addr,size,label:'Memory '+(activeDump+1)});
        if(result){
          baselineId=result.id;
          toast('Snapshot #'+result.id+' · '+result.size+' bytes · '+result.strings.length+' strings');
        }
      }
      async function compare(id=baselineId,navigate=true) {
        if(!paused() || id==null){toast('Take a memory snapshot while paused first.');return;}
        const request=++comparisonRequest;
        const result=await u.analysis('memory_compare',{id});
        if(!result||request!==comparisonRequest)return;
        baselineId=comparisonId=result.id;
        const panel=$('#dump-comparison');panel.classList.remove('hidden');panel.innerHTML='<button class="mini" id="close-comparison">Close comparison</button><p>Snapshot #'+result.id+' · '+result.changed_bytes+' changed bytes'+(result.complete?'':' · partial read')+'</p>'+result.changes.map(r=>`<div class="diff-row"><b>${esc(r.addr)}</b><div class="diff-before">Before ${esc(r.before)}</div><div class="diff-after">After  ${esc(r.after)}</div></div>`).join('')+'<b>New strings</b><pre>'+esc(result.strings_added.map(s=>s.addr+' '+s.text).join('\n')||'(none)')+'</pre>';
        button(panel,'Export full comparison',async()=>{
          const saved=await u.analysis('memory_export',{id:result.id});
          if(saved) dialog('Saved comparison','<p class="file-path">'+esc(saved.path)+'</p>');
        },'mini');
        $('#close-comparison').onclick=()=>{comparisonId=null;comparisonRequest++;panel.classList.add('hidden');};
        const baseline=(state.memory_analysis.snapshots||[]).find(s=>s.id===result.id);if(baseline&&navigate)followMemory(baseline.addr);
      }
      function populateModules(reset) {
        const names=(state.modules||[]).map(m=>m[4]||m[0]);
        const key=JSON.stringify(names);
        const target=state.target||'';
        const main=names.includes(target)?target:target.split('/').pop();
        for(const id of ['#symbol-module','#reference-module']) {
          const select=$(id), previous=select.value;
          if(!reset && select.dataset.modules===key)continue;
          select.dataset.modules=key;
          select.replaceChildren(...names.map(name=>new Option(name,name)));
          if(!reset && names.includes(previous))select.value=previous;
          else if(names.includes(main))select.value=main;
        }
      }
      let symbolQuery='';
      const symbolKey=()=>M.pageKey(state,$('#symbol-module').value,$('#symbol-search').value);
      function clearSymbols() {
        clearTimeout(refreshTimer);
        ++symbolRequest;
        symbols=[];symbolNext=0;symbolQuery='';
        $('#symbol-table').replaceChildren();
        $('#symbol-count').textContent='';
        $('#symbol-more').disabled=true;
      }
      async function loadSymbols(more) {
        if(!paused())return;
        const key=symbolKey();
        if(!more || key!==symbolQuery)clearSymbols();
        const request=++symbolRequest;
        $('#symbol-more').disabled=true;
        const args={query:$('#symbol-search').value,module:$('#symbol-module').value,offset:symbolNext};
        const result=await call('symbols',args);
        if(request!==symbolRequest)return;
        if(!result || !paused() || key!==symbolKey()){clearSymbols();return;}
        symbolQuery=key;
        symbols=symbols.concat(result.rows).slice(-2000);symbolNext=result.next;$('#symbol-more').disabled=result.complete;$('#symbol-count').textContent=symbols.length+' latest matches · scanned '+result.next+'/'+result.total;
        $('#symbol-table').innerHTML='<thead><tr><th>Symbol</th><th>Address</th><th>Kind</th><th>Actions</th></tr></thead><tbody>'+symbols.map((s,i)=>`<tr><td>${esc(s.name)}</td><td>${hx(s.addr)}</td><td>${esc(s.kind)}</td><td><button class="mini" data-symbol-follow="${i}">Follow</button><button class="mini" data-symbol-refs="${i}">References</button></td></tr>`).join('')+'</tbody>';
        $$('[data-symbol-follow]').forEach(b=>b.onclick=()=>{const symbol=symbols[+b.dataset.symbolFollow];if(symbol.kind==='data')followMemory(symbol.addr);else u.cmd('follow_disasm',{addr:symbol.addr});});
        $$('[data-symbol-refs]').forEach(b=>b.onclick=()=>openReferences(symbols[+b.dataset.symbolRefs].addr));decorateTables();
      }
      function openReferences(addr=address()) {
        showView('references');
        if (!paused()) {toast('Pause a target to inspect references.');return;}
        $('#reference-address').value=hx(addr);
        loadReferences(false);
      }
      let referenceQuery='', referenceRequest=0, referenceAddress=null;
      const referenceKey=()=>M.pageKey(state,$('#reference-module').value,$('#reference-address').value);
      function clearReferences() {
        ++referenceRequest;
        references=[];referenceNext=0;referenceQuery='';referenceAddress=null;
        $('#reference-table').replaceChildren();
        $('#reference-coverage').textContent='';
        $('#reference-more').disabled=true;
        $('#find-references').disabled=!paused();
      }
      async function loadReferences(more) {
        if(!paused())return;
        const key=referenceKey();
        if(!more || key!==referenceQuery)clearReferences();
        const token=++referenceRequest;
        $('#find-references').disabled=true;$('#reference-more').disabled=true;
        const args={address:$('#reference-address').value,module:$('#reference-module').value,offset:referenceNext};
        if(referenceNext && referenceAddress!=null)args.expected_address=referenceAddress;
        const result=await call('references',args);
        if(token!==referenceRequest)return;
        if(!result || !paused() || key!==referenceKey()){clearReferences();return;}
        $('#find-references').disabled=false;
        referenceQuery=key;
        referenceAddress=result.address;
        references=references.concat(result.rows).slice(-4096);referenceNext=result.next;$('#reference-more').disabled=result.complete;
        $('#reference-coverage').textContent=(referenceAddress?'References to '+referenceAddress+' · ':'')+result.coverage+' · '+references.length+' latest matches · '+referenceNext+' bytes scanned'+(result.complete?(result.coverage_complete?' · complete':' · incomplete scan stopped'):' · more code remains');
        $('#reference-table').innerHTML='<thead><tr><th>Address</th><th>Instruction</th><th>Evidence</th></tr></thead><tbody>'+references.map(r=>`<tr data-ref="${r.addr}"><td>${hx(r.addr)}</td><td>${esc(r.mn+' '+r.ops)}</td><td>${esc(r.kind)}</td></tr>`).join('')+'</tbody>';
        $$('[data-ref]').forEach(r=>r.ondblclick=()=>{u.cmd('follow_disasm',{addr:r.dataset.ref});});decorateTables();
      }
      let graphRequest=0;
      async function loadGraph(offset, at=address()) {
        if(!paused() || at==null)return;
        const token=++graphRequest,run=state.run_id;
        const result=await call('graph',{address:hx(at),limit:+$('#graph-limit').value,offset});
        if(token!==graphRequest||run!==state.run_id||!paused())return;
        if(!result){clearGraph();return;}
        graph=result;
        $('#graph-prev').disabled=result.previous==null;
        $('#graph-more').disabled=result.next==null;
        renderGraph();
      }
      function clearGraph() {
        ++graphRequest;
        graph=null;
        $('#graph-canvas').replaceChildren();
        $('#graph-title').textContent='';
        $('#graph-coverage').textContent='';
        if($('#graph-more'))$('#graph-more').disabled=true;
        if($('#graph-prev'))$('#graph-prev').disabled=true;
      }
      function renderGraph() {
        if(!graph)return;
        $('#graph-title').textContent = graph.name || 'Function graph';
        $('#graph-coverage').textContent = graph.coverage;
        const {blocks} = graph;
        const {positions, outgoing, width:canvasWidth, height} = M.graphLayout(graph, overview);
        let paths='',html='';
        const pc=state.pc;
        for (const block of blocks) {
          const p = positions.get(block.addr);
          const current = block.instructions.some(i => i.addr === pc);
          const selected = block.instructions.some(i => i.addr === graph.address);
          const notes = outgoing.get(block.addr)
            .filter(e => !positions.has(e.to) || e.source !== 'decoded')
            .map(e => (e.to == null ? 'unknown target' : hx(e.to)) + ' · ' + e.source);
          const label = (current ? ' · PC ' + hx(pc) : '') +
            (selected && graph.address !== pc ? ' · Selected ' + hx(graph.address) : '');
          const visits = block.visits ? ' · ' + block.visits + ' recorded instruction visits' : '';
          const code = overview ? '' : block.instructions.map(i => {
            const style = (i.addr === pc ? 'current ' : '') + (i.addr === graph.address ? 'selected' : '');
            const line = esc(i.mn.padEnd(7) + ' ' + i.ops);
            return `<div data-graph-follow="${i.addr}" class="${style}" title="${hx(i.addr)}">${line}</div>`;
          }).join('');
          html += `<section class="graph-node${current ? ' current' : selected ? ' selected' : ''}"
            style="left:${p.x}px;top:${p.y}px;height:${p.h}px">
            <header data-graph-follow="${block.addr}">${hx(block.addr)}${label}${visits}</header>
            ${overview ? '' : '<div class="graph-code">' + code + '</div>'}
            <div class="graph-edge-note">${esc(notes.join(' · '))}</div></section>`;
        }
        graph.edges.forEach(edge=>{const a=positions.get(edge.from),b=positions.get(edge.to);if(!a||!b)return;const color=edge.source!=='decoded'?'var(--violet)':edge.kind==='taken'?'var(--g-taken)':edge.kind==='fallthrough'?'var(--g-not)':'var(--blue)';const x=a.x+a.w/2,ex=b.x+b.w/2,sy=a.y+a.h,ey=b.y;paths+=`<path d="M${x},${sy} C${x},${sy+25} ${ex},${ey-25} ${ex},${ey}" fill="none" stroke="${color}" stroke-width="${edge.active?4:2}" opacity="${edge.active===false ? 0.35 : 1}" ${edge.source!=='decoded'?'stroke-dasharray="5 4"':''} marker-end="url(#arrow)"/>`;});
        $('#graph-canvas').style.width=canvasWidth+'px';$('#graph-canvas').style.height=height+'px';$('#graph-canvas').innerHTML=`<svg width="${canvasWidth}" height="${height}"><defs><marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8" fill="#9eacbd"/></marker></defs>${paths}</svg>`+html;
        const scroll = $('#graph-scroll');
        scroll.scrollTop = scroll.scrollLeft = 0;
        const selected = $('#graph-canvas .graph-code .selected') ||
          $('#graph-canvas .graph-node.selected, #graph-canvas .graph-node.current');
        if (selected) selected.scrollIntoView({block:'center', inline:'nearest'});
      }
      const handlers = {
        trace_scope: ()=>u.cmd('trace_scope'),
        trace_clear: ()=>u.cmd('trace_clear'),
        time_machine: ()=>showView('history'),
        record_instructions: ()=>advanced.startRecording(),
        assemble: ()=>advanced.assemble(),
        environment: ()=>showView('environment'),
        run: ()=>u.doAct('cont'),
        step_in: ()=>u.doAct('step_in'),
        step_over: ()=>u.doAct('step_over'),
        step_out: ()=>u.doAct('step_out'),
        pause: ()=>u.doAct('interrupt'),
        restart: ()=>u.doAct('restart'),
        open: ()=>u.chooseTarget(),
        toggle_bp: ()=>u.doAct('toggle_bp'),
        run_to: ()=>u.doAct('run_to'),
        follow: followOperand,
        snap_pc: ()=>u.cmd('snap_pc'),
        back: ()=>shell.travel(-1),
        forward: ()=>shell.travel(1),
        focus: ()=>shell.toggleFocus(),
        sidebar: ()=>$('#sidebar-toggle').click(),
        comment: ()=>u.editComment(address()),
        find: ()=>u.findInMemory(),
        goto: ()=>u.focusGoto(),
        trace: ()=>u.doAct('trace_toggle'),
        defenses: ()=>u.openDefenses(),
        graph: ()=>showView('graph'),
        references: ()=>openReferences(),
        symbols: ()=>{showView('symbols');$('#symbol-search').focus();},
        watchpoint: ()=>editWatchpoint(),
        breakpoint_editor: ()=>editBreakpoint(),
        snapshot: snapshot,
        compare: ()=>compare(),
        undo: undo,
        console: ()=>setConsole(!settings.console_open),
        lldb_palette: ()=>u.rawPalette(),
        recent: ()=>openRecent(),
        settings: ()=>openSettings(),
        actions: ()=>openActions(),
      };
      const ACTIONS=[
        ['zoom_in','Zoom in (⌘+)',()=>zoomBy(1)],
        ['zoom_out','Zoom out (⌘−)',()=>zoomBy(-1)],
        ['zoom_reset','Actual size (⌘0)',()=>zoomBy(0)],
        ['notes','Comments and bookmarks',investigation.showNotes],
        ...['cpu','activity','runs','threads','callstack','modules','patches','regions','strings','breakpoints','trace'].map(name => [
          'view_'+name,'Open '+window.MacdbgShell.labels[name],()=>showView(name)]),
        ...Object.entries(M.ACTION_INFO).map(([name,[label]])=>[name,label,handlers[name]])
      ];
      function openActions() {
        const dlg=dialog('Command Palette','<input class="m-input" id="action-search" placeholder="Try: break on write, snapshot, callers…"/><div id="action-list"></div>');let items=Array.from(ACTIONS),index=0;
        const draw=()=>{$('#action-list').innerHTML=items.map((a,i)=>`<div class="action-row${i===index?' selected':''}" data-action-choice="${i}"><span>${esc(a[1])}</span><small>${esc(keys()[a[0]]||'')}</small></div>`).join('');$$('[data-action-choice]').forEach(n=>n.onclick=()=>{const a=items[+n.dataset.actionChoice];u.closeModal();a[2]();});};
        $('#action-search').oninput=()=>{const words=$('#action-search').value.toLowerCase().split(/\s+/);items=ACTIONS.filter(a=>words.every(w=>(a[0]+' '+a[1]).toLowerCase().includes(w)));index=0;draw();};
        $('#action-search').onkeydown=e=>{if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();index=Math.max(0,Math.min(items.length-1,index+(e.key==='ArrowDown'?1:-1)));draw();}if(e.key==='Enter'&&items[index]){e.preventDefault();u.closeModal();items[index][2]();}};
        draw();$('#action-search').focus();
      }
      function openSettings() {
        const dlg=dialog('Workspace settings',`<div class="form-grid"><label>Font size<input class="m-input" type="number" min="10" max="22" id="pref-font" value="${settings.font_size||13}"/></label><label>Console height<input class="m-input" id="pref-console-height" type="number" min="90" max="600" value="${settings.console_height||180}"/></label><label><input type="checkbox" id="pref-keybar" ${settings.show_shortcuts?'checked':''}/> Show shortcut strip</label><label>Shortcut profile<select class="m-input" id="pref-profile"><option value="custom">Current/custom</option><option value="mac">Mac defaults</option><option value="x64">x64dbg-style</option></select></label></div><p class="m-hint">Click a shortcut field and press the desired key combination. Backspace clears a binding; Escape cancels the dialog. Layout and preferences survive app restarts.</p><div class="shortcut-grid">${ACTIONS.filter(a=>a[0] in M.DEFAULT_KEYS).map(a=>`<label>${esc(a[1])}</label><input class="m-input key-binding" readonly data-binding="${a[0]}" value="${esc(keys()[a[0]])}"/>`).join('')}</div>`);
        const zoomTools = document.createElement('div');
        zoomTools.className = 'view-toolbar';
        zoomTools.innerHTML = 'Interface zoom <strong id="zoom-level">'+zoom+'%</strong>';
        button(zoomTools,'Smaller ⌘−',()=>zoomBy(-1),'mini');
        button(zoomTools,'Larger ⌘+',()=>zoomBy(1),'mini');
        button(zoomTools,'Actual size ⌘0',()=>zoomBy(0),'mini');
        dlg.body.prepend(zoomTools);
        $$('.key-binding').forEach(input=>input.onkeydown=e=>{if(e.key==='Escape')return;e.preventDefault();e.stopPropagation();if(['Shift','Control','Meta','Alt'].includes(e.key))return;input.value=e.key==='Backspace'?'':M.keyName(e);});
        $('#pref-profile').onchange=()=>{const profile=$('#pref-profile').value==='x64'?M.X64_KEYS:M.DEFAULT_KEYS;$$('.key-binding').forEach(input=>input.value=profile[input.dataset.binding]);};
        button(dlg.foot,'Save',async()=>{const shortcuts={},used=new Set();for(const input of $$('.key-binding')){const expanded=input.value.includes('Mod+')?[input.value.replace('Mod+','Meta+'),input.value.replace('Mod+','Ctrl+')]:[input.value];if(input.value && expanded.some(k=>used.has(k))){dlg.error('Two actions use '+input.value+'. Choose distinct shortcuts.');return;}if(input.value)expanded.forEach(k=>used.add(k));shortcuts[input.dataset.binding]=input.value;}await saveSettings({show_shortcuts:$('#pref-keybar').checked,font_size:+$('#pref-font').value,console_height:+$('#pref-console-height').value,shortcuts});u.closeModal();},'btn primary');
        button(dlg.foot,'Reset layout',()=>{clearTimeout(zoomTimer);applyZoom(100);return saveSettings({ui_zoom:100,left_percent:65,top_percent:60,console_height:180,font_size:13,columns:{}});});
      }
      async function openRecent() {
        const data=await call('preferences');if(!data)return;recent=data.recent;launches=data.launches;
        const dlg=dialog('Recent targets and launch profiles','<h4>Saved profiles</h4><div id="launch-profiles"></div><h4>Recent targets</h4><div id="recent-targets"></div>');
        [['#launch-profiles',launches],['#recent-targets',recent]].forEach(([id,items])=>{const host=$(id);if(!items.length)host.textContent='None yet.';items.forEach(item=>{const row=document.createElement('div');row.className='recent-row';button(row,item.name+' · '+item.path+(item.available===false?' (missing)':''),()=>{u.closeModal();u.openLaunch(item.path,item);},'btn launch-choice');if(id==='#launch-profiles')button(row,'Remove',async()=>{await call('remove_launch',{name:item.name});openRecent();},'mini');host.appendChild(row);});});
        button(dlg.foot,'Open another target…',()=>{u.closeModal();u.chooseTarget();});
      }
      function decorateTables() {
        $$('.table-wrap[data-pane],#tb-breakpoints').forEach(wrap=>{
          if(wrap.classList.contains('hidden'))return;
          if(!wrap.querySelector(':scope > .table-search')){const input=document.createElement('input');input.className='table-search';input.placeholder='Filter this view…';input.oninput=()=>filterTable(wrap,input.value);wrap.prepend(input);}
          const query=wrap.querySelector(':scope > .table-search').value;
          if(query)filterTable(wrap,query);
        });
        $$('table.grid[id]').forEach(table=>table.querySelectorAll('thead th').forEach((th,index)=>{
          const column=table.id+':'+index,width=(settings.columns||{})[column];if(width)th.style.width=width+'px';
          if(th.querySelector('.column-resize'))return;
          th.onclick=()=>{const body=table.querySelector('tbody');if(!body)return;const ascending=th.dataset.order!=='asc';th.dataset.order=ascending?'asc':'desc';const rows=Array.from(body.rows);rows.sort((a,b)=>{const av=a.cells[index]?.textContent||'',bv=b.cells[index]?.textContent||'';return av.localeCompare(bv,undefined,{numeric:true})*(ascending?1:-1);});rows.forEach(r=>body.appendChild(r));};
          const handle=document.createElement('span');handle.className='column-resize';th.appendChild(handle);handle.onclick=e=>e.stopPropagation();
          handle.onmousedown=e=>{e.preventDefault();e.stopPropagation();const start=e.clientX,width=th.offsetWidth;let next=width;const move=ev=>{next=Math.max(35,Math.min(1000,width+(ev.clientX-start)*100/zoom));th.style.width=next+'px';};const up=()=>{document.removeEventListener('mousemove',move);document.removeEventListener('mouseup',up);saveSettings({columns:{...(settings.columns||{}),[column]:next}});};document.addEventListener('mousemove',move);document.addEventListener('mouseup',up);};
        }));
      }
      function filterTable(wrap,query) {wrap.querySelectorAll('tbody tr').forEach(row=>row.hidden=!row.textContent.toLowerCase().includes(query.toLowerCase()));}
      function handleKey(e) {
        const editable=e.target.matches('input,textarea,[contenteditable]');
        if(e.key==='Escape' && shell.escape())return true;
        if(e.target.matches('button,select')&&['Enter',' '].includes(e.key))return false;
        if(view==='cpu' && !editable && e.target.closest('#disasm') && ['ArrowUp','ArrowDown'].includes(e.key)) {
          const rows=state.disasm||[],index=rows.findIndex(r=>r.addr===address()),next=rows[Math.max(0,Math.min(rows.length-1,index+(e.key==='ArrowDown'?1:-1)))];if(next){u.select(next.addr);$('#disasm .drow[data-addr="'+next.addr+'"]').scrollIntoView({block:'nearest'});}return true;
        }
        if(!editable && e.target.closest('#memory') && ['PageUp','PageDown'].includes(e.key)){followMemory(Math.max(0,(dumps[activeDump].addr||0)+(e.key==='PageDown'?512:-512)));return true;}
        if(!editable && !e.altKey && e.target.closest('#memory') && selection && ['ArrowLeft','ArrowRight','ArrowUp','ArrowDown'].includes(e.key)){
          const width=state.memory?.width||16;
          const delta={ArrowLeft:-1,ArrowRight:1,ArrowUp:-width,ArrowDown:width}[e.key];
          chooseByte(e.shiftKey?M.selectionFocus(selection,anchor):selection.addr,e.shiftKey,delta);
          return true;
        }
        if(!editable && e.target.closest('#memory') && /^[\da-f]$/i.test(e.key) && !e.metaKey && !e.ctrlKey && selection && selection.size===1){const cell=$('#memory .byte-cell[data-byte="'+selection.addr+'"]');if(cell)inlineByte(cell,e.key);return true;}
        for(const [name,binding] of Object.entries(keys()))if(M.matches(e,binding)){
          if(editable && !/^F\d+$/.test(e.key) && !['actions','pause','console'].includes(name))return false;
          if(!editable && name==='follow' && e.target.closest('#memory')){editSelection();return true;}
          const action=ACTIONS.find(a=>a[0]===name);if(action){action[2]();return true;}
        }
        return false;
      }
      function wire() {
        const graphLimit=document.createElement('select');graphLimit.id='graph-limit';graphLimit.setAttribute('aria-label','Graph instruction budget');graphLimit.innerHTML='<option value="1024">1,024 instructions</option><option value="4096">4,096 instructions</option><option value="16384">16,384 instructions</option>';$('#graph-refresh').after(graphLimit);graphLimit.onchange=()=>loadGraph();
        const toolbar = $('#graph-refresh').parentElement;
        button(toolbar,'Previous range',()=>loadGraph(graph.previous,graph.address),'mini').id='graph-prev';
        button(toolbar,'Next range',()=>loadGraph(graph.next,graph.address),'mini').id='graph-more';
        $('#graph-prev').disabled=$('#graph-more').disabled=true;
        $('#console-toggle').onclick=()=>setConsole(!settings.console_open);
        shell.wire();
        $('#bp-hardware').onchange=()=>u.cmd('defense',{key:'hw_bps',enabled:$('#bp-hardware').checked});
        $('#actions-button').onclick=openActions;$('#recent-button').onclick=openRecent;$('#settings-button').onclick=openSettings;
        $('#dump-format').onchange=()=>{selection=null;anchor=null;const formats=(settings.dump_formats||['hex','hex','hex','hex']).slice();formats[activeDump]=$('#dump-format').value;saveSettings({dump_formats:formats});renderDump();};
        $('#dump-back').onclick=()=>dumpHistory(-1);$('#dump-forward').onclick=()=>dumpHistory(1);
        $('#dump-edit').onclick=()=>editSelection($('#dump-format').value==='utf16'?'utf16':'hex');$('#undo-edit').onclick=undo;
        $('#memory-snapshots').onchange=e=>{
          const value=e.target.value;
          e.target.value='';
          if(value==='capture')snapshot();
          else if(value)compare(Number(value));
        };
        $('#new-breakpoint').onclick=()=>editBreakpoint();$('#new-watchpoint').onclick=()=>editWatchpoint();
        $('#memory').onmousedown=e=>{const cell=e.target.closest('[data-byte]');if(!cell||e.button!==0||e.target.matches('input'))return;e.preventDefault();$('#memory').focus();chooseByte(+cell.dataset.byte,e.shiftKey);dragging=true;};
        $('#memory').onmouseover=e=>{const cell=e.target.closest('[data-byte]');if(dragging&&cell)chooseByte(+cell.dataset.byte,true);};document.addEventListener('mouseup',()=>dragging=false);
        $('#memory').ondblclick=e=>{const pointer=e.target.closest('[data-pointer]');if(pointer){followMemory(pointer.dataset.pointer);return;}const cell=e.target.closest('.byte-cell,.ascii-cell');if(cell){e.preventDefault();inlineByte(cell);}};
        $('#memory').onscroll=()=>dumps[activeDump].scroll=$('#memory').scrollTop;
        $('#symbol-search').oninput=()=>{clearSymbols();refreshTimer=setTimeout(()=>loadSymbols(false),180);};
        $('#symbol-module').onchange=()=>loadSymbols(false);$('#symbol-more').onclick=()=>loadSymbols(true);
        $('#reference-address').oninput=clearReferences;
        $('#reference-module').onchange=clearReferences;
        $('#reference-address').onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();loadReferences(false);}};
        $('#find-references').onclick=()=>loadReferences(false);$('#reference-more').onclick=()=>loadReferences(true);
        $('#graph-canvas').ondblclick = event => {
          const row = event.target.closest('[data-graph-follow]');
          if (row) u.cmd('follow_disasm', {addr:row.dataset.graphFollow});
        };
        $('#graph-refresh').onclick=()=>loadGraph();$('#graph-overview').onclick=()=>{overview=!overview;renderGraph();};$('#graph-zoom').oninput=()=>$('#graph-canvas').style.transform='scale('+$('#graph-zoom').value/100+')';
        $$('.workspace-split').forEach(split=>split.onmousedown=e=>{e.preventDefault();const box=$('#cpu-workspace').getBoundingClientRect(),top=split.dataset.drag==='top';let value;const move=event=>{value=Math.max(30,Math.min(80,100*(top?event.clientY-box.top:event.clientX-box.left)/(top?box.height:box.width)));document.documentElement.style.setProperty(top?'--cpu-top':'--cpu-left',value+'%');};const up=()=>{document.removeEventListener('mousemove',move);document.removeEventListener('mouseup',up);if(value!=null)saveSettings({[top?'top_percent':'left_percent']:value});};document.addEventListener('mousemove',move);document.addEventListener('mouseup',up);});
      }
      function dumpHistory(direction){
        const m=dumps[activeDump],next=m.index+direction;
        if(!paused()||next<0||next>=m.history.length)return;
        showView('cpu','jump');
        m.index=next;
        M.historyPush(m,m.history[next]);
        selectDump(activeDump);
      }
      function onState(next) {
        const changed=!state||state.run_id!==next.run_id;
        const newStop=changed || next.stop_id!==state.stop_id || next.thread_id!==state.thread_id ||
          next.frame_index!==state.frame_index || next.pc!==state.pc;
        state=next;
        if (newStop || !paused()) {
          ++followToken;
          restoring=null;
          clearReferences();
          clearSymbols();
          clearGraph();
          selection=anchor=selectedOperand=null;
          dragging=false;
          for (const dump of dumps) { dump.data=null; dump.request++; }
          ++stackRequest;
          $('#stack').replaceChildren();
          $('#memory').replaceChildren();
          $('#mem-follow-info').textContent='';
          $('#dump-selection').textContent='';
        }
        shell.update(next);
        renderSession(next);
        const restoringItem=restoring && restoring.token===next.restore_token ? restoring.item : null;
        if(changed){
          restoring=null;
          activeDump=0;
          $$('#mem-tabs .tab').forEach((t,i)=>t.classList.toggle('active',i===0));
          $('#dump-format').value=settings.dump_formats?.[0]||'hex';
          baselineId=null;
          $('#reference-address').value='';
          for(const id of ['regions-table','wp-table']) $('#'+id).replaceChildren();
          if(view==='runs') investigation.refresh();
          for(const model of dumps) {
            Object.assign(model,{addr:null,history:[],index:-1,scroll:0});
          }
          lastFollow=comparisonId=null;
          ++comparisonRequest;
          $('#dump-comparison').classList.add('hidden');
          // Older sessions stored extra memory tab addresses as watches.
          for(const w of next.saved_watches||[]) {
            if (w.slot>=1 && w.slot<dumps.length && Number.isSafeInteger(w.addr))
              M.historyPush(dumps[w.slot],w.addr);
          }
        }
        if(!paused()){
          ++infoRequest;
          ++stackRequest;
          ++comparisonRequest;
          $('#mem-addr').value='';
          $('#mem-follow-info').textContent='';
          $('#dump-selection').textContent='';
          $('#dump-comparison').classList.add('hidden');
          $('#stack').replaceChildren();
          $('#memory').replaceChildren();
          $('#instruction-info').classList.add('hidden');
        }
        if(restoringItem && !changed) {
          restoring=null;
          activeDump=restoringItem.dump;
          selection=restoringItem.selection;
          anchor=restoringItem.anchor;
          lastFollow=restoringItem.memory;
          if(lastFollow!=null)M.historyPush(dumps[activeDump],lastFollow);
          dumps[activeDump].scroll=restoringItem.memoryScroll;
          $$('#mem-tabs .tab').forEach((t,i)=>t.classList.toggle('active',i===activeDump));
          $('#dump-format').value=(settings.dump_formats||[])[activeDump]||'hex';
          u.select(restoringItem.selected);
          shell.restoreScroll(restoringItem);
        }
        const destination=next.restore_token!=null && !restoringItem ? null :
          M.followDestination(next,activeDump,followToken,lastFollow);
        if(next.memory)lastFollow=next.memory.follow;
        if(destination!=null && destination!==dumps[activeDump].addr){
          selection=anchor=null;
          M.historyPush(dumps[activeDump],destination);
          renderDump();
        }
        if(paused()) {
          ++infoRequest;
          populateModules(changed);
          if(newStop && view==='symbols')loadSymbols(false);
          if(newStop && view==='regions')u.refreshRegions();
          if(dumps[activeDump].addr==null)M.historyPush(dumps[activeDump],state.pc);
          refreshDump();refreshStack();
          if(address()===state.pc && !state.disasm_center)renderInfo(state.instruction_info);else selected(address());
          if(view==='graph')loadGraph();
          if(comparisonId && view==='cpu'){if((state.memory_analysis.snapshots||[]).some(s=>s.id===comparisonId))compare(comparisonId,false);else{comparisonId=null;$('#dump-comparison').classList.add('hidden');}}
        }
        updateSnapshots();
        $('#dump-edit').disabled=!paused() || !dumps[activeDump].data?.bytes.length;
        renderBreakpoints();renderHistory();decorateTables();
        advanced.onState(next);
      }
      async function mount(){advanced.mount();wire();applySettings();const data=await call('preferences');if(data){shell.layout(data.appearance);settings=data.settings;recent=data.recent;launches=data.launches;if(!zoomTimer)applyZoom(settings.ui_zoom||100);applySettings();}showView(view,'restore');if(u.state())onState(u.state());}
      return {zoomBy,scale:()=>zoom/100,investigation,copySelection,mount,onState,showView,selectDump,followMemory,selected,operand,followOperand,handleKey,openActions,openSettings,openRecent,editBreakpoint,editWatchpoint,editSelection,compare,toast,decorateTables,recenter:u.recenter,
        editContext:()=>editContext(state),
        editRegisterValue:(name,value,context)=>call('edit_register',{...editContext(context),name,value}),
        pointerAt:addr=>paused() ? M.pointerAt(dumps[activeDump].data, addr) : null,
        references:openReferences,editMemoryAt:(addr,kind)=>{if(!selection||addr<selection.addr||addr>=selection.addr+selection.size)chooseByte(addr);return editSelection(kind==='ascii'?'ascii':'hex');},
        pinChanged:pins=>saveSettings({pinned_registers:pins}),
        saveLaunch:async item=>{const name=await u.promptDialog({title:'Save launch profile',value:item.path.split('/').pop()});if(name && await call('save_launch',{...item,name})){u.openLaunch(item.path,item);toast('Launch profile saved.');}},
        running:()=>{if(state)state={...state,process_state:'running'};shell.running();advanced.running();['#dump-edit','#memory-snapshots','#undo-edit','#bp-hardware'].forEach(id=>$(id).disabled=true);$('#dump-selection').textContent='Last captured bytes — target running';infoRequest++;stackRequest++;comparisonRequest++;dumps.forEach(d=>d.request++);},
        shortcut:name=>(keys()[name]||'').replace('Mod+','⌘')};
    }
  };
})();
