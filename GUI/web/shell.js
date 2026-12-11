/* Workspace chrome. Navigation snapshots contain display state only. */
(function () {
  'use strict';
  const groups = [
    ['Debug', [
      ['cpu','CPU','M5 5h14v14H5z M9 9h6v6H9z M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3'],
      ['breakpoints','Breakpoints','M12 3a9 9 0 1 0 .01 0 M12 9a3 3 0 1 0 .01 0'],
      ['threads','Threads','M4 5h6l4 14h6 M4 19h6l4-14h6 M4 12h3m10 0h3'],
      ['callstack','Call Stack','M3 7l9-4 9 4-9 4z M3 12l9 4 9-4M3 17l9 4 9-4'],
      ['modules','Modules','M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z']
    ]],
    ['Analysis', [
      ['activity','Activity Timeline','M2 12h5l3-8 4 16 3-8h5'],
      ['trace','API Trace','M4 7h16l-4-4M20 17H4l4 4M4 12h3m4 0h2m4 0h3'],
      ['regions','Memory Map','M2 5h20v13H2z M6 9v5m4-5v5m4-5v5m4-5v5M6 18v2m6-2v2m6-2v2'],
      ['strings','Strings','M2 18L8 5l6 13M4 14h8 M21 12a3 3 0 1 0 0 4M21 10v8'],
      ['graph','Graph','M8 3h8v5H8z M12 8v4M5 16v-4h14v4 M2 16h6v5H2z M16 16h6v5h-6z']
    ]],
    ['More Tools', [
      ['symbols','Symbols','M8 3H6v5l-3 4 3 4v5h2M16 3h2v5l3 4-3 4v5h-2M10 12h4'],
      ['references','References','M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2'],
      ['history','Instruction History','M3 5v5h5M3 10a9 9 0 1 1 1 7 M12 7v5l4 2'],
      ['runs','Compare Runs','M4 4h6v16H4zM14 4h6v16h-6zM4 10h6M14 14h6'],
      ['patches','Patches','M4 16L17 3l4 4L8 20l-5 1z M14 6l4 4M13 20h8'],
      ['environment','Process Settings','M3 6h4m4 0h10M3 18h10m4 0h4M3 12h11m4 0h3 M7 4h4v4H7zM14 10h4v4h-4zM13 16h4v4h-4z']
    ]]
  ];
  const labels = Object.fromEntries(groups.flatMap(([,items])=>items.map(([key,name])=>[key,name])));
  const $ = id => document.getElementById(id);
  const icon = path => '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="'+path+'"/></svg>';
  const expandIcon = 'M9 4H4v5m11-5h5v5M4 15v5h5m6 0h5v-5';
  const restoreIcon = 'M4 9h5V4m11 5h-5V4M4 15h5v5m11-5h-5v5';
  const focusNames = {disasm:'disassembly',regs:'registers',mem:'memory',stack:'stack',console:'console',tool:'view'};

  function build() {
    for (const [group,items] of groups) {
      const more = group === 'More Tools';
      const section = document.createElement(more ? 'details' : 'section');
      section.setAttribute('aria-label',group);
      if (more) {
        section.id='more-tools';
        section.innerHTML='<summary class="side-item" title="More Tools" aria-label="More Tools">'+icon('M4 12h1m6 0h1m6 0h1')+'<span>More Tools</span></summary>';
      } else section.innerHTML='<h2>'+group+'</h2>';
      for (const [name,label,path] of items) {
        const b = document.createElement('button');
        b.className = 'side-item';
        b.title = label;
        b.setAttribute('aria-label',label);
        b.dataset.bottab = name;
        const badge = name === 'trace' ? 'trace-badge' : 'count-'+name;
        b.innerHTML = icon(path)+'<span>'+label+'</span><small id="'+badge+'"></small>';
        section.appendChild(b);
      }
      $('views').appendChild(section);
    }
    $('notes-open').insertAdjacentHTML('afterbegin', icon('M5 3h14v18l-7-5-7 5zM9 8h6m-6 4h4'));
    $('recent-button').insertAdjacentHTML('afterbegin', icon('M3 6h7l2 3h9v11H3z M3 10h18'));
    $('settings-button').insertAdjacentHTML('afterbegin', icon('M12 8a4 4 0 1 0 .01 0 M12 2l3 2 4 .5.5 4L22 12l-2.5 3.5-.5 4-4 .5-3 2-3-2-4-.5-.5-4L2 12l2.5-3.5.5-4L9 4z'));
    $('nav-back').innerHTML = icon('M20 12H4m7-7-7 7 7 7');
    $('nav-forward').innerHTML = icon('M4 12h16m-7-7 7 7-7 7');
  }

  function create(u) {
    const trail = window.MacdbgWorkspaceModel.navigationTrail();
    let current='cpu', focus='', code=null, recorded=null, lastRun, generation=0;
    const appearance = {};
    let compact = false, narrowExpanded = false;
    const root = $('workbench');
    const panel = name => $(name==='cpu' ? 'cpu-workspace' : 'tb-'+name);
    function layout(patch, save=false) {
      Object.assign(appearance,patch);
      const collapsed = compact ? !narrowExpanded : !!appearance.collapsed;
      root.classList.toggle('overlay-sidebar', compact && narrowExpanded);
      root.classList.toggle('collapsed',collapsed);
      const toggle = $('sidebar-toggle');
      toggle.setAttribute('aria-expanded',String(!collapsed));
      toggle.title = collapsed?'Expand sidebar':'Collapse sidebar';
      toggle.setAttribute('aria-label', toggle.title);
      $('disasm').classList.toggle('hide-bytes',!!appearance.hide_bytes);
      $('toggle-bytes').setAttribute('aria-pressed',String(!appearance.hide_bytes));
      $('toggle-bytes').title = appearance.hide_bytes?'Show instruction bytes':'Hide instruction bytes';
      if (save) u.save(patch);
    }

    function setFocus(name) {
      focus = name;
      root.dataset.focus = focus;
      document.querySelectorAll('[data-enlarge]').forEach(b=>{
        const active = b.dataset.enlarge===name;
        b.setAttribute('aria-pressed',String(active));
        b.title = active?'Restore layout (Esc)':'Maximise '+focusNames[b.dataset.enlarge];
        b.setAttribute('aria-label',b.title);
        b.innerHTML=icon(active?restoreIcon:expandIcon);
      });
      $('focus-view').innerHTML = icon(focus ? restoreIcon : expandIcon);
      $('focus-view').title = focus ? 'Restore layout (Esc)' : 'Focus '+(current==='cpu'?'disassembly':labels[current]);
      $('focus-view').setAttribute('aria-label',$('focus-view').title);
      $('focus-view').setAttribute('aria-pressed',String(!!focus));
      if (current==='cpu' && (!focus || focus==='disasm')) requestAnimationFrame(u.recenter);
    }
    function toggleFocus(name) {
      setFocus(focus ? '' : name || (current==='cpu'?'disasm':'tool'));
    }
    function header(node, name) {
      const b = document.createElement('button');
      b.className='icon-button enlarge';
      b.dataset.enlarge=name;
      b.onclick=()=>toggleFocus(name);
      node.appendChild(b);
      node.addEventListener('dblclick', e=>{
        if (!e.target.closest('button,input,select')) toggleFocus(name);
      });
    }
    function displayLocation() {
      const st=u.state(), historical=current==='history';
      const paused=st?.process_state==='stopped';
      const loc = historical ? recorded : paused ? code : null;
      const type = historical ? 'history' : loc?.kind;
      $('where').dataset.kind=type||'';
      $('image-kind').textContent = type ? type.toUpperCase() : '';
      $('image-name').textContent = loc?.module || '';
      $('image-name').title = loc?.path || '';
      const offset = loc?.offset && loc.offset!=='0x0' ? '+'+loc.offset : '';
      $('function-name').textContent = (loc?.symbol || '')+offset;
      $('function-name').title = $('function-name').textContent;
      $('browse-address').textContent = loc?.address || '';
      const selection=loc?.address && Number(loc.address)!==st?.pc;
      $('thread-context').textContent = historical ? (loc?.thread?'Recorded TID '+loc.thread:'') :
        paused && st.thread_id ? 'TID '+st.thread_id+' · Frame '+st.frame_index : '';
      $('st-addr').textContent = paused && (historical || selection || st.frame_index) ? 'Live PC '+u.hx(st.pc) : '';
      $('return-pc').disabled = !paused;
      $('return-pc').classList.toggle('away', !!paused && (selection || historical || !!st.frame_index));
      $('return-pc').title = paused ? 'Return to live PC '+u.hx(st.pc)+' · '+u.shortcut('snap_pc') : 'Pause the target first';
    }
    function updateNav() {
      const crumbs=$('breadcrumbs');
      crumbs.replaceChildren();
      const recent=trail.back.slice(-2);
      recent.forEach((item,index)=>{
        const b=document.createElement('button');
        b.textContent=item.label;
        b.title='Back to '+item.label;
        b.onclick=()=>travel(index-recent.length);
        crumbs.append(b);
      });
      const active=document.createElement('strong');
      active.textContent=labels[current];
      crumbs.append(active);
      for (const [button,stack,key] of [['nav-back',trail.back,'back'],['nav-forward',trail.forward,'forward']]) {
        const b=$(button), dest=stack[stack.length-1];
        b.disabled=!dest;
        b.title=(dest ? 'Go to '+dest.label : b.getAttribute('aria-label'))+' · '+u.shortcut(key);
      }
      document.querySelectorAll('#views [data-bottab]').forEach(b=>{
        if (b.dataset.bottab===current) b.setAttribute('aria-current','page');
        else b.removeAttribute('aria-current');
      });
      displayLocation();
    }
    function capture() {
      const wrap=panel(current);
      const row=wrap.querySelector('tr.rowsel');
      const rowKey=row ? selectionKey(row) : null;
      const scroll=[wrap,...wrap.querySelectorAll('.scroll')].map(el=>[el.scrollLeft,el.scrollTop]);
      const filters={};
      for(const input of wrap.querySelectorAll('.table-search, #symbol-search, #symbol-module, #reference-address, #reference-module, #history-search, #history-address, #history-access, #trace-search, #trace-mode, #trace-result, #activity-query, #activity-kind')) {
        filters[input.id||'table']=input.value;
      }
      const label = current==='cpu' && code ? (code.symbol || code.module || labels.cpu) : labels[current];
      return {view:current,label,filters,scroll,focus,rowKey,...u.capture(current)};
    }
    function selectionKey(row) {
      const table=row.closest('table');
      if(!table?.id || ['activity-rows','history-table'].includes(table.id))return null;
      for (const field of ['tid','traceN','bpid','wpid','patchidx','addr','ref','region']) {
        if (row.dataset[field]!=null) return [table.id,field,row.dataset[field]];
      }
      return null;
    }
    function restoreScroll(item) {
      const id=generation;
      requestAnimationFrame(()=>{
        if(id!==generation || current!==item.view)return;
        const wrap=panel(item.view);
        wrap.querySelector('tr.rowsel')?.classList.remove('rowsel');
        if(item.rowKey){
          const [id,field,value]=item.rowKey;
          const table=$(id);
          if(table && wrap.contains(table)) Array.from(table.rows).find(row=>row.dataset[field]===value)?.classList.add('rowsel');
        }
        [wrap,...wrap.querySelectorAll('.scroll')].forEach((el,i)=>{
          if (item.scroll[i]) [el.scrollLeft,el.scrollTop]=item.scroll[i];
        });
      });
    }
    function travel(delta) {
      const item=trail.move(delta,capture());
      if (!item) return;
      const wrap=panel(item.view);
      for (const [key,value] of Object.entries(item.filters)) {
        const input=key==='table'?wrap.querySelector('.table-search'):$(key);
        if (input) input.value=value;
      }
      u.restore(item);
      setFocus(item.focus);
      restoreScroll(item);
    }
    function enter(name, mode) {
      if (!labels[name]) return false;
      generation++;
      if(mode!=='restore' && (current!==name || mode==='jump')) trail.push(capture());
      const changed = current!==name;
      current=name;
      const advanced=$('more-tools');
      if (advanced.querySelector('[data-bottab="'+name+'"]')) advanced.open=true;
      if (narrowExpanded) { narrowExpanded=false; layout({}); }
      if(changed || mode==='jump') setFocus('');
      updateNav();
      return true;
    }
    function update(st) {
      if (lastRun!==st.run_id) {
        generation++;
        lastRun=st.run_id;
        trail.reset();
        setFocus('');
      }
      code=st.code_location;
      const counts={threads:st.threads?.length, breakpoints:st.breakpoint_details?.rows?.length, notes:st.note_count,
                    history:st.instruction_trace?.total, patches:st.patches?.length};
      for (const [key,value] of Object.entries(counts)) $('count-'+key).textContent=value||'';
      $('status-target').textContent=st.process_id ? 'PID '+st.process_id : '';
      updateNav();
    }
    function wire() {
      for (const [selector,name] of [['.panel-disasm header','disasm'],['.panel-regs header','regs'],
           ['#mem-tabs','mem'],['.panel-stack header','stack'],['.panel-console header','console']]) {
        header(document.querySelector(selector),name);
      }
      $('sidebar-toggle').onclick=()=>{
        if (focus) {setFocus('');return;}
        if (compact) {
          narrowExpanded=!narrowExpanded;
          layout({});
        } else layout({collapsed:!appearance.collapsed},true);
      };
      new ResizeObserver(([entry])=>{
        const narrow=entry.contentRect.width<1030;
        if(narrow!==compact) {
          compact=narrow;
          narrowExpanded=false;
          layout({});
        }
      }).observe(root);
      new ResizeObserver(()=>{
        // Keep the selected instruction visible if a pane shrinks around it.
        if(current!=='cpu' || !$('disasm').offsetHeight)return;
        const target=$('disasm').querySelector('.drow.sel') || $('disasm').querySelector('.is-pc');
        if (!target)return;
        const pane=$('disasm').getBoundingClientRect(), line=target.getBoundingClientRect();
        if (line.bottom>pane.bottom || line.top<pane.top) u.recenter();
      }).observe($('disasm'));
      document.addEventListener('pointerdown',e=>{
        if (narrowExpanded && !e.target.closest('#sidebar,#sidebar-toggle')) {
          narrowExpanded=false;
          layout({});
        }
      });
      $('more-tools').ontoggle=()=>{
        if($('more-tools').open)$('more-tools').scrollIntoView({block:'nearest'});
      };
      $('toggle-bytes').onclick=()=>layout({hide_bytes:!appearance.hide_bytes},true);
      $('nav-back').onclick=()=>travel(-1);
      $('nav-forward').onclick=()=>travel(1);
      $('return-pc').onclick=()=>u.cmd('snap_pc');
      $('focus-view').onclick=()=>toggleFocus();
      document.querySelector('.location-bar').addEventListener('dblclick',e=>{
        if(!e.target.closest('button'))toggleFocus();
      });
      $('tool-workspace').addEventListener('pointerdown',e=>{
        const row=e.target.closest('tbody tr');
        if(!row || !selectionKey(row))return;
        panel(current).querySelector('tr.rowsel')?.classList.remove('rowsel');
        row.classList.add('rowsel');
      },true);
      for(const type of ['mousedown','mouseup','auxclick']) {
        document.addEventListener(type,e=>{
          if (![3,4].includes(e.button) || !$('modal-backdrop').classList.contains('hidden'))return;
          e.preventDefault();
          if(type==='mouseup')travel(e.button===3?-1:1);
        },true);
      }
      layout({});
      setFocus('');
      updateNav();
    }
    return {wire,layout,enter,travel,update,restoreScroll,toggleFocus,
      escape(){
        if(narrowExpanded){narrowExpanded=false;layout({});return true;}
        if(!focus)return false;
        setFocus('');
        return true;
      },
      location(loc){code=loc;displayLocation();},
      historical(row){recorded=row && {module:row.location?.module||row.module?.split('/').pop(),
        symbol:row.symbol,address:row.pc,thread:row.thread};displayLocation();},
      running(){code=null;displayLocation();}};
  }
  window.MacdbgShell={build,create,labels};
})();
