(function () {
  'use strict';
  window.MacdbgActivity = function ({follow, canFollow, inspectTrace, esc}) {
    const get = id => document.getElementById(id);
    const query = get('activity-query'), filter = get('activity-kind');
    const list = get('activity-rows'), detail = get('activity-detail');
    let entries = [], selected = null, first = 0, anchor = null;
    const pageSize = 150;
    const outcomes = ['Observed', 'Allowed', 'Blocked', 'Simulated', 'Edited by analyst', 'Debugger action'];
    for (const label of outcomes) filter.add(new Option(label, label));

    function outcome(record) {
      if (outcomes.includes(record.outcome)) return record.outcome;
      if (record.category === 'EDIT') return 'Edited by analyst';
      if (record.simulation?.host || record.call === 'Local simulated response') return 'Simulated';
      if (record.category === 'DEFENSE' || record.category === 'POLICY' || record.category === 'COMMAND') return 'Debugger action';
      return 'Observed';
    }

    let lastRendered = null, lastFollow = null;
    function renderDetail(entry) {
      const record = entry?.record, followable = record && canFollow(record.pid);
      if (lastRendered === record && lastFollow === followable) return;
      lastRendered = record; lastFollow = followable;
      detail.replaceChildren();
      if (!entry) {
        detail.textContent = 'Select an event to inspect its evidence.';
        return;
      }
      const r = entry.record, address = r.call_site || r.caller || r.pc;
      const fields = [
        ['Outcome', outcome(r)], ['Source', entry.source],
        ['PID / TID', [r.pid ?? '—', r.tid ?? '—'].join(' / ')], ['Command', r.command],
        ['Decision', r.decision], ['Caller', r.caller_module], ['Payload', r.raw_path || r.dump_path],
        ['Readable content', r.content_path]
      ];
      if (address) fields.push([r.call_site ? 'Call site' : r.caller ? 'Caller address' : 'PC', typeof address === 'number' ? '0x'+address.toString(16) : address]);
      fields.push(['Time (UTC)',r.timestamp]);
      const visible = fields.filter(([,value]) => value != null);
      detail.innerHTML = '<h3>'+esc(r.call)+'</h3><dl>'+visible.map(([k,v]) => '<dt>'+esc(k)+'</dt><dd>'+esc(v)+'</dd>').join('')+'</dl>';
      detail.querySelector('dd').dataset.outcome = outcome(r);
      if (address) {
        const go = document.createElement('button');
        go.className = 'btn'; go.textContent = 'Follow in CPU ↵'; go.onclick = () => follow(address, r.pid);
        go.disabled = !canFollow(r.pid);
        if (go.disabled) go.title = 'Following requires the recorded process to be paused.';
        detail.append(go);
      }
      if (entry.source === 'API Trace') {
        const button = document.createElement('button');
        button.className = 'btn'; button.textContent = 'Trace details'; button.onclick = () => inspectTrace(r);
        detail.append(button);
      }
      if (r.exit_frames?.length) {
        const stack=document.createElement('details'), heading=document.createElement('summary');
        heading.textContent='Call stack before exit';
        const frames=document.createElement('pre');
        frames.textContent=r.exit_frames.map(f=>[f.pc,f.module,f.function].join('  ')).join('\n');
        stack.append(heading,frames);
        detail.append(stack);
      }
      const raw = document.createElement('details'), title = document.createElement('summary');
      title.textContent = 'Record fields'; raw.append(title);
      raw.ontoggle = () => {
        if (raw.open && raw.childElementCount === 1) {
          const pre = document.createElement('pre'); pre.textContent = JSON.stringify(r, null, 2); raw.append(pre);
        }
      };
      detail.append(raw);
    }

    function choose(key) {
      selected = key;
      list.querySelector('tr.selected')?.classList.remove('selected');
      const index = entries.findIndex(entry => entry.key === key);
      if (index >= 0) list.rows[index].classList.add('selected');
      renderDetail(entries[index]);
    }

    let trace = [], events = [];
    function draw() {
      if (get('tb-activity').classList.contains('hidden')) return;
      const term = query.value.trim().toLowerCase();
      const pack = (rows, source) => rows.map(record => ({source, record, key: [source,record.epoch,record.n].join('/')}));
      const matches = pack(trace, 'API Trace').concat(pack(events, 'Analysis event')).filter(({record:r}) =>
        (!filter.value || outcome(r) === filter.value) && (!term || [r.call,r.command,r.category,r.caller_module,r.pid,r.tid].join(' ').toLowerCase().includes(term))
      ).sort((a,b) => (b.record.timestamp || '').localeCompare(a.record.timestamp || '') || b.record.n-a.record.n);
      if (anchor) {
        const index = matches.findIndex(entry => entry.key === anchor);
        first = index < 0 ? Math.max(0,matches.length-pageSize) : index;
      }
      entries = matches.slice(first,first+pageSize);
      get('activity-count').textContent = (entries.length ? first+1 : 0)+'–'+(first+entries.length)+' of '+matches.length+' retained events';
      get('activity-newer').disabled = first===0;
      get('activity-older').disabled = first+pageSize>=matches.length;
      get('activity-older').onclick = () => {anchor=matches[first+pageSize].key;draw();};
      get('activity-newer').onclick = () => {first=Math.max(0,first-pageSize);anchor=first?matches[first].key:null;draw();};
      const focused = list.contains(document.activeElement) ? document.activeElement.dataset.key : null;
      const eventLabel = r => {
        if (!r.decision_id && !r.command) return r.call;
        const detail = r.decision === 'Payload saved' ? 'payload saved' : r.decision === 'Pending' ? 'awaiting decision' : r.command;
        return detail ? r.call+' · '+String(detail).slice(0,160) : r.call;
      };
      list.innerHTML = entries.map(({record:r,key},i) => '<tr data-index="'+i+'"><td>'+esc((r.timestamp||'').slice(11,23))+'</td><td data-outcome="'+esc(outcome(r))+'">'+esc(outcome(r))+'</td><td><button data-key="'+esc(key)+'">'+esc(eventLabel(r))+'</button></td></tr>').join('') ||
        '<tr><td colspan="3">No matching activity.</td></tr>';
      choose(entries.some(entry => entry.key === selected) ? selected : entries[0]?.key);
      if (focused) Array.from(list.querySelectorAll('button')).find(b => b.dataset.key === focused)?.focus({preventScroll:true});
    }
    list.onclick = e => {
      const row = e.target.closest('tr[data-index]');
      if (row) choose(entries[Number(row.dataset.index)].key);
    };
    list.onfocusin = e => { if (e.target.dataset.key && selected !== e.target.dataset.key) choose(e.target.dataset.key); };
    list.onkeydown = e => {
      const row = e.target.closest('tr[data-index]');
      if (!row) return;
      const index = Number(row.dataset.index), r = entries[index].record;
      if (e.key === 'Enter' && (r.caller || r.pc)) {
        e.preventDefault(); e.stopPropagation(); follow(r.call_site || r.caller || r.pc,r.pid);
      } else if (['ArrowUp','ArrowDown'].includes(e.key)) {
        e.preventDefault(); list.rows[index+(e.key==='ArrowUp'?-1:1)]?.querySelector('button')?.focus();
      }
    };
    query.oninput = filter.onchange = () => {first=0;anchor=null;draw();};
    return {
      capture:()=>({selected,first,anchor}),
      restore(value){ ({selected,first,anchor}=value); },
      update(apiRows, analysisRows) {trace = apiRows; events = analysisRows; draw();}, draw};
  };
})();
