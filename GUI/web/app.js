/* macdbg GUI front-end.
 *
 * Subscribes to the backend SSE stream (GET /events), renders every panel from
 * the `state` snapshot, and dispatches user actions as POST /cmd. Framework-free
 * and self-contained (WKWebView / offline). The backend contract is defined by
 * GUI/server/engine.py + snapshot.py — this file only consumes it.
 */
(function () {
  'use strict';

  // ---- tiny helpers --------------------------------------------------------
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g,
    c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const hx = n => (n == null ? '' : '0x' + Math.trunc(Number(n)).toString(16));
  const pad = (s, n) => { s = String(s == null ? '' : s); return s.length >= n ? s : s + ' '.repeat(n - s.length); };
  const near = el => el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  const suppliedToken = new URLSearchParams(location.hash.slice(1)).get('token');
  if (suppliedToken) {
    sessionStorage.setItem('macdbg-token', suppliedToken);
    history.replaceState(null, '', location.pathname);
  }
  const sessionToken = suppliedToken || sessionStorage.getItem('macdbg-token') || '';

  async function cmd(name, args) {
    if (workspace && ['follow_disasm','snap_pc','navigate_history','search'].includes(name)) workspace.showView('cpu','jump');
    try {
      const r = await fetch('/cmd', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Macdbg-Token': sessionToken },
        body: JSON.stringify({ name: name, args: args || {} })
      });
      const result = await r.json();
      if (!result.ok) { appendConsole(result.error || 'Command failed', true); if (workspace) workspace.toast(result.error || 'Command failed'); }
      return result;
    } catch (e) { appendConsole('Connection failed: ' + String(e), true); return { ok: false, error: String(e) }; }
  }
  async function cmdSync(name, args) { const r = await cmd(name, args); return r && r.ok ? r.result : null; }

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); }
    catch (e) { /* clipboard may be blocked in webview; ignore */ }
  }

  // ---- global state --------------------------------------------------------
  let workspace = null;
  let activity = null;
  let pendingPrompt = null;
  function refreshActivity() {
    activity?.update(traceRows, lastState?.analysis_events?.hits || []);
  }
  let lastState = null, previousLocation = null;
  let selDisasm = null;   // address of the single-clicked disassembly line
  let traceRows = [];
  let traceBytes = 0;
  const traceByteLimit = 16 * 1024 * 1024, traceRowSizes = new WeakMap();
  let traceEpoch = null, traceTotal = 0, traceRenderPending = false, traceViewEnd = null, traceFilteredCount = 0;
  const traceFilter = { FILE: true, NET: true, PROC: true };
  const cmdHistory = [];
  let histIdx = -1;
  const startTime = Date.now();
  let consoleSequence = 0;
  let pinnedRegisters = ['pc','sp','lr','x16'];
  try { pinnedRegisters = JSON.parse(localStorage.getItem('macdbg-pinned-registers')) || pinnedRegisters; } catch (_) {}

  // ===========================================================================
  //  SSE
  // ===========================================================================
  function connect() {
    const es = new EventSource('/events?token=' + encodeURIComponent(sessionToken));
    es.onmessage = ev => { let m; try { m = JSON.parse(ev.data); } catch (e) { return; } dispatch(m); };
    es.onerror = () => { /* EventSource auto-reconnects */ };
  }

  function dispatch(m) {
    switch (m.t) {
      case 'state': onState(m); break;
      case 'console':
        if (m.id && m.id <= consoleSequence) break;
        consoleSequence = m.id || consoleSequence;
        appendConsole(m.text, m.error); break;
      case 'console_snapshot': m.rows.forEach(dispatch); break;
      case 'analysis_event': {
        const log = lastState?.analysis_events, r = m.record;
        if (log && r.epoch === log.epoch && r.n > log.total) {
          log.total=r.n; log.hits=log.hits.concat(r).slice(-500); refreshActivity();
        }
        break;
      }
      case 'trace': addTrace(m); break;
      case 'trace_snapshot':
        traceEpoch = m.epoch; traceTotal = m.total;
        traceRows = m.hits.map(row => ({ ...row, cat: row.category }));
        traceBytes = traceRows.reduce((total, row) => total + traceRowSize(row), 0);
        trimTraceRows();
        scheduleTrace(); break;
      case 'scan': $('#cancel-scan').classList.toggle('hidden', !m.active); break;
      case 'trace_clear': clearTrace(); break;
      case 'running': onRunning(); break;
      case 'meta': onMeta(m); break;
      case 'prompt': onPrompt(m); break;
      case 'ui': handleUiAction(m.action, m); break;
    }
  }

  // ===========================================================================
  //  render: full state snapshot
  // ===========================================================================
  function onState(st) {
    if (lastState && (lastState.run_id !== st.run_id || lastState.thread_id !== st.thread_id || lastState.frame_index !== st.frame_index)) selDisasm = st.disasm_center ?? null;
    else if (st.disasm_center != null && (!lastState || st.disasm_center !== lastState.disasm_center)) selDisasm=st.disasm_center;
    else if (lastState && (lastState.stop_id !== st.stop_id || (lastState.disasm_center != null && st.disasm_center == null))) selDisasm=null;
    if (!st.pending_decision || lastState?.process_id !== st.process_id) pendingPrompt = null;
    $('#pending-review').classList.toggle('hidden', !st.pending_decision);
    lastState = st;
    const sameLocation = previousLocation === [st.run_id,st.stop_id,st.thread_id,st.disasm_center].join('/');
    previousLocation = [st.run_id,st.stop_id,st.thread_id,st.disasm_center].join('/');
    renderDisasm(st, sameLocation);
    renderRegs(st);
    if (!workspace) { renderHex($('#memory'), st.memory); renderHex($('#stack'), st.stack); }
    for (let i = 1; i <= 3; i++) renderWatch(i, (st.watches || [])[i - 1]);
    renderBreakpoints(st.breakpoints || []);
    renderCallstack(st.backtrace || []);
    renderThreads(st.threads || []);
    renderModules(st.modules || []);
    renderStrings(st.strings || []);
    renderPatches(st.patches || []);
    renderTraceStatus(st.trace_status);
    renderAnalysis(st);

    // follow / status
    const mem = st.memory;
    $('#mem-follow-info').textContent = mem ? (hx(mem.follow) + (mem.search ? '  · ' + mem.search : '')) : '';
    const kind = st.process_state === 'stopped' ? 'paused' : (st.process_state || 'none');
    setStatus(kind, st.pc, st.modules);
    if (st.before_initializers) $('#st-msg').textContent = 'paused before initializers — configure defenses, then Continue';
    if (kind === 'exited') $('#st-msg').textContent = 'process exited · code ' + st.exit_code + (workspace?.shortcut('restart') ? ' · '+workspace.shortcut('restart')+' to restart' : '');
    // Snapshots identify the live target, including after Open/Attach changes.
    const mt = $('#menu-target');
    if (st.modules && st.modules.length)
      mt.textContent = String(st.modules[0][0] || '').split('/').pop() || '—';
    setup.refresh();
    if (workspace) workspace.onState(st);
  }

  function onRunning() {
    if (lastState) lastState={...lastState,process_state:'running',pending_decision:null};
    pendingPrompt = null;
    $('#pending-review').classList.add('hidden');
    workspace?.running();
    $('#stop-explanation').textContent = 'Running — displayed registers are from the last stop';
    setup.refresh();
    refreshActivity();
    setStatus('running', lastState?.pc, lastState?.modules);
  }
  function onMeta(m) { $('#menu-target').textContent = m.target ? m.target.split('/').pop() : (m.attach ? 'pid ' + m.attach : '—'); }

  function setStatus(kind, pc, modules) {
    const pill = $('#state-pill'), bar = $('.statusbar'), msg = $('#st-msg');
    pill.className = 'pill pill-' + kind;
    bar.className = 'statusbar s-' + kind;
    pill.textContent = { none: 'No process', paused: 'Paused', running: 'Running', exited: 'Exited', crashed: 'Crashed', detached: 'Detached' }[kind] || kind;
    msg.textContent = { none: 'no process — open a target or attach', paused: 'paused', running: 'running…', exited: 'process exited' }[kind] || kind;
    $('#st-addr').textContent = pc ? 'PC ' + hx(pc) : '';
    const triple = (modules && modules[0] && modules[0][3]) || '';
    $('#st-triple').textContent = triple;
    const pending = lastState && lastState.pending_decision;
    for (const action of ['cont', 'step_in', 'step_over', 'step_out']) {
      const button = $(`.tb[data-act="${action}"]`);
      if (button) button.disabled = kind !== 'paused' || !!pending;
    }
    $('.tb[data-act="interrupt"]').disabled = kind !== 'running';
    $('.tb[data-act="stop"]').disabled = !['running', 'paused', 'crashed'].includes(kind);
    $('.tb[data-act="restart"]').disabled = !(lastState && lastState.can_restart);
  }

  // ---- disassembly ---------------------------------------------------------
  function renderDisasm(st, keepScroll) {
    const rows = st.disasm || [];
    let html = '';
    const styles=window.MacdbgWorkspaceModel.codeStyles(rows);
    for (const [index,r] of rows.entries()) {
      if (r.func) html += `<div class="funchead">${esc(r.func)}:</div>`;
      const gut = (r.gutter || []).map(g => `<span class="${g[1]}">${esc(g[0])}</span>`).join('');
      const pcmk = r.pc ? '<span class="mk mk-pc">▶</span>' : '<span class="mk"> </span>';
      const bpmk = `<button class="mk bp-gutter ${r.bp ? (r.bp_on ? 'mk-bp-on' : 'mk-bp-off') : ''}" aria-label="Toggle breakpoint at ${hx(r.addr)}">${r.bp ? (r.bp_on ? '●' : '○') : '·'}</button>`;
      const ops = (r.ops || []).map(o => `<span class="${o[1]}${['op-hex','op-reg'].includes(o[1]) ? ' operand-link' : ''}">${esc(o[0])}</span>`).join('');
      const opsRaw = (r.ops || []).map(o => o[0]).join('');
      let tail = '';
      if (r.comment) tail += ` <span class="d-comment">; ${esc(r.comment)}</span>`;
      if (r.hint) tail += ` <span class="d-hint">${esc(r.hint)}</span>`;
      if (r.note) tail += ` <span class="d-note">← ${esc(r.note)}</span>`;
      html += `<div class="drow${styles[index]}${r.pc ? ' is-pc' : ''}${r.addr === selDisasm ? ' sel' : ''}" data-addr="${r.addr}" data-ops="${esc(opsRaw)}">`
        + `<span class="gutter">${gut}</span>${pcmk}${bpmk}`
        + `<span class="d-addr">${hx(r.addr)}</span>`
        + `<span class="d-bytes">${esc(pad(r.bytes, 11))}</span>`
        + `<span class="d-insn"><span class="${r.mn_cls}">${esc(pad(r.mn, 7))}</span> ${ops}${tail}</span>`
        + '</div>';
    }
    const el = $('#disasm');
    el.innerHTML = html || '<div class="empty-note">no code — launch or attach to a target</div>';
    // center: on browse-center if set, else on pc
    let target = st.disasm_center != null ? el.querySelector(`.drow[data-addr="${st.disasm_center}"]`) : null;
    if (!target) target = el.querySelector('.drow.is-pc');
    if (target && !keepScroll) target.scrollIntoView({ block: 'center' });
    $('#disasm-status').textContent = st.disasm_center != null
      ? 'browsing ' + hx(st.disasm_center) + (workspace?.shortcut('snap_pc') ? ' · '+workspace.shortcut('snap_pc')+' to snap to PC' : '')
      : (selDisasm != null ? 'selected ' + hx(selDisasm) : '');
  }

  // ---- registers + flags ---------------------------------------------------
  const registerExpanded=new Map();
  function renderRegs(st) {
    const row = r => {
      const annot = r.annot ? ` <span class="r-annot">${esc(r.annot)}</span>` : '';
      return `<div class="rrow${r.changed ? ' changed' : ''}" title="${esc(r.name + ' ' + r.value + ' ' + (r.annot || ''))}" data-reg="${esc(r.name)}" data-val="${esc(r.value)}" data-annot="${esc(r.annot || '')}">`
        + `<span class="r-name">${esc(r.name)}</span><span class="r-val">${esc(r.value)}</span>${annot}</div>`;
    };
    const registers = st.registers || [];
    $('#pinned-regs').innerHTML = pinnedRegisters.flatMap(name => registers.filter(r => r.name === name)).map(row).join('');
    const host=$('#regs');
    const scroll=host.scrollTop;
    const groups=window.MacdbgWorkspaceModel.registerGroups(registers,pinnedRegisters);
    host.replaceChildren();
    for (const group of groups) {
      const section=el('details','register-group');
      const heading=traceText('summary','',group.label);
      const count=group.rows.filter(r=>r.changed).length;
      if(count)heading.appendChild(traceText('small','reg-delta',count+' changed'));
      section.open=registerExpanded.get(group.label) ?? ['Execution','Arguments','General purpose'].includes(group.label);
      section.ontoggle=()=>{if(section.isConnected)registerExpanded.set(group.label,section.open);};
      section.appendChild(heading);
      section.insertAdjacentHTML('beforeend',group.rows.map(row).join(''));
      host.appendChild(section);
    }
    if(!registers.length)host.appendChild(traceText('div','empty-note','No register context'));
    host.scrollTop=scroll;
    renderFlags(st);
  }

  // flag bit layouts (the engine doesn't ship a decode, so mirror the TUI's)
  const FLAGS = {
    cpsr: [['N', 31], ['Z', 30], ['C', 29], ['V', 28]],
    rflags: [['CF', 0], ['PF', 2], ['AF', 4], ['ZF', 6], ['SF', 7], ['TF', 8], ['IF', 9], ['DF', 10], ['OF', 11]]
  };
  function renderFlags(st) {
    const el = $('#flags');
    let reg = null, layout = null;
    for (const r of (st.registers || [])) {
      const n = r.name.toLowerCase();
      if (FLAGS[n]) { reg = r; layout = FLAGS[n]; break; }
    }
    if (!reg) { el.innerHTML = ''; return; }
    let val;
    try { val = parseInt(reg.value, 16); } catch (e) { val = 0; }
    if (isNaN(val)) val = 0;
    el.innerHTML = `<span class="dim mono">${esc(reg.name)}</span>` + layout.map(([name, bit]) => {
      const set = (val >> bit) & 1;
      return `<span class="flagbit${set ? ' set' : ''}" data-reg="${esc(reg.name)}" data-bit="${bit}" title="bit ${bit} — click to flip">${name} ${set}</span>`;
    }).join('');
  }

  // ---- hex views -----------------------------------------------------------
  function hexSpans(row, width, focus) {
    let out = '';
    const h = row.hex || '';
    for (let j = 0; j < width; j++) {
      const tok = h.substr(j * 3, 2);
      const sep = j < width - 1 ? ' ' : '';
      const a = row.addr + j;
      if (focus && tok.trim() && a >= focus.addr && a < focus.addr + focus.len) out += `<span class="foc">${tok}</span>` + sep;
      else out += tok + sep;
    }
    return out;
  }
  function asciiSpans(row, focus) {
    let out = '';
    const s = row.ascii || '';
    for (let j = 0; j < s.length; j++) {
      const a = row.addr + j, c = esc(s[j]);
      out += (focus && a >= focus.addr && a < focus.addr + focus.len) ? `<span class="foc">${c}</span>` : c;
    }
    return out;
  }
  function renderHex(el, block, header) {
    if (!block) { el.innerHTML = '<div class="empty-note">no data</div>'; return; }
    let html = header ? `<div class="hrow"><span class="dim">${esc(header)}</span></div>` : '';
    for (const row of block.rows || []) {
      html += `<div class="hrow" data-addr="${row.addr}" data-hex="${esc(row.hex)}" data-ascii="${esc(row.ascii)}">`
        + `<span class="h-addr">${hx(row.addr)}</span>`
        + `<span class="h-hex">${hexSpans(row, block.width, block.focus)}</span>`
        + `<span class="h-ascii">${asciiSpans(row, block.focus)}</span></div>`;
    }
    el.innerHTML = html;
    // Center the focused address in the pane, the way disasm snaps to PC — so
    // following a value actually reveals it instead of just highlighting a row
    // that's scrolled off. Skip hidden panes (bogus geometry when display:none).
    if (block.focus && el.offsetParent !== null) {
      const target = Array.from(el.querySelectorAll('.hrow')).find(r => {
        const a = +r.dataset.addr;
        return r.dataset.addr != null && block.focus.addr >= a && block.focus.addr < a + block.width;
      });
      if (target) {
        const cr = el.getBoundingClientRect(), rr = target.getBoundingClientRect();
        el.scrollTop += (rr.top - cr.top + rr.height / 2) / (workspace?.scale() || 1) - el.clientHeight / 2;
      }
    }
  }
  function renderWatch(slot, w) {
    const el = $('#watch' + slot);
    if (!w) {
      el.innerHTML = `<div class="watch-empty">Watch ${slot} is empty.<br>`
        + `<button class="btn" data-watchpin="${slot}">Pin an address…</button></div>`;
      return;
    }
    const hdr = `Watch ${slot} @ ${hx(w.addr)} (${w.len}B)${w.label ? ' — ' + w.label : ''}`;
    renderHex(el, w, hdr);
  }

  // ---- tables --------------------------------------------------------------
  function tbl(id, head, body, empty) {
    const t = $('#' + id);
    if (!body) { t.innerHTML = `<tr><td class="empty-note">${esc(empty || 'nothing')}</td></tr>`; return; }
    t.innerHTML = `<thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${body}</tbody>`;
  }
  function renderBreakpoints(rows) {
    tbl('bp-table', ['#', 'address', 'symbol', 'cmds', 'condition', 'en'],
      rows.map(r => `<tr data-bpid="${r[0]}" data-addr="${esc(r[1])}"><td>${r[0]}</td>`
        + `<td class="c-addr">${esc(r[1])}</td><td class="c-sym">${esc(r[2])}</td>`
        + `<td class="c-cmds">${r[3] || ''}</td><td class="c-cond">${esc(r[4])}</td>`
        + `<td class="${r[5] ? 'c-en-on' : 'c-en-off'}">${r[5] ? '✓' : '×'}</td></tr>`).join(''),
      'No breakpoints. Use the instruction gutter to add one.');
  }
  async function inspectContext(tid, frame=0) {
    const value=await cmdSync('inspect_context',{tid,frame,stop_id:lastState.stop_id,run_id:lastState.run_id});
    if(value) workspace.showView('cpu');
  }
  function renderCallstack(rows) {
    tbl('cs-table', ['#', 'pc', 'function', 'module',''],
      rows.map(r => `<tr data-addr="${esc(r[1])}"><td class="c-dim">${r[0]}</td>`
        + `<td class="c-addr">${esc(r[1])}</td><td class="c-sym">${esc(r[2])}</td>`
        + `<td class="c-dim">${esc(r[3])}</td><td><button class="mini" data-frame="${r[0]}">Inspect frame</button></td></tr>`).join(''), 'no frames');
    $$('#cs-table [data-frame]').forEach(b=>b.onclick=()=>inspectContext(lastState.thread_id,+b.dataset.frame));
  }
  function renderThreads(rows) {
    tbl('th-table', ['tid', '#', 'name', 'pc', 'function',''],
      rows.map(r => {
        const sel = String(r[2]).startsWith('*');
        return `<tr class="${sel ? 'sel-thread' : ''}" data-tid="${esc(r[0])}" data-addr="${esc(r[3])}">`
          + `<td>${esc(r[0])}</td><td class="c-dim">${r[1]}</td><td>${esc(r[2])}</td>`
          + `<td class="c-addr">${esc(r[3])}</td><td class="c-sym">${esc(r[4])}</td><td><button class="mini" data-select-thread="${esc(r[0])}">Select thread</button></td></tr>`;
      }).join(''), 'no threads');
    $$('#th-table [data-select-thread]').forEach(b=>b.onclick=()=>inspectContext(b.dataset.selectThread));
  }
  function renderModules(rows) {
    tbl('mod-table', ['name', 'base', 'size', 'triple'],
      rows.map(r => `<tr data-addr="${esc(r[1])}"><td class="c-sym">${esc(r[0])}</td>`
        + `<td class="c-addr">${esc(r[1])}</td><td class="c-dim">${esc(r[2])}</td>`
        + `<td class="c-dim">${esc(r[3])}</td></tr>`).join(''), 'no modules');
  }
  function renderStrings(rows) {
    tbl('str-table', ['src', 'address', 'len', 'encoding', 'region', 'string'],
      rows.map(r => `<tr data-addr="${esc(r[1])}" data-str="${esc(r[3])}"><td class="src-${r[0]}">${esc(r[0])}</td>`
        + `<td class="c-addr">${esc(r[1])}</td><td class="c-dim">${r[2]}</td>`
        + `<td class="c-dim">${esc(r[4]||'ASCII')}</td><td class="c-dim">${esc(r[5]||'Image')}</td><td class="c-str">${esc(r[3])}</td></tr>`).join(''),
      'no strings — right-click → Rescan, or run the target');
  }
  function renderPatches(rows) {
    tbl('patch-table', ['#', 'address', 'original', 'patched', 'size'],
      rows.map((r,i) => `<tr data-patchidx="${r[0]}" data-addr="${esc(r[1])}" data-run="${lastState.run_id}"><td class="c-dim">${i+1}</td>`
        + `<td class="c-addr">${esc(r[1])}</td><td class="c-orig">${esc(r[2])}</td>`
        + `<td class="c-new">${esc(r[3])}</td><td class="c-dim">${r[4]}</td></tr>`).join(''), 'no patches');
  }

  // ---- trace ---------------------------------------------------------------
  function renderTraceStatus(ts) {
    if (!ts) return;
    $('#tracer-state').textContent = ts.on ? 'Stop trace' : 'Start trace';
    $('#tb-tracer').setAttribute('aria-pressed',String(ts.on));
    $('#tb-tracer').classList.toggle('active', !!ts.on);
    $('#scope-label').textContent = ts.scope || '';
    $('#trace-info').textContent = `API events ${ts.on ? 'ON' : 'off'} · ${ts.scope} · returns ${ts.config?.returns ? 'on' : 'off'}`;
  }
  function addTrace(m) {
    if (traceEpoch !== m.epoch) { traceRows = []; traceBytes = 0; traceEpoch = m.epoch; }
    if (traceRows.length && traceRows[traceRows.length - 1].n >= m.n) return;
    traceRows.push(m);
    traceBytes += traceRowSize(m);
    trimTraceRows();
    traceTotal = m.n;
    $('#trace-badge').textContent = String(m.n);
    scheduleTrace();
  }
  function traceRowSize(row) {
    if (!traceRowSizes.has(row)) {
      // Conservatively count two bytes per serialized character. The live
      // view is bounded independently of the complete on-disk JSONL trace.
      traceRowSizes.set(row, JSON.stringify(row).length * 2);
    }
    return traceRowSizes.get(row);
  }
  function trimTraceRows() {
    let remove = 0;
    while (traceRows.length - remove > 1 &&
      (traceRows.length - remove > 2000 || traceBytes > traceByteLimit)) {
      traceBytes -= traceRowSize(traceRows[remove++]);
    }
    if (remove) traceRows.splice(0, remove);
  }
  function scheduleTrace() {
    if (traceRenderPending) return;
    traceRenderPending = true;
    requestAnimationFrame(() => { traceRenderPending = false; rebuildTrace(); });
  }
  const {traceCalls, traceResult} = window.MacdbgWorkspaceModel;
  function callFor(row) {
    return traceCalls(traceRows).find(call => call.entry === row || call.result === row)
      || traceCalls([row])[0];
  }
  const traceSearchCache = new WeakMap();
  function traceSearchText(m) {
    if (traceSearchCache.has(m)) return traceSearchCache.get(m);
    const bodyText = b => b ? [b.text, JSON.stringify(b.fields), JSON.stringify(b.json), JSON.stringify(b.parts)].join(' ') : '';
    const requests = (m.http_requests || []).map(r => [r.method, r.url,
      (r.headers || []).map(h => h.name + ': ' + h.value).join(' '), bodyText(r.body)].join(' '));
    const value = [m.call, m.caller, m.caller_module, m.pid, m.tid,
      m.entry_call, m.return_error, m.errno_name, m.errno == null ? '' : 'errno '+m.errno,
      m.invocation == null ? '' : '#'+m.invocation,
      m.capture_source, m.capture_error, bodyText(m.payload), ...requests].join(' ').toLowerCase();
    traceSearchCache.set(m, value);
    return value;
  }
  function traceText(tag, cls, value) {
    const node = el(tag, cls);
    node.textContent = value == null ? '' : String(value);
    return node;
  }
  function traceSection(parent, title, open) {
    const section = el('details', 'trace-section');
    section.open = !!open;
    section.appendChild(traceText('summary', '', title));
    parent.appendChild(section);
    return section;
  }
  function tracePairs(parent, rows, labels) {
    const table = el('table', 'grid trace-fields');
    const head = el('thead'), header = el('tr');
    labels.forEach(label => header.appendChild(traceText('th', '', label)));
    head.appendChild(header); table.appendChild(head);
    const body = el('tbody');
    rows.forEach(row => {
      const tr = el('tr');
      tr.appendChild(traceText('td', '', row.name));
      tr.appendChild(traceText('td', '', typeof row.value === 'object' ? JSON.stringify(row.value) : row.value));
      body.appendChild(tr);
    });
    table.appendChild(body); parent.appendChild(table);
  }
  function traceBody(parent, body, title) {
    const section = traceSection(parent, title, true);
    if (!body) { section.appendChild(traceText('p', 'm-hint', 'Body was not captured.')); return; }
    const size = body.captured_bytes == null ? 'Captured size unknown' : body.captured_bytes + ' bytes captured';
    const total = body.total_bytes == null ? '' : ' / ' + body.total_bytes + ' bytes total';
    section.appendChild(traceText('p', body.truncated ? 'trace-capture c-red' : 'trace-capture',
      size + total + (body.status ? ' · ' + body.status : '')
      + (body.truncated && body.status !== 'truncated' ? ' · truncated' : '')));
    if (body.fields && body.fields.length) {
      const fields = traceSection(section, 'Form fields', true);
      tracePairs(fields, body.fields, ['Field', 'Value']);
    }
    if (Object.prototype.hasOwnProperty.call(body, 'json')) {
      const json = traceSection(section, 'JSON', true);
      json.appendChild(traceText('pre', 'mono trace-content', JSON.stringify(body.json, null, 2)));
    }
    if (body.parts && body.parts.length) {
      const parts = traceSection(section, 'Multipart parts', true);
      parts.appendChild(traceText('pre', 'mono trace-content', JSON.stringify(body.parts, null, 2)));
    }
    if (typeof body.text === 'string') {
      const text = traceSection(section, 'Raw text', true);
      text.appendChild(traceText('pre', 'mono trace-content', body.text || '(empty)'));
      const button = traceText('button', 'mini', 'Copy text');
      button.onclick = () => copy(body.text); text.appendChild(button);
    }
    if (body.data != null) {
      const raw = traceSection(section, 'Captured bytes (' + (body.encoding || 'encoded') + ')', false);
      raw.appendChild(traceText('pre', 'mono trace-content', body.data || '(empty)'));
      const button = traceText('button', 'mini', 'Copy ' + (body.encoding || 'encoded bytes'));
      button.onclick = () => copy(String(body.data)); raw.appendChild(button);
    }
  }
  function renderTraceEvent(body, m) {
    // All target-supplied data stays text, including payloads and file names.
    body.appendChild(traceText('h4', '', (m.phase === 'return' ? 'Return' : m.phase === 'capture-end' ? 'Capture end' : 'Entry')+' · #'+m.n));
    body.appendChild(traceText('p', 'mono trace-content', m.call));
    body.appendChild(traceText('p', 'm-hint', [m.timestamp, m.capture_source,
      m.pid == null ? '' : 'PID ' + m.pid, m.tid == null ? '' : 'TID ' + m.tid,
      m.caller ? (m.caller_module || '')+' '+m.caller : '',
      m.errno == null ? '' : 'errno '+m.errno+' '+(m.errno_name || '')].filter(Boolean).join(' · ')));
    if (m.return_error) body.appendChild(traceText('p','m-hint c-red','Return unavailable · '+m.return_error));
    if (m.capture_error) body.appendChild(traceText('p', 'm-hint c-red', 'Capture unavailable: ' + m.capture_error));
    if (m.assembly_skipped) body.appendChild(traceText('p', 'm-hint', 'HTTP assembly: ' + m.assembly_skipped));
    (m.http_requests || []).forEach((request, i) => {
      const section = traceSection(body, (m.http_requests.length > 1 ? (i + 1) + '. ' : '')
        + [request.method, request.url, request.version].filter(Boolean).join(' '), true);
      section.appendChild(traceText('p', request.complete === false ? 'trace-capture c-red' : 'trace-capture',
        [request.source, request.stage, request.complete === false ? 'Request capture incomplete'
          : request.complete === true ? 'Request capture complete' : ''].filter(Boolean).join(' · ')));
      if (request.body_source) section.appendChild(traceText('p', 'm-hint', 'Body source: ' + request.body_source));
      (request.warnings || []).forEach(warning => section.appendChild(traceText('p', 'm-hint c-red', warning)));
      const headers = traceSection(section, 'Headers', true);
      if (request.headers && request.headers.length) tracePairs(headers, request.headers, ['Header', 'Value']);
      else headers.appendChild(traceText('p', 'm-hint', 'No headers captured.'));
      if (request.trailers && request.trailers.length) {
        tracePairs(traceSection(section, 'Trailers', true), request.trailers, ['Header', 'Value']);
      }
      traceBody(section, request.body, 'Request body');
    });
    if (m.payload) traceBody(body, m.payload, 'Raw API buffer');
    const raw = traceSection(body, 'Complete event JSON', false);
    raw.appendChild(traceText('pre', 'mono trace-content', JSON.stringify(m, null, 2)));
  }
  function openTraceDetails(m) {
    const call = callFor(m);
    const {entry, result} = call;
    const modal = el('div', 'modal modal-trace');
    const title = m.invocation != null ? 'API call · invocation #'+m.invocation : 'Trace event · #'+m.n;
    modal.appendChild(traceText('div', 'm-head', title));
    const body = el('div', 'm-body');
    if (!entry) {
      body.appendChild(traceText('p','m-hint','Entry outside the retained window. Check the full trace.'));
      if (result.entry_call) body.appendChild(traceText('p','mono trace-content',result.entry_call));
    } else if (result) {
      body.appendChild(traceText('p','m-hint', 'Entry #'+entry.n+' · Return #'+result.n+'   '+traceResult(call).label));
    } else if (!result && entry.phase !== 'capture-end' && !entry.return_error) {
      body.appendChild(traceText('p','m-hint',entry.invocation != null
        ? 'No matching return in the retained window. Outcome unknown.'
        : 'Entry observation only. No return was recorded for this call.'));
    }
    if (entry) renderTraceEvent(body,entry);
    if (result) renderTraceEvent(body,result);
    modal.appendChild(body);
    const foot = el('div', 'm-foot');
    const copyButton = traceText('button', 'btn', entry && result ? 'Copy paired JSON' : 'Copy complete event JSON');
    copyButton.onclick = () => copy(JSON.stringify(entry && result ? call : m, null, 2));
    const close = traceText('button', 'btn primary', 'Close'); close.onclick = closeModal;
    foot.append(copyButton, close); modal.appendChild(foot);
    openModal(modal, e => { if (e.key === 'Escape') closeModal(); });
    close.focus();
  }
  function appendTraceRow(body, call, grouped) {
    const {entry,result} = call;
    const m = entry || result;
    const tr = body.insertRow();
    const cell = (text, cls='c-dim') => {
      const td = tr.insertCell();
      td.className = cls;
      td.textContent = text;
      return td;
    };
    cell(grouped && entry && result ? entry.n+' / '+result.n : m.n);
    cell((m.timestamp || '').slice(11,23));
    cell((m.pid || '')+' / '+(m.tid || ''));
    cell(m.cat, 'tcat-'+m.cat);
    if (grouped) {
      const status = traceResult(call);
      const td = cell(status.label, 'trace-result-'+status.kind);
      if (result && !entry) td.title = 'Entry outside the retained window';
      if (entry?.return_error) td.title = entry.return_error;
    }
    const button = traceText('button', 'mini', 'Details');
    button.setAttribute('aria-label', 'Inspect trace event #' + m.n);
    button.onclick = () => openTraceDetails(m);
    cell('').appendChild(button);
    const phase = grouped ? '' : (m.phase || 'entry')+(m.invocation ? ' #'+m.invocation : '')+' · ';
    const displayedCall = grouped && !entry && result.entry_call ? result.entry_call : m.call;
    cell(phase+displayedCall, 'trace-call');
    tr.dataset.call = displayedCall;
    tr.dataset.traceN = m.n;
    tr.ondblclick = () => openTraceDetails(m);
    if (m.caller) { tr.dataset.caller = m.caller; tr.title = (m.caller_module || '') + ' · caller ' + m.caller; }
  }
  function rebuildTrace() {
    refreshActivity();
    $('#trace-badge').textContent = String(traceTotal);
    if ($('#tb-trace').classList.contains('hidden')) return;
    const query = $('#trace-search').value.trim().toLowerCase();
    const grouped = $('#trace-mode').value === 'calls';
    const filter = $('#trace-result');
    filter.disabled = !grouped;
    const calls = grouped ? traceCalls(traceRows) : traceRows.map(row =>
      row.phase === 'return' ? {result:row} : {entry:row});
    const filtered = calls.filter(call => {
      const {entry,result} = call;
      if (traceFilter[(entry || result).cat] === false) return false;
      if (grouped && !window.MacdbgWorkspaceModel.matchesTraceResult(call, filter.value)) return false;
      return !query || [entry,result].some(row => row && traceSearchText(row).includes(query));
    });
    traceFilteredCount = filtered.length;
    const end = Math.min(traceViewEnd || filtered.length, filtered.length);
    const visible = filtered.slice(Math.max(0, end - 500), end);
    const stick = near($('#trace-scroll'));
    const table = $('#trace-table');
    table.replaceChildren();
    const header = table.createTHead().insertRow();
    const labels = ['#','Time UTC','PID / TID','Type'];
    if (grouped) labels.push('Result');
    for (const label of [...labels,'','Call']) header.appendChild(traceText('th','',label));
    const body = table.createTBody();
    for (const call of visible) appendTraceRow(body, call, grouped);
    if (!visible.length) {
      const td = body.insertRow().insertCell();
      td.colSpan = header.cells.length;
      td.className = 'empty-note';
      td.textContent = !traceRows.length ? 'No events recorded. Configure API Trace and enable tracing before running.' :
        'No matches. Check filters and enable return capture in Configure for supported APIs.';
    }
    const range = (visible.length ? end-visible.length+1 : 0)+'–'+end+' of '+filtered.length;
    $('#trace-window').textContent = range+(grouped?' calls':' events')+' · '+traceRows.length+' of '+traceTotal+' events retained';
    $('#trace-older').disabled = end <= 500;
    $('#trace-newer').disabled = traceViewEnd == null || end >= filtered.length;
    if (stick && traceViewEnd == null) $('#trace-scroll').scrollTop = $('#trace-scroll').scrollHeight;
  }
  function clearTrace() { traceRows = []; traceBytes = 0; traceEpoch = null; traceTotal = 0; traceViewEnd = null; rebuildTrace(); }

  // ---- console -------------------------------------------------------------
  function appendConsole(text, error) {
    const el = $('#console');
    const stick = near(el);
    const div = document.createElement('span');
    div.className = 'cl' + (error ? ' cl-err' : '');
    div.textContent = text.replace(/\n$/, '');
    el.appendChild(div);
    while (el.childElementCount > 1000) el.firstElementChild.remove();
    if (stick) el.scrollTop = el.scrollHeight;
  }
  function echoConsole(text) {
    const el = $('#console'), stick = near(el);
    const s = document.createElement('span');
    s.className = 'cl cl-echo'; s.textContent = 'lldb> ' + text;
    el.appendChild(s);
    if (stick) el.scrollTop = el.scrollHeight;
  }

  // ===========================================================================
  //  actions
  // ===========================================================================
  function doAct(act) {
    const button = $(`.tb[data-act="${act}"]`);
    if (button && button.disabled) return;
    if (act === 'open') return chooseTarget();
    if (act === 'attach') return openAttach();
    if (act === 'stop') return cmd('kill');
    if (act === 'defenses') return openDefenses();
    // breakpoint / origin actions honour the selected disasm line, else the PC
    if (act === 'toggle_bp') return cmd('toggle_bp', selDisasm != null ? { addr: selDisasm } : {});
    if (act === 'set_pc') { if (selDisasm != null) cmd('set_pc', { addr: selDisasm }); return; }
    if (act === 'run_to') { if (selDisasm != null) cmd('run_to', { addr: selDisasm }); return; }
    return cmd(act);
  }
  function selectDisasm(addr) {
    selDisasm = addr;
    $$('#disasm .drow').forEach(r => r.classList.toggle('sel', +r.dataset.addr === addr));
    $('#disasm-status').textContent = addr==null ? '' : 'Selected '+hx(addr);
    if (workspace && addr!=null) workspace.selected(addr);
  }
  function opAddr(rowEl, fallback) {
    const ops = rowEl.dataset.ops || '';
    const m = ops.match(/0x[0-9a-fA-F]+/);
    return m ? m[0] : fallback;
  }
  function focusGoto() { $('#goto').focus(); $('#goto').select(); }
  async function navigate(input, pane) {
    const matches = await cmdSync('resolve_address', { expression: input.value.trim() });
    if (!matches) { input.focus(); return; }
    const follow = match => {
      if (pane === 'memory') followMem(match.addr);
      else cmd('follow_disasm', { addr: match.addr });
      input.blur();
    };
    if (matches.length === 1) return follow(matches[0]);
    const modal = el('div', 'modal');
    modal.appendChild(el('div', 'm-head', 'Choose an address'));
    const body = el('div', 'm-body');
    matches.forEach(match => {
      const button = el('button', 'btn address-choice');
      button.textContent = match.addr + ' · ' + match.label;
      button.onclick = () => { closeModal(); follow(match); };
      body.appendChild(button);
    });
    modal.appendChild(body);
    openModal(modal, e => { if (e.key === 'Escape') closeModal(); });
  }

  async function chooseTarget() {
    if (window.pywebview && window.pywebview.api) {
      const path = await window.pywebview.api.choose_target();
      if (path) openLaunch(path);
    } else cmd('pick_file');
  }

  function openLaunch(path, preset = null) {
    const selectedSetup = preset?.setup || (preset ? [] : nextSetup);
    const modal = el('div', 'modal modal-launch');
    modal.innerHTML = '<div class="m-head">Launch target</div><div class="m-body">'
      + '<p class="mono">' + esc(path) + '</p>'
      + '<label>Arguments<input class="m-input" id="launch-args" placeholder="Arguments, with quotes for spaces" /></label>'
      + '<label>Working directory<input class="m-input" id="launch-cwd" placeholder="Default debugger directory"/></label>'
      + '<details><summary>Environment · minimal by default</summary>'
      + '<label><input type="checkbox" id="launch-inherit"/> Inherit debugger environment (may include secrets)</label>'
      + '<label>Additional variables for this launch only<textarea id="launch-env" class="m-input" placeholder="NAME=value, one per line"></textarea></label>'
      + '<p class="m-hint" id="launch-names"></p><p class="m-hint">These controls do not isolate files or network traffic. Profiles omit variable values. Arguments and captured output are recorded.</p></details>'
      + '<label>First stop<select class="m-input" id="launch-stop"><option value="loader">Before initializers</option><option value="entry">Main entry point</option></select></label>'
      + '<label>Launch profile<select class="m-input" id="launch-profile"><option value="manual">Manual settings</option><option value="intercept">Defeat ptrace and prompt on execution</option></select></label>'
      + '<p class="m-hint">Before initializers lets you arm early hooks before startup code runs. Main entry runs initializers first. Analysis cloak and automatic clocks require the main entry stop.</p></div>';
    const foot = el('div', 'm-foot');
    const cancel = el('button', 'btn', 'Cancel'); cancel.onclick = closeModal;
    const values = () => ({path,cwd:$('#launch-cwd').value,inherit:$('#launch-inherit').checked,environment:$('#launch-env').value,args_text:$('#launch-args').value,stop_at:$('#launch-stop').value,profile:$('#launch-profile').value,setup:selectedSetup});
    const configure = el('button','btn','Analysis Setup…'+(selectedSetup.length?' ('+selectedSetup.length+')':''));
    configure.onclick=()=>{
      const draft=values();
      setup.open({draft:selectedSetup,stop:draft.stop_at,finish:keys=>openLaunch(path,{...draft,setup:keys}),cancel:()=>openLaunch(path,draft)});
    };
    const launch = el('button', 'btn primary', 'Launch');
    launch.onclick = () => {
      const args = values();
      if(args.stop_at==='loader' && args.setup.includes('all_anti')) {workspace.toast('Choose main entry or remove the visibility preset.');return;}
      nextSetup=[];
      closeModal(); cmd('open_target', args);
    };
    const save = el('button','btn','Save profile');
    save.onclick = () => workspace && workspace.saveLaunch(values());
    foot.append(cancel, configure, save, launch); modal.appendChild(foot);
    openModal(modal, e => { if (e.key === 'Escape') closeModal(); });
    $('#launch-cwd').value=preset?.cwd||'';
    $('#launch-inherit').checked=!!preset?.inherit;
    $('#launch-env').value=preset?.environment||'';
    const preview=()=>{
      const names=$('#launch-env').value.split(/\r?\n/).filter(line=>line.includes('=')).map(line=>line.split('=')[0]);
      $('#launch-names').textContent=($('#launch-inherit').checked?'Inherited environment':'PATH, LANG')+(names.length?' + '+names.join(', '):'');
    };
    $('#launch-env').oninput=$('#launch-inherit').onchange=preview;
    preview();
    $('#launch-stop').value=nextStop;
    if (preset) { $('#launch-args').value=preset.args_text||''; $('#launch-stop').value=preset.stop_at||'loader'; $('#launch-profile').value=preset.profile||'manual'; }
  }
  async function findInMemory() {
    const v = await promptDialog({ title: 'Find in Memory', placeholder: 'UTF-8 text, 0x… hex, or "all:" to scan libraries', hint: 'Submit an empty search to cycle to the next hit.' });
    if (v !== null) cmd('search', { text: v });
  }

  // ===========================================================================
  //  toolbar / tabs / inputs wiring
  // ===========================================================================
  function wireChrome() {
    $$('.tb[data-act]').forEach(b => b.onclick = () => doAct(b.dataset.act));

    $$('#mem-tabs .tab').forEach(t => t.onclick = () => selectMemTab(t.dataset.memtab));
    $$('[data-bottab]').forEach(t => t.onclick = () => {
      if (t.dataset.bottab === 'references') workspace.references();
      else selectBottomTab(t.dataset.bottab);
    });

    // goto (browse disasm) — numeric => follow_disasm, else lldb symbol lookup
    $('#goto').addEventListener('keydown', e => {
      if (e.key !== 'Enter') return;
      const v = e.target.value.trim(); if (!v) return;
      navigate(e.target, 'disasm');
    });
    // memory follow address bar
    $('#mem-addr').addEventListener('keydown', e => {
      if (e.key !== 'Enter') return;
      const v = e.target.value.trim(); if (!v) return;
      navigate(e.target, 'memory');
    });
    // trace category filters
    $$('.tt-filter input').forEach(cb => cb.onchange = () => {
      traceFilter[cb.closest('.tt-filter').dataset.cat] = cb.checked; traceViewEnd = null; rebuildTrace();
    });
    $$('.trace-toolbar .mini[data-act]').forEach(b => b.onclick = () => cmd(b.dataset.act));
    $('#trace-mode').onchange = $('#trace-result').onchange = () => { traceViewEnd = null; rebuildTrace(); };
    $('#trace-search').placeholder = 'Calls / bodies / PID / errno';
    $('#trace-search').oninput = () => { traceViewEnd = null; scheduleTrace(); };
    $('#trace-older').onclick = () => { traceViewEnd = Math.max(500, (traceViewEnd || traceFilteredCount) - 500); rebuildTrace(); };
    $('#trace-newer').onclick = () => { traceViewEnd = traceViewEnd + 500 >= traceFilteredCount ? null : traceViewEnd + 500; rebuildTrace(); };
    $('#cancel-scan').onclick = () => cmd('cancel_scan');
    $('#trace-export').onclick = async () => {
      const result = await cmdSync('trace_export');
      if (result) { $('#trace-window').textContent = 'Saved: ' + result.path; $('#trace-window').title = result.path; }
    };

    // watch pin buttons (delegated)
    document.addEventListener('click', e => {
      const p = e.target.closest('[data-watchpin]');
      if (p) pinWatch(+p.dataset.watchpin);
    });
    // flag flips (delegated)
    $('#flags').addEventListener('click', e => {
      const f = e.target.closest('.flagbit');
      if (f) cmd('flip_flag', { reg: f.dataset.reg, bit: +f.dataset.bit });
    });

    wireConsole();
    wireContextMenus();
    wireRowActivate();
    wireSplitters();
    wirePaneFocus();

  }

  // Highlight whichever workspace pane was last clicked. CSS can only do this
  // for panes holding a focusable element (:focus-within), which is why disasm /
  // memory / console lit up but registers, stack and the tables never did — so
  // drive it from the click instead, uniformly for every pane.
  function wirePaneFocus() {
    document.addEventListener('mousedown', e => {
      const panel = e.target.closest('#main .panel');
      if (!panel) return;   // clicks on the toolbar/keybar keep the current pane lit
      $$('#main .panel').forEach(p => p.classList.toggle('pane-focus', p === panel));
    });
  }

  function selectBottomTab(name) {
    if (workspace) return workspace.showView(name);
    $$('.tabbody > [id^="tb-"]').forEach(panel => panel.classList.toggle('hidden', panel.id !== 'tb-' + name));
  }

  function selectMemTab(which) {
    if (workspace) return workspace.selectDump(which,true);
    $$('#mem-tabs .tab').forEach(x => x.classList.toggle('active', x.dataset.memtab === which));
    ['memory', 'stack', 'watch1', 'watch2', 'watch3'].forEach(p => $('#' + p).classList.toggle('hidden', p !== which));
    $('#mem-addrbar').classList.toggle('hidden', which !== 'memory');
  }
  // Follow an address in the memory view AND surface it: switch to the Memory
  // sub-tab so the update isn't lost behind the Stack / Watch panes.
  function followMem(addr) {
    if (workspace) return workspace.followMemory(addr);
    selectMemTab('memory');
    return cmd('follow_mem', { addr: addr });
  }

  function followDump(slot,addr) { if (workspace) return workspace.followMemory(addr,slot); return cmd('watch_set',{slot,addr,len:32}); }

  // double-click a disasm line toggles a breakpoint; a table pc row follows it
  function wireRowActivate() {
    $('#disasm').addEventListener('click', e => {
      const row = e.target.closest('.drow'); if (!row) return;
      if (e.target.closest('.bp-gutter')) { if (e.detail < 2) cmd('toggle_bp',{addr:+row.dataset.addr}); return; }
      if (!window.getSelection().isCollapsed) return;   // don't steal a text drag-select
      selectDisasm(+row.dataset.addr);
      if (workspace && e.target.closest('.operand-link')) workspace.operand(e.target.closest('.operand-link'));
      $('#disasm').focus();
    });
    $('#disasm').addEventListener('dblclick', e => {
      const row = e.target.closest('.drow'); if (row && !e.target.closest('.bp-gutter')) { selectDisasm(+row.dataset.addr); if (workspace && e.target.closest('.operand-link')) { workspace.operand(e.target.closest('.operand-link')); workspace.followOperand(); } }
    });
    ['#cs-table', '#th-table', '#mod-table'].forEach(sel => {
      $(sel).addEventListener('dblclick', e => {
        const tr = e.target.closest('tr'); if (tr && tr.dataset.addr) cmd('follow_disasm', { addr: tr.dataset.addr });
      });
    });
    ['#regs','#pinned-regs'].forEach(id => $(id).addEventListener('dblclick', e => { const row=e.target.closest('.rrow'); if (row) editReg(row.dataset.reg,row.dataset.val); }));
    $('#bp-table').addEventListener('dblclick', e => {
      if (workspace) return;
      const tr = e.target.closest('tr'); if (tr && tr.dataset.addr) cmd('follow_disasm', { addr: tr.dataset.addr });
    });
    $('#str-table').addEventListener('dblclick', e => {
      const tr = e.target.closest('tr'); if (tr && tr.dataset.addr) followMem(tr.dataset.addr);
    });
  }

  async function pinWatch(slot) {
    const addr = await promptDialog({ title: 'Pin Watch ' + slot, placeholder: 'address / expression' });
    if (addr === null || !addr.trim()) return;
    const label = await promptDialog({ title: 'Watch ' + slot + ' label (optional)', placeholder: 'label' });
    cmd('watch_set', { slot: slot, addr: addr.trim(), len: 32, label: label || '' });
  }

  // ---- console input: history + Tab completion -----------------------------
  function wireConsole() {
    const inp = $('#cmd'), comp = $('#completions');
    let items = [], sel = -1;
    const hideComp = () => { comp.classList.add('hidden'); items = []; sel = -1; };
    const drawComp = () => {
      comp.innerHTML = items.map((c, i) =>
        `<div class="citem${i === sel ? ' sel' : ''}" data-i="${i}"><span>${esc(c.match)}</span><span class="cdesc">${esc(c.desc || '')}</span></div>`).join('');
      comp.classList.toggle('hidden', !items.length);
    };
    comp.addEventListener('click', e => {
      const it = e.target.closest('.citem'); if (!it) return;
      inp.value = items[+it.dataset.i].cmd; hideComp(); inp.focus();
    });
    inp.addEventListener('keydown', async e => {
      if (!comp.classList.contains('hidden')) {
        if (e.key === 'ArrowDown') { e.preventDefault(); sel = Math.min(sel + 1, items.length - 1); drawComp(); return; }
        if (e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(sel - 1, 0); drawComp(); return; }
        if (e.key === 'Escape') { e.preventDefault(); hideComp(); return; }
        if ((e.key === 'Enter' || e.key === 'Tab') && sel >= 0) { e.preventDefault(); inp.value = items[sel].cmd; hideComp(); return; }
      }
      if (e.key === 'Tab') {
        e.preventDefault();
        const res = await cmdSync('complete', { text: inp.value });
        items = res || []; sel = items.length ? 0 : -1; drawComp(); return;
      }
      if (e.key === 'Enter') {
        const v = inp.value.trim(); if (!v) return;
        echoConsole(v); cmd('run_cmd', { cmd: v });
        cmdHistory.push(v); histIdx = cmdHistory.length; inp.value = ''; hideComp(); return;
      }
      if (e.key === 'ArrowUp') { if (histIdx > 0) { histIdx--; inp.value = cmdHistory[histIdx] || ''; } e.preventDefault(); return; }
      if (e.key === 'ArrowDown') { if (histIdx < cmdHistory.length) { histIdx++; inp.value = cmdHistory[histIdx] || ''; } e.preventDefault(); return; }
    });
    inp.addEventListener('blur', () => setTimeout(hideComp, 150));
  }

  // ===========================================================================
  //  context menus
  // ===========================================================================
  const ctx = $('#ctxmenu');
  function closeCtx() { ctx.classList.add('hidden'); ctx.innerHTML = ''; }
  function showCtx(x, y, items, header) {
    let html = header ? `<div class="cx-header">${esc(header)}</div>` : '';
    items.forEach((it, i) => {
      if (workspace && it.action) it.key=workspace.shortcut(it.action).replace('Mod+','⌘');
      if (it.sep) html += '<div class="cx-sep"></div>';
      else if (it.section) html += `<div class="cx-section">${esc(it.section)}</div>`;
      else html += `<div class="cx-item${it.danger ? ' danger' : ''}" data-i="${i}">`
        + `<span class="cx-check">${it.check ? '✓' : ''}</span>${esc(it.label)}${it.key ? `<span class="cx-key">${esc(it.key)}</span>` : ''}</div>`;
    });
    ctx.innerHTML = html;
    ctx.classList.remove('hidden');
    const w = ctx.offsetWidth, h = ctx.offsetHeight;
    const scale = workspace?.scale() || 1;
    ctx.style.left = Math.max(0, Math.min(x/scale, window.innerWidth/scale - w - 6)) + 'px';
    ctx.style.top = Math.max(0, Math.min(y/scale, window.innerHeight/scale - h - 6)) + 'px';
    ctx.querySelectorAll('.cx-item').forEach(el => el.onclick = () => {
      const it = items[+el.dataset.i]; closeCtx(); if (it && it.fn) it.fn();
    });
  }

  function wireContextMenus() {
    const on = (sel, builder) => $(sel).addEventListener('contextmenu', e => {
      e.preventDefault();
      const items = builder(e);
      if (items && items.length) showCtx(e.clientX, e.clientY, items, items._header);
    });

    on('#disasm', e => {
      const row = e.target.closest('.drow'); if (!row) return [];
      const addr = +row.dataset.addr, oa = opAddr(row, addr);
      selectDisasm(addr);
      return [
        { label: 'Follow operand in Disassembly', fn: () => cmd('follow_disasm', { addr: oa }) },
        { label: 'Find references to selection', action:'references', fn: () => workspace && workspace.references(addr) },
        { label: 'Graph this function', action:'graph', fn: () => workspace && workspace.showView('graph') },
        { label: 'Follow operand in Memory', fn: () => followMem(oa) },
        { sep: 1 },
        { label: 'Toggle breakpoint here', action: 'toggle_bp', fn: () => cmd('toggle_bp', { addr: addr }) },
        { label: 'Set PC to here (jump execution)', fn: () => cmd('set_pc', { addr: addr }) },
        { label: 'Run to cursor', action: 'run_to', fn: () => cmd('run_to', { addr: addr }) },
        { sep: 1 },
        { label: 'Bookmark…', fn: () => workspace.investigation.edit('bookmark',addr) },
        { label: 'Copy module + offset', fn: async () => {
          const r=await analysis('investigation',{operation:'location',address:addr});
          if(r)copy(r.module+'+'+r.offset);
        }},
        { label: 'Copy unslid address', fn: async () => {
          const r=await analysis('investigation',{operation:'location',address:addr});
          if(r)copy(r.unslid);
        }},
        { label: 'Add / edit comment…', action: 'comment', fn: () => editComment(addr) },
        { label: 'Copy address', fn: () => copy(hx(addr)) },
        { sep: 1 },
        { label: 'Follow in Dump 2', fn: () => followDump(1, addr) },
        { label: 'Follow in Dump 3', fn: () => followDump(2, addr) },
        { label: 'Follow in Dump 4', fn: () => followDump(3, addr) }
      ];
    });

    const registerMenu = e => {
      const row = e.target.closest('.rrow'); if (!row) return [];
      const name = row.dataset.reg, val = row.dataset.val, annot = row.dataset.annot || '';
      const items = [
        { label: 'Follow value in Disassembly', fn: () => cmd('follow_disasm', { addr: val }) },
        { label: 'Follow value in Memory', fn: () => followMem(val) },
        { label: 'Breakpoint at value', fn: () => cmd('toggle_bp', { addr: val }) },
        { sep: 1 },
        { label: pinnedRegisters.includes(name) ? 'Unpin register' : 'Pin register', fn: () => {
          pinnedRegisters = pinnedRegisters.includes(name) ? pinnedRegisters.filter(n => n !== name) : [...pinnedRegisters, name];
          if (workspace) workspace.pinChanged(pinnedRegisters); else localStorage.setItem('macdbg-pinned-registers', JSON.stringify(pinnedRegisters)); renderRegs(lastState);
        } },
        { label: 'Edit value…', fn: () => editReg(name, val) },
        { label: 'Copy value', fn: () => copy(val) }
      ];
      if (annot) {
        // The annotation is the dereferenced value (e.g. a C2 domain string);
        // let it be copied — the quoted string on its own, and the full text.
        const q = annot.match(/"([^"]*)"/);
        if (q) items.push({ label: 'Copy dereferenced string', fn: () => copy(q[1]) });
        items.push({ label: 'Copy annotation', fn: () => copy(annot) });
      }
      items.push(
        { sep: 1 },
        { label: 'Follow value in Dump 2', fn: () => followDump(1, val) },
        { label: 'Follow value in Dump 3', fn: () => followDump(2, val) },
        { label: 'Follow value in Dump 4', fn: () => followDump(3, val) }
      );
      return items;
    };
    on('#regs', registerMenu); on('#pinned-regs', registerMenu);

    const hexMenu = e => {
      const row = e.target.closest('.hrow'); if (!row || !row.dataset.addr) return [];
      const addr = +row.dataset.addr, qw = parseQword(row.dataset.hex);
      const items = [
        { label: 'Follow in Disassembly', fn: () => cmd('follow_disasm', { addr: addr }) }
      ];
      if (qw) items.push({ label: 'Follow pointer here (' + qw + ')', fn: () => followMem(qw) });
      items.push(
        { label: 'Edit bytes here…', fn: () => editMem(row, addr, 'hex') },
        { label: 'Edit ASCII here…', fn: () => editMem(row, addr, 'ascii') },
        { sep: 1 },
        { label: 'Set watchpoint on this address…', fn: () => setWatchAt(addr) },
        { label: 'Follow in Dump 2', fn: () => followDump(1, addr) },
        { label: 'Follow in Dump 3', fn: () => followDump(2, addr) },
        { label: 'Follow in Dump 4', fn: () => followDump(3, addr) },
        { sep: 1 },
        { label: 'Copy address', fn: () => copy(hx(addr)) },
        { label: 'Copy row (hex)', fn: () => copy(row.dataset.hex) }
      );
      return items;
    };
    on('#memory', hexMenu); on('#stack', hexMenu);
    ['#watch1', '#watch2', '#watch3'].forEach(sel => $(sel).addEventListener('contextmenu', e => {
      e.preventDefault();
      const slot = +$(sel).dataset.slot;
      let items = hexMenu(e); if (!items.length) items = [];
      items.push({ sep: 1 }, { label: 'Change watch ' + slot + ' length…', fn: () => changeWatchLen(slot) },
        { label: 'Clear watch ' + slot, danger: true, fn: () => cmd('watch_clear', { slot: slot }) });
      showCtx(e.clientX, e.clientY, items);
    }));

    on('#bp-table', e => {
      const tr = e.target.closest('tr'); if (!tr || !tr.dataset.bpid) return [];
      const id = +tr.dataset.bpid;
      return [
        { label: 'Toggle enabled', fn: () => cmd('bp_enable', { id: id }) },
        { label: 'Set condition…', fn: () => editCondition(id) },
        { label: 'Edit commands…', fn: () => editBpCommands(id) },
        { sep: 1 },
        { label: 'Follow in Disassembly', fn: () => cmd('follow_disasm', { addr: tr.dataset.addr }) },
        { label: 'Delete breakpoint', danger: true, fn: () => cmd('bp_delete', { id: id }) }
      ];
    });

    on('#cs-table', e => {
      const tr = e.target.closest('tr'); if (!tr || !tr.dataset.addr) return [];
      return [{ label: 'Follow in Disassembly', fn: () => cmd('follow_disasm', { addr: tr.dataset.addr }) },
      { label: 'Follow in Memory', fn: () => followMem(tr.dataset.addr) },
      { label: 'Copy address', fn: () => copy(tr.dataset.addr) }];
    });
    on('#th-table', e => {
      const tr = e.target.closest('tr'); if (!tr) return [];
      return [{ label: 'Follow PC in Disassembly', fn: () => cmd('follow_disasm', { addr: tr.dataset.addr }) },
      { label: 'Copy tid', fn: () => copy(tr.dataset.tid) }];
    });
    on('#mod-table', e => {
      const tr = e.target.closest('tr'); if (!tr) return [];
      return [{ label: 'Follow base in Memory', fn: () => followMem(tr.dataset.addr) },
      { label: 'Copy base', fn: () => copy(tr.dataset.addr) }];
    });
    on('#str-table', e => {
      const tr = e.target.closest('tr'); if (!tr) return [
        { label: 'Rescan heap/stack for strings', fn: () => cmd('scan_strings') }];
      return [{ label: 'Follow in Memory', fn: () => followMem(tr.dataset.addr) },
      { label: 'Follow in Disassembly', fn: () => cmd('follow_disasm', { addr: tr.dataset.addr }) },
      { label: 'Copy address', fn: () => copy(tr.dataset.addr) },
      { label: 'Copy string', fn: () => copy(tr.dataset.str) },
      { sep: 1 }, { label: 'Rescan heap/stack for strings', fn: () => cmd('scan_strings') }];
    });
    on('#patch-table', e => {
      const tr = e.target.closest('tr'); if (!tr || !tr.dataset.addr) return [];
      return [{ label: 'Follow in Memory', fn: () => followMem(tr.dataset.addr) },
      { label: 'Revert (write original bytes)', fn: () => analysis('patch_action', {operation:'revert',run_id:tr.dataset.run,token:tr.dataset.patchidx}) },
      { label: 'Copy address', fn: () => copy(tr.dataset.addr) }];
    });
    on('#trace-table', e => {
      const tr = e.target.closest('tr');
      const row = tr && traceRows.find(m => String(m.n) === tr.dataset.traceN);
      return [
        row ? { label: 'Inspect call and return', fn: () => openTraceDetails(row) } : null,
        tr && tr.dataset.call ? { label: 'Copy this call', fn: () => copy(tr.dataset.call) } : null,
        row ? { label: 'Copy complete event JSON', fn: () => copy(JSON.stringify(row, null, 2)) } : null,
        tr && tr.dataset.caller ? { label: 'Follow caller in Disassembly', fn: () => cmd('follow_disasm', { addr: tr.dataset.caller }) } : null,
        { label: 'Copy all trace rows', fn: () => copy(traceRows.map(r => `${r.n}\t${r.cat}\t${r.call}`).join('\n')) },
        { label: 'Clear trace', fn: () => cmd('trace_clear') }
      ].filter(Boolean);
    });

    document.addEventListener('click', closeCtx);
    document.addEventListener('scroll', closeCtx, true);
  }

  function parseQword(hexStr) {
    if (!hexStr) return null;
    const t = hexStr.trim().split(/\s+/).slice(0, 8);
    if (t.length < 8 || t.some(x => x.length !== 2)) return null;
    return '0x' + t.reverse().join('');
  }

  // context-menu action helpers (dialogs)
  async function editComment(addr) {
    const cur = commentAt(addr), run_id=lastState.run_id;
    const t = await promptDialog({ title: 'Comment @ ' + hx(addr), value: cur, placeholder: 'comment (empty to clear)' });
    if (t !== null) cmd('comment', { addr: addr, text: t, run_id });
  }
  function commentAt(addr) {
    const rows = (lastState && lastState.disasm) || [];
    const r = rows.find(x => x.addr === addr);
    return r ? (r.note || '') : '';
  }
  async function editReg(name, val) {
    const v = await promptDialog({ title: 'Set ' + name, value: val, placeholder: 'new value (0x… or decimal)' });
    if (v !== null && v.trim()) { if (workspace) workspace.editRegisterValue(name,v.trim()); else cmd('write_reg', { name: name, value: v.trim() }); }
  }
  // Map a hex-view pane back to its state block (memory / stack / watchN).
  function blockForPane(id) {
    if (!lastState) return null;
    if (id === 'memory') return lastState.memory;
    if (id === 'stack') return lastState.stack;
    const m = /^watch(\d)$/.exec(id || '');
    return m ? (lastState.watches || [])[+m[1] - 1] : null;
  }
  // Collect the bytes in [start, start+len) from a rendered block's rows,
  // returning both a hex string and its ASCII rendering for dialog prefill.
  function bytesInRange(block, start, len) {
    const out = [];
    for (const r of (block && block.rows) || []) {
      const toks = (r.hex || '').trim().split(/\s+/);
      for (let j = 0; j < toks.length; j++) {
        const a = r.addr + j;
        if (a >= start && a < start + len && /^[0-9a-fA-F]{2}$/.test(toks[j]))
          out.push([a, parseInt(toks[j], 16)]);
      }
    }
    out.sort((x, y) => x[0] - y[0]);
    return {
      hex: out.map(o => o[1].toString(16).padStart(2, '0')).join(' '),
      ascii: out.map(o => (o[1] >= 32 && o[1] < 127) ? String.fromCharCode(o[1]) : '.').join('')
    };
  }
  // Edit memory from a hex-view row. If a multi-byte region is highlighted
  // (the focus span, e.g. a search hit), edit exactly that; otherwise default
  // to two lines from the clicked row. Prefill with the range's current bytes.
  function editMem(row, clickedAddr, kind) {
    if (workspace) return workspace.editMemoryAt(clickedAddr,kind);
    const pane = row.closest('.hexview');
    const block = pane ? blockForPane(pane.id) : null;
    const width = (block && block.width) || 16;
    let start, len;
    if (block && block.focus && block.focus.len > 1) {
      start = block.focus.addr; len = block.focus.len;
    } else {
      start = clickedAddr; len = width * 2;
    }
    const cur = bytesInRange(block, start, len);
    if (kind === 'hex') editBytes(start, cur.hex); else editAscii(start, cur.ascii);
  }
  async function editBytes(addr, cur) {
    const v = await promptDialog({ title: 'Write bytes @ ' + hx(addr), value: (cur || '').trim(), placeholder: '90 90  or  0x9090' });
    if (v !== null && v.trim()) cmd('write_mem', { addr: addr, bytes: v.trim() });
  }
  async function editAscii(addr, cur) {
    const v = await promptDialog({ title: 'Write ASCII @ ' + hx(addr),
      value: cur || '',
      placeholder: 'text — written as raw bytes from here',
      hint: 'A dot (.) marks a non-printable byte. Overwrites byte-for-byte (UTF-8), not null-terminated.' });
    if (v === null || v === '') return;
    // encode the typed text to bytes and reuse the hex write path
    const bytes = new TextEncoder().encode(v);
    if (!bytes.length) return;
    const hexStr = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join(' ');
    cmd('write_mem', { addr: addr, bytes: hexStr });
  }
  async function setWatchAt(addr) {
    if (workspace) return workspace.editWatchpoint({addr:addr,size:8,access:'write',enabled:true,condition:''});
    const s = await promptDialog({ title: 'Set watchpoint', value: hx(addr), placeholder: 'address', hint: 'Runs `watchpoint set expression`.' });
    if (s !== null && s.trim()) cmd('run_cmd', { cmd: 'watchpoint set expression -- ' + s.trim() });
  }
  async function changeWatchLen(slot) {
    const w = (lastState && lastState.watches || [])[slot - 1];
    if (!w) return;
    const v = await promptDialog({ title: 'Watch ' + slot + ' length', value: String(w.len), placeholder: 'bytes' });
    if (v !== null && v.trim()) cmd('watch_set', { slot: slot, addr: w.addr, len: +v.trim() || 32, label: w.label || '' });
  }
  async function editCondition(id) {
    const v = await promptDialog({ title: 'Breakpoint #' + id + ' condition', placeholder: 'e.g. $x0 == 0  (empty to clear)' });
    if (v !== null) cmd('bp_condition', { id: id, cond: v });
  }
  async function editBpCommands(id) {
    const v = await promptDialog({ title: 'Breakpoint #' + id + ' commands', multiline: true, placeholder: 'one lldb command per line', hint: 'Runs each line when the breakpoint hits.' });
    if (v !== null) cmd('bp_commands', { id: id, commands: v.split('\n').map(s => s).filter(s => s.trim().length) });
  }

  // ===========================================================================
  //  modal dialogs
  // ===========================================================================
  const backdrop = $('#modal-backdrop');
  let modalKeyHandler = null;
  let modalDecision = false;
  let modalPreviousFocus = null;
  function openModal(node, onKey, decision = false) {
    if(backdrop.classList.contains('hidden'))modalPreviousFocus=document.activeElement;
    backdrop.innerHTML = ''; backdrop.appendChild(node); backdrop.classList.remove('hidden');
    node.setAttribute('role','dialog');node.setAttribute('aria-modal','true');node.tabIndex=-1;
    node.setAttribute('aria-label',node.querySelector('.m-head')?.textContent||'Debugger dialog');
    Array.from(backdrop.parentElement.children).forEach(child=>{if(child!==backdrop)child.inert=true;});
    node.addEventListener('keydown',e=>{if(e.key!=='Tab')return;const fields=Array.from(node.querySelectorAll('input,textarea,select,button,[tabindex="0"]')).filter(n=>!n.disabled&&n.offsetParent!==null);if(!fields.length){e.preventDefault();node.focus();return;}const first=fields[0],last=fields[fields.length-1];if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus();}else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus();}});
    queueMicrotask(()=>{if(backdrop.contains(node))(node.querySelector('input:not(:disabled),textarea:not(:disabled),select:not(:disabled),button:not(:disabled)')||node).focus();});
    modalKeyHandler = onKey || null;
    modalDecision = decision;
  }
  function closeModal() { backdrop.classList.add('hidden'); backdrop.innerHTML = ''; modalKeyHandler = null; modalDecision = false;Array.from(backdrop.parentElement.children).forEach(child=>child.inert=false);if(modalPreviousFocus?.isConnected)modalPreviousFocus.focus();modalPreviousFocus=null; }
  backdrop.addEventListener('mousedown', e => { if (e.target === backdrop && !modalDecision) closeModal(); });

  function el(tag, cls, html) { const n = document.createElement(tag); if (cls) n.className = cls; if (html != null) n.innerHTML = html; return n; }

  function promptDialog(opts) {
    return new Promise(resolve => {
      const m = el('div', 'modal');
      m.innerHTML = `<div class="m-head">${esc(opts.title || 'Input')}</div>`;
      const body = el('div', 'm-body');
      const input = opts.multiline ? el('textarea', 'm-input') : el('input', 'm-input');
      if (!opts.multiline) input.type = 'text';
      input.value = opts.value || '';
      input.placeholder = opts.placeholder || '';
      body.appendChild(input);
      if (opts.hint) body.appendChild(el('div', 'm-hint', esc(opts.hint)));
      m.appendChild(body);
      const foot = el('div', 'm-foot');
      const ok = el('button', 'btn primary', 'OK'), cancel = el('button', 'btn', 'Cancel');
      foot.appendChild(cancel); foot.appendChild(ok); m.appendChild(foot);
      const done = v => { closeModal(); resolve(v); };
      ok.onclick = () => done(input.value);
      cancel.onclick = () => done(null);
      openModal(m, e => {
        if (e.key === 'Escape') { e.preventDefault(); done(null); }
        else if (e.key === 'Enter' && (!opts.multiline || e.metaKey || e.ctrlKey)) { e.preventDefault(); done(input.value); }
      });
      setTimeout(() => { input.focus(); input.select && input.select(); }, 30);
    });
  }

  let setup;
  let nextSetup = [];
  let nextStop = 'loader';
  function openDefenses() {
    if (!lastState?.has_process || ['exited','detached'].includes(lastState.process_state)) {
      setup.open({draft:nextSetup,stop:nextStop,chooseStop:true,finish:(keys,stop)=>{nextSetup=keys;nextStop=stop; workspace.toast('Analysis Setup saved for the next launch.');}});
    } else setup.open();
  }

  // ---- exec / fork decision dialogs (from `prompt` events) -----------------
  function openTimingRules() {
    const st = (lastState && lastState.trace_status && lastState.trace_status.defenses) || {};
    const m = el('div', 'modal');
    m.innerHTML = '<div class="m-head">Timing rules</div>';
    const body = el('div', 'm-body');
    body.appendChild(el('p', 'm-hint', 'Use a verified timing decision in the main executable. Disable Timing rules before editing. Addresses are current load addresses; rules save relative offsets.'));
    for (const rule of st.timing_rules || []) {
      const row = el('div', 'm-hint');
      row.appendChild(el('span', 'mono', esc(rule.name + ' · +' + hx(rule.offset) + ' · '
        + (rule.register ? rule.register + ' = ' + rule.value + ' · mask ' + rule.mask
          : 'redirect +' + hx(rule.redirect_offset)))));
      const remove = el('button', 'btn', 'Remove'); remove.disabled = !!st.anti_timing;
      remove.onclick = () => { cmd('timing_rule_remove', { name: rule.name }); openDefenses(); };
      row.appendChild(remove); body.appendChild(row);
    }
    const fields = {};
    for (const [key, label, value] of [
      ['name', 'Rule name', 'timing-result'],
      ['addr', 'Instruction address', selDisasm == null ? '' : hx(selDisasm)],
      ['register', 'Register (x0–x30 or w0–w30)', 'w0'],
      ['value', 'Value', '0'],
      ['mask', 'Bit mask (optional; other bits are preserved)', ''],
      ['redirect', 'Redirect address (optional; replaces register action)', '']
    ]) {
      const input = el('input', 'm-input'); input.type = 'text'; input.value = value;
      input.disabled = !!st.anti_timing; input.setAttribute('aria-label', label);
      body.appendChild(el('label', 'm-hint', label)); body.appendChild(input); fields[key] = input;
    }
    m.appendChild(body);
    const foot = el('div', 'm-foot');
    const back = el('button', 'btn', 'Back'); back.onclick = openDefenses;
    const add = el('button', 'btn', 'Add rule'); add.disabled = !!st.anti_timing;
    add.onclick = () => {
      const args = { name: fields.name.value.trim(), addr: fields.addr.value.trim() };
      if (fields.redirect.value.trim()) args.redirect = fields.redirect.value.trim();
      else {
        args.register = fields.register.value.trim(); args.value = fields.value.value.trim();
        if (fields.mask.value.trim()) args.mask = fields.mask.value.trim();
      }
      cmd('timing_rule_add', args); openDefenses();
    };
    foot.appendChild(back); foot.appendChild(add); m.appendChild(foot);
    openModal(m, e => { if (e.key === 'Escape') openDefenses(); });
  }

  function onPrompt(m) {
    pendingPrompt = m;
    $('#pending-review').classList.remove('hidden');
    const inspect = () => {
      closeModal();
      if (m.caller) cmd('follow_disasm',{addr:m.caller});
      else workspace.showView('cpu');
    };
    const inspectButton = () => {
      const button = el('button','btn',m.caller ? 'Inspect caller' : 'Inspect CPU');
      button.onclick = inspect;
      return button;
    };
    if (m.kind === 'exec') {
      const osa = /^OSA/.test(m.name || '');
      const dlg = el('div', osa ? 'modal modal-script' : 'modal');
      const content = m.script_content;
      const saved = m.raw_path
        ? (m.content_path ? `<div class="m-hint">Readable content: <span class="mono">${esc(m.content_path)}</span></div>` : '')
          + `<div class="m-hint">Original bytes (${m.raw_bytes}): <span class="mono">${esc(m.raw_path)}</span></div>`
          + (m.content_error ? `<div class="m-hint c-red">${esc(m.content_error)}</div>` : '')
        : (m.dump_result ? `<div class="m-hint">${esc(m.dump_result)}</div>` : '');
      dlg.innerHTML = `<div class="m-head">${osa ? 'AppleScript / OSA execution intercepted' : 'exec intercepted'} <span class="m-sub">${esc(m.name)}</span></div>`
        + `<div class="m-body">${saved}`
        + (m.dump_error ? `<div class="m-hint c-red">${esc(m.dump_error)}</div>` : '')
        + (content ? `<div class="m-hint">${esc(content.note)}</div>` : '')
        + `<pre class="mono script-content" style="white-space:pre-wrap;word-break:break-word">${esc(content ? content.text : (m.cmd || ''))}</pre>`
        + (content && content.truncated ? '<div class="m-hint">Preview truncated. Dump saves the full recovered text.</div>' : '')
        + (m.metadata ? `<details class="m-hint"><summary>Capture details</summary><pre class="mono" style="white-space:pre-wrap">${esc(JSON.stringify(m.metadata, null, 2))}</pre></details>` : '')
        + (m.caller ? `<div class="m-hint">caller @ ${hx(m.caller)}</div>` : '') + '</div>';
      const foot = el('div', 'm-foot');
      const mk = (lbl, dec, cls) => { const b = el('button', 'btn ' + (cls || ''), lbl); b.onclick = () => { cmd('decide_exec', { decision: dec, token: m.token }); if (dec !== 'dump') closeModal(); }; return b; };
      foot.appendChild(inspectButton());
      foot.appendChild(mk('Block', 'block', 'danger'));
      foot.appendChild(mk(osa ? 'Dump content + raw' : 'Dump payload', 'dump'));
      foot.appendChild(mk(osa ? 'Fake success (empty result)' : 'Fake success', 'fake'));
      foot.appendChild(mk('Allow (run)', 'allow', 'primary'));
      dlg.appendChild(foot);
      openModal(dlg, e => { if (e.key === 'Escape') { e.preventDefault(); closeModal(); } }, true);
    } else if (m.kind === 'fork') {
      const dlg = el('div', 'modal');
      dlg.innerHTML = `<div class="m-head">fork intercepted <span class="m-sub">${esc(m.name)}</span></div>`
        + `<div class="m-body">Follow the parent (real fork, child runs untraced) or enter the child path in-process?`
        + (m.caller ? `<div class="m-hint">caller @ ${hx(m.caller)}</div>` : '') + '</div>';
      const foot = el('div', 'm-foot');
      const mk = (lbl, dec, cls) => { const b = el('button', 'btn ' + (cls || ''), lbl); b.onclick = () => { cmd('decide_fork', { decision: dec, token:m.token }); closeModal(); }; return b; };
      foot.appendChild(inspectButton());
      foot.appendChild(mk('Stay in parent', 'parent'));
      foot.appendChild(mk('Enter child', 'child', 'primary'));
      dlg.appendChild(foot);
      openModal(dlg, e => { if (e.key === 'Escape') { e.preventDefault(); closeModal(); } }, true);
    }
  }

  // ---- attach picker -------------------------------------------------------
  async function openAttach() {
    const procs = await cmdSync('list_processes') || [];
    const m = el('div', 'modal');
    m.innerHTML = '<div class="m-head">Attach to Process</div>';
    const body = el('div', 'm-body');
    const filter = el('input', 'm-input pick-filter'); filter.placeholder = 'filter by name or pid';
    const list = el('div', 'pick-list');
    body.appendChild(filter); body.appendChild(list); m.appendChild(body);
    const foot = el('div', 'm-foot'); const cancel = el('button', 'btn', 'Cancel'); cancel.onclick = closeModal; foot.appendChild(cancel); m.appendChild(foot);
    let sel = 0, shown = procs;
    const draw = () => {
      list.innerHTML = shown.slice(0, 400).map((p, i) =>
        `<div class="pick-row${i === sel ? ' sel' : ''}" data-i="${i}"><span class="pk-pid">${p.pid}</span><span>${esc(p.name)}</span></div>`).join('');
      list.querySelectorAll('.pick-row').forEach(r => r.onclick = () => { cmd('attach', { pid: shown[+r.dataset.i].pid }); closeModal(); });
    };
    filter.oninput = () => {
      const q = filter.value.toLowerCase();
      shown = procs.filter(p => String(p.pid).includes(q) || p.name.toLowerCase().includes(q)); sel = 0; draw();
    };
    openModal(m, e => {
      if (e.key === 'Escape') closeModal();
      else if (e.key === 'ArrowDown') { sel = Math.min(sel + 1, shown.length - 1); draw(); e.preventDefault(); }
      else if (e.key === 'ArrowUp') { sel = Math.max(sel - 1, 0); draw(); e.preventDefault(); }
      else if (e.key === 'Enter' && shown[sel]) { cmd('attach', { pid: shown[sel].pid }); closeModal(); }
    });
    draw(); setTimeout(() => filter.focus(), 30);
  }

  // ---- command palette -----------------------------------------------------
  function openPalette() { if (workspace) return workspace.openActions(); return openLLDBPalette(); }
  function openLLDBPalette() {
    const m = el('div', 'modal');
    m.innerHTML = '<div class="m-head">Command Palette <span class="m-sub">lldb — Enter to run</span></div>';
    const body = el('div', 'm-body');
    const input = el('input', 'm-input pick-filter'); input.placeholder = 'type an lldb command…';
    const list = el('div', 'pick-list'); body.appendChild(input); body.appendChild(list); m.appendChild(body);
    let items = [], sel = 0;
    const draw = () => {
      list.innerHTML = items.slice(0, 200).map((c, i) =>
        `<div class="pick-row${i === sel ? ' sel' : ''}" data-i="${i}"><span>${esc(c.match)}</span><span class="cdesc dim">${esc(c.desc || '')}</span></div>`).join('');
      list.querySelectorAll('.pick-row').forEach(r => r.onclick = () => { input.value = items[+r.dataset.i].cmd; input.focus(); });
    };
    let timer = null;
    input.oninput = () => {
      clearTimeout(timer);
      timer = setTimeout(async () => { items = await cmdSync('complete', { text: input.value }) || []; sel = 0; draw(); }, 120);
    };
    const run = () => { const v = (sel >= 0 && items[sel]) ? items[sel].cmd : input.value; if (v && v.trim()) { echoConsole(v.trim()); cmd('run_cmd', { cmd: v.trim() }); } closeModal(); };
    openModal(m, e => {
      if (e.key === 'Escape') closeModal();
      else if (e.key === 'ArrowDown') { sel = Math.min(sel + 1, items.length - 1); draw(); e.preventDefault(); }
      else if (e.key === 'ArrowUp') { sel = Math.max(sel - 1, 0); draw(); e.preventDefault(); }
      else if (e.key === 'Enter') { run(); e.preventDefault(); }
    });
    setTimeout(() => input.focus(), 30);
  }

  // ===========================================================================
  //  resizable splitters
  // ===========================================================================
  function wireSplitters() {
    $$('.splitter').forEach(sp => {
      const horiz = sp.classList.contains('split-v');   // vertical bar → drag on X
      sp.addEventListener('mousedown', e => {
        const prev = sp.previousElementSibling; if (!prev) return;
        e.preventDefault();
        const rect = prev.getBoundingClientRect();
        const start = horiz ? e.clientX : e.clientY;
        const startSize = horiz ? rect.width : rect.height;
        sp.classList.add('dragging'); document.body.classList.add('resizing');
        const mv = ev => {
          const d = (horiz ? ev.clientX : ev.clientY) - start;
          prev.style.flex = '0 0 ' + Math.max(60, startSize + d) + 'px';
        };
        const up = () => {
          document.removeEventListener('mousemove', mv); document.removeEventListener('mouseup', up);
          sp.classList.remove('dragging'); document.body.classList.remove('resizing');
        };
        document.addEventListener('mousemove', mv); document.addEventListener('mouseup', up);
      });
    });
  }

  // ===========================================================================
  //  ui action relay (native menu → dialog)
  // ===========================================================================
  function handleUiAction(action, message = {}) {
    if (workspace && action === 'zoom') return workspace.zoomBy(message.step);
    if (workspace && action === 'view') return workspace.showView(message.view);
    if (action === 'return_pc') return cmd('snap_pc');
    if (workspace && action === 'toggle_sidebar') return $('#sidebar-toggle').click();
    if (workspace && action === 'focus_view') return $('#focus-view').click();
    if (action === 'fork_setup') return setup.open({section:'Processes'});
    if (action === 'lldb_palette') return openLLDBPalette();
    if (action === 'launch') return openLaunch(message.path);
    if (action === 'open') return chooseTarget();
    ({ attach: openAttach, defenses: openDefenses, palette: openPalette, find: findInMemory,
      goto: focusGoto, trace_filter: () => selectBottomTab('trace') }[action] || (() => { }))();
  }

  // ===========================================================================
  //  global keys
  // ===========================================================================
  function closeTopLayer() {
    if (!backdrop.classList.contains('hidden')) { if (modalKeyHandler) return false; closeModal(); return true; }
    if (!ctx.classList.contains('hidden')) { closeCtx(); return true; }
    return false;
  }
  function wireKeys() {
    // Keep zoom available in dialogs and inline editors as well as CPU panes.
    window.addEventListener('keydown', e => {
      const step = window.MacdbgWorkspaceModel.zoomShortcut(e);
      if (!workspace || step === null) return;
      e.preventDefault();
      e.stopPropagation();
      closeCtx();
      workspace.zoomBy(step);
    }, true);
    document.addEventListener('keydown', e => {
      // ⌘/Ctrl+C copies the current text selection (the native Edit menu is off)
      if ((e.metaKey || e.ctrlKey) && (e.key === 'c' || e.key === 'C')) {
        if (workspace && e.target.closest('#memory') && workspace.copySelection()) {e.preventDefault();return;}
        const sel = window.getSelection ? String(window.getSelection()) : '';
        if (sel) copy(sel);
        return;
      }
      if (modalKeyHandler) { modalKeyHandler(e); return; }
      if (e.key === 'Escape') { if (closeTopLayer()) { e.preventDefault(); return; } }
      if (workspace?.handleKey(e)) e.preventDefault();
    });
  }

  // ---- clock ---------------------------------------------------------------
  function tick() {
    const s = Math.floor((Date.now() - startTime) / 1000);
    const h = String(Math.floor(s / 3600)).padStart(2, '0');
    const m = String(Math.floor(s / 60) % 60).padStart(2, '0');
    const sec = String(s % 60).padStart(2, '0');
    $('#st-time').textContent = `${h}:${m}:${sec}`;
  }

  // ---- analysis workspace --------------------------------------------------
  const analysis = (action, args) => cmdSync('analysis', {action, ...(args || {})});
  function analysisDialog(title, content) {
    const m = el('div', 'modal modal-trace');
    m.appendChild(traceText('div','m-head',title));
    const body = el('div','m-body'); body.appendChild(content); m.appendChild(body);
    const foot = el('div','m-foot'), close = el('button','btn','Close');
    close.onclick = closeModal; foot.appendChild(close); m.appendChild(foot);
    openModal(m,e => { if (e.key === 'Escape') closeModal(); });
    return {m,body,foot};
  }
  function renderAnalysis(st) {
    $('#context-label').textContent=st.thread_id?'TID '+st.thread_id+' · '+(st.frame_index?'Inspecting #'+st.frame_index+' · live PC '+hx(st.pc):'Live #0'):'';
    $('#context-live').classList.toggle('hidden',!st.frame_index);
    $('#context-live').onclick=()=>inspectContext(st.thread_id);
    $('#activity-export').disabled=!st.run_id;
    $('#notes-open').disabled=!st.run_id;
    const coverage=st.scan||{};
    $('#scan-coverage').textContent=coverage.reason?'Last scan · PID '+coverage.pid+' · stop '+coverage.stop_id+' · '+coverage.bytes_scanned.toLocaleString()+' bytes · '+coverage.reason+' · '+coverage.skipped_regions+' skipped · '+coverage.read_errors+' errors':'';
    const warning=(st.restart_warnings||[]).join(' ');
    $('#run-warning').textContent=warning||(st.simulation?'Network simulation active':'');
    $('#run-warning').title=warning;
    $('#strings-rescan').onclick=()=>cmd('scan_strings',{encoding:$('#string-encoding').value});
    $('#stop-explanation').textContent = st.stop ? st.stop.text.replace(/^\[stop\] /,'')
      : st.process_state === 'running' ? 'Running' : st.process_state === 'exited' ? 'Exited · code '+st.exit_code : 'No stopped process';
    if (st.before_initializers) $('#stop-explanation').textContent = 'Before initializers — arm startup defenses or queue entry defenses';
    else if (st.at_entry) $('#stop-explanation').textContent = 'Main entry · ' + hx(st.pc) + ' · ready to configure or continue';
    else if (st.stop && st.stop.thread_id) $('#stop-explanation').textContent += ' · thread ' + st.stop.thread_id;
    $('#continue-entry').classList.toggle('hidden', !st.before_initializers);
    $('#defense-summary').textContent = st.has_process && !['detached','exited'].includes(st.process_state)
      ? 'Analysis Setup · '+window.MacdbgSetup.readiness(st) : 'Analysis Setup';
    refreshActivity();
    const memory = st.memory_analysis || {};
    $('#monitor-memory').textContent = memory.enabled ? 'Stop tracking changes' : 'Track executable changes';
    $('#disarm-guard').disabled = !memory.guard;
    $('#memory-coverage').textContent = memory.enabled ? memory.coverage : 'Select a region to inspect it. Execution guards temporarily remove execute permission.';
    const select = $('#memory-baseline'), chosen = select.value;
    select.innerHTML = (memory.snapshots || []).map(s => `<option value="${s.id}">#${s.id} ${esc(s.label)} · ${hx(s.addr)}</option>`).join('');
    if ([...select.options].some(o => o.value === chosen)) select.value = chosen;
    $('#compare-memory').disabled = !select.options.length;
    $('#memory-width').value = String(st.memory_width || 16);
  }
  async function refreshRegions() {
    const run_id=lastState?.run_id;
    const result = await analysis('memory_map'); if (!result || run_id!==lastState?.run_id) return;
    $('#regions-table').innerHTML = '<thead><tr><th>Base</th><th>Size</th><th>Access</th><th>Image / actions</th></tr></thead><tbody>'
      + result.regions.map((r,i) => `<tr data-region="${i}"><td>${hx(r.base)}</td><td>${hx(r.size)}</td><td>${esc(r.permissions)}</td><td><span class="region-name" title="${esc(r.name || 'anonymous')}">${esc(r.name || 'anonymous')}</span> <button class="mini" data-memory="${i}">Inspect</button> ${r.protection & 1 ? `<button class="mini" data-find-region="${i}">Find</button> <button class="mini" data-region-strings="${i}">Strings</button>`:''} ${r.protection & 4 ? ` <button class="mini" data-guard="${i}">Break on first execution</button> <button class="mini" data-svc="${i}" title="Scan the first 256 KiB of this live region; use hardware breakpoints">Scan inline syscalls</button>`:''}</td></tr>`).join('')+'</tbody>';
    $$('[data-memory]', $('#regions-table')).forEach(b => b.onclick = () => followMem(result.regions[+b.dataset.memory].base));
    $$('[data-find-region]').forEach(b=>b.onclick=async()=>{
      const r=result.regions[+b.dataset.findRegion];
      const text=await promptDialog({title:'Search '+hx(r.base)+' – '+hx(r.end),placeholder:'UTF-8 text or 0x… hex'});
      if(text)cmd('search',{addr:r.base,size:r.size,text,run_id});
    });
    $$('[data-region-strings]').forEach(b=>b.onclick=()=>{
      const r=result.regions[+b.dataset.regionStrings];
      workspace.showView('strings');
      cmd('scan_strings',{addr:r.base,size:r.size,encoding:$('#string-encoding').value,run_id});
    });
    $$('[data-svc]', $('#regions-table')).forEach(b => b.onclick = async () => { const r = result.regions[+b.dataset.svc]; const scan = await analysis('scan_syscalls',{addr:r.base,size:Math.min(r.size,256*1024)}); if (scan) appendConsole('Live syscall scan: '+scan.sites+' sites in '+scan.bytes_scanned+' bytes',false); });
    $$('[data-guard]', $('#regions-table')).forEach(b => b.onclick = async () => { b.disabled = true; await analysis('execution_guard',{addr:result.regions[+b.dataset.guard].base}); await refreshRegions(); });
  }
  async function snapshotMemory() {
    if (!lastState || !lastState.memory) return;
    const size = await promptDialog({title:'Snapshot memory and strings', value:'256', hint:'1 byte to 1 MiB. Captures the current Memory address; keeps the latest eight snapshots.'});
    if (size === null) return;
    const result = await analysis('memory_snapshot',{addr:lastState.memory.follow,size:size.trim(),label:'Memory snapshot'});
    if (result) { $('#memory-baseline').value = String(result.id); appendConsole('Snapshot #'+result.id+' · '+result.size+' bytes · '+result.strings.length+' strings',false); }
  }
  async function compareMemory() {
    const result = await analysis('memory_compare',{id:$('#memory-baseline').value}); if (!result) return;
    const content = el('div','');
    content.appendChild(traceText('p','m-hint',result.changed_bytes+' changed bytes'+(result.complete ? '' : ' · current memory is partially unreadable')));
    const table = el('table','grid');
    table.innerHTML = '<thead><tr><th>Address</th><th>Before</th><th>After</th></tr></thead><tbody>'
      + result.changes.map(c => `<tr><td>${esc(c.addr)}</td><td>${esc(c.before)}</td><td class="c-green">${esc(c.after)}</td></tr>`).join('')+'</tbody>';
    content.appendChild(table);
    content.appendChild(traceText('h4','','New or changed strings'));
    content.appendChild(traceText('pre','mono trace-content',result.strings_added.map(s => s.addr+' '+s.text).join('\n') || '(none)'));
    content.appendChild(traceText('h4','','Removed strings'));
    content.appendChild(traceText('pre','mono trace-content',result.strings_removed.map(s => s.addr+' '+s.text).join('\n') || '(none)'));
    analysisDialog('Memory comparison · snapshot #'+result.id,content);
  }
  async function openTraceConfiguration() {
    const config = await analysis('tracer_config'); if (!config) return;
    const content = el('div','');
    const budget = config.hardware_budget || {};
    content.innerHTML = `<p class="m-hint">Hardware sites: ${esc(budget.used || 0)} / ${esc(budget.capacity || '?')} used. Two slots are reserved for return/step observations. Disable tracing before changing configuration.</p>`
      + '<label class="m-hint">Preset<select class="m-input" id="trace-preset"><option value="all">All APIs (software)</option>'+Object.keys(config.presets).map(k => `<option>${esc(k)}</option>`).join('')+'<option value="custom">Custom API list</option></select></label>'
      + '<label class="m-hint">Exact API names, comma separated<input class="m-input" id="trace-hooks"></label>'
      + '<label><input type="checkbox" id="trace-hardware"> Hardware entry breakpoints</label><br>'
      + '<label><input type="checkbox" id="trace-returns"> Capture returns and read/decrypted buffers</label>'
      + '<p class="m-hint">Return hooks use hardware breakpoints. Unavailable captures are labelled on their entry event. Read buffers are capped at 256 KiB.</p>';
    content.appendChild(el('p','m-hint',config.coverage || ''));
    const dialog = analysisDialog('Trace configuration',content);
    const presets = $('#trace-preset'), hooks = $('#trace-hooks');
    hooks.value = (config.hooks || []).join(', '); presets.value = config.hooks ? 'custom':'all';
    $('#trace-hardware').checked = config.hardware; $('#trace-returns').checked = config.returns;
    presets.onchange = () => { hooks.value = (config.presets[presets.value] || []).join(', '); };
    $('#trace-hardware').onchange = () => { if ($('#trace-hardware').checked && presets.value === 'all') { presets.value = 'file'; presets.onchange(); } };
    const save = el('button','btn primary','Apply'); save.disabled = !!(lastState && lastState.trace_status.on);
    save.onclick = async () => { const result = await analysis('tracer_config',{hooks:hooks.value.trim() ? hooks.value.split(',').map(v => v.trim()).filter(Boolean) : null, hardware:$('#trace-hardware').checked,returns:$('#trace-returns').checked}); if (result) closeModal(); };
    dialog.foot.prepend(save);
  }
  function openIdentityProfile() {

    const profile = (lastState || {}).identity_profile || {};
    const content = el('div','');
    content.innerHTML = '<p class="m-hint">Preserve identity keeps the real model, CPU, UUID and serial for hardware-bound licensing. Debugger/environment concealment remains available. Spoof mode uses the same UUID across supported sysctl and IOKit queries.</p>'
      + '<label>Identity mode<select class="m-input" id="identity-mode"><option value="preserve">Preserve real machine identity</option><option value="spoof">Use spoofed identity</option></select></label>'
      + ['model','cpu','uuid','serial'].map(k => `<label>${esc(k)}<input class="m-input" id="identity-${k}" value="${esc(profile[k] || '')}"></label>`).join('');
    const dialog = analysisDialog('Machine identity profile',content);
    $('#identity-mode').value = profile.mode || 'spoof';
    const save = el('button','btn primary','Apply profile');
    save.disabled = !!(lastState && lastState.trace_status.defenses.analysis_cloak);
    if (save.disabled) content.prepend(traceText('p','m-hint c-red','Disable Analysis cloak before editing identity.'));
    save.onclick = async () => { const values = {}; ['mode','model','cpu','uuid','serial'].forEach(k => values[k] = $('#identity-'+k).value); if (await analysis('identity_profile',values)) closeModal(); };
    dialog.foot.prepend(save);
  }
  function wireAnalysis() {
    $('#continue-entry').onclick = () => cmd('continue_entry');
    $('#defense-summary').onclick = openDefenses;
    $('#memory-width').onchange = () => cmd('view_options',{memory_width:+$('#memory-width').value});
    $('#snapshot-memory').onclick = snapshotMemory; $('#compare-memory').onclick = compareMemory;
    $('#refresh-regions').onclick = refreshRegions;
    $('#pending-review').onclick = () => { if (pendingPrompt) onPrompt(pendingPrompt); };
    $('#monitor-memory').onclick = async () => { await analysis('memory_monitor',{enabled:!(lastState.memory_analysis || {}).enabled}); await refreshRegions(); };
    $('#disarm-guard').onclick = async () => { await analysis('execution_guard',{enabled:false}); await refreshRegions(); };
    $('#configure-trace').onclick = openTraceConfiguration;
  }

  // ---- boot ----------------------------------------------------------------
  function captureTool(name) {
    if (name==='activity') return {activity:activity.capture()};
    if (name==='trace') return {end:traceViewEnd,categories:{...traceFilter}};
    return {};
  }
  function restoreTool(item) {
    if(item.activity)activity.restore(item.activity);
    if(item.categories){
      traceViewEnd=item.end;
      Object.assign(traceFilter,item.categories);
      $$('.tt-filter input').forEach(cb=>cb.checked=traceFilter[cb.closest('.tt-filter').dataset.cat]);
    }
  }
  function boot() {
    window.MacdbgShell.build();
    setup = window.MacdbgSetup.create({cmd,open:openModal,close:closeModal,state:()=>lastState,
      identity:openIdentityProfile,timing:openTimingRules,target:()=>$('#menu-target').textContent});
    const canFollow = pid => lastState?.process_state === 'stopped' && (!pid || Number(pid) === lastState.process_id);
    activity = window.MacdbgActivity({esc, canFollow, inspectTrace:openTraceDetails, follow:(addr,pid) => {
      if (!canFollow(pid)) {
        workspace.toast('Pause the recorded process to inspect this address.'); return;
      }
      cmd('follow_disasm',{addr});
    }});
    wireChrome();
    wireKeys();
    wireAnalysis();
    workspace = window.MacdbgWorkspace.create({cmd,cmdSync,copy,esc,hx,captureTool,restoreTool,analysis,analysisDialog,promptDialog,closeModal,
      state:()=>lastState,selected:()=>selDisasm,select:selectDisasm,doAct,editComment,findInMemory,focusGoto,
      openDefenses,chooseTarget,openLaunch,refreshActivity,refreshRegions,rebuildTrace,rawPalette:openLLDBPalette,
      recenter:()=>{const row=$('#disasm .drow[data-addr="'+(selDisasm==null?(lastState&&lastState.pc):selDisasm)+'"]');if(row&&row.offsetParent!==null)row.scrollIntoView({block:'center'});},
      setPins:pins=>{pinnedRegisters=pins;if(lastState)renderRegs(lastState);}});
    workspace.mount();
    setStatus('none', 0, null);
    setInterval(tick, 1000);
    connect();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();
