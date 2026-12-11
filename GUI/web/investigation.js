/* Run comparison and analyst notes. Treat every target-provided field as text. */
(function () {
  'use strict';
  window.MacdbgInvestigation = function (u) {
    const $ = id => document.getElementById(id);
    const run = (operation, args={}) => u.analysis('investigation', {
      operation, run_id:u.state()?.run_id, ...args
    });
    const left = $('run-left'), right = $('run-right');
    let generation = 0;

    async function saved(result) {
      if (!result) return;
      const dialog = u.dialog('Saved locally', '<p class="file-path">'+u.esc(result.path)+'</p>');
      u.button(dialog.foot, 'Copy path', () => u.copy(result.path));
    }

    async function compare(offset=0) {
      const token = ++generation, body = $('run-changes');
      body.replaceChildren();
      $('run-next').disabled = $('run-previous').disabled = true;
      if (!left.value || !right.value || left.value === right.value) {
        $('run-summary').textContent = 'Select two different runs to compare their observations.';
        return;
      }
      $('run-summary').textContent = 'Reading both complete logs…';
      const result = await run('compare', {left:left.value, right:right.value, offset});
      if (token !== generation) return;
      if (!result) {
        $('run-summary').textContent = 'Comparison failed. See the console.';
        return;
      }
      const end = offset + result.changes.length;
      $('run-summary').textContent = (result.same_sample?'Same SHA-256':'Different or unknown sample hashes') +
        ' · '+result.baseline_count+' vs '+result.comparison_count+' observations · ' +
        (!result.baseline_count && !result.comparison_count ? 'No comparable events captured' : result.total ? (offset+1)+'–'+end+' of '+result.total+' differences' : 'No differences in recorded observations');
      $('run-next').disabled = end >= result.total;
      $('run-previous').disabled = !offset;
      $('run-next').onclick = () => compare(end);
      $('run-previous').onclick = () => compare(Math.max(0,offset-200));
      for (const row of result.changes) {
        const tr = body.insertRow();
        for (const key of ['category','outcome','subject','before','after']) {
          tr.insertCell().textContent = row[key];
        }
        tr.className = row.after > row.before ? 'run-increase' : 'run-decrease';
      }
    }

    async function refresh() {
      const token = ++generation;
      const result = await run('list');
      if (!result || token !== generation) return;
      const current = u.state()?.run_id;
      for (const select of [right,left]) {
        const previous = select.value;
        select.replaceChildren();
        for (const item of result.runs) {
          const label = (current===item.id?'Current · ':'') + item.binary.split('/').pop() +
            ' · ' + item.started.slice(0,19).replace('T',' ')+' UTC · '+item.id.slice(0,8);
          select.add(new Option(label,item.id));
        }
        if (result.runs.some(r=>r.id===previous)) select.value = previous;
        else if (select===right && current) select.value = current;
        else if (select===left && result.runs.length>1) {
          select.value = result.runs.find(item=>item.id!==right.value).id;
        }
      }
      $('run-export').disabled = !right.value;
      compare();
    }

    async function edit(kind, address, value='') {
      const identity = u.state()?.run_id;
      const text = await u.promptDialog({title:kind==='bookmark'?'Bookmark':'Comment', value,
        placeholder:'Leave blank to remove'});
      if (text !== null && await run('annotate',{kind,address,text,run_id:identity})) showNotes();
    }

    async function showNotes() {
      const result = await run('notes');
      if (!result) return;
      const dlg = u.dialog('Comments and bookmarks',
        '<p class="m-hint">Locations use the image UUID and offset. Import merges matching notes by location and type.</p>'+
        '<table class="grid"><thead><tr><th>Kind</th><th>Module + offset</th><th>Note</th><th></th></tr></thead><tbody id="notes-list"></tbody></table>');
      if (!result.notes.length) $('notes-list').insertRow().insertCell().textContent = 'No notes yet';
      for (const note of result.notes) {
        const row = $('notes-list').insertRow();
        row.insertCell().textContent = note.kind;
        const location = note.module+'+'+note.offset;
        const go = u.button(row.insertCell(),location,()=>{
          u.closeModal();
          u.cmd('follow_disasm',{addr:note.address});
        },'mini');
        go.disabled = !note.address || !u.paused();
        row.insertCell().textContent = note.text;
        u.button(row.insertCell(),'Edit',()=>edit(note.kind,note.address,note.text),'mini').disabled=go.disabled;
      }
      u.button(dlg.foot,'Bookmark selection',()=>edit('bookmark',u.address()),'btn').disabled=!u.paused();
      u.button(dlg.foot,'Export notes',async()=>saved(await run('notes_export')));
      u.button(dlg.foot,'Import notes…',async()=>{
        const path = await u.promptDialog({title:'Merge notes from this sample',placeholder:'Absolute path to notes JSON'});
        if (path && await run('notes_import',{path})) showNotes();
      }).disabled=!u.paused();
    }

    left.onchange = right.onchange = () => compare();
    $('run-refresh').onclick = refresh;
    $('run-export').onclick = async()=>saved(await run('export',{id:right.value}));
    $('notes-open').onclick = showNotes;
    $('activity-export').onclick = async()=>saved(await run('export'));
    return {refresh, showNotes, edit};
  };
})();
