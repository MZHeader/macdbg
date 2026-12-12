(function () {
  'use strict';
  const sections = {
    Preset: [],
    Visibility: [
      ['analysis_cloak', 'Analysis cloak', 'Environment, parent identity, VM files and hardware, images and text integrity.'],
      ['deny_attach', 'Defeat PT_DENY_ATTACH', 'ptrace and inline syscall coverage.'],
      ['mach', 'Mach exception ports', 'Conceal debugger exception ports.'],
      ['flag_scrubs', 'Debugger flags', 'P_TRACED and CS_DEBUGGED.'],
      ['parent', 'Parent identity', 'Scrub the debugger name from KERN_PROC.'],
      ['sigtrap', 'Forward self-traps', 'Deliver the target’s self-trap to its SIGTRAP handler.'],
      ['auto_clock', 'Hide debugger pauses', 'Automatic clocks and ARM counters.'],
      ['anti_timing', 'Timing rules', 'Apply configured timing decisions.']
    ],
    Processes: [
      ['pause_on_exit','Pause before exit','Stop once per run at a supported exit or abort call. Inspect the caller before continuing.'],
      ['exec_sandbox','Intercept execution','Block intercepted launches and scripts unless prompting is enabled.'],
      ['exec_interactive','Prompt on execution','Choose an outcome for each intercepted execution.'],
      ['fork_identity','Intercept forks','Run the child path in the current process.'],
      ['fork_interactive','Prompt on fork','Choose the parent or child path at the fork.']
    ]
  };
  const members = {analysis_cloak:['analysis_cloak'],deny_attach:['anti_ptrace','direct_syscall_scan'],
    mach:['anti_mach_ports'],flag_scrubs:['anti_sysctl','anti_csops'],parent:['anti_parent'],sigtrap:['anti_sigtrap']};
  const parents = {exec_interactive:'exec_sandbox',fork_interactive:'fork_identity'};
  const entryOnly = ['analysis_cloak','auto_clock'];
  const allKeys = Object.values(sections).flat().map(row=>row[0]).concat('all_anti','fork_trace','hw_bps','tracer_hw');
  function problems(state) {
    const d = state?.trace_status?.defenses || {};
    const issues = new Set(Object.keys(d.failures || {}));
    if (d.exit_watch?.hooks?.some(h=>h.state!=='ready' && (h.state!=='pending' || !state.before_initializers))) {
      issues.add('pause_on_exit');
    }
    for (const [key,value] of Object.entries(d.coverage || {})) if (value.state !== 'ready') issues.add(key);
    for (const key of ['analysis_cloak','anti_timing','auto_clock']) if (d[key] && d[key+'_safe'] === false) issues.add(key);
    if (d.auto_clock && d.auto_clock_status?.counter_coverage_complete === false) issues.add('auto_clock');
    if (d.all_anti_requested && !d.all_anti) issues.add('all_anti');
    return issues;
  }
  function readiness(state) {
    const d = state?.trace_status?.defenses || {}, parts = [];
    if (state?.queued_defenses?.length) parts.push(state.queued_defenses.length+' queued for entry');
    const count = problems(state).size;
    if (count) parts.push(count+' need'+(count===1?'s':'')+' attention');
    return parts.join(' · ') || (allKeys.some(k=>d[k] && (!parents[k] || d[parents[k]])) ? 'Configured' : 'Manual');
  }
  function create(u) {
    let active = null;
    function open(options = {}) {
      const draft = options.draft ? new Set(options.draft) : null;
      const modal = document.createElement('div'); modal.className='modal modal-setup';
      modal.innerHTML='<div class="m-head">Analysis Setup</div><div class="m-body"><div class="setup-sections"></div><div id="setup-controls"></div></div><div class="m-foot setup-footer"><span></span><button class="btn setup-cancel">Cancel</button><button class="btn primary setup-done"></button></div>';
      let section=options.section || 'Preset', busy=false, confirming=null;
      if(options.chooseStop) {
        const label=document.createElement('label'), select=document.createElement('select');
        label.append('First stop ',select);
        select.add(new Option('Loader (early startup)','loader'));select.add(new Option('Program entry','entry'));
        select.value=options.stop;
        select.onchange=()=>{options.stop=select.value;draw();};
        modal.querySelector('.m-body').prepend(label);
      }
      const controls=modal.querySelector('#setup-controls'), footer=modal.querySelector('.setup-footer span');
      const done=modal.querySelector('.setup-done'), cancel=modal.querySelector('.setup-cancel');
      done.textContent=draft?'Use for launch':'Done'; cancel.hidden=!draft;
      done.onclick=()=>{u.close(); if(draft) options.finish([...draft],options.stop);};
      const leave=()=>{u.close(); options.cancel?.();}; cancel.onclick=leave;
      for(const name of Object.keys(sections)) {
        const tab=document.createElement('button'); tab.className='btn'; tab.textContent=name;
        tab.onclick=()=>{section=name;confirming=false;draw();};
        modal.querySelector('.setup-sections').append(tab);
      }
      const button=(host,label,fn,disabled=false)=>{
        const b=document.createElement('button'); b.className='btn'; b.textContent=label; b.disabled=disabled; b.onclick=fn; host.append(b); return b;
      };
      async function set(key,enabled) {
        if(draft) {
          if(enabled) draft.add(key); else draft.delete(key);
          for(const [child,parent] of Object.entries(parents)) if(key===parent && !enabled) draft.delete(child);
        } else {
          busy=true; draw();
          try { await u.cmd('defense',{key,enabled}); } finally {busy=false;}
        }
        draw();
      }
      function draw() {
        const state=u.state() || {}, d= draft ? Object.fromEntries([...draft].map(k=>[k,true])) : state.trace_status?.defenses || {};
        const paused=state.process_state==='stopped', locked=busy || (!draft && !paused);
        const preset=draft?draft.has('all_anti'):!!d.all_anti_requested;
        const before=draft ? options.stop==='loader' : state.before_initializers;
        const atEntry=draft ? !before : state.at_entry;
        done.disabled=!!draft && before && preset;
        const oldFocus=document.activeElement?.dataset.setupKey;
        controls.replaceChildren();
        for(const tab of modal.querySelectorAll('.setup-sections button')) tab.setAttribute('aria-pressed',String(tab.textContent===section));
        footer.textContent=draft?'Next launch · '+(before?'before initializers':'program entry'):paused?readiness(state):'Pause the target to edit setup';
        if(section==='Preset') {
          controls.innerHTML='<h3>Debugger visibility</h3><p>Apply at the program entry point. Removing this preset restores settings that were enabled independently.</p>';
          const list=document.createElement('ul');
          for(const [key,label] of sections.Visibility.filter(row=>members[row[0]])) {
            const item=document.createElement('li'); item.textContent=label+(preset?'':d[key]?' · already enabled':' · enable'); list.append(item);
          }
          controls.append(list);
          const b=button(controls,preset?'Remove preset':'Apply preset',()=>set('all_anti',!preset),locked||(!preset && !atEntry));
          b.dataset.setupKey='all_anti';
          if(!atEntry) {
            const hint=document.createElement('p');
            hint.textContent=draft ? 'Select Program entry as the first stop to use this preset.' :
              before ? 'Paused in the loader. Close this panel and choose Run to program entry.' :
              'This preset is available only at program entry.';
            controls.append(hint);
          }
          if(!draft) {
            for (const key of problems(state)) {
              const group=Object.keys(sections).find(name=>sections[name].some(row=>row[0]===key));
              const label=group && sections[group].find(row=>row[0]===key)[1];
              const issue=d.failures?.[key] || d[key+'_error'] || d.coverage?.[key]?.state || 'partial coverage';
              if(group) button(controls,(label || key)+' · '+issue,()=>{section=group;draw();});
              else {const error=document.createElement('p'); error.textContent=issue; controls.append(error);}
            }
          }
        } else {
          for(const [key,label,description] of sections[section]) {
            const queued=!draft && state.queued_defenses?.includes(key);
            const implied=preset && !!members[key];
            const on=!!d[key] || !!queued || (!!draft && implied);
            const inherited=d.cloak_owned || [];
            const row=document.createElement('div'); row.className='setup-row';
            const title=document.createElement('label'), input=document.createElement('input'), sub=document.createElement('small');
            input.type='checkbox'; input.dataset.setupKey=key; input.checked=on;
            const reasons=[];
            if(implied) {
              const prior=draft ? d[key] : members[key].every(n=>(d.preset_prior||[]).includes(n));
              reasons.push(prior?'Enabled independently':'Debugger visibility preset');
            }
            if(key==='parent' && inherited.includes('anti_parent')) reasons.push('Enabled by Analysis cloak');
            if(key==='flag_scrubs' && inherited.includes('anti_sysctl')) reasons.push('P_TRACED enabled by Analysis cloak');
            const needsParent=parents[key] && !d[parents[key]];
            if(needsParent) reasons.push('Enable interception first');
            const timingDraft=draft && key==='anti_timing';
            if(timingDraft) reasons.push('Configure rules after launch');
            const wrongStop=entryOnly.includes(key) && !before && !atEntry && !on;
            if(wrongStop) reasons.push('Requires program entry');
            if(key==='anti_timing' && !draft) reasons.push((d.timing_rules || []).length+' rules · '+Object.values(d.timing_hits||{}).reduce((a,b)=>a+b,0)+' hits');
            if(key==='analysis_cloak' && d.analysis_cloak && !draft) reasons.push((d.analysis_cloak_resolved||0)+' resolved · '+(d.analysis_cloak_deferred||0)+' deferred');
            if(key==='auto_clock' && on && !draft) {
              const clock=d.auto_clock_status || {};
              reasons.push((clock.counter_armed||0)+'/'+(clock.counter_sites||0)+' counters',...(clock.coverage_notes||[]));
            }
            const coverage=d.coverage?.[key];
            if(key==='pause_on_exit' && on && !draft) {
              const watch=d.exit_watch;
              if(watch.triggered) reasons.push('Already stopped this run');
              else {
                reasons.push(watch.resolved+'/'+watch.requested+' symbols resolved');
                for (const kind of ['pending','partial','disabled','missing']) {
                  const names=watch.hooks.filter(h=>h.state===kind).map(h=>h.name);
                  if(names.length)reasons.push(kind+' ('+names.join(', ')+')');
                }
              }
            }
            if(coverage) reasons.push(coverage.state+' · '+coverage.resolved+'/'+coverage.requested+' hooks');
            if(d.hits?.[key]) reasons.push(d.hits[key]+' interventions');
            const error=d.failures?.[key] || d[key+'_error'] || (key==='analysis_cloak' && d.analysis_cloak_safe===false && on ? 'Integrity check failed' : '');
            if(error) reasons.unshift(error);
            if(problems(state).has(key) && !draft) reasons.unshift('Needs attention');
            const waiting=queued || (draft && on && before && entryOnly.includes(key));
            const status=waiting?'Queued for program entry':needsParent?'Inactive':on?(draft?'Selected':'Active'):'Off';
            input.disabled=!!(locked || implied || needsParent || timingDraft || wrongStop ||
              (!draft && d.analysis_cloak && ['flag_scrubs','parent'].includes(key)));
            input.onchange=()=>set(key,input.checked);
            title.append(input,document.createTextNode(label)); row.append(title,sub);
            sub.textContent=[status,...reasons,description].join(' · ');
            if(!draft && key==='analysis_cloak') button(row,'Machine identity…',u.identity,locked);
            if(!draft && key==='anti_timing') button(row,'Configure rules…',u.timing,locked);
            controls.append(row);
          }
          if(section==='Processes' && !draft) {
            const label='Relaunch '+(d.fork_trace?'without':'with')+' fork-tree tracing';
            const target=u.target();
            const relaunch=button(controls,label+'…',()=>{confirming=state.process_id;draw();},locked || !state.can_restart || d.analysis_cloak || !!state.pending_decision);
            if(d.analysis_cloak) relaunch.title='Requires Analysis cloak to be off';
            if(confirming && confirming===state.process_id) {
              const note=document.createElement('p');note.textContent='End the current run of '+target+' and relaunch it?';controls.append(note);
              button(controls,'Cancel',()=>{confirming=false;draw();});
              button(controls,'Relaunch '+target,()=>{u.close();u.cmd('fork_trace',{pid:confirming,enabled:!d.fork_trace});},relaunch.disabled);
            }
          }
        }
        if(oldFocus) controls.querySelector('[data-setup-key="'+oldFocus+'"]')?.focus({preventScroll:true});
      }
      active={modal,draw};
      u.open(modal,e=>{if(e.key==='Escape'){e.preventDefault();leave();}},!!draft);
      draw();
    }
    return {open,refresh(){if(active?.modal.isConnected)active.draw();}};
  }
  window.MacdbgSetup={create,readiness};
})();
