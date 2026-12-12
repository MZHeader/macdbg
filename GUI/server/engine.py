"""GUI command worker and event publisher.

The worker serializes debugger commands and stop handling. The LLDB listener
delivers output and queues stop events. HTTP threads use command and subscribe.
"""
from __future__ import annotations

import queue
import threading
import time
import traceback
from concurrent.futures import Future, TimeoutError as FutureTimeout
from collections import Counter, deque
from typing import Dict, List, Optional

import lldb

from macdbg.core import investigation
from macdbg.core.session_controller import breakpoint_ids
from macdbg.core.debugger import Debugger
from macdbg.core.disasm import disasm_around, extract_addr
from macdbg.core.events import EventPump, OutputEvent, StopEvent
from macdbg.core.registers import collect as collect_regs, flag_layout_for, read_unsigned, snapshot as reg_snapshot
from macdbg.core.state import Watch
from macdbg.core.tracer import Tracer
from macdbg.core.trace_log import TraceLog

from . import snapshot
from .workspace import Workspace, launch_controls


def _parse_bytes(s: str) -> Optional[bytes]:
    s = (s or "").strip()
    if not s:
        return None
    parts = s.split()
    try:
        if len(parts) == 1 and len(parts[0]) > 2:
            hx = parts[0][2:] if parts[0].startswith("0x") else parts[0]
            return bytes.fromhex(hx) if len(hx) % 2 == 0 else None
        out = bytearray()
        for p in parts:
            p = p[2:] if p.startswith("0x") else p
            if not p or len(p) > 2:
                return None
            out.append(int(p, 16))
        return bytes(out)
    except ValueError:
        return None


class Engine:
    def __init__(self, program: Optional[str], program_args: List[str],
                 attach_pid: Optional[int] = None) -> None:
        self.program = program
        self.program_args = program_args or []
        self.attach_pid = attach_pid
        self._startup_error = None

        self.dbg = Debugger()
        self.tracer = Tracer()
        self.tracer.debugger = self.dbg
        self.dbg.extra_hardware_bp_ids = lambda: self.tracer.hardware_bp_ids | self.dbg.memory_analysis.returns.ids() | self.dbg.offline_network.returns.ids()
        self.pump: Optional[EventPump] = None

        self._prev_regs: Dict[str, str] = {}
        self._register_context = None
        self._register_baseline = {}
        self._mem_follow: Optional[int] = None
        self._disasm_follow: Optional[int] = None
        self._trace_count = 0
        self._trace_lock = threading.Lock()
        self.trace_log = TraceLog(self.dbg.log_directory)
        self._strings_bin: List = []
        self._image_page = {}
        self._strings_live: List = []
        self._string_scan = {}
        self._search_last: Optional[bytes] = None
        self._search_hits: List[int] = []
        self._search_pos = 0
        self._view_frame = None
        self._resuming = False
        self._last_stop_event_key = None
        self._pending_exec = None   # (name, cmd, bp_id)
        self._pending_exec_token = None
        self._decision_context = {}
        self._pending_fork = None   # (name,)
        self.dbg.pending_decision = lambda: ("exec" if self._pending_exec else
                                            "fork" if self._pending_fork else None)

        self._q: "queue.Queue" = queue.Queue()
        self._subs: set = set()
        self._subs_lock = threading.Lock()
        self._alive = True
        self._closing = False
        self._worker = None
        self._scan_cancel = threading.Event()
        self._console_history = deque(maxlen=1000)
        self._console_lock = threading.Lock()
        self._console_sequence = 0
        self._memory_width = 16
        self._defense_failures = {}
        self._active_defense_key = None
        self.workspace = Workspace(self.dbg, self._hidden_bp_ids)

        self._output_stop = threading.Event()
        self._interpose_stop = threading.Event()
        self._interpose_thread: Optional[threading.Thread] = None
        self._interpose_root_pid: Optional[int] = None

    # ---- lifecycle -----------------------------------------------------------
    def start(self) -> None:
        self._worker = threading.Thread(target=self._worker_loop, name="engine", daemon=True)
        self._worker.start()
        self.pump = EventPump(
            self.dbg.listener,
            on_stop=lambda e: self.submit(self._on_stop_event, e),
            on_output=self._process_output,
        )
        self.pump.start()
        threading.Thread(target=self._pump_output, name="lldb-output",
                         daemon=True).start()
        self.submit(self._start_session)

    def shutdown(self) -> None:
        if self._closing:
            return
        self._closing = True
        self._scan_cancel.set()
        if self._worker and self._worker.is_alive():
            self._run_sync(self._shutdown_worker, timeout=20)
            self._worker.join(timeout=2)
        else:
            self._shutdown_worker()

    def _shutdown_worker(self):
        self._output_stop.set()
        self._stop_interpose_reader()
        if self.pump:
            self.pump.stop()
        try:
            self._save_session()
            investigation.checkpoint(self.dbg, self.tracer)
        except Exception:
            pass
        try:
            self._flush_network()
        finally:
            try:
                self.dbg.destroy()
            finally:
                self._alive = False

    def _worker_loop(self) -> None:
        while self._alive:
            try:
                fn, args = self._q.get(timeout=0.3)
            except queue.Empty:
                continue
            try:
                fn(*args)
            except Exception:
                traceback.print_exc()
                self._console("[engine] " + traceback.format_exc(), error=True)

    def submit(self, fn, *args) -> None:
        self._q.put((fn, args))

    def _run_sync(self, fn, *args, timeout: float = 10.0):
        """Run fn on the worker thread and wait for its return value."""
        result = Future()

        def wrap():
            if not result.set_running_or_notify_cancel():
                return
            try:
                result.set_result(fn(*args))
            except Exception as e:
                result.set_exception(e)

        self.submit(wrap)
        try:
            return result.result(timeout=timeout)
        except FutureTimeout:
            cancelled = result.cancel()
            raise TimeoutError("Command timed out; {}.".format(
                "cancelled before execution" if cancelled else "still executing; inspect state before retrying"))

    def _save_session(self):
        if self.dbg.state and self.dbg.save_state(self._hidden_bp_ids()) is None:
            raise RuntimeError("Could not save debugger state; check the state directory permissions.")

    def _ensure_host_platform(self) -> None:
        # "the platform is not connected" on Launch/Attach can happen when the
        # host platform isn't the selected/connected one (e.g. depending on the
        # process context we were spawned in). Re-selecting host is a harmless
        # no-op when it already is.
        try:
            self.dbg.handle_command("platform select host")
        except Exception:
            pass

    def _start_session(self) -> None:
        self._ensure_host_platform()
        try:
            if self.attach_pid is not None:
                self._c_attach({"pid": self.attach_pid})
                self._maybe_start_interpose_reader()
            elif self.program:
                self._launch(self.program, self.program_args)
            else:
                self._console("Open a target or attach to a process.")
        except Exception as e:
            self._startup_error = str(e)
            self._console(self._startup_error, error=True)
            self._emit_state()

    def _launch(self, program: str, args: List[str], *, config=None, stop_at=None,
                profile="manual", setup=()) -> None:
        self._ensure_host_platform()
        # Save before loading the replacement, which may be the same binary.
        self._save_session()
        self.dbg.create_target(program, before_replace=self._prepare_target_change)
        self.program, self.program_args, self.attach_pid = program, args, None
        self._launch_setup, self._launch_profile = list(setup), profile
        if config is not None:
            self.dbg.launch_options = config
        if stop_at is not None:
            self.dbg.launch_stop = stop_at
        try:
            self.dbg.launch(list(args), pause_on_exit='pause_on_exit' in setup)
            restored = self.dbg.restore_stored_breakpoints()
            import shlex
            try:
                self.workspace.preferences.remember({
                    'path': program, 'args_text': shlex.join(args), 'profile': profile,
                    'stop_at': self.dbg.launch_stop, 'setup': self._launch_setup,
                    'cwd': self.dbg.launch_options['cwd'], 'inherit': self.dbg.launch_options['inherit']})
            except (OSError, ValueError) as error:
                # A failed write to Recents must not skip requested launch controls.
                self._console("Could not save recent target: {}".format(error), error=True)
            self._console("launched {}".format(program))
            if self.dbg.state:
                self._console("[state] sha={}… ({} bp, {} comment, {} bookmark, "
                              "{} patch, {} watch)".format(
                                  self.dbg.state.sha256[:12], restored,
                                  self.dbg.state.note_count('comment'), self.dbg.state.note_count('bookmark'),
                                  len(self.dbg.state.patches), len(self.dbg.state.watches)))
            self._maybe_start_interpose_reader()
            p = self.dbg.process
            if p and p.IsValid():
                st = p.GetState()
                if st == lldb.eStateStopped:
                    if self.dbg.exit_watch.hit:
                        self._console(self._describe_stop())
                    else:
                        stage = "[loader] stopped before initializers" if self.dbg.is_stopped_before_initializers() else "[entry] stopped at entry"
                        self._console("{} {:#x}".format(stage, self.dbg.pc() or 0))
                        self._apply_launch_setup()
                    investigation.checkpoint(self.dbg, self.tracer)
                    self.submit(self._extract_bin_strings, self.dbg.run.id)
                elif st == lldb.eStateExited:
                    self._console(self._describe_exit(during_launch=True), error=True)
        finally:
            # Launch can fail or the process can exit before reaching main.
            self._emit_state()

    def _extract_bin_strings(self, run_id, offset=0, query='') -> None:
        if not self.dbg.run or self.dbg.run.id != run_id:
            return
        size = 4000
        try:
            if offset < 0 or not isinstance(query, str) or len(query) > 1024:
                raise ValueError('Invalid image string query')
            rows = self.dbg.extract_strings(min_len=5, limit=size + 1, with_encoding=True,
                                            offset=offset, query=query)
        except Exception as error:
            self._console("[strings] " + str(error), error=True)
            return
        self._strings_bin = rows[:size]
        self._image_page = {'offset': offset, 'query': query, 'count': len(self._strings_bin),
                            'previous': max(0, offset - size) if offset else None,
                            'next': offset + size if len(rows) > size else None}
        self._emit(self._strings_snapshot())

    def _c_image_strings(self, args):
        self._extract_bin_strings(args['run_id'], int(args.get('offset', 0)), args.get('query', ''))

    def _strings_snapshot(self):
        """Send the string table only on change or subscriber reconnect."""
        rows = [["bin", hex(a), len(s), s, encoding] for a, s, encoding in self._strings_bin]
        rows.extend(["live", hex(a), len(s), s, hit['encoding'], hit['region']]
                    for (a, s), hit in zip(self._strings_live, self._string_scan.get('hits', [])))
        return {"t": "strings_snapshot", "run_id": self.dbg.run.id if self.dbg.run else None,
                "rows": rows, "image_page": self._image_page}

    # ---- event fan-out -------------------------------------------------------
    def subscribe(self) -> "queue.Queue":
        q: "queue.Queue" = queue.Queue(maxsize=256)
        with self._subs_lock:
            self._subs.add(q)
        # a fresh subscriber gets the current state immediately
        self.submit(self._emit_subscriber_state, q)
        return q

    def _emit_subscriber_state(self, subscriber=None):
        if subscriber is None:
            self._emit_state()
        else:
            subscriber.put_nowait(self._build_state())
            subscriber.put_nowait(self._strings_snapshot())
            subscriber.put_nowait({"t": "trace_snapshot", **self.trace_log.snapshot()})
            with self._console_lock:
                subscriber.put_nowait({"t": "console_snapshot", "rows": list(self._console_history)})
        if self._pending_exec is not None:
            self._emit_exec_prompt()
        elif self._pending_fork is not None:
            self._emit_fork_prompt()

    def _decision_stop(self, thread, bp_id):
        self._decision_context = self.dbg.decision_context(thread, bp_id)

    def _caller_location(self):
        return self._decision_context.get('call_site') or self._decision_context.get('caller')

    def _record_decision(self, name, outcome, **details):
        try:
            row = self.dbg.decision_event(self._decision_context, name, outcome, **details)
            if row:
                self._emit({'t': 'analysis_event', 'record': row})
        except OSError as error:
            self._console('Could not write the decision to Activity: ' + str(error), error=True)

    def _emit_fork_prompt(self):
        context = self._decision_context
        self._emit({'t': 'prompt', 'kind': 'fork', 'name': self._pending_fork[0],
                    'caller': self._caller_location(), 'token': context.get('decision_id')})

    def _emit_exec_prompt(self, **details):
        if self._pending_exec is None:
            return
        name, command, _bid = self._pending_exec
        script_details = (self.dbg.script_exec.prompt_details() if name.startswith('OSA') else {})
        self._emit({'t': 'prompt', 'kind': 'exec', 'name': name, 'cmd': command,
                    'token': self._pending_exec_token, 'caller': self._caller_location(), **script_details, **details})

    def unsubscribe(self, q) -> None:
        with self._subs_lock:
            self._subs.discard(q)

    def _emit(self, obj: dict) -> None:
        with self._subs_lock:
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(obj)
            except queue.Full:
                # Disconnect slow readers and let them reconnect to a fresh
                # state + bounded trace replay. Never accumulate unbounded SSE.
                self.unsubscribe(q)
                while True:
                    try:
                        q.get_nowait()
                    except queue.Empty:
                        break
                q.put_nowait({"t": "resync"})

    def _process_output(self, event: OutputEvent):
        process = self.dbg.process
        if process and process.GetProcessID() == event.process_id:
            self._console(event.text, error=event.is_error, stream=True)

    def _console(self, text: str, error: bool = False, *, stream=False) -> None:
        if self.dbg.run:
            self.dbg.run.console(text, stream=stream)
        if len(text) > 65536:
            text = text[:65536] + "\n[console output shortened; use LLDB file output for a full dump]"
        with self._console_lock:
            self._console_sequence += 1
            row = {"t": "console", "id": self._console_sequence, "text": text, "error": error}
            self._console_history.append(row)
            self._emit(row)

    def _pump_output(self) -> None:
        while not self._output_stop.is_set():
            text = self.dbg.read_output()
            if text:
                self._console(text)
            else:
                time.sleep(0.05)

    # ---- snapshot ------------------------------------------------------------
    def _emit_state(self, disasm_center: Optional[int] = None) -> None:
        self._emit(self._build_state(disasm_center))

    def _build_state(self, disasm_center: Optional[int] = None) -> dict:
        dbg = self.dbg
        frame = dbg.frame()
        # A console frame selection is a view change. Keep live execution and
        # stop attribution on frame zero, just like Inspect frame in the GUI.
        if frame and frame.GetFrameID() != 0:
            thread = frame.GetThread()
            self._view_frame = ((dbg.process.GetProcessID(), dbg.process.GetStopID(),
                                 str(thread.GetThreadID())), frame.GetFrameID())
            self._disasm_follow = frame.GetPC()
            thread.SetSelectedFrame(0)
            frame = thread.GetFrameAtIndex(0)
        pc = dbg.pc() or 0
        sp = dbg.sp() or 0
        running = bool(dbg.process and dbg.process.IsValid()
                       and dbg.process.GetState() == lldb.eStateRunning)
        state = {"t": "state", "pc": pc, "sp": sp, "running": running,
                 "has_process": bool(dbg.process and dbg.process.IsValid())}
        state["process_state"] = (lldb.SBDebugger.StateAsCString(dbg.process.GetState())
                                  if state["has_process"] else "none")
        state['process_id'] = dbg.process.GetProcessID() if state['has_process'] else 0
        state['stop_id'] = dbg.process.GetStopID() if state['has_process'] else 0
        state['thread_id'] = str(frame.GetThread().GetThreadID()) if frame else None
        state['frame_index'] = 0
        if self._view_frame:
            key, index = self._view_frame
            if key == (state['process_id'], state['stop_id'], state['thread_id']) and frame:
                frame = frame.GetThread().GetFrameAtIndex(index)
                sp = state['sp'] = frame.GetSP()
                state['frame_index'] = index
            else:
                self._view_frame = None
                self._disasm_follow = None
        from macdbg.core.session_controller import describe_stop
        dbg.record_visible_stop()
        state['instruction_trace'] = dbg.instruction_trace.status()
        state['stop'] = describe_stop(dbg) if state['process_state'] == 'stopped' else None
        state['analysis_events'] = dbg.analysis_events.snapshot()
        state['queued_defenses'] = sorted(dbg.entry_plan.queued)
        state['memory_analysis'] = dbg.memory_analysis.status()
        state['identity_profile'] = dict(dbg.analysis_cloak.identity_profile)
        state["before_initializers"] = dbg.is_stopped_before_initializers()
        state['at_entry'] = dbg.is_stopped_at_entry_point()
        state["can_restart"] = bool(self.program and not self.attach_pid and dbg.state)
        state["target"] = dbg.state.binary_path if dbg.state else ""
        state["startup_error"] = self._startup_error
        state["triple"] = dbg.target.GetTriple() if dbg.target else ""
        state["pending_decision"] = ("exec" if self._pending_exec else
                                      "fork" if self._pending_fork else None)
        if state["process_state"] == "exited":
            state["exit_code"] = dbg.process.GetExitStatus()
            state["exited_before_entry"] = bool(dbg.run and dbg.run.info.get('exited_before_entry'))

        center = disasm_center if disasm_center is not None else self._disasm_follow
        if state['process_state'] == 'stopped':
            state['breakpoint_details'] = self.workspace.breakpoints()
        state['code_location'] = None
        state['note_count'] = (dbg.state.note_count('comment') + dbg.state.note_count('bookmark')
                               if dbg.state else 0)
        if dbg.target and pc and state['process_state'] == 'stopped':
            state['code_location'] = snapshot.code_location(dbg, center if center is not None else pc)
        if dbg.target and pc:
            rows = disasm_around(dbg.target, pc, count=400, read_mem=dbg.read_memory,
                                 center=center, frame=None if self._view_frame else frame)
            comments = dict(dbg.state.comments) if dbg.state and not dbg._attached else {}
            if dbg.state and dbg.state.annotations:
                for row in investigation.notes(dbg)['notes']:
                    if row['address'] and row['kind'] == 'comment':
                        comments[int(row['address'], 16)] = row['text']
            bp_addrs = {}
            for bp in state.get('breakpoint_details', {}).get('rows', []):
                for site in bp['locations']:
                    addr = site['addr']
                    bp_addrs[addr] = site['enabled'] or bp_addrs.get(addr, False)
            for r in rows:
                if comments:
                    c = comments.get(r.addr)
                    if c:
                        r.user_comment = c
                if r.addr in bp_addrs:
                    r.has_breakpoint = True
                    r.bp_enabled = bp_addrs[r.addr]
            state["disasm"] = snapshot.disasm_json(rows)
            state["disasm_center"] = center
        else:
            state["disasm"] = []

        # Refreshes at the same stop must not erase the last step's changes.
        context = (dbg.run.id if dbg.run else None, state['thread_id'], state['frame_index'], state['stop_id'])
        if context != self._register_context:
            prior = self._register_context
            self._register_baseline = self._prev_regs if prior and prior[:3] == context[:3] else {}
            self._register_context = context
        reg_rows = collect_regs(frame, self._register_baseline, read_mem=dbg.read_memory,
                                target=dbg.target)
        state["registers"] = snapshot.regs_json(reg_rows)
        self._prev_regs = reg_snapshot(reg_rows)
        if not self._register_baseline:
            self._register_baseline = self._prev_regs

        # The visible memory and stack panes fetch their own ranges through
        # Workspace.dump. Never read hidden tabs while building a stop event.
        follow = self._mem_follow if self._mem_follow is not None else pc
        state["memory"] = {"follow": follow, "width": self._memory_width} if follow or self._mem_follow is not None else None
        if (follow and follow in self._search_hits and self._search_last
                and state['process_state'] == 'stopped'
                and dbg.read_memory(follow, len(self._search_last)) == self._search_last):
            state["memory"]["search"] = "hit {}/{}".format(
                self._search_hits.index(follow) + 1, len(self._search_hits))
        state["saved_watches"] = ([{"slot":w.slot, "addr":w.addr} for w in dbg.state.watches]
                                  if dbg.state and not dbg._attached else [])
        state["threads"] = [
            [str(tid), idx, name, "{:#x}".format(tpc), fn or ""]
            for tid, idx, name, tpc, fn in dbg.threads()] if frame else []
        modules = dbg.modules(with_paths=True)
        names = Counter(row[0] for row in modules)
        state["modules"] = [
            [name, hex(base), hex(size), triple, path if names[name] > 1 else '']
            for name, base, size, triple, path in modules]
        state["backtrace"] = [
            [idx, "{:#x}".format(fpc), fn or "", mod or ""]
            for idx, fpc, fn, mod in dbg.backtrace()] if frame else []
        from macdbg.core.patch_export import patch_id
        state['run_id'] = dbg.run.id if dbg.run else None
        state['sample_hash'] = dbg.state.sha256 if dbg.state else None
        state['restart_warnings'] = dbg.restart_warnings
        state['saved_patches'] = len(dbg.state.saved_patches) if dbg.state else 0
        state['scan'] = {k:v for k,v in self._string_scan.items() if k != 'hits'}
        state['simulation'] = dbg.offline_network.enabled
        state["patches"] = ([[patch_id(dbg, p), "{:#x}".format(p.addr), p.orig.hex(" "),
                              p.new.hex(" "), len(p.new)]
                             for i, p in enumerate(dbg.state.patches)]
                            if dbg.state else [])
        state['edit_history'] = self.workspace.history()
        if state['process_state']=='stopped':
            state['instruction_info'] = self.workspace.code.info(pc, allow_live=not self._view_frame) if pc else None
        state["trace_status"] = self._trace_status()
        return state

    # ---- orchestration (port of ui/app.py _on_stop_event) --------------------
    def _forget_stop_event_identity(self) -> None:
        self._last_stop_event_key = None

    def _on_stop_event(self, e: StopEvent) -> None:
        process = self.dbg.process
        if process and process.IsValid():
            if e.process_id and e.process_id != process.GetProcessID():
                return
            # An SBProcess can already be invalid when its exit reaches the
            # pump, leaving a zero PID. Never finalize the replacement run.
            if process.GetState() != e.state:
                return
        if e.state == lldb.eStateStopped and e.stop_id:
            if not process or not process.IsValid():
                return
            process_id = process.GetProcessID()
            if process.GetStopID() != e.stop_id:
                return
            stop_key = (process_id, e.stop_id)
            if self._last_stop_event_key == stop_key:
                return
            self._last_stop_event_key = stop_key
        if e.state in (lldb.eStateStopped, lldb.eStateExited, lldb.eStateCrashed):
            self._resuming = False
        if e.state == lldb.eStateStopped:
            self.dbg.select_stopped_thread()
            if hasattr(self,'workspace'):
                self.workspace.code.observe_stop()
            try:
                from macdbg.core.session_controller import prepare_stop
                preparation = prepare_stop(self.dbg, e.observed_ns or None, self._console)
                if preparation == 'resumed':
                    self._resuming = True
                    return
                if preparation == 'retry':
                    self.dbg.cont()
                    self._resuming = True
                    return
                if preparation == 'visible':
                    self.dbg.instruction_trace.run = None
                    self._console(self._describe_stop())
                    self._emit_state()
                    return
            except RuntimeError as error:
                self._resume_failed(error)
                return
            cloak_ok, cloak_error = self.dbg.analysis_cloak.validate_integrity(
                self.tracer.hardware_bp_ids)
            if not cloak_ok:
                self.dbg.instruction_trace.run = None
                self.dbg.cancel_user_step()
                self._console("[anti-analysis] " + cloak_error, error=True)
                self._emit_state()
                return
            try:
                if self.dbg.script_exec.find_hit() is not None:
                    self.dbg.instruction_trace.run = None
                    self.dbg.cancel_user_step()
                    self._handle_anti_debug_hit()
                    return
            except RuntimeError as error:
                self._resume_failed(error)
                return
            if self.dbg.in_user_step():
                if self.tracer.enabled:
                    self._log_trace_hit()
                try:
                    step_state = self.dbg.advance_user_step(self._hidden_bp_ids())
                    for message in self.dbg.drain_step_cloak_messages():
                        self._console(message)
                except Exception as error:
                    self._resume_failed(error)
                    return
                if step_state == "more":
                    self._resuming = True
                    return
                if self.dbg.instruction_trace.continue_run(self.tracer.hidden_ids()) is True:
                    self._c_step_in({})
                    return
                self._console(self._describe_stop())
                self._emit_state()
                return
            if preparation == 'internal':
                try:
                    self.dbg.cont()
                    self._resuming = True
                except RuntimeError as error:
                    self._resume_failed(error)
                return
            if self.dbg.in_fork_shield():
                self.dbg.finish_fork_shield()
                self.dbg.cont()
                return
            try:
                if self._handle_anti_debug_hit():
                    return
                if self.tracer.enabled and self._handle_possible_trace_hit():
                    return
            except RuntimeError as error:
                self._resume_failed(error)
                return
            self._console(self._describe_stop())
            self._emit_state()
        elif e.state == lldb.eStateExited:
            self.dbg.offline_network.drain()
            self.dbg.offline_network.disable()
            self.dbg.instruction_trace.observe_stop()
            self._flush_network()
            self.dbg.instruction_trace.stop('Target exited')
            self.dbg.cancel_user_step()
            self._pending_exec = self._pending_fork = self._pending_exec_token = None
            self._console(self._describe_exit())
            self._emit_state()
        elif e.state == lldb.eStateRunning:
            if self.dbg.process and self.dbg.process.GetState() == lldb.eStateRunning:
                self._emit({"t": "running"})
        elif e.state in (lldb.eStateCrashed, lldb.eStateDetached, lldb.eStateInvalid):
            self.dbg.offline_network.drain()
            self.dbg.offline_network.disable()
            self.dbg.instruction_trace.observe_stop()
            self._flush_network()
            self.dbg.instruction_trace.stop('Target terminated or detached')
            self._pending_exec = self._pending_fork = self._pending_exec_token = None
            self.dbg.cancel_user_step()
            self._console("process " + e.description)
            self._emit_state()

    def _describe_exit(self, *, during_launch=False) -> str:
        return investigation.record_exit(self.dbg, self.tracer, during_launch=during_launch)['text']

    def _describe_stop(self) -> str:
        from macdbg.core.session_controller import describe_stop
        return describe_stop(self.dbg)['text']

    def _handle_anti_debug_hit(self) -> bool:
        p = self.dbg.process
        if not p or not p.IsValid():
            return False
        script_bp = self.dbg.script_exec.find_hit()
        thread = p.GetSelectedThread()
        if not thread or not thread.IsValid():
            return False
        trap_msg = self.dbg.handle_self_trap(thread)
        if trap_msg is not None:
            self._console("[anti-debug] " + trap_msg)
            return True
        if script_bp is not None and not self.dbg.exec_interactive:
            self.dbg.cancel_user_step()
            while script_bp is not None:
                self._console('[exec sandbox] ' + self.dbg.handle_exec_hit(script_bp))
                script_bp = self.dbg.script_exec.find_hit()
            return True
        if thread.GetStopReason() != lldb.eStopReasonBreakpoint and script_bp is None:
            return False
        bp_ids = [script_bp] if script_bp is not None else breakpoint_ids(thread)
        if not bp_ids:
            return False
        exec_bp = next((b for b in bp_ids if b in self.dbg.exec_bp_ids), None) \
            if self.dbg.exec_bp_ids else None
        if exec_bp is not None:
            self._log_exec_trace(thread)
            if self.dbg.exec_interactive:
                peeked = self.dbg.peek_exec_hit(exec_bp)
                if peeked is not None:
                    name, cmd = peeked
                    self._pending_exec = (name, cmd, exec_bp)
                    self._decision_stop(thread, exec_bp)
                    self._pending_exec_token = self._decision_context['decision_id']
                    self._record_decision(name, 'Observed', command=cmd, decision='Pending')
                    self._emit_state(disasm_center=self._caller_location())
                    self._emit_exec_prompt()
                    return True
        if self.dbg.fork_interactive and self.dbg.fork_bp_ids:
            fork_bp = next((b for b in bp_ids if b in self.dbg.fork_bp_ids), None)
            if fork_bp is not None:
                name = self.dbg.peek_fork_hit(fork_bp)
                if name is not None:
                    self._pending_fork = (name,)
                    self._decision_stop(thread, fork_bp)
                    self._record_decision(name, 'Observed', decision='Pending')
                    self._emit_state(disasm_center=self._caller_location())
                    self._emit_fork_prompt()
                    return True
        from macdbg.core.session_controller import handle_defenses
        outcome = handle_defenses(self.dbg, self._console)
        if outcome == 'blocked':
            self._emit_state()
        return outcome is not None

    def _log_exec_trace(self, thread) -> None:
        if not self.tracer.enabled:
            return
        hit = self.tracer.hit_from(thread.GetFrameAtIndex(0), self.dbg.process)
        if hit is not None:
            self._add_trace(hit.category, hit.call, hit.details)

    def _log_trace_hit(self) -> bool:
        from macdbg.core.session_controller import log_trace_stop
        return log_trace_stop(self.dbg, self.tracer, self._add_trace)

    def _handle_possible_trace_hit(self) -> bool:
        if not self._log_trace_hit():
            return False
        thread = self.dbg.process.GetSelectedThread()
        hidden = self._hidden_bp_ids()
        if any(b not in hidden for b in breakpoint_ids(thread)):
            return False
        self.dbg.cont()
        return True

    def _add_trace(self, category: str, call: str, details=None) -> None:
        self.dbg.instruction_trace.event('API/' + category, call, details or {})
        row = self.trace_log.append(category, call, **(details or {}))
        self._trace_count = row["n"]
        self._emit({"t": "trace", **row, "cat": category})

    def _flush_network(self) -> None:
        if not hasattr(self, "trace_log"):
            return
        for hit in self.tracer.flush_network(self.dbg.process):
            self._add_trace(hit.category, hit.call, hit.details)

    # ---- hidden bp / user bp maps --------------------------------------------
    def _hidden_bp_ids(self) -> set:
        ids = self.tracer.hidden_ids()
        ids.update(self.dbg.exit_watch.ids)
        ids.update(self.dbg.memory_analysis.hidden_ids())
        ids.update(self.dbg.offline_network.hidden_ids())
        if getattr(self.dbg, 'entry_plan', None) and self.dbg.entry_plan.bp:
            ids.add(self.dbg.entry_plan.bp)
        d = self.dbg
        ids.update(d.self_trap.hidden_ids())
        ids.update(d.auto_clock.hidden_bp_ids())
        ids.update(d.timing.hidden_bp_ids())
        ids.update(d.analysis_cloak.hidden_bp_ids())
        ids.update(d.script_exec.payloads.hidden_ids())
        for attr in ("anti_ptrace_bp_id", "anti_sysctl_bp_id", "anti_csops_bp_id",
                     "anti_mach_bp_id"):
            v = getattr(d, attr, 0)
            if v:
                ids.add(v)
        for attr in ("syscall_bp_ids", "direct_syscall_bp_ids",
                     "fork_bp_ids", "setsid_bp_ids"):
            v = getattr(d, attr, None)
            if v:
                ids.update(v)
        if getattr(d, "_flag_scrub_returns", None):
            ids.update(d._flag_scrub_returns.keys())
        if getattr(d, "exec_bp_ids", None):
            ids.update(d.exec_bp_ids.keys())
        return ids

    # ---- resume gate ---------------------------------------------------------
    def _begin_resume(self) -> bool:
        try:
            self.dbg.require_decision_resolved()
        except RuntimeError as error:
            self._console(str(error), error=True)
            self._emit_subscriber_state()
            return False
        # Refuse a new step/continue while one is already resolving. `_resuming`
        # is briefly cleared at the top of each stop event; also gate on an
        # in-flight user step so a second step command arriving in that window
        # can't restart the step mid-flight and land inside a stepped-over call.
        if self._resuming or self.dbg.in_user_step():
            return False
        p = self.dbg.process
        if not (p and p.IsValid() and p.GetState() == lldb.eStateStopped):
            return False
        clock_ok, clock_error = self.dbg.auto_clock.validate()
        if not clock_ok:
            self._console("[clock] " + clock_error, error=True)
            self._emit_state()
            return False
        timing_ok, timing_error = self.dbg.timing.validate()
        if not timing_ok:
            self._console("[timing] " + timing_error, error=True)
            self._emit_state()
            return False
        cloak_ok, cloak_error = self.dbg.analysis_cloak.validate_resume()
        if not cloak_ok:
            self._console("[anti-analysis] " + cloak_error, error=True)
            self._emit_state()
            return False
        cloak_ok, cloak_error = self.dbg.analysis_cloak.validate_integrity(
            self.tracer.hardware_bp_ids)
        if not cloak_ok:
            self._console("[anti-analysis] " + cloak_error, error=True)
            self._emit_state()
            return False
        self._view_frame = None
        self._resuming = True
        if self._disasm_follow is not None:
            self._disasm_follow = None
        self._emit({"t": "running"})
        return True

    # ===== command dispatch (called from HTTP thread) =========================
    def command(self, name: str, args: dict) -> dict:
        if name == "cancel_scan":
            self._scan_cancel.set()
            return {"ok": True}
        if self._closing:
            return {"ok": False, "error": "debugger is shutting down"}
        handler = self._COMMANDS.get(name)
        if handler is None:
            return {"ok": False, "error": "unknown command {!r}".format(name)}
        if name in self._SYNC:
            try:
                timeout = 30 if name in ('open_target', 'attach') else 10
                return {"ok": True, "result": self._run_sync(handler, self, args, timeout=timeout)}
            except Exception as e:
                return {"ok": False, "error": str(e)}
        self.submit(handler, self, args)
        return {"ok": True}

    # -- helpers to read args
    @staticmethod
    def _addr(args, key="addr"):
        v = args.get(key)
        if v is None:
            return None
        if isinstance(v, str):
            return int(v, 0)
        return int(v)

    # -- execution
    def _resume_failed(self, error):
        self._resuming = False
        recorder = getattr(self.dbg, 'instruction_trace', None)
        if recorder is not None:
            recorder.run = None
            recorder.gap('Resume failed: ' + str(error))
        self.dbg.cancel_user_step()
        self._console("[resume] " + str(error), error=True)
        self._emit_state()

    def _resume_action(self, action):
        if not self._begin_resume():
            return
        try:
            return action()
        except Exception as error:
            self._resume_failed(error)

    def _c_step_in(self, a):
        def action():
            self.workspace.code.arm_observation()
            return self.dbg.step_in()
        self._resume_action(action)

    def _c_step_over(self, a):
        self._resume_action(self.dbg.step_over)

    def _c_step_out(self, a):
        self._resume_action(self.dbg.step_out)

    def _c_cont(self, a):
        self._resume_action(self.dbg.cont)

    def _c_interrupt(self, a):
        self.dbg.instruction_trace.run = None
        p = self.dbg.process
        if p and p.IsValid() and p.GetState() == lldb.eStateRunning:
            self.dbg.interrupt()
            self._console("[wrapper] interrupt requested")
        else:
            self._console("[wrapper] nothing to interrupt")

    def _c_instruction_trace_run(self, a):
        self.dbg.require_decision_resolved()
        if self._resuming or self.dbg.in_user_step():
            raise ValueError('Pause or wait for the current execution action before tracing')
        self.dbg.instruction_trace.begin_run(a.get('count', 1000), a.get('seconds', 30), a.get('until'))
        run = self.dbg.instruction_trace.run
        identity = self.dbg.instruction_trace._identity()
        def expire():
            if (self.dbg.instruction_trace._identity() == identity
                    and self.dbg.instruction_trace.cancel_run(run)):
                self.dbg.interrupt()
        timer = threading.Timer(float(a.get('seconds', 30)), expire)
        timer.daemon = True
        timer.start()
        self._c_step_in({})

    def _c_instruction_trace(self, a):
        from macdbg.core.session_controller import analysis_command
        result = analysis_command(self.dbg, self.tracer, 'instruction_trace', dict(a))
        if a.get('action', 'status') in ('start', 'stop', 'open'):
            self._emit_state()
        return result

    def _c_kill(self, a):
        if self.dbg.process and self.dbg.process.IsValid():
            error = self.dbg.process.Kill()
            if error.Fail():
                raise RuntimeError(error.GetCString())
            self._flush_network()
            self._pending_exec = self._pending_fork = self._pending_exec_token = None

    def _c_restart(self, a):
        if self.attach_pid:
            self._console("[restart] not available for an attached process", error=True)
            return
        if not self.dbg.target or not self.dbg.target.IsValid():
            self._console("[restart] no target loaded", error=True)
            return
        try:
            self.dbg.prepare_restart(self.tracer, at_loader=a.get('at_loader', False), run_id=a.get('run_id'))
        except (RuntimeError, OSError, ValueError) as error:
            self._console('[restart] ' + str(error), error=True)
            return
        self._reset_locations()
        self._pending_exec = self._pending_fork = None
        self._pending_exec_token = None
        self._forget_stop_event_identity()
        self._flush_network()
        p = self.dbg.process
        if p and p.IsValid() and p.GetState() not in (lldb.eStateExited, lldb.eStateInvalid):
            p.Kill()
        self._stop_interpose_reader()
        if self.tracer.returns:
            self.tracer.returns.clear()
        if hasattr(self, 'trace_log'):
            self.trace_log.reset()
            self._trace_count = 0
        hidden = self._hidden_bp_ids() - self.dbg.script_exec.breakpoint_ids()
        for bid in hidden:
            self.dbg.set_bp_enabled(bid, False)
        try:
            self.dbg.launch(list(self.program_args))
        except Exception as e:
            self._console("[restart] relaunch failed: {}".format(e), error=True)
            return
        finally:
            for bid in hidden:
                self.dbg.set_bp_enabled(bid, True)
        self._resuming = False
        self._prev_regs = {}
        self._mem_follow = None
        self._disasm_follow = None
        proc = self.dbg.process
        self._emit({"t": "trace_clear"})
        for warning in self.dbg.restart_warnings:
            self._console('[restart] ' + warning, error=True)
        if proc and proc.IsValid() and proc.GetState() == lldb.eStateStopped:
            if self.dbg.is_stopped_before_initializers():
                self._console("[restart] Paused in the loader before initializers.")
            else:
                self._console("[restart] " + self._describe_stop())
            self._maybe_start_interpose_reader()
            self.submit(self._extract_bin_strings, self.dbg.run.id)
        elif proc and proc.IsValid() and proc.GetState() == lldb.eStateExited:
            self._console(self._describe_exit(during_launch=True), error=True)
        self._emit_state()

    def _c_toggle_bp(self, a):
        addr = self._addr(a) if a.get("addr") is not None else self.dbg.pc()
        if not addr:
            raise ValueError('Choose a valid instruction address.')
        hidden = self._hidden_bp_ids()
        if self.dbg.target:
            for index in range(self.dbg.target.GetNumBreakpoints()):
                bp = self.dbg.target.GetBreakpointAtIndex(index)
                if bp.GetID() not in hidden:
                    continue
                if any(bp.GetLocationAtIndex(i).GetLoadAddress() == addr
                       for i in range(bp.GetNumLocations())):
                    self._guard_hidden_bp(bp.GetID())
                    return
        op, bp_id = self.dbg.toggle_breakpoint_at(addr)
        self._console("breakpoint {} #{} @ {:#x}".format(op, bp_id, addr))
        self._save_session()
        self._emit_state()

    def _c_run_to(self, a):
        addr = self._addr(a)
        if addr is None:
            return
        result = self._resume_action(lambda: self.dbg.run_to_address(addr))
        if result is None:
            return
        ok, msg = result
        self._console("[run-to] " + (msg or "running to {:#x}".format(addr)))
        if not ok:
            self._resuming = False
            self._emit_state()

    def _c_set_pc(self, a):
        return self._c_workspace({**a, 'action': 'edit_register', 'name': 'pc', 'value': a['addr']})

    # -- navigation
    def _c_follow_mem(self, a):
        addr = self._addr(a)
        if addr is None or not 0 <= addr <= (1 << 53) - 1:
            raise ValueError('Choose an exact memory address.')
        self._check_view_context(a)
        self._mem_follow = addr
        self._emit({**self._build_state(), 'follow_slot': a.get('slot'), 'follow_token': a.get('token')})

    def _check_view_context(self, args):
        self.workspace.stopped()
        process = self.dbg.process
        context = dict(run_id=self.dbg.run.id if self.dbg.run else None,
                       stop_id=process.GetStopID(),
                       thread_id=str(process.GetSelectedThread().GetThreadID()),
                       frame_index=self._view_frame[1] if self._view_frame else 0)
        if any(args.get(key, value) != value for key, value in context.items()):
            raise ValueError('The run, stop, thread or frame changed. Try again.')

    def _inspected_frame(self):
        if self._view_frame:
            key, index = self._view_frame
            process = self.dbg.process
            thread = process.GetSelectedThread()
            if key != (process.GetProcessID(), process.GetStopID(), str(thread.GetThreadID())):
                raise ValueError('The inspected frame changed.')
            frame = thread.GetFrameAtIndex(index)
            if not frame.IsValid():
                raise ValueError('The inspected frame is no longer available.')
            return frame
        return None

    def _c_resolve_address(self, a):
        from macdbg.core.address import resolve
        return resolve(self.dbg, a.get("expression", ""), frame=self._inspected_frame())

    def _c_follow_disasm(self, a):
        addr = self._addr(a)
        self._check_view_context(a)
        if (not addr or addr % 4 or not 0 < addr < 1 << 53 or
                not disasm_around(self.dbg.target, addr, count=1)):
            raise ValueError('Choose a readable, 4-byte aligned instruction address.')
        self._disasm_follow = addr
        self._emit_state()

    def _c_restore_view(self, a):
        """Restore browsing only. Never select an execution thread or change PC."""
        if 'run_id' not in a or 'stop_id' not in a:
            raise ValueError('Missing run or stop for this location.')
        self._check_view_context(a)
        center, memory = a.get('center'), a.get('memory')
        if ((center is not None and (type(center) is not int or not 0 < center < 1 << 53 or center % 4))
                or (memory is not None and (type(memory) is not int or not 0 <= memory < 1 << 53))):
            raise ValueError('Invalid navigation address')
        self._disasm_follow, self._mem_follow = center, memory
        self._emit({**self._build_state(), 'restore_token':a['token']})
        return {'restored':True}

    def _c_snap_pc(self, a):
        frame = self.dbg.frame()
        if frame and frame.GetFrameID() != 0:
            frame.GetThread().SetSelectedFrame(0)
        self._view_frame = None
        self._disasm_follow = None
        self._emit_state()

    def _c_analysis(self, a):
        from macdbg.core.session_controller import analysis_command
        action = a.get('action')
        params = {k:v for k,v in a.items() if k != 'action'}
        depth = params.pop('depth', None) if action == 'tracer_config' else None
        if depth is not None:
            if type(depth) is not int or depth not in self._SCOPE_LABELS:
                raise ValueError('Unknown caller filter')
        result = analysis_command(self.dbg, self.tracer, action, params)
        if depth is not None:
            self.tracer.caller_depth = depth
        if action == 'patch_action' and a.get('operation') != 'list':
            self.workspace.edits.clear()
        if action == 'investigation' and a.get('operation') not in ('annotate','notes_import'):
            return result
        if (action not in ('memory_map','memory_compare','analysis_events') and
                (action not in ('signal_policy','related_processes','syscall_monitor','offline_network') or len(a)>1)):
            self._emit_state()
        return result

    def _c_inspect_context(self, args):
        self.workspace.stopped()
        self.dbg.require_decision_resolved()
        p = self.dbg.process
        if args.get('run_id') != self.dbg.run.id or args.get('stop_id') != p.GetStopID():
            raise ValueError('That stop is no longer current')
        tid = int(args['tid'])
        index = int(args.get('frame', 0))
        thread = p.GetThreadByID(tid)
        if not thread.IsValid() or not 0 <= index < thread.GetNumFrames():
            raise ValueError('Thread or frame is no longer available')
        frame = thread.GetFrameAtIndex(index)
        if not frame.IsValid() or not self.dbg.select_thread(tid):
            raise ValueError('Could not select thread')
        thread.SetSelectedFrame(0)
        self._view_frame = ((p.GetProcessID(), p.GetStopID(), str(tid)), index) if index else None
        self._disasm_follow = frame.GetPC() if index else None
        self._prev_regs = {}
        self._emit_state()
        return {'tid': str(tid), 'frame': index}

    def _c_workspace(self, a):
        action = a.get('action','')
        if self._resuming and action in ('edit_register', 'edit_memory', 'undo'):
            raise ValueError('Wait for the next stop before editing.')
        if self._view_frame and action in ('edit_register', 'undo'):
            raise ValueError('Return to frame 0 to edit live registers')
        viewing = action in ('instruction', 'graph', 'references', 'dump')
        frame = self._inspected_frame() if viewing else None
        editing = action in ('edit_register', 'undo')
        previous_pc = self.dbg.pc() if editing else None
        result = self.workspace.command(action, {k:v for k,v in a.items() if k!='action'}, frame=frame)
        if editing and previous_pc != self.dbg.pc():
            self._disasm_follow = None
        if action not in ('appearance','preferences','symbols','references','instruction','graph','dump','breakpoints','edit_history','save_launch','remove_launch'):
            self._emit_state()
        return result

    def _c_continue_entry(self, a):
        self._resume_action(self.dbg.continue_to_entry)

    def _c_view_options(self, a):
        width = int(a.get('memory_width',16))
        if width not in (8,16):
            raise ValueError('memory width must be 8 or 16')
        self._memory_width = width
        self._emit_state()

    # -- edits
    def _c_write_mem(self, a):
        addr = self._addr(a)
        data = _parse_bytes(a.get("bytes", ""))
        if addr is None or data is None:
            raise ValueError('Invalid address or bytes')
        return self._c_workspace({**a, 'action': 'edit_memory', 'address': addr, 'hex': data.hex()})

    def _c_write_reg(self, a):
        return self._c_workspace({**a, 'action': 'edit_register'})

    def _c_flip_flag(self, a):
        reg = a.get("reg", "")
        bit = a.get("bit")
        if reg != 'cpsr' or bit not in dict(flag_layout_for(reg)).values():
            raise ValueError('Choose an ARM64 condition flag.')
        self.workspace.stopped()
        frame = self.dbg.frame()
        value = read_unsigned(frame, reg) if frame else None
        if value is None:
            raise ValueError('Condition flags are unavailable.')
        return self._c_workspace({**a, 'action':'edit_register', 'name':reg, 'value':value ^ (1 << bit)})

    def _c_comment(self, a):
        if not self.dbg.state or not self.dbg.run:
            raise ValueError('No sample state available')
        if a.get('run_id', self.dbg.run.id) != self.dbg.run.id:
            raise ValueError('That address belongs to a different run')
        addr = self._addr(a)
        text = (a.get("text") or "").strip()
        if addr is None:
            return
        investigation.annotate(self.dbg, 'comment', addr, text)
        self._emit_state()

    # -- breakpoints
    def _guard_hidden_bp(self, bp_id):
        if bp_id not in self._hidden_bp_ids():
            return False
        self._console(
            "breakpoint #{} belongs to an internal defense/tracer hook; "
            "use its defense or tracer toggle instead of editing it directly".format(bp_id),
            error=True)
        self._emit_state()
        return True

    def _c_bp_enable(self, a):
        bid = int(a["id"])
        if self._guard_hidden_bp(bid):
            return
        rows = self.dbg.breakpoints(exclude_ids=self._hidden_bp_ids())
        cur = next((en for i, _addr, _s, _n, en, _c in rows if i == bid), True)
        self.dbg.set_bp_enabled(bid, not cur)
        self._save_session()
        self._emit_state()

    def _c_bp_delete(self, a):
        bid = int(a["id"])
        if self._guard_hidden_bp(bid):
            return
        self.dbg.delete_breakpoint(bid)
        self._save_session()
        self._emit_state()

    def _c_bp_condition(self, a):
        bid = int(a["id"])
        if self._guard_hidden_bp(bid):
            return
        self.dbg.set_bp_condition(bid, (a.get("cond") or "").strip())
        self._save_session()
        self._emit_state()

    def _c_bp_commands(self, a):
        bid = int(a["id"])
        if self._guard_hidden_bp(bid):
            return
        cmds = a.get("commands") or []
        self.dbg.set_bp_commands(bid, list(cmds))
        self._save_session()
        self._emit_state()

    # -- watches
    def _c_watch_set(self, a):
        slot = int(a["slot"])
        addr = self._addr(a)
        if addr is None or not (1 <= slot <= 3) or not self.dbg.state:
            return
        length = int(a.get("len", 32) or 32)
        label = (a.get("label") or "").strip()
        self.dbg.state.watches = [w for w in self.dbg.state.watches if w.slot != slot]
        self.dbg.state.watches.append(Watch(slot=slot, addr=addr, length=length, label=label))
        self.dbg.state.save()
        self._console("[watch {}] pinned {:#x} ({} bytes)".format(slot, addr, length))
        self._emit_state()

    def _c_watch_clear(self, a):
        slot = int(a["slot"])
        if self.dbg.state:
            self.dbg.state.watches = [w for w in self.dbg.state.watches if w.slot != slot]
            self.dbg.state.save()
        self._emit_state()

    # -- search
    def _run_scan(self, function, *args, **kwargs):
        if self._closing:
            return None
        self._scan_cancel.clear()
        self._emit({"t": "scan", "active": True})
        try:
            return function(*args, cancelled=self._scan_cancel.is_set, **kwargs)
        except InterruptedError:
            self._console("[scan] cancelled")
            return None
        finally:
            self._emit({"t": "scan", "active": False})

    def _c_search(self, a):
        p = self.dbg.process
        if not p or not p.IsValid() or p.GetState() != lldb.eStateStopped:
            self._console("[search] process not stopped", error=True)
            return
        if a.get('run_id') and a['run_id'] != self.dbg.run.id:
            raise ValueError('Refresh the memory map for this run')
        if a.get('stop_id') is not None and a['stop_id'] != p.GetStopID():
            self._console('[search] The stop changed. Reopen Find in Memory.', error=True)
            return
        v = (a.get("text") or "").lstrip()
        if not v:
            if not self._search_hits:
                self._console("[search] no previous search", error=True)
                return
            while self._search_hits:
                self._search_pos = (self._search_pos + 1) % len(self._search_hits)
                addr = self._search_hits[self._search_pos]
                if self.dbg.read_memory(addr, len(self._search_last)) == self._search_last:
                    break
                self._search_hits.pop(self._search_pos)
                self._search_pos -= 1
            else:
                self._console('[search] The previous results no longer match. Repeat the search.', error=True)
                self._emit_state()
                return
            self._mem_follow = addr
            self._console("[search] hit {}/{} at {:#x}".format(
                self._search_pos + 1, len(self._search_hits), addr))
            self._emit_state()
            return
        scope = "target"
        if v.lower().startswith("all:"):
            scope, v = "all", v[4:].lstrip()
        needle = self._parse_needle(v)
        if not needle:
            self._console("[search] could not parse {!r}".format(v), error=True)
            return
        if 'addr' in a:
            scope = 'region'
        self._console("[search] scope={} scanning {} byte(s)…".format(scope, len(needle)))
        found = self._run_scan(self.dbg.memory_search, needle, max_hits=64,
                                               total_budget_bytes=1024 * 1024 * 1024,
                                               scope='all' if 'addr' in a else scope,
                                               address=a.get('addr'), size=a.get('size'))
        if found is None:
            return
        hits, scanned = found
        self._scan_summary()
        if not hits:
            self._console("[search] no hits (scanned {} MB). Try 'all:'.".format(
                scanned // (1024 * 1024)), error=True)
            self._search_hits = []
            self._search_last = needle
            self._emit_state()
            return
        self._search_hits, self._search_last, self._search_pos = hits, needle, 0
        self._mem_follow = hits[0]
        self._console("[search] {} hit(s); showing 1/{} at {:#x}".format(
            len(hits), len(hits), hits[0]))
        self._emit_state()

    @staticmethod
    def _parse_needle(v: str):
        if v.lower().startswith("text:"):
            return v[5:].encode()
        s = v.strip()
        if s.lower().startswith("0x"):
            hx = s[2:].strip()
            if len(hx.split()) == 1 and len(hx) % 2:
                hx = "0" + hx
            try:
                return bytes.fromhex(hx)
            except ValueError:
                return None
        parts = s.split()
        if len(parts) > 1 and all(len(p) == 2 and all(c in "0123456789abcdefABCDEF" for c in p)
                         for p in parts):
            try:
                return bytes(int(p, 16) for p in parts)
            except ValueError:
                pass
        return s.encode()

    def _scan_summary(self):
        stats = self.dbg.last_scan
        self._console('[scan] PID {pid}, stop {stop_id}, {bytes_scanned} bytes, {reason}, '
                      '{skipped_regions} regions skipped, {read_errors} read errors'.format(**stats))

    def _c_scan_strings(self, a):
        p = self.dbg.process
        if not p or not p.IsValid():
            return
        if a.get('run_id') and a['run_id'] != self.dbg.run.id:
            raise ValueError('Refresh the memory map for this run')
        self._console("[strings] scanning live memory…")
        try:
            found = self._run_scan(self.dbg.scan_live_strings, min_len=5, encoding=a.get('encoding','utf8'),
                                   address=a.get('addr'), size=a.get('size'))
            if found is None:
                return
            self._strings_live = found
            self._string_scan = self.dbg.last_scan
            self._scan_summary()
        except Exception as e:
            self._console("[strings] scan failed: {}".format(e), error=True)
            return
        self._console("[strings] {} live string(s)".format(len(self._strings_live)))
        self._emit(self._strings_snapshot())
        self._emit_state()

    # -- defenses
    def _c_defense(self, a):
        key = a.get("key", "")
        self._set_defense(key, a.get('enabled'))
        self._emit_state()

    def _set_defense(self, key, enabled=None):
        if enabled is not None:
            if not isinstance(enabled, bool):
                raise ValueError('Expected an enabled boolean')
            if not self.dbg.process or self.dbg.process.GetState() != lldb.eStateStopped:
                raise ValueError('Pause the target to change Analysis Setup')
            states = self._defense_states()
            current = states.get('all_anti_requested' if key == 'all_anti' else key, False)
            if key in ('analysis_cloak', 'auto_clock') and self.dbg.is_stopped_before_initializers():
                current = key in self.dbg.entry_plan.queued
            parent = {'exec_interactive':'exec_sandbox', 'fork_interactive':'fork_identity'}.get(key)
            if enabled and parent and not states[parent]:
                raise ValueError('Enable interception before its prompt policy')
            if enabled == current:
                return
            if enabled and key == 'all_anti' and not self.dbg.is_stopped_at_entry_point():
                raise ValueError('Apply the debugger visibility preset at program entry')
        self._active_defense_key = key
        if not hasattr(self, '_defense_failures'):
            self._defense_failures = {}
        self._defense_failures.pop(key,None)
        if key in ('analysis_cloak','auto_clock') and self.dbg.is_stopped_before_initializers():
            self.dbg.entry_plan.queue(key,key not in self.dbg.entry_plan.queued)
            return
        fn = self._DEFENSE_TOGGLES.get(key)
        if fn is None:
            self._console("[anti-debug] unknown toggle {!r}".format(key), error=True)
            return
        fn(self)

    def _refresh_after_defense(self, msgs):
        for m in msgs:
            if isinstance(m,tuple):
                self._refresh_after_single_defense(m)
            else:
                self._console("[anti-debug] " + m)

    def _t_anti_timing(self):
        timing = self.dbg.timing
        self._refresh_after_single_defense(timing.disable() if timing.enabled else timing.enable())

    def _t_auto_clock(self):
        clock = self.dbg.auto_clock
        self._refresh_after_single_defense(clock.disable() if clock.enabled else clock.enable())

    def _c_timing_rule_add(self, args):
        try:
            rule = self.dbg.timing.add(args)
            self._console("[timing] configured " + rule["name"])
        except (KeyError, ValueError, TypeError) as error:
            if not self.dbg.timing.enabled:
                self.dbg.timing.last_error = str(error)
            self._console("[timing] " + str(error), error=True)
        self._emit_state()

    def _c_timing_rule_remove(self, args):
        try:
            self.dbg.timing.remove(args["name"])
        except (KeyError, ValueError, TypeError) as error:
            if not self.dbg.timing.enabled:
                self.dbg.timing.last_error = str(error)
            self._console("[timing] " + str(error), error=True)
        self._emit_state()

    def _refresh_after_single_defense(self, result):
        ok, message = result
        if not ok and getattr(self,'_active_defense_key',None):
            self._defense_failures[self._active_defense_key] = message
        self._console("[anti-debug] " + message, error=not ok)
        return ok

    def _refresh_after_analysis_cloak(self, result):
        ok, message = result
        if not ok and getattr(self,'_active_defense_key',None):
            self._defense_failures[self._active_defense_key] = message
        self._console(
            "[anti-analysis] " + message if ok else message,
            error=not ok,
        )
        return ok

    def _preset_components(self):
        d = self.dbg
        return {
            'anti_ptrace': bool(d.anti_ptrace_bp_id), 'anti_mach_ports': bool(d.anti_mach_bp_id),
            'anti_sysctl': bool(getattr(d, '_scrub_ptraced', d.anti_sysctl_bp_id)),
            'anti_csops': bool(d.anti_csops_bp_id), 'anti_parent': bool(d._scrub_parent),
            'anti_sigtrap': bool(d.anti_sigtrap_on), 'analysis_cloak': d.analysis_cloak.enabled,
            'direct_syscall_scan': bool(getattr(d, 'direct_syscall_requested', False) or d.direct_syscall_bp_ids),
        }

    def _t_all_anti(self):
        d = self.dbg
        components = self._preset_components()
        if getattr(self, '_all_anti_requested', False):
            prior = self._preset_prior
            # Restore the configuration that existed when the preset was applied.
            # A converted direct scan must be recreated after releasing integrity mode.
            restore_scan = ('direct_syscall_scan' in prior and 'analysis_cloak' not in prior)
            for name in reversed(components):
                if components[name] and (name not in prior or (name == 'direct_syscall_scan' and restore_scan)):
                    if not self._refresh_after_single_defense(getattr(d, 'disable_' + name)()):
                        return
            if restore_scan and not self._refresh_after_single_defense(d.enable_direct_syscall_scan()):
                return
            self._all_anti_requested = False
            self._preset_prior = set()
            return

        self._preset_prior = {name for name, active in components.items() if active}
        # A scan armed before integrity mode uses software breakpoints in the
        # executable's __text. Remove it now and recreate it only after the
        # cloak is active so core selects hardware breakpoints.
        self._all_anti_requested = True
        had_direct_scan = bool(d.direct_syscall_bp_ids)
        if had_direct_scan and not self._refresh_after_single_defense(
                d.disable_direct_syscall_scan()):
            return
        seq = [d.enable_anti_ptrace, d.enable_anti_mach_ports, d.enable_anti_sysctl,
               d.enable_anti_csops,
               d.enable_anti_parent, d.enable_anti_sigtrap]
        self._refresh_after_defense([f() for f in seq])
        # Arm the composite after its constituents so it observes them as
        # independently owned. Direct-syscall sites are the exception: they
        # must be created after integrity mode is active to become hardware.
        if not self._refresh_after_analysis_cloak(d.enable_analysis_cloak()):
            if had_direct_scan:
                self._refresh_after_single_defense(
                    d.enable_direct_syscall_scan())
            return
        self._refresh_after_single_defense(d.enable_direct_syscall_scan())

    def _t_analysis_cloak(self):
        d = self.dbg
        operation = (d.disable_analysis_cloak if d.analysis_cloak.enabled
                     else d.enable_analysis_cloak)
        return self._refresh_after_analysis_cloak(operation())

    def _t_deny_attach(self):
        d = self.dbg
        if d.anti_ptrace_bp_id or getattr(d,'direct_syscall_requested',False) or d.direct_syscall_bp_ids:
            self._refresh_after_defense([d.disable_anti_ptrace(), d.disable_direct_syscall_scan()])
        else:
            self._refresh_after_defense([d.enable_anti_ptrace(), d.enable_direct_syscall_scan()])

    def _t_flag_scrubs(self):
        d = self.dbg
        if getattr(d, "_scrub_ptraced", d.anti_sysctl_bp_id) or d.anti_csops_bp_id:
            self._refresh_after_defense([d.disable_anti_sysctl(), d.disable_anti_csops()])
        else:
            self._refresh_after_defense([d.enable_anti_sysctl(), d.enable_anti_csops()])

    def _t_parent(self):
        d = self.dbg
        self._refresh_after_defense([(d.disable_anti_parent if d._scrub_parent else d.enable_anti_parent)()])

    def _t_sigtrap(self):
        d = self.dbg
        self._refresh_after_defense([(d.disable_anti_sigtrap if d.anti_sigtrap_on else d.enable_anti_sigtrap)()])

    def _t_mach(self):
        d = self.dbg
        self._refresh_after_defense([(d.disable_anti_mach_ports if d.anti_mach_bp_id else d.enable_anti_mach_ports)()])

    def _t_hw_bps(self):
        self.dbg.hw_breakpoints = not self.dbg.hw_breakpoints
        self._console("[anti-debug] hardware breakpoints for user BPs: {}".format(
            "ON" if self.dbg.hw_breakpoints else "OFF"))

    def _t_tracer_hw(self):
        if self.tracer.enabled:
            self._console("[anti-debug] disable tracer first, then flip HW mode", error=True)
            return
        self.tracer.hardware = not self.tracer.hardware
        self._console("[anti-debug] hardware breakpoints for tracer: {}".format(
            "ON" if self.tracer.hardware else "OFF"))

    def _t_fork_identity(self):
        d = self.dbg
        self._refresh_after_defense([(d.disable_fork_identity if d.fork_mode == "identity" else d.enable_fork_identity)()])

    def _t_fork_interactive(self):
        d = self.dbg
        d.fork_interactive = not d.fork_interactive
        if d.fork_interactive and d.fork_mode != "identity":
            self._refresh_after_defense([d.enable_fork_identity()])
        self._console("[anti-debug] fork intercept prompt: {}".format(
            "ON" if d.fork_interactive else "OFF"))

    def _t_pause_on_exit(self):
        watch = self.dbg.exit_watch
        watch.configure(not watch.enabled)

    def _t_exec_sandbox(self):
        d = self.dbg
        self._refresh_after_defense([(d.disable_exec_sandbox if d.exec_bp_ids else d.enable_exec_sandbox)()])

    def _t_exec_interactive(self):
        self.dbg.exec_interactive = not self.dbg.exec_interactive
        self._console("[anti-debug] exec sandbox interactive: {}".format(
            "ON" if self.dbg.exec_interactive else "OFF"))

    def _defense_states(self) -> dict:
        d = self.dbg
        timing = d.timing.status()
        automatic = d.auto_clock.status()
        cloak = d.analysis_cloak.status()
        cloak_safe, cloak_error = d.analysis_cloak.validate_resume()
        if cloak_safe:
            cloak_safe, cloak_error = d.analysis_cloak.validate_integrity(
                self.tracer.hardware_bp_ids)
        return {
            "auto_clock": automatic["enabled"],
            'failures':dict(getattr(self,'_defense_failures',{})),
            'hits':dict(getattr(d,'defense_hits',{})),
            'coverage':self._defense_coverage(),
            'preset_prior': sorted(getattr(self, '_preset_prior', ())),
            'cloak_owned': sorted(getattr(d.analysis_cloak, '_owned_existing', ())),
            'all_anti_requested':getattr(self,'_all_anti_requested',False),
            "auto_clock_safe": automatic["safe"],
            "auto_clock_error": automatic["error"],
            "auto_clock_status": automatic,
            "anti_timing": timing["enabled"],
            "anti_timing_safe": timing["safe"],
            "anti_timing_error": timing["error"],
            "timing_rules": [
                {**rule, **({"value": hex(int(rule["value"])), "mask": hex(int(rule["mask"]))}
                           if "register" in rule else {})}
                for rule in timing["rules"]
            ],
            "timing_hits": timing["hits"],
            "all_anti": bool(d.analysis_cloak.enabled
                             and d.anti_ptrace_bp_id and (getattr(d, "direct_syscall_requested", False) or d.direct_syscall_bp_ids) and d.anti_mach_bp_id
                             and d.anti_sysctl_bp_id and d.anti_csops_bp_id
                             and d._scrub_parent and d.anti_sigtrap_on),
            "analysis_cloak": cloak["enabled"],
            "analysis_cloak_safe": bool(cloak["enabled"] and cloak_safe),
            "analysis_cloak_resolved": cloak["resolved"],
            "analysis_cloak_deferred": cloak["deferred"],
            "analysis_cloak_error": None if cloak_safe else cloak_error,
            "deny_attach": bool(d.anti_ptrace_bp_id) or bool(getattr(d,'direct_syscall_requested',False)) or bool(d.direct_syscall_bp_ids),
            "mach": bool(d.anti_mach_bp_id),
            "flag_scrubs": bool(getattr(d, "_scrub_ptraced", d.anti_sysctl_bp_id) or d.anti_csops_bp_id),
            "parent": bool(d._scrub_parent),
            "sigtrap": bool(d.anti_sigtrap_on),
            "hw_bps": bool(d.hw_breakpoints),
            "tracer_hw": bool(self.tracer.hardware),
            "fork_identity": d.fork_mode == "identity",
            "fork_interactive": bool(d.fork_interactive),
            "fork_trace": bool(d.interpose_enabled),
            "pause_on_exit": d.exit_watch.enabled,
            "exit_watch": d.exit_watch.status(),
            "exec_sandbox": bool(d.exec_bp_ids),
            "exec_interactive": bool(d.exec_interactive),
        }

    def _defense_coverage(self):
        d = self.dbg
        target = getattr(d,'target',None)
        if not target or not target.IsValid():
            return {}
        groups = {
            'deny_attach':([d.anti_ptrace_bp_id] + list(d.direct_syscall_bp_ids or [])),
            'mach':[d.anti_mach_bp_id], 'flag_scrubs':[d.anti_sysctl_bp_id if getattr(d,'_scrub_ptraced',d.anti_sysctl_bp_id) else None,
                                                            d.anti_csops_bp_id],
            'parent':[d.anti_sysctl_bp_id] if d._scrub_parent else [],
            'exec_sandbox':list(d.exec_bp_ids or {}),
        }
        out = {}
        for name, ids in groups.items():
            ids = [bid for bid in ids if bid]
            if not ids:
                continue
            resolved = 0
            failed = False
            for bid in ids:
                bp = target.FindBreakpointByID(bid)
                failed |= not bp.IsValid() or not bp.IsEnabled()
                resolved += int(bp.IsValid() and bp.GetNumResolvedLocations() > 0)
            out[name] = {'state':'failed' if failed else 'ready' if resolved==len(ids) else 'partial',
                         'resolved':resolved,'requested':len(ids)}
        return out

    # -- tracer
    _SCOPE_LABELS = {1: "strict", 5: "balanced", 32: "wide", 0: "off"}

    def _trace_status(self) -> dict:
        return {"config": self.tracer.configuration(), "on": bool(self.tracer.enabled),
                "depth": self.tracer.caller_depth,
                "scope": self._SCOPE_LABELS.get(self.tracer.caller_depth,
                                                str(self.tracer.caller_depth)),
                "defenses": self._defense_states()}

    def _c_trace_toggle(self, a):
        if self.tracer.enabled:
            self._flush_network()
            self.tracer.disable(self.dbg.target)
            self._console("[trace] disabled")
        else:
            total, resolved = self.tracer.enable(self.dbg.target, ci=self.dbg.ci)
            if total == 0:
                self._console("[trace] could not create breakpoints", error=True)
                return
            self._console("[trace] enabled: {}/{} symbols resolved".format(resolved, total))
        self._emit_state()

    def _c_trace_scope(self, a):
        order = [1, 5, 32, 0]
        cur = self.tracer.caller_depth
        nxt = order[(order.index(cur) + 1) % len(order)] if cur in order else 5
        self.tracer.caller_depth = nxt
        self._console("[trace] scope = {}".format(self._SCOPE_LABELS[nxt]))
        self._emit_state()

    def _c_trace_clear(self, a):
        self._flush_network()
        self.trace_log.reset()
        with self._trace_lock:
            self._trace_count = 0
        self._emit({"t": "trace_clear"})
        self._console("[trace] cleared")

    def _c_trace_export(self, a):
        saved = self.trace_log.snapshot()
        if not saved["path"]:
            raise ValueError("No trace events to export.")
        self._console("[trace] Full JSONL trace: " + saved["path"])
        return {"path": saved["path"], "count": saved["total"]}

    def _c_fork_trace(self, a):
        if 'pid' in a:
            p = self.dbg.process
            if (not p or not p.IsValid() or p.GetProcessID() != a['pid'] or
                    p.GetState() != lldb.eStateStopped or self._pending_exec or self._pending_fork):
                raise ValueError('The target changed. Review the current run before relaunching.')
            if self.dbg.interpose_enabled == a.get('enabled'):
                return
        if self.dbg.analysis_cloak.enabled:
            self._console(
                "analysis cloak is incompatible with fork-tree tracing in v1",
                error=True,
            )
            self._emit_state()
            return
        if self.attach_pid:
            self._console("[fork-trace] not available for an attached process", error=True)
            return
        self.dbg.interpose_enabled = not self.dbg.interpose_enabled
        self._console("[fork-trace] whole-tree tracing {} — relaunching".format(
            "ON" if self.dbg.interpose_enabled else "OFF"))
        self._c_restart(a)

    # -- fork/exec decisions
    def _c_decide_exec(self, a):
        if self._pending_exec is None:
            return
        name, cmd, bp_id = self._pending_exec
        if a.get('token') is not None and a['token'] != self._pending_exec_token:
            self._emit_exec_prompt(dump_error='This request belongs to an earlier stop; the current call is still paused.')
            return
        decision = a.get("decision", "block")
        if decision == "dump":
            try:
                dumped = self.dbg.dump_exec_payload(bp_id)
                if not dumped:
                    raise RuntimeError('payload could not be captured')
                message = 'Saved {} bytes to {}'.format(dumped[1], dumped[0])
                if name.startswith('OSA'):
                    content_path = self.dbg.script_exec.pending['dump'].get('content_path')
                    if content_path:
                        message = 'Readable content: {}. Original bytes: {}'.format(content_path, dumped[0])
                self._console('[exec sandbox] ' + message)
                self._decision_context['dump_path'] = dumped[0]
                if name.startswith('OSA') and content_path:
                    self._decision_context['content_path'] = content_path
                self._record_decision(name, 'Observed', command=cmd, decision='Payload saved')
                self._emit_exec_prompt(dump_result=message, dump_path=dumped[0], dump_bytes=dumped[1])
            except (RuntimeError, OSError) as error:
                self._console('[exec sandbox] ' + str(error), error=True)
                self._emit_exec_prompt(dump_error=str(error))
            return
        if decision not in ("allow", "fake", "block"):
            decision = "block"
        try:
            resumed = self.dbg.resolve_exec(decision, name)
        except Exception as error:
            self._console('[exec sandbox] ' + str(error), error=True)
            self._emit_state()
            self._emit_exec_prompt()
            return
        self._pending_exec = None
        self._pending_exec_token = None
        self._record_decision(name, {'allow':'Allowed', 'fake':'Simulated', 'block':'Blocked'}[decision],
                              command=cmd, decision=decision)
        self._console('[anti-debug] {} {}("{}")'.format(decision.upper(), name, cmd[:120]))
        if resumed is False:
            self._handle_anti_debug_hit()
            return
        self._emit({"t": "running"})

    def _c_decide_fork(self, a):
        if self._pending_fork is None:
            return
        if a.get('token') is not None and a['token'] != self._decision_context.get('decision_id'):
            self._emit_fork_prompt()
            return
        (name,) = self._pending_fork
        decision = a.get("decision", "parent")
        if decision not in ("parent", "child"):
            self._console("Invalid fork decision; choose parent or child.", error=True)
            self._emit_subscriber_state()
            return
        try:
            self.dbg.resolve_fork(decision)
        except Exception as error:
            self._console(str(error), error=True)
            self._emit_subscriber_state()
            return
        self._pending_fork = None
        self._record_decision(name, 'Simulated' if decision == 'child' else 'Allowed', decision=decision)
        self._console("[anti-debug] {}() → {}".format(name, decision))
        self._emit({"t": "running"})

    # -- console / palette
    _RELAUNCH = ("run", "r", "process launch")
    _DELALL = ("br del", "breakpoint delete")

    def _c_run_cmd(self, a):
        if self._pending_exec or self._pending_fork:
            self._console("Resolve the pending execution decision before running console commands.", error=True)
            self._emit_subscriber_state()
            return
        cmd = (a.get("cmd") or "").strip()
        if not cmd:
            return
        self.dbg.instruction_trace.gap('Raw LLDB command: subsequent effects may not be captured')
        self.dbg.record_event('COMMAND', 'User LLDB command', command=cmd)
        cl = cmd.lower()
        if any(cl == x or cl.startswith(x + " ") for x in self._RELAUNCH):
            self._forget_stop_event_identity()
            self._console('Use Restart to launch a new verified run.', error=True)
            return
        elif cl in self._DELALL:
            self.dbg.handle_command("breakpoint delete -f")
        inspected = self._inspected_frame()
        if inspected:
            inspected.GetThread().SetSelectedFrame(inspected.GetFrameID())
        ok, out, err = self.dbg.handle_command(cmd)
        if inspected:
            # _build_state will adopt the frame the console left selected.
            self._view_frame = None
            self._disasm_follow = None
        if out:
            self._console(out)
        if err:
            self._console(err, error=True)
        if self.dbg.ensure_listening():
            self._prev_regs = {}
            self._mem_follow = None
        self._save_session()
        if self.dbg.process and self.dbg.process.GetState() == lldb.eStateStopped:
            self._emit_state()

    def _c_complete(self, a):
        text = a.get("text", "")
        matches = lldb.SBStringList()
        descs = lldb.SBStringList()
        try:
            self.dbg.ci.HandleCompletionWithDescriptions(text, len(text), 0, 40, matches, descs)
        except Exception:
            return []
        out = []
        for i in range(1, matches.GetSize()):
            m = matches.GetStringAtIndex(i) or ""
            d = descs.GetStringAtIndex(i) if i < descs.GetSize() else ""
            cmd = (text.rsplit(" ", 1)[0] + " " + m).strip() if " " in text else m
            out.append({"cmd": cmd.strip(), "match": m, "desc": d})
        return out

    def _c_open_target(self, a):
        path = a.get("path")
        if not path:
            raise ValueError("Select an executable file.")
        stop_at = a.get("stop_at", "entry")
        if stop_at not in ("entry", "loader"):
            raise ValueError("stop_at must be entry or loader")
        from macdbg.core.launch import options
        config = options(a.get('inherit', False), a.get('environment'), a.get('cwd'))
        import shlex
        args = shlex.split(a["args_text"]) if "args_text" in a else a.get("args") or []
        if not isinstance(args, list) or not all(isinstance(arg, str) and '\0' not in arg for arg in args):
            raise ValueError("target arguments must be a list of strings")
        profile = a.get("profile", "manual")
        if profile not in ("manual", "intercept"):
            raise ValueError("unknown launch profile")
        setup = launch_controls(a.get('setup', []), stop_at)
        self._launch(path, args, config=config, stop_at=stop_at, profile=profile, setup=setup)

    def _apply_launch_setup(self):
        if getattr(self, '_launch_profile', 'manual') == 'intercept':
            self.dbg.exec_interactive = True
            for enable in (self.dbg.enable_anti_ptrace, self.dbg.enable_exec_sandbox):
                ok, message = enable()
                self._console("[launch] " + message, error=not ok)
                if not ok:
                    break
        for key in getattr(self, '_launch_setup', []):
            if key != 'pause_on_exit':
                self._set_defense(key, True)

    def _reset_locations(self):
        self._search_last, self._search_hits, self._search_pos = None, [], 0
        self._view_frame = None
        # Image strings also contain load addresses from the previous run.
        self._strings_bin = []
        self._image_page = {}
        self._strings_live = []
        self._string_scan = {}

    def _prepare_target_change(self):
        self._startup_error = None
        self._reset_locations()
        if hasattr(self, 'dbg') and self.dbg.run:
            investigation.checkpoint(self.dbg, self.tracer)
        self._stop_interpose_reader()
        self._flush_network()
        if self.tracer.enabled:
            self.tracer.disable(self.dbg.target)
        self.tracer.bindings = []
        self._pending_exec = self._pending_fork = None
        self._pending_exec_token = None
        self._resuming = False
        self._forget_stop_event_identity()
        self._prev_regs = {}
        self._mem_follow = self._disasm_follow = None
        self._all_anti_requested = False
        self._preset_prior = set()
        self._defense_failures = {}
        if hasattr(self, "trace_log"):
            self._c_trace_clear({})

    def _c_attach(self, a):
        try:
            pid = int(str(a.get("pid")), 0)
        except (ValueError, TypeError):
            raise ValueError("Enter a valid process ID.")
        self._ensure_host_platform()
        self._save_session()
        self.dbg.attach_pid(pid, before_replace=self._prepare_target_change)
        self.attach_pid = pid
        self.program, self.program_args = None, []
        self._console("attached to pid {}".format(pid))
        self._emit_state()
        self.submit(self._extract_bin_strings, self.dbg.run.id)

    def _c_save_state(self, a):
        try:
            path = self.dbg.save_state(self._hidden_bp_ids())
            self._console("[state] saved{}".format(" → " + path if path else ""))
        except Exception as e:
            self._console("[state] save failed: {}".format(e), error=True)

    def _c_refresh(self, a):
        self._emit_state()

    def _c_ui(self, a):
        # relay a UI action (from the native menu bar) to the frontend, which
        # owns the corresponding dialog/modal
        self._emit({"t": "ui", **a})

    def _c_pick_file(self, a):
        """Keep a browser fallback's native picker off the LLDB worker."""
        threading.Thread(target=self._pick_file, name="file-picker", daemon=True).start()

    def _pick_file(self):
        import subprocess
        try:
            out = subprocess.run(
                ["osascript", "-e",
                 'POSIX path of (choose file with prompt "Select a Mach-O binary to debug")'],
                capture_output=True, text=True, timeout=180)
        except Exception as e:
            self._console("[open] " + str(e), error=True)
            return
        path = (out.stdout or "").strip()
        if not path:
            return  # cancelled
        self._emit({"t": "ui", "action": "launch", "path": path})

    def _c_list_processes(self, a):
        """Return running processes for the Attach picker (sync command)."""
        import subprocess
        try:
            out = subprocess.run(["ps", "-axo", "pid=,comm="],
                                 capture_output=True, text=True, timeout=10)
        except Exception:
            return []
        procs = []
        for line in out.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            try:
                pid = int(parts[0])
            except ValueError:
                continue
            comm = parts[1]
            procs.append({"pid": pid, "name": comm.rsplit("/", 1)[-1], "path": comm})
        procs.sort(key=lambda p: p["pid"], reverse=True)
        return procs

    def _c_debug_child(self, a):
        from macdbg.core.session_tools import related_processes
        import subprocess
        import os
        pid = int(a['pid'])
        family = related_processes(self.dbg)
        if pid == family['root'] or pid not in {r['pid'] for r in family['processes']}:
            raise ValueError('Select a live descendant of the current target')
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        # Each native window owns its backend and attached-process lifecycle.
        # The parent debugger stays intact and independently controllable.
        child = subprocess.Popen([os.path.join(root, 'GUI', 'run.sh'), '--attach', str(pid)],
                                 cwd=root, env=dict(os.environ, MACDBG_PARENT_RUN=self.dbg.run.id),
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
        return {'window_process': child.pid, 'target': pid,
                'note': 'Opening an independent debugger window. Attach success or failure is shown there.'}

    # ---- interpose reader ----------------------------------------------------
    _INTERPOSE_CAT = {"read": "FILE", "write": "FILE", "open": "FILE",
                      "send": "NET", "recv": "NET", "connect": "NET"}

    def _stop_interpose_reader(self):
        stop = getattr(self, "_interpose_stop", None)
        if stop is not None:
            stop.set()
        thread = getattr(self, "_interpose_thread", None)
        if thread is not None:
            thread.join(timeout=2)
            if thread.is_alive():
                raise RuntimeError("Trace reader is still stopping; retry after it finishes.")
            self._interpose_thread = None

    def _maybe_start_interpose_reader(self) -> None:
        path = self.dbg.interpose_trace_path
        if not path:
            self.tracer.skip_fd = -1
            return
        if self._interpose_thread is not None:
            return
        self.tracer.skip_fd = self.dbg.INTERPOSE_FD
        self._interpose_root_pid = self.dbg.process.GetProcessID() if self.dbg.process else None
        self._interpose_stop.clear()
        self._interpose_thread = threading.Thread(
            target=self._pump_interpose, args=(path,), name="interpose", daemon=True)
        self._interpose_thread.start()

    @staticmethod
    def _fmt_hexbuf(hexstr: str) -> str:
        try:
            b = bytes.fromhex(hexstr)
        except ValueError:
            return ""
        printable = sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13))
        if b and printable / len(b) > 0.7:
            return '"{}"'.format(b.decode("ascii", "replace").replace("\n", "\\n")[:80])
        return "<{}B: {}{}>".format(len(b), b[:24].hex(), "…" if len(b) > 24 else "")

    def _format_interpose(self, fields):
        if len(fields) < 2:
            return None
        try:
            pid = int(fields[0])
        except ValueError:
            return None
        if (self.tracer.enabled and self._interpose_root_pid is not None
                and pid == self._interpose_root_pid):
            return None
        fn = fields[1]
        cat = self._INTERPOSE_CAT.get(fn, "PROC")
        tag = "[pid {}] ".format(pid)
        if fn in ("read", "write", "send", "recv") and len(fields) >= 5:
            call = "{}{}({}, {})".format(tag, fn, fields[2], self._fmt_hexbuf(fields[4]))
        elif fn == "connect" and len(fields) >= 3:
            call = "{}connect({}, {})".format(tag, fields[2], fields[3] if len(fields) > 3 else "")
        elif fn == "open" and len(fields) >= 3:
            call = '{}open("{}")'.format(tag, fields[2])
        else:
            call = "{}{}".format(tag, fn)
        return cat, call

    def _pump_interpose(self, path: str) -> None:
        pos, buf = 0, ""
        while not self._interpose_stop.is_set():
            try:
                with open(path, "r") as fh:
                    fh.seek(pos)
                    chunk = fh.read(65536)
                    pos = fh.tell()
            except OSError:
                chunk = ""
            if not chunk:
                time.sleep(0.08)
                continue
            buf += chunk
            lines = buf.split("\n")
            buf = lines.pop()
            if len(buf) > 8192:
                buf = ""
            for line in lines:
                if self._interpose_stop.is_set():
                    return
                if not line:
                    continue
                parsed = self._format_interpose(line.split("\t"))
                if parsed:
                    self._add_trace(parsed[0], parsed[1], {"source": "interpose", "pid": int(line.split("\t", 1)[0])})


# ---- command + toggle tables (bound after class body) ------------------------
Engine._COMMANDS = {
    'inspect_context': Engine._c_inspect_context,
    'restore_view': Engine._c_restore_view,
    'debug_child': Engine._c_debug_child,
    'instruction_trace': Engine._c_instruction_trace,
    'instruction_trace_run': Engine._c_instruction_trace_run,
    'workspace':Engine._c_workspace,
    'analysis':Engine._c_analysis, 'continue_entry':Engine._c_continue_entry,
    'view_options':Engine._c_view_options,
    "step_in": Engine._c_step_in, "step_over": Engine._c_step_over,
    "step_out": Engine._c_step_out, "cont": Engine._c_cont,
    "interrupt": Engine._c_interrupt, "restart": Engine._c_restart,
    "toggle_bp": Engine._c_toggle_bp, "run_to": Engine._c_run_to,
    "set_pc": Engine._c_set_pc, "follow_mem": Engine._c_follow_mem,
    "follow_disasm": Engine._c_follow_disasm, "snap_pc": Engine._c_snap_pc,
    "write_mem": Engine._c_write_mem, "write_reg": Engine._c_write_reg,
    "flip_flag": Engine._c_flip_flag, "comment": Engine._c_comment,
    "bp_enable": Engine._c_bp_enable, "bp_delete": Engine._c_bp_delete,
    "bp_condition": Engine._c_bp_condition, "bp_commands": Engine._c_bp_commands,
    "watch_set": Engine._c_watch_set, "watch_clear": Engine._c_watch_clear,
    "search": Engine._c_search, "scan_strings": Engine._c_scan_strings,
    "image_strings": Engine._c_image_strings,
    "defense": Engine._c_defense, "trace_toggle": Engine._c_trace_toggle,
    "timing_rule_add": Engine._c_timing_rule_add,
    "timing_rule_remove": Engine._c_timing_rule_remove,
    "trace_scope": Engine._c_trace_scope, "trace_clear": Engine._c_trace_clear,
    "fork_trace": Engine._c_fork_trace, "decide_exec": Engine._c_decide_exec,
    "decide_fork": Engine._c_decide_fork, "run_cmd": Engine._c_run_cmd,
    "complete": Engine._c_complete, "open_target": Engine._c_open_target,
    "attach": Engine._c_attach, "save_state": Engine._c_save_state,
    "refresh": Engine._c_refresh, "pick_file": Engine._c_pick_file,
    "list_processes": Engine._c_list_processes, "ui": Engine._c_ui,
    "resolve_address": Engine._c_resolve_address,
    "trace_export": Engine._c_trace_export,
    "kill": Engine._c_kill,
}
Engine._SYNC = {"complete", "list_processes", "resolve_address", "trace_export", 'analysis', 'defense', 'view_options', 'workspace', 'write_mem', 'write_reg'}
Engine._SYNC.update(('instruction_trace', 'instruction_trace_run', 'inspect_context', 'comment', 'restore_view'))
Engine._SYNC.update(('debug_child', 'open_target', 'attach', 'flip_flag', 'set_pc', 'toggle_bp',
                     'follow_disasm', 'follow_mem'))
Engine._DEFENSE_TOGGLES = {
    "pause_on_exit": Engine._t_pause_on_exit,
    "auto_clock": Engine._t_auto_clock,
    "anti_timing": Engine._t_anti_timing,
    "all_anti": Engine._t_all_anti,
    "analysis_cloak": Engine._t_analysis_cloak,
    "deny_attach": Engine._t_deny_attach,
    "flag_scrubs": Engine._t_flag_scrubs,
    "parent": Engine._t_parent, "sigtrap": Engine._t_sigtrap, "mach": Engine._t_mach,
    "hw_bps": Engine._t_hw_bps, "tracer_hw": Engine._t_tracer_hw,
    "fork_identity": Engine._t_fork_identity, "fork_interactive": Engine._t_fork_interactive,
    "exec_sandbox": Engine._t_exec_sandbox, "exec_interactive": Engine._t_exec_interactive,
}
