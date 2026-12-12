from __future__ import annotations

"""Headless JSON driver for macdbg.core.Debugger.

Every public `cmd_*` method returns a plain JSON-serializable dict.  Methods
that resume execution (continue/step/restart/decide_*) block until the
process reaches a genuine stop, exits, or hits an interactive fork/exec
decision point -- see `_pump`.
"""

import math
import os
import re
import time
from typing import Callable, Dict, List, Optional

try:
    import lldb
except ImportError as e:
    raise SystemExit(
        "Could not import lldb. Run via ./agent.sh (which sets PYTHONPATH=$(lldb -P))."
    ) from e

from ..core import investigation
from ..core.code_navigation import NAVIGATION_COMMANDS, CodeNavigation
from ..core.scanning import image_string_page
from ..core.session_controller import breakpoint_ids
from ..core.debugger import Debugger, StepError
from ..core.disasm import disasm_around
from ..core.events import process_output
from ..core.registers import collect as collect_regs, edit_bytes, integer_bits, register_bytes
from ..core.tracer import Tracer
from ..core.trace_log import TraceLog
from .client import _RESUME_COMMANDS  # noqa: F401 -- re-exported for server.py

# SBListener.WaitForEvent takes a whole-second uint32_t timeout (see
# EventPump's use of the literal `1` in core/events.py), not a float.
DEFAULT_WAIT_TIMEOUT = 1


def _int_arg(v) -> int:
    """Coerce a JSON arg to an int, accepting ``"0x…"``/``"0o…"``/``"0b…"``
    prefixed strings and plain decimal strings as well as raw ints. Every
    address-shaped field (``addr``, ``value``, ``bp_id``, ``thread_id``,
    ``size``, ``depth``, ``budget_bytes``) is fed through this so a caller
    never has to hand-convert ``0x100003f88`` to ``4294983560`` in JSON --
    that manual conversion is where address typos come from.

    A raw ``bool`` is rejected explicitly (``isinstance(True, int)`` is
    True in Python, so ``int(True)`` would silently yield 1 and mask a
    JSON-shape mismatch upstream).
    """
    if isinstance(v, bool):
        raise ValueError("expected an integer, got bool")
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        s = v.strip()
        if not s:
            raise ValueError("empty string is not a number")
        return int(s, 0)
    raise ValueError(
        "expected int or numeric string, got {}".format(type(v).__name__)
    )

_DEFENSES = {
    "auto_clock": ("enable_auto_clock", "disable_auto_clock"),
    "anti_timing": ("enable_anti_timing", "disable_anti_timing"),
    "analysis_cloak": ("enable_analysis_cloak", "disable_analysis_cloak"),
    "anti_ptrace": ("enable_anti_ptrace", "disable_anti_ptrace"),
    "anti_sysctl": ("enable_anti_sysctl", "disable_anti_sysctl"),
    "anti_csops": ("enable_anti_csops", "disable_anti_csops"),
    "anti_parent": ("enable_anti_parent", "disable_anti_parent"),
    "anti_sigtrap": ("enable_anti_sigtrap", "disable_anti_sigtrap"),
    "anti_mach_ports": ("enable_anti_mach_ports", "disable_anti_mach_ports"),
    "direct_syscall": ("enable_direct_syscall_scan", "disable_direct_syscall_scan"),
    "fork_identity": ("enable_fork_identity", "disable_fork_identity"),
    "exec_sandbox": ("enable_exec_sandbox", "disable_exec_sandbox"),
}


class SessionError(Exception):
    pass


class AgentSession:
    def __init__(self, program: Optional[str] = None,
                 program_args: Optional[List[str]] = None,
                 attach_pid: Optional[int] = None, stop_at: str = "entry") -> None:
        self.program = program
        self.program_args = program_args or []
        self.attach_pid = attach_pid
        self.pause_on_exit = False
        self.dbg = Debugger()
        self.code = CodeNavigation(self.dbg)
        self.dbg.launch_stop = stop_at
        self.tracer = Tracer()
        self.tracer.debugger = self.dbg
        self.dbg.extra_hardware_bp_ids = lambda: self.tracer.hardware_bp_ids | self.dbg.memory_analysis.returns.ids() | self.dbg.offline_network.returns.ids()
        self.trace_log = TraceLog(self.dbg.log_directory)
        self._trace_count = 0
        self._console: List[str] = []
        self._pending: Optional[dict] = None
        self.dbg.pending_decision = lambda: self._pending and self._pending["kind"]
        self._last_handled_stop = None
        self._awaiting_event = False

    # -- lifecycle -----------------------------------------------------

    def start(self) -> dict:
        try:
            if self.attach_pid:
                self.dbg.attach_pid(self.attach_pid)
                if self.pause_on_exit:
                    self.dbg.exit_watch.configure(True)
                self._log("attached to pid {}".format(self.attach_pid))
            elif self.program:
                self.dbg.create_target(self.program)
                # Restore address breakpoints after LLDB has loaded the image.
                self.dbg.launch(list(self.program_args), pause_on_exit=self.pause_on_exit)
                restored = self.dbg.restore_stored_breakpoints()
                self._log("launched {}\n".format(self.program))
                if self.dbg.state:
                    self._log(
                        "[state] loaded sha={}... ({} bp(s), {} comment(s), "
                        "{} bookmark(s), {} patch(es), {} watch(es))\n".format(
                            self.dbg.state.sha256[:12], restored,
                            self.dbg.state.note_count('comment'),
                            self.dbg.state.note_count('bookmark'),
                            len(self.dbg.state.patches),
                            len(self.dbg.state.watches),
                        )
                    )
            else:
                self._log("no target loaded")
        except Exception as e:
            return {"ok": False, "error": str(e), "console": self._drain_console()}
        return self._launch_result()

    def _launch_result(self):
        """Synchronous launch can produce output without a later LLDB event."""
        self._drain_lldb_pipe()
        result = {"ok": True}
        p = self.dbg.process
        if p and p.IsValid():
            st = p.GetState()
            if not self.attach_pid:
                for output in process_output(p, final=st == lldb.eStateExited):
                    self._log(output.text, error=output.is_error, stream=True)
            if st == lldb.eStateStopped:
                self.dbg.select_stopped_thread()
                result["event"] = "stop"
                result["stop"] = self._describe_stop()
            elif st == lldb.eStateExited:
                result["event"] = "exited"
                result["exit"] = investigation.record_exit(self.dbg, self.tracer, during_launch=True)
        result["console"] = self._drain_console()
        return result

    def shutdown(self, save: bool = True) -> dict:
        if save:
            try:
                self.dbg.save_state(self._hidden_bp_ids())
                investigation.checkpoint(self.dbg, self.tracer)
            except Exception:
                pass
        try:
            self._flush_network_trace()
        except Exception:
            pass
        try:
            self.dbg.destroy()
        except Exception:
            pass
        return {"ok": True}

    # -- dispatch --------------------------------------------------------

    def dispatch(self, cmd: str, args: dict, poll_cb: Optional[Callable[[], None]] = None) -> dict:
        args = args or {}
        try:
            if getattr(self, '_awaiting_event', False) and cmd in _RESUME_COMMANDS and cmd != 'wait':
                return {"ok": False, "error": "A resume is outstanding. Use wait or interrupt, then wait."}
            if getattr(self, '_awaiting_event', False) and (cmd in NAVIGATION_COMMANDS or cmd in (
                    'registers', 'backtrace', 'select_thread', 'threads', 'disasm',
                    'read_memory', 'write_memory', 'write_register', 'set_pc',
                    'memory_search', 'extract_strings', 'scan_live_strings')):
                return {"ok": False, "error": "Use wait to receive the next stop before inspecting or editing live state."}
            if cmd == 'instruction_trace_run':
                self.dbg.require_decision_resolved()
                self.dbg.instruction_trace.begin_run(args.get('count', 1000), args.get('seconds', 30), args.get('until'))
                try:
                    while True:
                        result = self._dispatch_resume('step_in', {'timeout': 1}, poll_cb)
                        while result.get('event') == 'running' and self.dbg.instruction_trace.run:
                            if time.monotonic() >= self.dbg.instruction_trace.run['deadline']:
                                self.dbg.interrupt()
                                self.dbg.instruction_trace.run = None
                            result = self._pump(max_wait=1, poll_cb=poll_cb)
                        if not result.get('ok') or result.get('event') != 'stop' or not self.dbg.instruction_trace.continue_run(self.tracer.hidden_ids()):
                            return {**result, 'instruction_trace': self.dbg.instruction_trace.status()}
                finally:
                    self.dbg.instruction_trace.run = None
            if cmd in _RESUME_COMMANDS:
                return self._dispatch_resume(cmd, args, poll_cb)
            return self._dispatch_plain(cmd, args)
        except StepError as e:
            self.dbg.cancel_user_step()
            if self.dbg.instruction_trace.pending:
                self.dbg.instruction_trace.gap(str(e))
            return {"ok": False, "error": str(e)}
        except SessionError as e:
            return {"ok": False, "error": str(e)}
        except (KeyError, ValueError, TypeError) as e:
            # Almost always bad caller input (missing/malformed args), not a
            # real internal fault -- label it as such rather than "internal
            # error", which reads as a bug in us instead of the request.
            return {"ok": False, "error": "invalid arguments: {}: {}".format(type(e).__name__, e)}
        except Exception as e:
            if cmd in _RESUME_COMMANDS:
                self.dbg.cancel_user_step()
            return {"ok": False, "error": "internal error: {}: {}".format(type(e).__name__, e)}

    def _dispatch_resume(self, cmd: str, args: dict, poll_cb) -> dict:
        timeout = args.get("timeout")
        if self._pending is not None and cmd not in ("decide_fork", "decide_exec"):
            kind = self._pending["kind"]
            return {"ok": False, "error":
                    "a {} decision is pending on bp #{}; call decide_{} first "
                    "(or inspect it via 'status')".format(kind, self._pending["bp_id"], kind)}
        # A timed-out resume can leave LLDB's public state at the last internal
        # stop until we consume its next event. Waiting issues no resume. Reading
        # target memory here can turn a running process into a false integrity
        # failure. Actual resumes still validate at the stop.
        if cmd == "wait":
            return self._pump(max_wait=timeout, poll_cb=poll_cb)
        self.dbg.auto_clock.require_ready()
        self.dbg.timing.require_ready()
        cloak_ok, cloak_error = self.dbg.analysis_cloak.validate_resume()
        if not cloak_ok:
            return {"ok": False, "error": cloak_error}
        cloak_ok, cloak_error = self.dbg.analysis_cloak.validate_integrity(
            self.tracer.hardware_bp_ids)
        if not cloak_ok:
            return {"ok": False, "error": cloak_error}
        if cmd == "continue_to_entry":
            return self._pump(resume=self.dbg.continue_to_entry, max_wait=timeout, poll_cb=poll_cb)
        if cmd == "continue":
            return self._pump(resume=self.dbg.cont, max_wait=timeout, poll_cb=poll_cb)
        if cmd == "step_in":
            def step():
                self.code.arm_observation()
                self.dbg.step_in()
            return self._pump(resume=step, max_wait=timeout, poll_cb=poll_cb)
        if cmd == "step_over":
            return self._pump(resume=self.dbg.step_over, max_wait=timeout, poll_cb=poll_cb)
        if cmd == "step_out":
            return self._pump(resume=self.dbg.step_out, max_wait=timeout, poll_cb=poll_cb)
        if cmd == "step_in_source":
            return self._pump(resume=self.dbg.step_in_source, max_wait=timeout, poll_cb=poll_cb)
        if cmd == "step_over_source":
            return self._pump(resume=self.dbg.step_over_source, max_wait=timeout, poll_cb=poll_cb)
        if cmd == "decide_fork":
            return self._decide_fork(args.get("decision", "parent"), timeout, poll_cb)
        if cmd == "decide_exec":
            return self._decide_exec(args.get("decision", "block"), timeout, poll_cb)
        raise SessionError("unknown resume command {!r}".format(cmd))

    def _dispatch_plain(self, cmd: str, args: dict) -> dict:
        from ..core.session_controller import ANALYSIS_COMMANDS, analysis_command
        if cmd in NAVIGATION_COMMANDS:
            return self.cmd_navigation(cmd, args)
        if cmd in ANALYSIS_COMMANDS:
            return {'ok':True, **analysis_command(self.dbg,self.tracer,cmd,args)}
        if cmd == "clock_status":
            return {"ok": True, **self.dbg.auto_clock.status(validate=not self._awaiting_event)}
        if cmd == "timing_rule_add":
            return {"ok": True, "rule": self.dbg.timing.add(
                {key: value for key, value in args.items() if key != "timeout"})}
        if cmd == "timing_rule_remove":
            self.dbg.timing.remove(args["name"])
            return {"ok": True}
        if cmd == "timing_rules":
            return {"ok": True, **self.dbg.timing.status(validate=not self._awaiting_event)}
        if cmd == "status":
            return self.cmd_status()
        if cmd == "restart":
            return self.cmd_restart(at_loader=args.get("at_loader", False), run_id=args.get("run_id"))
        if cmd == "interrupt":
            self.dbg.instruction_trace.run = None
            self.dbg.interrupt()
            return {"ok": True}
        if cmd == "breakpoint_toggle":
            addr = _int_arg(args["addr"])
            existing = self._bp_id_at_addr(addr)
            if existing is not None:
                guard = self._guard_hidden_bp(existing)
                if guard is not None:
                    return guard
            kind, bp_id = self.dbg.toggle_breakpoint_at(addr)
            return {"ok": True, "action": kind, "bp_id": bp_id}
        if cmd == "breakpoint_list":
            from ..core.breakpoints import breakpoint_sites
            exclude = self._hidden_bp_ids() if args.get("hide_internal", True) else None
            rows = self.dbg.breakpoints(exclude)
            return {"ok": True, "breakpoints": [
                {"id": i, "addr": a, "symbol": s, "commands": c, "enabled": en, "condition": cond,
                 "locations": breakpoint_sites(self.dbg.target.FindBreakpointByID(i), self.dbg.target)}
                for (i, a, s, c, en, cond) in rows
            ]}
        if cmd == "breakpoint_enable":
            bp_id = _int_arg(args["bp_id"])
            guard = self._guard_hidden_bp(bp_id)
            if guard is not None:
                return guard
            ok = self.dbg.set_bp_enabled(bp_id, bool(args["enabled"]))
            return {"ok": ok}
        if cmd == "breakpoint_condition":
            bp_id = _int_arg(args["bp_id"])
            guard = self._guard_hidden_bp(bp_id)
            if guard is not None:
                return guard
            ok = self.dbg.set_bp_condition(bp_id, args.get("condition") or "")
            return {"ok": ok}
        if cmd == "breakpoint_commands":
            bp_id = _int_arg(args["bp_id"])
            guard = self._guard_hidden_bp(bp_id)
            if guard is not None:
                return guard
            ok = self.dbg.set_bp_commands(bp_id, list(args.get("commands") or []))
            return {"ok": ok}
        if cmd == "breakpoint_delete":
            if not self.dbg.target:
                return {"ok": False, "error": "no target"}
            bp_id = _int_arg(args["bp_id"])
            guard = self._guard_hidden_bp(bp_id)
            if guard is not None:
                return guard
            ok = self.dbg.delete_breakpoint(bp_id)
            return {"ok": bool(ok)}
        if cmd == "registers":
            return self.cmd_registers()
        if cmd == "backtrace":
            if not self._process_stopped():
                return {"ok": True, "frames": []}
            rows = self.dbg.backtrace()
            return {"ok": True, "frames": [
                {"index": i, "pc": pc, "function": fn, "module": mod}
                for (i, pc, fn, mod) in rows
            ]}
        if cmd == "threads":
            if not self._process_stopped():
                # core Debugger.threads() keys off process.IsValid(), which
                # stays true after exit, so it would otherwise report a
                # phantom thread for a dead process.
                return {"ok": True, "threads": []}
            rows = self.dbg.threads()
            return {"ok": True, "threads": [
                {"tid": tid, "index": idx, "name": name, "pc": pc, "function": fn}
                for (tid, idx, name, pc, fn) in rows
            ]}
        if cmd == "select_thread":
            thread_id = _int_arg(args["thread_id"])
            # core Debugger.select_thread -> SBProcess.SetSelectedThreadByID
            # returns False for an unknown id but STILL resets the selection
            # to thread 0 as a side effect -- every subsequent
            # registers/backtrace/memory-read command would then silently
            # operate on the wrong thread. Validate first so a rejected
            # request never touches the real selection at all.
            if not self._process_stopped():
                return {"ok": False, "error": "no stopped process"}
            valid_tids = {tid for (tid, _idx, _name, _pc, _fn) in self.dbg.threads()}
            if thread_id not in valid_tids:
                return {"ok": False, "error": "no thread with id {}".format(thread_id)}
            ok = self.dbg.select_thread(thread_id)
            return {"ok": ok}
        if cmd == "modules":
            rows = self.dbg.modules(with_paths=True)
            return {"ok": True, "modules": [
                {"name": name, "base": base, "size": size, "triple": triple, "path": path}
                for (name, base, size, triple, path) in rows
            ]}
        if cmd == "disasm":
            raw_addr = args.get("addr")
            addr = _int_arg(raw_addr) if raw_addr is not None else None
            return self.cmd_disasm(addr, _int_arg(args.get("count", 64)))
        if cmd == "read_memory":
            return self.cmd_read_memory(_int_arg(args["addr"]), _int_arg(args["size"]))
        if cmd == "write_memory":
            data = bytes.fromhex(args["hex"])
            address = _int_arg(args["addr"])
            if not self._process_stopped() or self._awaiting_event:
                raise SessionError("Pause the target and wait for the stop before editing memory.")
            if not data or address < 0 or address + len(data) > 1 << 64:
                raise ValueError("Choose a non-empty 64-bit memory range.")
            before = self.dbg.read_memory(address, len(data))
            if len(before) != len(data):
                raise SessionError("Could not read all original bytes. Memory edit refused.")
            ok, msg = self.dbg.write_memory(address, data)
            if ok:
                self.dbg.record_event('EDIT', 'Debugger memory edit', address=hex(address),
                                      before=before.hex(), after=data.hex())
            return {"ok": ok, "message": msg}
        if cmd in ("write_register", "set_pc"):
            name = 'pc' if cmd == 'set_pc' else str(args['name']).lower()
            frame = self.dbg.frame() if self._process_stopped() else None
            if not frame or frame.GetFrameID() != 0:
                return {'ok': False, 'error':'Pause and select frame 0 before editing registers'}
            if not re.fullmatch(r'[xw](?:[12]?\d|30)|fp|lr|sp|pc|cpsr|fpsr|fpcr', name):
                raise ValueError('Choose an ARM64 integer register.')
            size = len(register_bytes(frame, name))
            number = integer_bits(_int_arg(args['addr' if cmd == 'set_pc' else 'value']), size * 8)
            parent, before, after = edit_bytes(self.dbg, name, number.to_bytes(size, 'little'))
            self.dbg.record_event('EDIT', 'Debugger register edit', register=parent,
                                  before=hex(int.from_bytes(before, 'little')),
                                  after=hex(int.from_bytes(after, 'little')))
            return {'ok': True, 'message': f'wrote {name} = {number:#x}'}
        if cmd == "memory_search":
            return self.cmd_memory_search(args)
        if cmd == "extract_strings":
            extra = args.keys() - {'min_len', 'offset', 'limit', 'query', 'timeout'}
            if extra:
                raise SessionError(f"Unknown extract_strings argument: {', '.join(sorted(extra))}")
            hits, page = image_string_page(
                self.dbg, min_len=_int_arg(args.get('min_len', 5)), query=args.get('query', ''),
                offset=_int_arg(args.get('offset', 0)),
                limit=_int_arg(args['limit']) if 'limit' in args else None)
            return {"ok": True, **page, "strings": [
                {"addr": a, "text": s, "encoding": enc} for a, s, enc in hits]}
        if cmd == "scan_live_strings":
            hits = self.dbg.scan_live_strings(
                min_len=_int_arg(args.get("min_len", 8)),
                budget_bytes=_int_arg(args.get("budget_bytes", 512 * 1024 * 1024)),
                encoding=args.get('encoding','utf8'),
                address=_int_arg(args['addr']) if 'addr' in args else None,
                size=_int_arg(args['size']) if 'size' in args else None,
            )
            return {"ok": True, "coverage": self.dbg.last_scan,
                    "strings": [{"addr": a, "text": s, "encoding": hit['encoding']}
                                for (a, s), hit in zip(hits, self.dbg.last_scan['hits'])]}
        if cmd == "defense_enable":
            return self._defense(args["name"], True)
        if cmd == "defense_disable":
            return self._defense(args["name"], False)
        if cmd == "fork_mode":
            self.dbg.fork_interactive = bool(args.get("interactive", False))
            return {"ok": True, "fork_interactive": self.dbg.fork_interactive}
        if cmd == "exec_mode":
            self.dbg.exec_interactive = bool(args.get("interactive", False))
            return {"ok": True, "exec_interactive": self.dbg.exec_interactive}
        if cmd == "dump_exec":
            return self.cmd_dump_exec()
        if cmd == "tracer_enable":
            was_enabled = self.tracer.enabled
            if not was_enabled and any(key in args for key in ('hooks','preset','hardware','returns','bindings','pause_on_query')):
                self.tracer.configure(hooks=args.get("hooks"), preset=args.get("preset"),
                    pause_on_query=args.get("pause_on_query", False),
                    hardware=args.get("hardware", False), returns=args.get("returns", False), bindings=args.get('bindings'))
            total, resolved = self.tracer.enable(self.dbg.target, ci=self.dbg.ci)
            return {"ok": True, "total": total, "resolved": resolved, "already_enabled": was_enabled}
        if cmd == "tracer_disable":
            self._flush_network_trace()
            self.tracer.disable(self.dbg.target)
            return {"ok": True}
        if cmd == "tracer_depth":
            self.tracer.caller_depth = _int_arg(args["depth"])
            return {"ok": True, "caller_depth": self.tracer.caller_depth}
        if cmd == "trace_hits":
            since = _int_arg(args.get("since", 0))
            return {"ok": True, **self.trace_log.snapshot(since)}
        if cmd == "raw":
            raw = args["command"].strip()
            if raw.split()[:1] in (['run'], ['r']) or raw.startswith('process launch'):
                raise ValueError('Use restart to launch a new verified run')
            self.dbg.record_event('COMMAND', 'User LLDB command', command=raw)
            ok, out, err = self.dbg.handle_command(raw)
            return {"ok": ok, "output": out, "error_output": err}
        if cmd == "save":
            path = self.dbg.save_state(self._hidden_bp_ids())
            return {"ok": path is not None, "path": path}
        raise SessionError("unknown command {!r}".format(cmd))

    # -- fork/exec decisions ---------------------------------------------

    _FORK_DECISIONS = ("parent", "child")
    _EXEC_DECISIONS = ("block", "fake", "allow")

    def _decision(self, pending, decision):
        outcome = {'allow':'Allowed', 'parent':'Allowed', 'fake':'Simulated',
                   'child':'Simulated', 'block':'Blocked'}.get(decision, 'Observed')
        try:
            self.dbg.decision_event(self._decision_context, pending['symbol'], outcome,
                                    command=pending.get('command'), decision=decision)
        except OSError as error:
            self._log('Decision log failed: ' + str(error), error=True)

    def _pending_call(self, thread, **pending):
        self._decision_context = self.dbg.decision_context(thread, pending['bp_id'])
        self._decision(pending, 'Pending')
        return dict(pending, decision_id=self._decision_context['decision_id'])

    def _decide_fork(self, decision: str, timeout, poll_cb) -> dict:
        if not self._pending or self._pending.get("kind") != "fork":
            return {"ok": False, "error": "no pending fork decision"}
        # Reject malformed choices before changing the pending decision.
        if decision not in self._FORK_DECISIONS:
            return {"ok": False, "error": "invalid fork decision {!r}; choose one of {}".format(
                decision, self._FORK_DECISIONS)}
        def resume():
            result = self.dbg.resolve_fork(decision)
            self._decision(self._pending, decision)
            self._pending = None
            return result
        return self._pump(resume=resume,
                           max_wait=timeout, poll_cb=poll_cb)

    def _decide_exec(self, decision: str, timeout, poll_cb) -> dict:
        if not self._pending or self._pending.get("kind") != "exec":
            return {"ok": False, "error": "no pending exec decision"}
        # A malformed choice leaves the intercepted call pending.
        if decision not in self._EXEC_DECISIONS:
            return {"ok": False, "error": "invalid exec decision {!r}; choose one of {}".format(
                decision, self._EXEC_DECISIONS)}
        pending = self._pending
        from macdbg.core.script_exec import OSA_CALLS
        if pending.get('symbol') in OSA_CALLS:
            resumed = self.dbg.resolve_exec(decision, name=pending['symbol'])
            self._decision(pending, decision)
            self._pending = None
            if resumed is False:
                self._pending = self._check_pending_interactive()
                return {'ok': True, 'event': 'pending_decision',
                        'decision': self._pending, 'console': self._drain_console()}
            return self._pump(resume=None, max_wait=timeout, poll_cb=poll_cb)
        def resume():
            result = self.dbg.resolve_exec(decision, name=pending.get("symbol", ""))
            self._decision(pending, decision)
            self._pending = None
            return result
        return self._pump(
            resume=resume,
            max_wait=timeout, poll_cb=poll_cb)

    def cmd_dump_exec(self) -> dict:
        if not self._pending or self._pending.get("kind") != "exec":
            return {"ok": False, "error": "no pending exec decision"}
        try:
            res = self.dbg.dump_exec_payload(self._pending["bp_id"])
        except RuntimeError as error:
            return {'ok': False, 'error': str(error)}
        if res is None:
            return {"ok": False, "error": "dump failed"}
        path, n = res
        details = (self.dbg.script_exec.pending['dump']
                   if self._pending.get('symbol', '').startswith('OSA') else {})
        self._decision_context['dump_path'] = path
        if details.get('content_path'):
            self._decision_context['content_path'] = details['content_path']
        self._decision(self._pending, 'Payload saved')
        return {"ok": True, "path": path, "bytes": n, **details}

    def _defense(self, name: str, enable: bool) -> dict:
        pair = _DEFENSES.get(name)
        if pair is None:
            return {"ok": False, "error": "unknown defense {!r}; choose from {}".format(
                name, sorted(_DEFENSES))}
        method = getattr(self.dbg, pair[0 if enable else 1])
        ok, msg = method()
        return {"ok": ok, "message": msg}

    # -- read-only introspection ------------------------------------------

    def cmd_status(self, *, busy=False) -> dict:
        d = self.dbg
        p = d.process
        busy = busy or self._awaiting_event
        state = lldb.SBDebugger.StateAsCString(p.GetState()) if p and p.IsValid() else "none"
        frame = d.frame() if state == 'stopped' and not busy else None
        finished = d.run.info if d.run and not busy and state == 'exited' else {}
        cloak = d.analysis_cloak.status()
        # During a resume the next event, not GetState(), determines whether
        # the frame can be inspected. A status poll must never validate memory.
        timing = d.timing.status(validate=not busy)
        automatic = d.auto_clock.status(validate=not busy)
        safe, error = False, None
        if not busy:
            safe, error = d.analysis_cloak.validate_resume()
            if safe:
                safe, error = d.analysis_cloak.validate_integrity(self.tracer.hardware_bp_ids)
        return {
            "ok": True,
            "run_id": d.run.id if d.run else None,
            "launch": d.run.info['launch'] if d.run else None,
            "sample_hash": d.state.sha256 if d.state else None,
            "restart_warnings": d.restart_warnings,
            "simulation": d.offline_network.enabled,
            "program": self.program,
            "attach_pid": self.attach_pid,
            "process_state": "running" if busy else state,
            "exit_code": finished.get('exit_code'),
            "exited_before_entry": finished.get('exited_before_entry', False),
            "awaiting_event": busy,
            "instruction_trace": d.instruction_trace.status(),
            "stop_at": d.launch_stop,
            "before_initializers": not busy and d.is_stopped_before_initializers(),
            "pc": frame.GetThread().GetFrameAtIndex(0).GetPC() if frame else None,
            "frame_index": frame.GetFrameID() if frame else None,
            "frame_pc": frame.GetPC() if frame else None,
            "pending_decision": self._pending,
            "exit_watch": d.exit_watch.status(),
            "tracer_enabled": self.tracer.enabled,
            "queued_defenses": sorted(d.entry_plan.queued),
            "identity_profile": dict(d.analysis_cloak.identity_profile),
            "trace_hit_count": self._trace_count,
            "defenses": {
                "auto_clock": automatic["enabled"],
                "auto_clock_safe": automatic["safe"],
                "auto_clock_error": automatic["error"],
                "anti_timing": d.timing.enabled,
                "anti_timing_safe": timing["safe"],
                "anti_timing_armed": timing["armed"],
                "anti_timing_error": timing["error"],
                "analysis_cloak": cloak["enabled"],
                "analysis_cloak_safe": bool(cloak["enabled"] and safe),
                "analysis_cloak_resolved": cloak["resolved"],
                "analysis_cloak_deferred": cloak["deferred"],
                "analysis_cloak_error": None if safe else error,
                "anti_ptrace": bool(d.anti_ptrace_bp_id),
                "anti_sysctl": bool(d._scrub_ptraced),
                "anti_parent": bool(d._scrub_parent),
                "anti_csops": bool(d.anti_csops_bp_id),
                "anti_sigtrap": bool(d.anti_sigtrap_on),
                "anti_mach_ports": bool(d.anti_mach_bp_id),
                "direct_syscall": d.direct_syscall_requested,
                "fork_identity": d.fork_mode == "identity",
                "exec_sandbox": bool(d.exec_bp_ids),
            },
        }

    def _process_stopped(self) -> bool:
        p = self.dbg.process
        return bool(p and p.IsValid() and p.GetState() == lldb.eStateStopped)

    def cmd_registers(self) -> dict:
        if self._awaiting_event or not self._process_stopped():
            return {"ok": False, "error": "Pause and wait for a stop before reading registers."}
        frame = self.dbg.frame()
        if frame is None and self._process_stopped():
            # LLDB sometimes clears the "selected thread" after an interrupt --
            # cmd_registers would then bail with "no stopped frame" even though
            # `raw {"command": "register read"}` still works, because the
            # command interpreter falls back to thread 0 implicitly. Mirror
            # that fallback so callers don't have to manually select_thread
            # after every interrupt.
            proc = self.dbg.process
            if proc and proc.GetNumThreads() > 0:
                for i in range(proc.GetNumThreads()):
                    t = proc.GetThreadAtIndex(i)
                    if t and t.IsValid():
                        proc.SetSelectedThread(t)
                        frame = self.dbg.frame()
                        if frame is not None:
                            break
        if frame is None:
            return {"ok": False, "error": "no stopped frame"}
        rows = collect_regs(frame, prev={}, read_mem=self.dbg.read_memory,
                             target=self.dbg.target)
        return {"ok": True, "frame_index": frame.GetFrameID(), "frame_pc": frame.GetPC(),
                "thread_id": frame.GetThread().GetThreadID(), "registers": [
            {"name": r.name, "value": r.value, "annotation": r.annotation} for r in rows
        ]}

    def cmd_navigation(self, command, args):
        if not self._process_stopped() or self.dbg.in_user_step() or self.dbg.instruction_trace.run:
            raise SessionError('Pause the target and wait for a stop before inspecting code.')
        options = {k: v for k, v in args.items() if k != 'timeout'}
        if 'addr' in options:
            if 'address' in options:
                raise ValueError('Specify only one of addr and address.')
            options['address'] = options.pop('addr')
        extra = options.keys() - NAVIGATION_COMMANDS[command]
        if extra:
            raise SessionError(f"Unknown {command} argument: {', '.join(sorted(extra))}")
        for key in ('offset', 'limit', 'expected_address'):
            if key in options:
                options[key] = _int_arg(options[key])
        frame = self.dbg.frame()
        if command != 'symbols' and 'address' not in options:
            if not frame:
                raise SessionError('No selected frame. Supply an address or select a thread.')
            options['address'] = frame.GetPC()
        caller = frame if frame and frame.GetFrameID() != 0 else None
        result = self.code.query(command, options, frame=caller)
        thread = self.dbg.process.GetSelectedThread()
        live = thread.GetFrameAtIndex(0)
        # The graph may be centered in a caller. Keep the live PC separate.
        return {'ok': True, **result, 'run_id': self.dbg.run.id if self.dbg.run else None,
                'stop_id': self.dbg.process.GetStopID(),
                'thread_id': thread.GetThreadID() if thread.IsValid() else None,
                'pc': live.GetPC() if live.IsValid() else None,
                'frame_index': frame.GetFrameID() if frame else None,
                'frame_pc': frame.GetPC() if frame else None}

    def cmd_disasm(self, addr: Optional[int], count: int) -> dict:
        if not self.dbg.target:
            return {"ok": False, "error": "no target"}
        if not 1 <= count <= 4096:
            return {"ok": False, "error": "Choose 1 to 4096 instructions."}
        frame = self.dbg.frame() if self._process_stopped() else None
        pc = frame.GetThread().GetFrameAtIndex(0).GetPC() if frame else 0
        center = (frame.GetPC() if frame else 0) if addr is None else addr
        if not 0 < center < 1 << 64 or center % 4:
            return {"ok": False, "error": "Choose a 4-byte aligned ARM64 instruction address."}
        rows = disasm_around(self.dbg.target, pc, count=count, center=center,
                             bounds=self._function_bounds(center))
        if not any(r.addr == center for r in rows):
            return {"ok": False, "error": "No instruction at {:#x}.".format(center)}
        return {"ok": True, "pc": pc or None, "frame_pc": frame.GetPC() if frame else None,
                "frame_index": frame.GetFrameID() if frame else None, "instructions": [
            {"addr": r.addr, "bytes": r.raw.hex(), "mnemonic": r.mnemonic,
             "operands": r.operands, "comment": r.comment, "is_pc": r.is_pc}
            for r in rows
        ]}

    def _function_bounds(self, addr: int) -> Optional[tuple]:
        target = self.dbg.target
        if not target:
            return None
        sb_addr = lldb.SBAddress(addr, target)
        ctx = target.ResolveSymbolContextForAddress(
            sb_addr, lldb.eSymbolContextFunction | lldb.eSymbolContextSymbol)
        for item in (ctx.GetFunction(), ctx.GetSymbol()):
            if item and item.IsValid():
                lo = item.GetStartAddress().GetLoadAddress(target)
                hi = item.GetEndAddress().GetLoadAddress(target)
                if lo <= addr < hi < lldb.LLDB_INVALID_ADDRESS:
                    return lo, hi
        return None

    def cmd_read_memory(self, addr: int, size: int) -> dict:
        if not 1 <= size <= 16 * 1024 * 1024 or addr < 0 or addr + size > 1 << 64:
            raise ValueError("Read 1 byte to 16 MiB at a time within the 64-bit address space.")
        if self._awaiting_event or not self._process_stopped():
            raise SessionError("Pause the target and wait for the stop before reading memory.")
        data = self.dbg.read_memory(addr, size)
        if not data and size:
            return {"ok": False, "error": "read failed or unreadable"}
        printable = sum(1 for b in data if 32 <= b < 127)
        ascii_ = printable / len(data) > 0.6 if data else False
        return {"ok": True, "addr": addr, "hex": data.hex(), "bytes_read": len(data),
                "complete": len(data) == size,
                "ascii": data.decode("ascii", "replace") if ascii_ else None}

    def cmd_memory_search(self, args: dict) -> dict:
        needle_hex = args.get("needle_hex")
        needle = bytes.fromhex(needle_hex) if needle_hex else args.get("needle_ascii", "").encode()
        if not needle:
            return {"ok": False, "error": "needle_hex or needle_ascii required"}
        max_hits = _int_arg(args.get("max_hits", 32))
        if max_hits <= 0:
            # core Debugger.memory_search appends a hit *then* checks
            # len(hits) >= max_hits, so max_hits=0 still returns one hit.
            return {"ok": True, "hits": [], "bytes_scanned": 0}
        kwargs = {"max_hits": max_hits, "scope": args.get("scope", "target")}
        if "budget_bytes" in args:
            # Exposes core's total_budget_bytes so a caller can bound a
            # scope="all" scan themselves -- it defaults to a multi-GB sweep
            # of the whole address space, which can take tens of seconds.
            kwargs["total_budget_bytes"] = _int_arg(args["budget_bytes"])
        if "addr" in args:
            kwargs.update(address=_int_arg(args['addr']), size=_int_arg(args['size']), scope=args.get("scope","all"))
        hits, scanned = self.dbg.memory_search(needle, **kwargs)
        return {"ok": True, "coverage": self.dbg.last_scan, "hits": [hex(h) for h in hits], "bytes_scanned": scanned}

    def cmd_restart(self, *, at_loader=False, run_id=None) -> dict:
        if self.attach_pid:
            return {"ok": False, "error": "restart not available for an attached process"}
        if not self.dbg.target or not self.dbg.target.IsValid():
            return {"ok": False, "error": "no target loaded"}
        # Check the binary is still there *before* killing the current
        # process -- launch() itself can fail for other reasons too, but this
        # catches the common case (binary deleted/replaced/rights removed
        # mid-session) without destroying a working session over it.
        if self.program and not os.access(self.program, os.X_OK):
            return {"ok": False, "error":
                     "refusing to restart: {!r} is no longer executable "
                     "(deleted, replaced, or permissions changed?)".format(self.program)}
        try:
            self.dbg.prepare_restart(self.tracer, at_loader=at_loader, run_id=run_id)
        except (RuntimeError, ValueError, OSError) as error:
            return {'ok': False, 'error': str(error)}
        self._last_handled_stop = None
        self._awaiting_event = False
        # A pending fork/exec decision refers to a breakpoint hit in the
        # process we're about to kill -- resolving it after relaunch would
        # act on the wrong (or a nonexistent) stop. Restart makes it moot.
        self._pending = None
        p = self.dbg.process
        self._flush_network_trace()
        self.tracer.network.reset()
        if p and p.IsValid() and p.GetState() not in (lldb.eStateExited, lldb.eStateInvalid):
            p.Kill()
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
            return {"ok": False, "error": "relaunch failed: {}".format(e)}
        finally:
            for bid in hidden:
                self.dbg.set_bp_enabled(bid, True)
        for warning in self.dbg.restart_warnings:
            self._log(warning, error=True)
        return self._launch_result()

    # -- the event pump ----------------------------------------------------

    def _pump(self, resume: Optional[Callable[[], None]] = None,
              wait_timeout: float = DEFAULT_WAIT_TIMEOUT,
              max_wait: Optional[float] = None,
              poll_cb: Optional[Callable[[], None]] = None) -> dict:
        """Resume (if given) and poll dbg.listener until a genuine stop,
        an exit, or an interactive fork/exec decision point is reached.
        Anti-debug and tracer breakpoint hits are handled and auto-continued
        transparently, mirroring WrapperApp._on_stop_event."""
        p = self.dbg.process
        if not p or not p.IsValid() or p.GetState() in (lldb.eStateExited, lldb.eStateInvalid):
            return {"ok": False, "error":
                     "process is not running (already exited or never started); "
                     "use 'restart' to relaunch"}
        if max_wait is not None and (type(max_wait) not in (int, float)
                                     or not math.isfinite(max_wait) or max_wait < 0):
            # Validate before resume() runs -- otherwise a bad timeout value
            # resumes the process and then blows up on the comparison below,
            # leaving it running uncontrolled with no way back but interrupt.
            return {"ok": False, "error": "timeout must be a finite non-negative number"}
        if resume is not None:
            cloak_ok, cloak_error = self.dbg.analysis_cloak.validate_integrity(
                self.tracer.hardware_bp_ids)
            if not cloak_ok:
                return {"ok": False, "error": cloak_error}
            resume()
            for message in self.dbg.drain_step_cloak_messages():
                self._log(message)
        event = lldb.SBEvent()
        wait_timeout = max(1, int(wait_timeout))
        # Wall-clock deadline, checked every iteration regardless of whether
        # WaitForEvent actually timed out. The old code only advanced
        # `waited` in the "no event" branch, so a target that emits at least
        # one process event (e.g. STDOUT) per wait_timeout tick -- a chatty
        # runaway loop, exactly the case a timeout exists to catch -- kept
        # `got` truthy forever and the deadline was never evaluated: the
        # documented timeout silently never fired.
        deadline = time.monotonic() + max_wait if max_wait is not None else None

        def _deadline_hit() -> Optional[dict]:
            # Only ever consulted right before looping back for another
            # WaitForEvent -- never before a genuine stop/exited/terminated/
            # pending_decision result is returned. The first version of this
            # fix checked the deadline unconditionally at the top of the
            # loop, which could discard an already-dequeued terminal event
            # that landed in the very tick the deadline crossed (WaitForEvent
            # removes it from the listener queue, so that stop was gone for
            # good -- a later `wait` would just hang or time out again).
            if deadline is not None and time.monotonic() >= deadline:
                self._awaiting_event = True
                return {"ok": True, "event": "running",
                        "console": self._drain_console(),
                        "note": "still running after {}s; call 'wait' or 'interrupt'".format(max_wait)}
            return None

        while True:
            got = self.dbg.listener.WaitForEvent(wait_timeout, event)
            observed_ns = time.monotonic_ns()
            self._drain_lldb_pipe()
            if poll_cb is not None:
                poll_cb()
            if not got:
                hit = _deadline_hit()
                if hit is not None:
                    return hit
                continue
            if not lldb.SBProcess.EventIsProcessEvent(event):
                hit = _deadline_hit()
                if hit is not None:
                    return hit
                continue
            etype = event.GetType()
            state = (lldb.SBProcess.GetStateFromEvent(event)
                     if etype & lldb.SBProcess.eBroadcastBitStateChanged else None)
            if (etype & (lldb.SBProcess.eBroadcastBitSTDOUT | lldb.SBProcess.eBroadcastBitSTDERR)
                    or state in (lldb.eStateStopped, lldb.eStateExited, lldb.eStateCrashed)):
                for output in process_output(p, final=state == lldb.eStateExited):
                    self._log(output.text, error=output.is_error, stream=True)
            if state is None:
                hit = _deadline_hit()
                if hit is not None:
                    return hit
                continue
            if state == lldb.eStateRunning:
                hit = _deadline_hit()
                if hit is not None:
                    return hit
                continue
            if state == lldb.eStateStopped:
                # Ignored/conditional breakpoints can broadcast a stop that
                # LLDB has already restarted. It is not an actionable user stop.
                if lldb.SBProcess.GetRestartedFromEvent(event) or p.GetState() != lldb.eStateStopped:
                    hit = _deadline_hit()
                    if hit is not None:
                        return hit
                    continue
                stop_key = (p.GetProcessID(), p.GetStopID())
                # A duplicate event must not resume an already-handled clock
                # or defense stop a second time.
                if getattr(self, "_last_handled_stop", None) == stop_key:
                    hit = _deadline_hit()
                    if hit is not None:
                        return hit
                    continue
                self._last_handled_stop = stop_key
                self._awaiting_event = False
                self.dbg.select_stopped_thread()
                self.code.observe_stop()
                from macdbg.core.session_controller import prepare_stop
                preparation = prepare_stop(self.dbg, observed_ns, self._log)
                if preparation == 'resumed':
                    continue
                if preparation == 'retry':
                    self.dbg.cont()
                    continue
                if preparation == 'visible':
                    return {"ok": True, "event": "stop", "stop": self._describe_stop(),
                            "console": self._drain_console()}
                cloak_ok, cloak_error = self.dbg.analysis_cloak.validate_integrity(
                    self.tracer.hardware_bp_ids)
                if not cloak_ok:
                    self.dbg.cancel_user_step()
                    return {"ok": False, "error": cloak_error,
                            "console": self._drain_console()}
                script_bp = self.dbg.script_exec.find_hit()
                if script_bp is not None:
                    self.dbg.cancel_user_step()
                    if self.dbg.exec_interactive:
                        self._pending = self._check_pending_interactive()
                        return {'ok': True, 'event': 'pending_decision',
                                'decision': self._pending, 'console': self._drain_console()}
                    while script_bp is not None:
                        self._log('[exec sandbox] ' + self.dbg.handle_exec_hit(script_bp))
                        script_bp = self.dbg.script_exec.find_hit()
                    continue
                if self.dbg.in_user_step():
                    # Completing a user step: log this stop first if it is a
                    # tracer hit, then drive the step -- never letting the tracer
                    # auto-continue hijack it into a free run.
                    if self.tracer.enabled:
                        self._log_trace_hit()
                    step_state = self.dbg.advance_user_step(self._hidden_bp_ids())
                    for message in self.dbg.drain_step_cloak_messages():
                        self._log(message)
                    if step_state == "more":
                        hit = _deadline_hit()
                        if hit is not None:
                            return hit
                        continue
                    # The step landed -- surface it directly, bypassing the
                    # auto-continue handlers below.
                    return {"ok": True, "event": "stop", "stop": self._describe_stop(),
                            "console": self._drain_console()}
                if preparation == 'internal':
                    self.dbg.cont()
                    hit = _deadline_hit()
                    if hit is not None:
                        return hit
                    continue
                if self.dbg.in_fork_shield():
                    self.dbg.finish_fork_shield()
                    self.dbg.cont()
                    hit = _deadline_hit()
                    if hit is not None:
                        return hit
                    continue
                pending = self._check_pending_interactive()
                if pending is not None:
                    self._pending = pending
                    return {"ok": True, "event": "pending_decision",
                            "decision": pending, "console": self._drain_console()}
                if self._try_auto_anti_debug():
                    hit = _deadline_hit()
                    if hit is not None:
                        return hit
                    continue
                if self.tracer.enabled and self._try_trace_hit():
                    hit = _deadline_hit()
                    if hit is not None:
                        return hit
                    continue
                return {"ok": True, "event": "stop", "stop": self._describe_stop(),
                        "console": self._drain_console()}
            if state == lldb.eStateExited:
                self._awaiting_event = False
                self.dbg.offline_network.drain()
                self.dbg.offline_network.disable()
                self.dbg.instruction_trace.observe_stop()
                self._flush_network_trace()
                self.dbg.instruction_trace.stop('Target exited')
                self.dbg.cancel_user_step()
                self._pending = None
                return {"ok": True, "event": "exited", "exit": self._describe_exit(),
                        "console": self._drain_console()}
            if state in (lldb.eStateCrashed, lldb.eStateDetached, lldb.eStateInvalid):
                self._awaiting_event = False
                self.dbg.offline_network.drain()
                self.dbg.offline_network.disable()
                self.dbg.instruction_trace.observe_stop()
                self._flush_network_trace()
                self.dbg.instruction_trace.stop('Target terminated or detached')
                self.dbg.cancel_user_step()
                self._pending = None
                return {"ok": True, "event": "terminated",
                        "lldb_state": lldb.SBDebugger.StateAsCString(state),
                        "console": self._drain_console()}
            hit = _deadline_hit()
            if hit is not None:
                return hit
            continue

    # -- ported orchestration (WrapperApp._handle_anti_debug_hit et al.) --

    def _flush_network_trace(self):
        for hit in self.tracer.flush_network(self.dbg.process):
            self._trace_count = self.trace_log.append(hit.category, hit.call, **hit.details)["n"]

    def _check_pending_interactive(self) -> Optional[dict]:
        process = self.dbg.process
        if not process or not process.IsValid():
            return None
        script_bp = self.dbg.script_exec.find_hit()
        thread = process.GetSelectedThread()
        if not thread or not thread.IsValid():
            return None
        if thread.GetStopReason() != lldb.eStopReasonBreakpoint and script_bp is None:
            return None
        bp_ids = [script_bp] if script_bp is not None else breakpoint_ids(thread)
        if not bp_ids:
            return None
        if self.dbg.exec_bp_ids:
            exec_bp = next((b for b in bp_ids if b in self.dbg.exec_bp_ids), None)
            if exec_bp is not None:
                self._log_exec_trace(thread)
                if self.dbg.exec_interactive:
                    peeked = self.dbg.peek_exec_hit(exec_bp)
                    if peeked is not None:
                        name, cmd = peeked
                        return self._pending_call(thread, kind='exec', bp_id=exec_bp, symbol=name, command=cmd)
        if self.dbg.fork_interactive and self.dbg.fork_bp_ids:
            fork_bp = next((b for b in bp_ids if b in self.dbg.fork_bp_ids), None)
            if fork_bp is not None:
                name = self.dbg.peek_fork_hit(fork_bp)
                if name is not None:
                    return self._pending_call(thread, kind='fork', bp_id=fork_bp, symbol=name)
        return None

    def _log_exec_trace(self, thread) -> None:
        if not self.tracer.enabled:
            return
        frame = thread.GetFrameAtIndex(0)
        hit = self.tracer.hit_from(frame, self.dbg.process)
        if hit is not None:
            self._trace_count = self.trace_log.append(hit.category, hit.call, **hit.details)["n"]

    def _try_auto_anti_debug(self) -> bool:
        from ..core.session_controller import handle_defenses
        return handle_defenses(self.dbg, self._log) == 'handled'

    def _add_trace(self, category, call, details=None):
        self.dbg.instruction_trace.event('API/' + category, call, details or {})
        self._trace_count = self.trace_log.append(category, call, **(details or {}))['n']

    def _log_trace_hit(self) -> bool:
        from macdbg.core.session_controller import log_trace_stop
        return log_trace_stop(self.dbg, self.tracer, self._add_trace)

    def _try_trace_hit(self) -> bool:
        if not self._log_trace_hit():
            return False
        # Don't swallow a user breakpoint that sits on the same traced address:
        # if one is also present at this stop, surface it instead of continuing.
        thread = self.dbg.process.GetSelectedThread()
        hidden = self._hidden_bp_ids()
        if any(b not in hidden for b in breakpoint_ids(thread)):
            return False
        self.dbg.cont()
        return True

    def _bp_id_at_addr(self, addr: int) -> Optional[int]:
        # dbg.breakpoints() only reports location 0 of each breakpoint, but
        # core Debugger.toggle_breakpoint_at (which this guards) matches
        # against ALL locations -- checking only breakpoints() here could
        # miss a multi-location internal breakpoint whose matching location
        # isn't index 0, letting toggle silently delete it past the guard.
        target = self.dbg.target
        if not target:
            return None
        for i in range(target.GetNumBreakpoints()):
            bp = target.GetBreakpointAtIndex(i)
            for j in range(bp.GetNumLocations()):
                if bp.GetLocationAtIndex(j).GetLoadAddress() == addr:
                    return bp.GetID()
        return None

    def _guard_hidden_bp(self, bp_id: int) -> Optional[dict]:
        """Refuse to let a caller directly mutate a tracer/anti-debug
        breakpoint -- disabling, deleting, or reconditioning one silently
        defeats the defense while `status`/`breakpoint_list` (default) keep
        reporting it as armed. The caller must go through
        defense_disable/tracer_disable instead."""
        if bp_id in self._hidden_bp_ids():
            return {"ok": False, "error":
                     "bp_id {} belongs to an internal defense/tracer breakpoint; "
                     "use defense_disable/tracer_disable instead of editing it directly".format(bp_id)}
        return None

    def _hidden_bp_ids(self) -> set:
        ids = self.tracer.hidden_ids()
        ids.update(self.dbg.exit_watch.ids)
        ids.update(self.dbg.memory_analysis.hidden_ids())
        ids.update(self.dbg.offline_network.hidden_ids())
        if getattr(self.dbg, 'entry_plan', None) and self.dbg.entry_plan.bp:
            ids.add(self.dbg.entry_plan.bp)
        ids.update(self.dbg.self_trap.hidden_ids())
        ids.update(self.dbg.auto_clock.hidden_bp_ids())
        ids.update(self.dbg.timing.hidden_bp_ids())
        ids.update(self.dbg.analysis_cloak.hidden_bp_ids())
        ids.update(self.dbg.script_exec.payloads.hidden_ids())
        if self.dbg.anti_ptrace_bp_id:
            ids.add(self.dbg.anti_ptrace_bp_id)
        if self.dbg.anti_sysctl_bp_id:
            ids.add(self.dbg.anti_sysctl_bp_id)
        if self.dbg.anti_csops_bp_id:
            ids.add(self.dbg.anti_csops_bp_id)
        if self.dbg.syscall_bp_ids:
            ids.update(self.dbg.syscall_bp_ids)
        if self.dbg._flag_scrub_returns:
            ids.update(self.dbg._flag_scrub_returns.keys())
        if self.dbg.anti_mach_bp_id:
            ids.add(self.dbg.anti_mach_bp_id)
        if self.dbg.direct_syscall_bp_ids:
            ids.update(self.dbg.direct_syscall_bp_ids)
        if self.dbg.fork_bp_ids:
            ids.update(self.dbg.fork_bp_ids)
        if self.dbg.setsid_bp_ids:
            ids.update(self.dbg.setsid_bp_ids)
        if self.dbg.exec_bp_ids:
            ids.update(self.dbg.exec_bp_ids.keys())
        return ids

    def _describe_exit(self) -> dict:
        return investigation.record_exit(self.dbg, self.tracer)

    def _describe_stop(self) -> dict:
        from ..core.session_controller import describe_stop
        self.dbg.record_visible_stop()
        return describe_stop(self.dbg)

    # -- console buffer ------------------------------------------------

    def _log(self, text: str, error: bool = False, *, stream=False) -> None:
        if error:
            text = "\n".join("! " + l for l in text.splitlines()) + ("\n" if text.endswith("\n") else "")
        if getattr(self.dbg, 'run', None):
            self.dbg.run.console(text, stream=stream)
        self._console.append(text)

    def _drain_lldb_pipe(self) -> None:
        while True:
            text = self.dbg.read_output()
            if not text:
                return
            self._log(text)

    def _drain_console(self) -> str:
        text = "".join(self._console)
        self._console = []
        return text
