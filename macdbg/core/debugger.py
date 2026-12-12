from __future__ import annotations

import os
import json
import re
import struct
import time
from itertools import islice
from typing import Dict, List, NamedTuple, Optional, Tuple

import lldb

from .anti_analysis import AnalysisCloak, TOOL_MARKERS, contains_marker, DEFAULT_IDENTITY_PROFILE
from .timing import TimingDefense
from .auto_clock import AutomaticClock
from .script_exec import ScriptExec, OSA_CALLS
from .self_trap import SelfTrapForwarder
from .entry_plan import EntryPlan
from .exit_watch import ExitWatch
from .trace_log import TraceLog
from .breakpoints import breakpoint_locations
from . import launch as launch_config, investigation
from .state import sha256_of
from .analysis_memory import MemoryAnalysis
from .arm64_operands import branch_kind
from .instruction_trace import InstructionTrace
from .registers import read_unsigned
from .syscall_monitor import SyscallMonitor
from .offline_network import OfflineNetwork
from .state import BinaryState, StoredBP, Patch, load_for, STATE_DIR


class StepError(RuntimeError):
    """The requested thread plan could not start."""


class _CallStep(NamedTuple):
    process: int
    thread: int
    stop: int
    sp: int
    return_pc: int


class Debugger:
    def __init__(self) -> None:
        self.dbg = lldb.SBDebugger.Create()
        self.dbg.SetAsync(True)
        self.ci = self.dbg.GetCommandInterpreter()
        self.target: Optional[lldb.SBTarget] = None
        self._retired_hardware_return = None
        self._hardware_continue = None
        self._suppress_duplicate_retry = False
        self._hardware_recovery = None
        self._hardware_recovery_failed = None
        self.process: Optional[lldb.SBProcess] = None
        self.listener: lldb.SBListener = self.dbg.GetListener()
        self._attached: bool = False
        self.state: Optional[BinaryState] = None
        self.interpose_enabled: bool = False
        self.interpose_trace_path: Optional[str] = None
        # State for completing an in-flight user step across stop events, so a
        # step's thread plan surviving a tracer/anti-debug breakpoint is driven
        # by frame depth rather than left to be hijacked by an auto-continue.
        self._step_active: bool = False
        self._step_target_depth: Optional[int] = None
        self._step_call = None
        self._entered_call = None

        self._out_r_fd, self._out_w_fd = os.pipe()
        os.set_blocking(self._out_r_fd, False)
        self._out_w_file = os.fdopen(self._out_w_fd, "w", buffering=1)
        self.dbg.SetOutputFileHandle(self._out_w_file, False)
        self.dbg.SetErrorFileHandle(self._out_w_file, False)

        ret = lldb.SBCommandReturnObject()
        self.ci.HandleCommand("settings set target.disable-aslr true", ret, False)
        self.analysis_cloak = AnalysisCloak(self)
        self.timing = TimingDefense(self)
        self.auto_clock = AutomaticClock(self)
        self.script_exec = ScriptExec(self)
        self.hardware_bp_ids: set[int] = set()
        self.extra_hardware_bp_ids = lambda: set()
        self.pending_decision = lambda: None
        self._decision_authorized = False
        self.launch_stop = "entry"
        self._loader_stop_id = None
        self._step_hardware_policy = None
        self._step_plan_active = False
        self._step_plan_depth = None
        self._step_cloak_messages = []
        self._step_cloak_handled_stop = None
        self.self_trap = SelfTrapForwarder(self)
        self.direct_syscall_requested = False
        self.entry_plan = EntryPlan(self)
        self.exit_watch = ExitWatch(self)
        self.launch_options = launch_config.options()
        self.run = None
        self.parent_run = os.environ.get('MACDBG_PARENT_RUN')
        self._breakpoints_ready = False
        self._image_uuid = None
        self.last_scan = {}
        self.restart_warnings = []
        self.analysis_events = TraceLog(self.log_directory, capacity=500, capacity_bytes=2*1024*1024, prefix='events')
        self._recorded_stop = None
        self.query_stop = None
        self.defense_hits = {}
        self.memory_analysis = MemoryAnalysis(self)
        self.instruction_trace = InstructionTrace(self)
        self.syscall_monitor = SyscallMonitor(self)
        self.offline_network = OfflineNetwork(self)

    def log_directory(self):
        return str(self.run.directory) if self.run else self._dumps_dir()

    def start_run(self, config):
        previous = self.run.id if self.run else None
        self.analysis_events.reset()
        self._recorded_stop = None
        self.query_stop = None
        self.exit_watch.hit = None
        self.last_scan = {}
        self.run = investigation.Run(self, config, previous)
        if self.state and not self._attached:
            self.state.retire_patches()
        if self.restart_warnings:
            self.record_event('RUN', 'Restart changed active controls', warnings=self.restart_warnings)

    def decision_context(self, thread, bp_id):
        context = self.process_call_context(thread)
        context['stop_id'] = self.process.GetStopID()
        context['decision_id'] = '{}:{}:{}:{}:{}'.format(
            context['pid'], context['stop_id'], context['tid'], context['pc'], bp_id)
        return context

    def decision_event(self, context, name, outcome, **details):
        if 'dump_path' in context:
            details['artifact'] = 'artifacts/' + os.path.basename(context['dump_path'])
        return self.record_event('PROCESS', name, **context, outcome=outcome, **details)

    def record_event(self, category, message, **details):
        if not hasattr(self, 'analysis_events'):
            return None
        if category == 'DEFENSE' and details.get('defense'):
            name = details['defense']
            self.defense_hits[name] = self.defense_hits.get(name,0)+1
        process = self.process
        if process and process.IsValid():
            details.setdefault('pid', process.GetProcessID())
            if process.GetState() == lldb.eStateStopped:
                thread = process.GetSelectedThread()
                details.setdefault('tid', thread.GetThreadID())
                details.setdefault('pc', thread.GetFrameAtIndex(0).GetPC())
        recorder = getattr(self, 'instruction_trace', None)
        if recorder:
            recorder.event(category, message, details)
        return self.analysis_events.append(category, message, **details)

    def process_call_context(self, thread):
        """Capture stop identity before an interception changes the frame or resumes."""
        context = {'pid': self.process.GetProcessID(), 'tid': thread.GetThreadID(),
                   'pc': thread.GetFrameAtIndex(0).GetPC()}
        executable = self.target.GetExecutable()
        for index in range(1, thread.GetNumFrames()):
            frame = thread.GetFrameAtIndex(index)
            if not frame.IsValid():
                break
            module = frame.GetModule()
            if module.IsValid() and module.GetFileSpec() == executable:
                # The unwound PC normally points just past the call. Preserve
                # it and navigate to the preceding instruction only if LLDB
                # confirms that instruction is an ARM64 call.
                pc = frame.GetPC()
                if not 0 < pc < lldb.LLDB_INVALID_ADDRESS:
                    break
                context['caller'] = pc
                if pc >= 4 and self._is_call_at(pc - 4):
                    context['call_site'] = pc - 4
                context['caller_module'] = executable.GetFilename()
                break
        return context

    def record_visible_stop(self):
        if not self.process or self.process.GetState() != lldb.eStateStopped:
            return
        key = (self.process.GetProcessID(), self.process.GetStopID())
        if key != self._recorded_stop:
            from .session_controller import describe_stop
            self._recorded_stop = key
            stop = describe_stop(self)
            self.record_event('STOP', stop['text'], **{k:v for k,v in stop.items() if k != 'text'})

    def continue_to_entry(self):
        self.require_decision_resolved()
        if not self.is_stopped_before_initializers():
            raise RuntimeError('Continue to entry is available at the initial loader stop')
        self.entry_plan.arm()
        self.cont()

    def read_output(self, max_bytes: int = 4096) -> str:
        try:
            data = os.read(self._out_r_fd, max_bytes)
        except (BlockingIOError, OSError):
            return ""
        return data.decode("utf-8", errors="replace") if data else ""

    def enable_anti_timing(self):
        return self.timing.enable()

    def disable_anti_timing(self):
        return self.timing.disable()

    def enable_auto_clock(self):
        return self.auto_clock.enable()

    def disable_auto_clock(self):
        return self.auto_clock.disable()

    def _run_execution(self, action):
        """One accounting boundary for LLDB continue and thread-plan resumes."""
        self.require_decision_resolved()
        if self.self_trap.error:
            raise RuntimeError(self.self_trap.error)
        if self.entry_plan.error:
            raise RuntimeError(self.entry_plan.error)
        if self.entry_plan.queued and self.is_stopped_before_initializers():
            self.entry_plan.arm()
        self.script_exec.payloads.apply_stop()
        self.script_exec.require_ready()
        if self.analysis_cloak.enabled:
            self.analysis_cloak.mask_pending_file_probes()
        clock = self.auto_clock
        if not clock.enabled:
            return action()
        clock.observe_stop()
        clock.require_ready()
        token = clock.pauses.resume()
        try:
            result = action()
            if isinstance(result, lldb.SBError) and result.Fail():
                clock.pauses.rollback(token)
            return result
        except Exception:
            clock.pauses.rollback(token)
            raise

    def require_decision_resolved(self):
        kind = getattr(self, "pending_decision", lambda: None)()
        if kind and not getattr(self, "_decision_authorized", False):
            raise RuntimeError("A {} decision is pending; resolve it before continuing.".format(kind))

    def _resolve_decision(self, action):
        # Only explicit, validated decision methods may cross this boundary.
        self._decision_authorized = True
        try:
            return action()
        finally:
            self._decision_authorized = False

    def _accept_target(self, candidate, before_replace=None, attached=None):
        """Validate LLDB's selected slice before retiring the current session."""
        try:
            arch = (candidate.GetTriple() or '').partition('-')[0]
            if arch not in ('arm64', 'arm64e', 'aarch64'):
                raise RuntimeError(
                    'Unsupported architecture {}. macdbg requires an ARM64 target.'.format(
                        arch or 'unknown'))
            if attached is None and not candidate.GetModuleAtIndex(0).GetObjectFileEntryPointAddress().IsValid():
                raise RuntimeError('Select a Mach-O executable with an entry point.')
            # CreateTarget changes LLDB's implicit command target. Old breakpoint
            # cleanup/save commands must still address the outgoing target.
            if self.target and self.target.IsValid():
                self.dbg.SetSelectedTarget(self.target)
            if before_replace:
                before_replace()
            self._dispose_target()
        except Exception:
            if attached is not None:
                attached.Detach()
            self.dbg.DeleteTarget(candidate)
            if self.target and self.target.IsValid():
                self.dbg.SetSelectedTarget(self.target)
            raise
        self.target = candidate
        self.dbg.SetSelectedTarget(candidate)

    def create_target(self, path: str, before_replace=None) -> lldb.SBTarget:
        path = os.path.abspath(path)
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            raise RuntimeError('Select an executable file. Check the path and permissions.')
        state = load_for(path)
        err = lldb.SBError()
        candidate = self.dbg.CreateTarget(path, None, None, True, err)
        if not err.Success() or not candidate.IsValid():
            raise RuntimeError(f"CreateTarget failed: {err.GetCString()}")
        self._accept_target(candidate, before_replace)
        self.state = state
        self._image_uuid = self.target.GetModuleAtIndex(0).GetUUIDString()
        self.timing.rules = self.state.timing_rules if self.state else []
        if self.state and self.state.identity_profile:
            self.analysis_cloak.configure_identity(self.state.identity_profile)
        return self.target

    def _dispose_target(self) -> None:
        """Retire one target before Open/Attach installs another one.

        Breakpoint IDs, return buffers, and target allocations are meaningful
        only within their original SBTarget. A replacement starts with all
        target-owned defenses off and can opt in again at its own entry stop.
        """
        self.entry_plan.clear()
        self.exit_watch = ExitWatch(self)
        self._hardware_recovery = self._hardware_recovery_failed = None
        self.instruction_trace.stop('Target changed')
        self.offline_network.disable()
        self.syscall_monitor.configure(False)
        self.memory_analysis.reset()
        self.analysis_events.reset()
        self.run = None
        self.restart_warnings = []
        self._breakpoints_ready = False
        self.defense_hits.clear()
        self.self_trap.reset()
        self.direct_syscall_requested = False
        self.script_exec.reset()
        self.cancel_user_step()
        self.auto_clock.disable()
        self.auto_clock.hits.clear()
        self.timing.disable()
        self.timing.rules = []
        self.timing.hits.clear()
        self.analysis_cloak.disable()
        self.analysis_cloak.identity_profile = dict(DEFAULT_IDENTITY_PROFILE)
        self._clear_flag_scrub_returns()
        if self.process and self.process.IsValid():
            if self._attached:
                self.process.Detach()
            else:
                self.process.Kill()
        if self.target and self.target.IsValid():
            self.dbg.DeleteTarget(self.target)
        self.process = None
        self.target = None
        self.state = None
        self._attached = False
        self.hardware_bp_ids.clear()
        self.anti_ptrace_bp_id = self.anti_sysctl_bp_id = 0
        self.anti_csops_bp_id = self.anti_mach_bp_id = 0
        self.syscall_bp_ids = None
        self.direct_syscall_bp_ids = self.fork_bp_ids = self.setsid_bp_ids = None
        self.exec_bp_ids = None
        self._scrub_ptraced = self._scrub_parent = self.anti_sigtrap_on = False
        self.fork_mode = "off"
        self._fork_shield_hw_bp = 0
        self._fork_shield_saved = None
        self._step_cloak_messages.clear()
        self._step_cloak_handled_stop = None
        # Stops and exit notifications for the retired process must not be
        # surfaced as events from the newly opened target.
        event = lldb.SBEvent()
        while self.listener.GetNextEvent(event):
            pass

    def restore_stored_breakpoints(self) -> int:
        if not self.state or not self.target or not self.target.IsValid():
            return 0
        self._breakpoints_ready = False
        from .breakpoints import restore_breakpoint
        restored = []
        try:
            for sbp in self.state.breakpoints:
                bp = restore_breakpoint(self, sbp)
                restored.append(bp.GetID())
                if sbp.condition:
                    bp.SetCondition(sbp.condition)
                if sbp.commands:
                    sl = lldb.SBStringList()
                    for line in sbp.commands:
                        sl.AppendString(line)
                    bp.SetCommandLineCommands(sl)
                bp.SetEnabled(sbp.enabled)
        except Exception:
            for bid in restored:
                self.delete_breakpoint(bid)
            raise
        self._breakpoints_ready = True
        return len(restored)

    def snapshot_user_breakpoints(self, exclude_ids: set) -> List[StoredBP]:
        out: List[StoredBP] = []
        if not self.target:
            return out
        for i in range(self.target.GetNumBreakpoints()):
            bp = self.target.GetBreakpointAtIndex(i)
            if bp.GetID() in exclude_ids:
                continue
            stream = lldb.SBStream()
            specification = None
            serialized = bp.SerializeToStructuredData()
            if serialized.IsValid() and serialized.GetAsJSON(stream).Success():
                specification = json.loads(stream.GetData())
            loc = bp.GetLocationAtIndex(0)
            addr = loc.GetLoadAddress() if loc.IsValid() else 0
            if addr == lldb.LLDB_INVALID_ADDRESS:
                addr = 0
            if specification and loc.IsValid():
                resolver = specification['Breakpoint'].get('BKPTResolver', {})
                if resolver.get('Type') == 'Address':
                    sbaddr = loc.GetAddress()
                    module = sbaddr.GetModule()
                    # Apple's LLDB can serialize a section-relative offset but
                    # restore it as a file address, leaving the site unresolved.
                    if module.IsValid():
                        resolver['Options']['AddressOffset'] = sbaddr.GetFileAddress()
                        resolver['Options']['ModuleName'] = str(module.GetFileSpec())
            symbol = ""
            try:
                symbol = loc.GetAddress().GetSymbol().GetName() or ""
            except Exception:
                pass
            sl = lldb.SBStringList()
            bp.GetCommandLineCommands(sl)
            commands = [sl.GetStringAtIndex(j) for j in range(sl.GetSize())]
            out.append(StoredBP(
                addr=addr,
                symbol=symbol,
                condition=bp.GetCondition() or "",
                commands=commands,
                enabled=bp.IsEnabled(),
                hardware=bp.IsHardware(),
                specification=specification,
            ))
        return out

    def save_state(self, exclude_ids: set) -> Optional[str]:
        if not self.state:
            return None
        if self.state.patches and not self._attached:
            self.state.saved_patches = list(self.state.patches)
        if self._breakpoints_ready:
            items = self.snapshot_user_breakpoints(exclude_ids)
            if self._attached:
                # Absolute addresses without a module resolver cannot survive ASLR.
                items = [bp for bp in items if bp.specification and (
                    bp.specification['Breakpoint']['BKPTResolver']['Type'] != 'Address'
                    or bp.specification['Breakpoint']['BKPTResolver']['Options'].get('ModuleName'))]
            self.state.breakpoints = items
        return self.state.save()

    def interpose_dylib(self) -> str:
        """Path to the DYLD interposer. A prebuilt universal (arm64+x86_64) dylib
        ships in the repo so a stock box with no toolchain and no network works
        out of the box; it's only recompiled from source if the prebuilt is
        missing or doesn't cover this machine's architecture. Returns '' if
        neither is usable."""
        here = os.path.dirname(os.path.abspath(__file__))
        native = os.path.join(os.path.dirname(here), "native")
        dylib = os.path.join(native, "interpose.dylib")
        src = os.path.join(native, "interpose.c")
        if os.path.exists(dylib) and self._dylib_covers_host(dylib):
            return dylib
        if not os.path.exists(src):
            return dylib if os.path.exists(dylib) else ""
        import subprocess
        try:
            subprocess.run(
                ["clang", "-dynamiclib", "-O2", "-o", dylib, src],
                check=True, capture_output=True,
            )
        except Exception:
            return dylib if os.path.exists(dylib) else ""
        return dylib

    @staticmethod
    def _dylib_covers_host(dylib: str) -> bool:
        # The bundled dylib is universal, but a machine could be an arch neither
        # slice covers; if lipo can't confirm the host arch is present, fall back
        # to recompiling.
        import platform
        import subprocess
        host = platform.machine()
        try:
            out = subprocess.run(
                ["lipo", "-archs", dylib], capture_output=True, text=True, check=True
            ).stdout
        except Exception:
            return True
        return host in out.split()

    # The interposer's trace records go to this fixed fd (opened by an lldb file
    # action, inherited across the fork tree) rather than one the interposer
    # opens itself. A known number lets the lldb tracer skip its own hits on it,
    # so the interposer's writes don't get double-traced as garbage rows.
    INTERPOSE_FD = 199

    def _interpose_env(self, info: lldb.SBLaunchInfo) -> List[str]:
        dylib = self.interpose_dylib()
        if not dylib:
            self.interpose_trace_path = None
            return []
        import tempfile
        fd, path = tempfile.mkstemp(prefix="macdbg-trace-", suffix=".tsv")
        os.close(fd)
        self.interpose_trace_path = path
        info.AddOpenFileAction(self.INTERPOSE_FD, path, False, True)
        return [
            "DYLD_INSERT_LIBRARIES={}".format(dylib),
            "MACDBG_TRACE_FD={}".format(self.INTERPOSE_FD),
        ]

    def verify_executable(self):
        if not self.state or self._attached:
            raise RuntimeError('Open a launchable target first')
        path = self.state.binary_path
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            raise RuntimeError('Executable unavailable. Check the path and permissions.')
        if sha256_of(path) != self.state.sha256:
            raise RuntimeError('Executable changed on disk. Open it as a new sample.')
        launch_config.options(**self.launch_options)

    def prepare_restart(self, tracer, *, at_loader=False, run_id=None):
        if not isinstance(at_loader, bool):
            raise ValueError('at_loader must be a boolean')
        if run_id is not None and (not self.run or self.run.id != run_id):
            raise ValueError('That run is no longer current.')
        if at_loader and (not run_id or not self.run.info.get('exited_before_entry')
                          or self.process.GetState() != lldb.eStateExited):
            raise ValueError('Restart at loader requires the current early-exit run.')
        self.verify_executable()
        dropped = []
        if self.offline_network.enabled or (self.run and self.run.info.get('simulation_active')):
            dropped.append('Network simulation stopped. Review rules before continuing.')
        if self.syscall_monitor.enabled:
            dropped.append('Executable mapping monitor stopped.')
        if getattr(tracer, 'bindings', None):
            dropped.append('Process-specific trace bindings retired. Rebind for this run.')
        self.restart_warnings = dropped
        if self.run:
            investigation.checkpoint(self, tracer)
            if 'ended' not in self.run.info:
                self.run.update(self, ended=investigation.now())
        if self.state.patches:
            self.state.saved_patches = list(self.state.patches)
        if not self.state.save():
            raise RuntimeError('Could not save state before restart')
        tracer.retire_bindings()
        if at_loader:
            self.launch_stop = 'loader'
            self.restart_warnings.append('Review Analysis Setup before continuing from the loader.')

    def launch(self, argv: List[str], *, pause_on_exit=None) -> lldb.SBProcess:
        self.verify_executable()
        self._hardware_recovery = self._hardware_recovery_failed = None
        self.offline_network.disable()
        self.instruction_trace.stop('Target relaunched')
        self.syscall_monitor.configure(False)
        memory_requested = self.memory_analysis.enabled
        self.memory_analysis.reset()
        self.entry_plan.clear(keep_queue=True)
        self.self_trap.reset()
        self._loader_stop_id = None
        self.script_exec.reset(keep_hooks=True)
        self._retired_hardware_return = None
        self._hardware_continue = None
        self._suppress_duplicate_retry = False
        self.cancel_user_step()
        automatic_requested = self.auto_clock.enabled
        if self.launch_stop == 'loader' and self.analysis_cloak.enabled:
            self.analysis_cloak.disable()
            self.entry_plan.queued.add('analysis_cloak')
        self.auto_clock.disable()
        self.auto_clock.hits.clear()
        timing_requested = self.timing.enabled
        self.timing.disable()
        self.timing.hits.clear()
        self._step_cloak_messages.clear()
        self._step_cloak_handled_stop = None
        assert self.target is not None
        # Drop any step-in-progress state from a prior run so the first stop of
        # the fresh process can't be mistaken for a step to complete.
        self._step_active = False
        self._step_target_depth = None
        self._pending_step_scrubs = None
        self._clear_flag_scrub_returns()
        self.analysis_cloak.clear_return_hooks()
        info = lldb.SBLaunchInfo(argv)
        info.SetLaunchFlags(
            lldb.eLaunchFlagStopAtEntry | lldb.eLaunchFlagDisableASLR
        )
        info.SetWorkingDirectory(self.launch_options['cwd'])
        env = launch_config.variables(self.launch_options)
        # The interposer rides DYLD_INSERT_LIBRARIES into every child of the fork
        # tree and reports to a temp file macdbg tails, so children get traced
        # even though lldb can't follow a fork on macOS.
        if self.interpose_enabled:
            env += self._interpose_env(info)
        else:
            self.interpose_trace_path = None
        env = self.analysis_cloak.filter_launch_environment(env)
        info.SetEnvironmentEntries(env, True)
        was_async = self.dbg.GetAsync()
        self.dbg.SetAsync(False)
        try:
            err = lldb.SBError()
            self.process = self.target.Launch(info, err)
            if not err.Success():
                raise RuntimeError(f"Launch failed: {err.GetCString()}")
            self._attached = False
            try:
                self.verify_executable()
                loaded = self.target.GetModuleAtIndex(0)
                if self._image_uuid and self._image_uuid != loaded.GetUUIDString():
                    raise RuntimeError('Loaded image UUID changed. Open it as a new sample.')
                if pause_on_exit is None:
                    pause_on_exit = self.exit_watch.enabled
                if pause_on_exit:
                    self.exit_watch.arm()
                elif self.exit_watch.enabled:
                    self.exit_watch.configure(False)
                self.start_run({'cwd': self.launch_options['cwd'], 'inherit': self.launch_options['inherit'],
                                'pause_on_exit': pause_on_exit,
                                'environment_names': sorted(item.partition('=')[0] for item in env),
                                'stop_at': self.launch_stop, 'arguments': list(argv),
                                'warnings': self.restart_warnings})
                if not self.state.breakpoints:
                    self._breakpoints_ready = True
            except Exception:
                self.process.Kill()
                raise
            if self.launch_stop == "entry":
                self._advance_to_entry_point()
                self.exit_watch.observe(before_entry=True)
            elif self.process.GetState() == lldb.eStateStopped:
                self._loader_stop_id = (self.process.GetProcessID(), self.process.GetStopID())
        finally:
            self.dbg.SetAsync(was_async)
        self._hook_listener(self.process)
        investigation.migrate_notes(self)
        self.run.update(self)
        if memory_requested:
            self.memory_analysis.enable()
        if timing_requested:
            ok, message = self.timing.enable()
            if not ok:
                # Retain a blocked requested mode so restart cannot silently
                # resume with a previously armed defense missing.
                self.timing.enabled = True
                raise RuntimeError(message)
        if automatic_requested and self.launch_stop == 'loader':
            self.entry_plan.queued.add('auto_clock')
        elif automatic_requested:
            ok, message = self.auto_clock.enable()
            if not ok:
                self.auto_clock.enabled = True
                raise RuntimeError(message)
        return self.process

    def is_stopped_at_entry_point(self) -> bool:
        if (not self.process or not self.process.IsValid()
                or self.process.GetState() != lldb.eStateStopped):
            return False
        entry = self.entry_point_address()
        return entry is not None and self.pc() == entry

    def is_stopped_before_initializers(self):
        p = self.process
        return bool(p and p.IsValid() and p.GetState() == lldb.eStateStopped
                    and self._loader_stop_id == (p.GetProcessID(), p.GetStopID()))

    def enable_analysis_cloak(self) -> Tuple[bool, str]:
        return self.analysis_cloak.enable()

    def disable_analysis_cloak(self) -> Tuple[bool, str]:
        return self.analysis_cloak.disable()

    def handle_analysis_cloak_hit(self, bp_id: int) -> Optional[str]:
        return self.analysis_cloak.handle_hit(bp_id)

    def entry_point_address(self) -> Optional[int]:
        """Load address of the executable's entry point (LC_MAIN entryoff plus
        the image base), not dyld's _dyld_start. Falls back to the
        start/_start/main symbol, or None."""
        if not self.target or not self.target.IsValid():
            return None
        exec_mod = self.target.FindModule(self.target.GetExecutable())
        if not exec_mod.IsValid():
            return None
        hdr = exec_mod.GetObjectFileHeaderAddress().GetLoadAddress(self.target)
        if hdr not in (0, lldb.LLDB_INVALID_ADDRESS):
            entryoff = self._read_lc_main_entryoff(hdr)
            if entryoff is not None:
                return hdr + entryoff
        for name in ("start", "_start", "main"):
            syms = exec_mod.FindSymbols(name)
            for j in range(syms.GetSize()):
                sym = syms.GetContextAtIndex(j).GetSymbol()
                if sym.IsValid():
                    a = sym.GetStartAddress().GetLoadAddress(self.target)
                    if a not in (0, lldb.LLDB_INVALID_ADDRESS):
                        return a
        return None

    def _read_lc_main_entryoff(self, hdr_addr: int) -> Optional[int]:
        """Find LC_MAIN's entryoff in the Mach-O header at hdr_addr. 64-bit
        little-endian only; None otherwise."""
        head = self.read_memory(hdr_addr, 32)
        if len(head) < 32:
            return None
        magic = struct.unpack_from("<I", head, 0)[0]
        if magic != 0xFEEDFACF:
            return None
        ncmds = struct.unpack_from("<I", head, 16)[0]
        sizeofcmds = struct.unpack_from("<I", head, 20)[0]
        cmds = self.read_memory(hdr_addr + 32, min(sizeofcmds, 65536))
        LC_MAIN = 0x80000028
        off = 0
        for _ in range(ncmds):
            if off + 8 > len(cmds):
                break
            cmd, cmdsize = struct.unpack_from("<II", cmds, off)
            if cmdsize == 0:
                break
            if cmd == LC_MAIN and off + 16 <= len(cmds):
                return struct.unpack_from("<Q", cmds, off + 8)[0]
            off += cmdsize
        return None

    def _advance_to_entry_point(self) -> None:
        """Run from _dyld_start to the executable's entry point with a one-shot
        breakpoint. Debugger must be synchronous. If an earlier user breakpoint
        fires first we stop there and drop the one-shot."""
        if not self.process or not self.process.IsValid():
            return
        if self.process.GetState() != lldb.eStateStopped:
            return
        ep = self.entry_point_address()
        if ep is None or (self.pc() or 0) == ep:
            return
        bp = self.target.BreakpointCreateByAddress(ep)
        if not bp.IsValid():
            return
        bp.SetOneShot(True)
        bp_id = bp.GetID()
        try:
            while True:
                self._run_execution(self.process.Continue)
                if not self.script_exec.payloads.apply_stop():
                    break
        finally:
            self.delete_breakpoint(bp_id)

    def attach_pid(self, pid: int, before_replace=None) -> lldb.SBProcess:
        if not 0 < pid <= 0x7fffffff or pid == os.getpid():
            raise ValueError('Select a valid process other than the debugger.')
        if self.process and self.process.IsValid() and self.process.GetProcessID() == pid:
            raise ValueError('This process is already the current target.')
        candidate = self.dbg.CreateTarget("")
        if not candidate.IsValid():
            raise RuntimeError("failed to create empty target for attach")
        err = lldb.SBError()
        info = lldb.SBAttachInfo(pid)
        info.SetWaitForLaunch(False)
        process = candidate.Attach(info, err)
        if not err.Success() or not process or not process.IsValid():
            self.dbg.DeleteTarget(candidate)
            if self.target and self.target.IsValid():
                self.dbg.SetSelectedTarget(self.target)
            raise RuntimeError(
                "attach failed: {}".format(err.GetCString() or "unknown"))
        self._accept_target(candidate, before_replace, attached=process)
        self.process = process
        self._attached = True
        try:
            path = str(self.target.GetExecutable())
            try:
                self.state = load_for(path, attached=True)
            except OSError:
                self.state = BinaryState('', path or 'attached-{}'.format(pid), attached=True)
            # Attach shares annotations, but has its own breakpoint collection.
            self.start_run({})
            if self.state.sha256:
                self.restore_stored_breakpoints()
            if not self.state.sha256:
                self.state.binary_path = 'unverified-' + self.run.id
                self.run.update(self, hash_source='Unavailable. Image on disk could not be read.')
            self._hook_listener(self.process)
        except Exception:
            self.process.Detach()
            raise
        return self.process

    def _hook_listener(self, process: lldb.SBProcess) -> None:
        mask = (
            lldb.SBProcess.eBroadcastBitStateChanged
            | lldb.SBProcess.eBroadcastBitSTDOUT
            | lldb.SBProcess.eBroadcastBitSTDERR
        )
        process.GetBroadcaster().AddListener(self.listener, mask)

    def ensure_listening(self) -> bool:
        if not self.target or not self.target.IsValid():
            return False
        current = self.target.GetProcess()
        if not current.IsValid():
            return False
        if self.process is None or current.GetProcessID() != self.process.GetProcessID():
            self.process = current
            self._hook_listener(self.process)
            return True
        return False

    def destroy(self) -> None:
        if hasattr(self, 'offline_network'):
            self.offline_network.disable()
        if hasattr(self, 'instruction_trace'):
            self.instruction_trace.stop('Debugger closed')
        self.memory_analysis.disarm_guard()
        if self.process and self.process.IsValid():
            if self._attached:
                self.process.Detach()
            else:
                self.process.Kill()
        self.cancel_user_step()
        try:
            self._out_w_file.close()
        except Exception:
            pass
        lldb.SBDebugger.Destroy(self.dbg)
        os.close(self._out_r_fd)

    def cont(self) -> None:
        if self.process:
            if hasattr(self, 'instruction_trace'):
                self.instruction_trace.gap('Continue: instructions between stops are not recorded')
            self.auto_clock.apply_stop()
            self.timing.require_ready()
            messages, _ = self.timing.apply_stop()
            self._step_cloak_messages.extend(messages)
            ok, error = self.analysis_cloak.validate_resume()
            if not ok:
                raise RuntimeError(error)
            ok, error = self.analysis_cloak.validate_integrity(self.extra_hardware_bp_ids())
            if not ok:
                raise RuntimeError(error)
            from .breakpoints import remember_continue_positions
            remember_continue_positions(self)
            result = self._run_execution(self.process.Continue)
            if result.Fail():
                raise RuntimeError("resume failed: {}".format(result.GetCString()))

    def _instruction_address_error(self, addr: int) -> Optional[str]:
        if not self.process or self.process.GetState() != lldb.eStateStopped:
            return "Pause the process first."
        if type(addr) is not int or not 0 < addr < 1 << 64 or addr % 4:
            return "Choose a 4-byte aligned ARM64 instruction address."
        region = lldb.SBMemoryRegionInfo()
        if (self.process.GetMemoryRegionInfo(addr, region).Fail()
                or not region.IsMapped() or not region.IsExecutable()
                or not region.GetRegionBase() <= addr <= region.GetRegionEnd() - 4):
            return "Address is outside executable memory."
        return None

    def run_to_address(self, addr: int) -> Tuple[bool, str]:
        """Set a one-shot breakpoint at `addr` and continue to it. Returns
        (started, message). Refuses unless the process is stopped and `addr`
        resolves to a real code location, so a stray run-to on a non-code line
        (or while already running) can't silently turn into a run to exit."""
        if not self.target or not self.target.IsValid() or not self.process:
            return False, "no process"
        error = self._instruction_address_error(addr)
        if error:
            return False, error
        cur = self.pc()
        if cur is not None and addr == cur:
            return False, "already at {:#x}".format(addr)
        bp = (self.create_hardware_breakpoint_by_address(addr)
              if self.hw_breakpoints or self.analysis_cloak.enabled
              else self.target.BreakpointCreateByAddress(addr))
        if (not bp.IsValid() or bp.GetNumLocations() == 0
                or not bp.GetLocationAtIndex(0).IsResolved()):
            if bp.IsValid():
                self.delete_breakpoint(bp.GetID())
            return False, "no runnable code at {:#x}".format(addr)
        bp.SetOneShot(True)
        t = self._thread()
        if t:
            bp.SetThreadID(t.GetThreadID())
        try:
            self.cont()
        except Exception:
            self.delete_breakpoint(bp.GetID())
            raise
        return True, "running to {:#x}".format(addr)

    def _run_thread_plan(self, start, *args):
        """Don't wait for a stop event when LLDB refused to start a plan."""
        def run():
            error = lldb.SBError()
            start(*args, error)
            return error

        error = self._run_execution(run)
        if error.Fail():
            self.cancel_user_step()
            raise StepError(error.GetCString() or 'LLDB could not start the step')

    def _just_entered_call(self, thread, call):
        # At the very first stop after an ARM64 call, LR must equal the
        # instruction after the call and the callee has not yet changed SP.
        if (not call or self.process.GetUniqueID() != call.process
                or thread.GetThreadID() != call.thread or self.process.GetStopID() != call.stop + 1
                or thread.GetSelectedFrame().GetFrameID() != 0
                or thread.GetStopReason() not in (lldb.eStopReasonPlanComplete, lldb.eStopReasonTrace)):
            return False
        frame = thread.GetFrameAtIndex(0)
        return (frame.IsValid() and frame.GetPC() != call.return_pc and frame.GetSP() == call.sp
                and read_unsigned(frame, 'lr') == call.return_pc)

    def step_in(self) -> None:
        self._step_instruction(over=False)

    def step_out(self) -> None:
        """Run until the current frame returns (gdb's 'finish')."""
        t = self._thread()
        if not t or not t.GetFrameAtIndex(0).IsValid():
            raise StepError('No live frame to step out of')
        self._check_step_out_frame(t)
        self._process_cloak_step_stop(t)
        self._require_step_slot()
        caller = t.GetFrameAtIndex(1)
        fallback = None
        if self._entered_call and not self.analysis_cloak.enabled:
            call, entry_pc = self._entered_call
            if (t.GetFrameAtIndex(0).GetPC() == entry_pc and self._just_entered_call(t, call)
                    and (not caller.IsValid() or caller.GetPC() != call.return_pc)):
                fallback = call.return_pc
        if fallback is None and not caller.IsValid():
            raise StepError('LLDB cannot unwind this frame. Step Out requires a known caller.')
        if hasattr(self, 'instruction_trace'):
            self.instruction_trace.gap('Step out: callee instructions are not recorded')
        self._step_active = True
        self._pending_step_scrubs = None
        self._entered_call = None
        if fallback is not None:
            self._step_target_depth = None
            self._run_thread_plan(t.RunToAddress, fallback)
        else:
            self._step_target_depth = t.GetNumFrames() - 1
            self._hardware_step_out(t)

    def _require_step_slot(self):
        if self.analysis_cloak.enabled:
            from .breakpoints import validate_hardware_capacity
            validate_hardware_capacity(self.target, reserve=1)

    def _check_step_out_frame(self, thread):
        if self.analysis_cloak.enabled and thread.GetFrameAtIndex(0).IsInlined():
            raise RuntimeError("inline step-out cannot bound private hardware breakpoints; use instruction stepping")

    def _hardware_step_out(self, thread):
        if not self.analysis_cloak.enabled:
            self._run_thread_plan(thread.StepOut)
            return
        self._check_step_out_frame(thread)
        self._require_step_slot()
        # LLDB's private return breakpoint is absent from GetNumBreakpoints().
        # Require hardware for this plan and reserve its slot until it lands.
        if self._step_plan_active:
            # The original caller-return plan remains active across our hooks.
            # Resume that plan instead of stacking a new StepOut at every API.
            self.cont()
            return
        if self._step_hardware_policy is not None:
            self._step_plan_depth = thread.GetNumFrames() - 1
            self._step_plan_active = True
            self._run_execution(thread.StepOut)
            return
        values = self.dbg.GetInternalVariableValue(
            "target.require-hardware-breakpoint", self.dbg.GetInstanceName())
        previous = values.GetStringAtIndex(0)
        if previous not in ("true", "false"):
            raise RuntimeError("could not read LLDB hardware-step policy; resume refused")
        result = lldb.SBCommandReturnObject()
        self.ci.HandleCommand("settings set target.require-hardware-breakpoint true", result, False)
        if not result.Succeeded():
            raise RuntimeError("could not require hardware stepping: " + (result.GetError() or ""))
        self._step_hardware_policy = previous
        try:
            self._step_plan_depth = thread.GetNumFrames() - 1
            self._step_plan_active = True
            self._run_execution(thread.StepOut)
        except Exception:
            self.cancel_user_step()
            raise

    def _is_call_at(self, pc: int) -> bool:
        if not self.target or not self.target.IsValid():
            return False
        insns = self.target.ReadInstructions(lldb.SBAddress(pc, self.target), 1)
        if insns.GetSize() < 1:
            return False
        mn = (insns.GetInstructionAtIndex(0).GetMnemonic(self.target) or "").lower()
        return branch_kind(mn) == 'call'

    def step_over(self) -> None:
        self._step_instruction(over=True)

    def _step_instruction(self, *, over):
        """Single-step first. For a call, Step Over then returns to the caller."""
        t = self._thread()
        if not t or not self.target or not self.target.IsValid() or not t.GetFrameAtIndex(0).IsValid():
            raise StepError('No live frame to step')
        self._process_cloak_step_stop(t)
        frame = t.GetFrameAtIndex(0)
        if not frame.IsValid():
            raise StepError('No live frame to step')
        call = self._is_call_at(frame.GetPC())
        if over and call:
            self._require_step_slot()
        self._step_active = True
        self._pending_step_scrubs = None
        self._step_target_depth = t.GetNumFrames() if over and call else None
        self._entered_call = self._step_call = None
        if call and not self.analysis_cloak.enabled:
            self._step_call = _CallStep(self.process.GetUniqueID(), t.GetThreadID(), self.process.GetStopID(),
                                        frame.GetSP(), frame.GetPC() + 4)
        if hasattr(self, 'instruction_trace'):
            self.instruction_trace.capture('step_over' if over else 'step_in')
        self._run_thread_plan(t.StepInstruction, False)

    def advance_user_step(self, auto_bp_ids=None) -> str:
        """Called on every stop. Drives an in-flight user step to completion.

        Returns 'inactive' when no user step is running (caller handles the stop
        normally), 'more' when it re-issued a StepOut and the loop should keep
        pumping without surfacing this stop, or 'done' when the step has landed
        and its stop should be surfaced.

        `auto_bp_ids` is the set of tracer / anti-debug breakpoint ids: a stop on
        one of those inside the stepped-over callee is transparent (keep going),
        but a genuine user breakpoint there ends the step so it can be seen."""
        if not self._step_active:
            return "inactive"
        t = self._thread()
        if not t or not t.GetFrameAtIndex(0).IsValid():
            self.cancel_user_step()
            return "done"
        call, self._step_call = self._step_call, None
        if call and t.GetThreadID() != call.thread:
            self.cancel_user_step()
            return "done"
        hit = ({t.GetStopReasonDataAtIndex(i)
                for i in range(0, t.GetStopReasonDataCount(), 2)}
               if t.GetStopReason() == lldb.eStopReasonBreakpoint else set())
        # LLDB's private plan IDs are negative, exposed here as uint64. A
        # private step-out BP may share the cloak's return address and report
        # alongside its public one-shot; it is not an unrelated user stop.
        hit = {bp_id for bp_id in hit if bp_id < (1 << 63)}
        self._process_cloak_step_stop(t)
        if (self._step_plan_depth is not None
                and t.GetNumFrames() <= self._step_plan_depth):
            self._step_plan_active = False
        # A sysctl/csops call we let run during this step may have just returned;
        # scrub its now-filled buffer before doing anything else.
        self._resolve_pending_step_scrubs(t)
        # Single-instruction step (step-in, or step-over of a non-call): done.
        if self._step_target_depth is None:
            self.cancel_user_step()
            if self._just_entered_call(t, call):
                self._entered_call = (call, t.GetFrameAtIndex(0).GetPC())
            return "done"
        # Still inside the callee. Stopping on a breakpoint here is either a
        # genuine user breakpoint (end the step, x64dbg-style) or a defense
        # breakpoint we must neutralise transparently so stepping *through* an
        # anti-debug call still gets the same protection a plain continue would.
        if hit:
            auto = set(auto_bp_ids or ())
            if hit - auto:
                self.cancel_user_step()
                return "done"
            if not self.analysis_cloak.enabled:
                depth_before = t.GetNumFrames()
                for bp_id in hit:
                    self._defense_step_action(bp_id, t)
                if t.GetNumFrames() < depth_before:
                    self._step_plan_active = False
        # Complete once we're back at or above the target frame depth. This is
        # re-checked *after* _defense_step_action because a fake-the-call defense
        # (ptrace/mach/setsid) pops the callee frame via `thread return`, which
        # can itself finish the step -- StepOut-ing again would overshoot.
        if self._just_entered_call(t, call):
            caller = t.GetFrameAtIndex(1)
            if (t.GetNumFrames() <= self._step_target_depth or not caller.IsValid()
                    or caller.GetPC() != call.return_pc):
                # Stripped code can lack a usable unwind even at callee entry.
                self._step_target_depth = None
                self._run_thread_plan(t.RunToAddress, call.return_pc)
                return "more"
        if t.GetNumFrames() <= self._step_target_depth:
            self.cancel_user_step()
            return "done"
        self._hardware_step_out(t)
        return "more"

    def _resolve_pending_step_scrubs(self, thread) -> None:
        """Scrub any deferred sysctl/csops buffer whose call frame has returned
        (current depth shallower than the depth recorded when the call began)."""
        if not self._pending_step_scrubs:
            return
        cur = thread.GetNumFrames()
        remaining = []
        for depth, kind, buf, oldlenp in self._pending_step_scrubs:
            if cur < depth:
                self._scrub_flag(kind, buf, oldlenp)
            else:
                remaining.append((depth, kind, buf, oldlenp))
        self._pending_step_scrubs = remaining or None

    def _arm_step_scrub(self, thread, kind: str) -> None:
        """Record a sysctl/csops output buffer (from a direct libc symbol call) to
        scrub once the call returns, using the same entry-side argument checks as
        handle_flag_scrub_hit."""
        frame = thread.GetFrameAtIndex(0)
        oldlenp = 0
        if kind == "sysctl":
            mib = frame.FindRegister("x0").GetValueAsUnsigned()
            namelen = frame.FindRegister("x1").GetValueAsUnsigned()
            oldp = frame.FindRegister("x2").GetValueAsUnsigned()
            oldlenp = frame.FindRegister("x3").GetValueAsUnsigned()
            buf = oldp
        else:  # csops
            ops = frame.FindRegister("x1").GetValueAsUnsigned()
            useraddr = frame.FindRegister("x2").GetValueAsUnsigned()
            oldp = useraddr
            mib = namelen = 1  # unused for csops
            buf = useraddr
        self._queue_step_scrub(thread, kind, mib, namelen, oldp, oldlenp, buf,
                               ops if kind == "csops" else 0)

    def _arm_step_scrub_syscall(self, thread, kind: str) -> None:
        """Same as _arm_step_scrub but for the syscall() wrapper, whose args are
        stack-passed (mib/oldp/etc. come from the stack, not x0..)."""
        frame = thread.GetFrameAtIndex(0)
        if kind == "sysctl":
            mib, namelen, oldp, oldlenp = self._syscall_args(frame, 4)
            self._queue_step_scrub(thread, kind, mib, namelen, oldp, oldlenp, oldp, 0)
        else:  # csops
            _pid, ops, useraddr = self._syscall_args(frame, 3)
            self._queue_step_scrub(thread, kind, 1, 1, useraddr, 0, useraddr, ops)

    def _queue_step_scrub(self, thread, kind, mib, namelen, oldp, oldlenp, buf, ops) -> None:
        if kind == "sysctl":
            if not (mib and oldp and namelen >= 3):
                return
            err = lldb.SBError()
            head = self.process.ReadMemory(mib, 12, err)
            if not (err.Success() and head and len(head) == 12):
                return
            name = [int.from_bytes(head[i:i + 4], "little") for i in (0, 4, 8)]
            if not (name[0] == self._CTL_KERN and name[1] == self._KERN_PROC
                    and name[2] == self._KERN_PROC_PID):
                return
        else:  # csops
            if not (buf and ops == self._CS_OPS_STATUS):
                return
        if self._pending_step_scrubs is None:
            self._pending_step_scrubs = []
        if self.analysis_cloak.enabled:
            self._arm_return_scrub(thread, kind, buf, oldlenp)
            return
        self._pending_step_scrubs.append((thread.GetNumFrames(), kind, buf, oldlenp))

    def _defense_step_action(self, bp_id: int, thread) -> None:
        """Apply a defense whose breakpoint fired *inside a user step*, without a
        free process.Continue() (which would abandon the step and run away).
          * fake-the-call defenses (ptrace/mach/setsid) -> `thread return`, which
            pops the callee frame so the step's depth check finishes it.
          * inline ptrace-deny svc -> skip the instruction in place.
          * sysctl/csops scrub -> defer: let the step's StepOut run the call,
            then _resolve_pending_step_scrubs scrubs the filled buffer.
        Anything else is left for the enclosing StepOut to run normally."""
        if not self.process:
            return
        frame = thread.GetFrameAtIndex(0)
        if not frame or not frame.IsValid():
            return
        ret = lldb.SBCommandReturnObject()
        if bp_id == self.anti_ptrace_bp_id:
            if frame.FindRegister("x0").GetValueAsUnsigned() == 31:  # PT_DENY_ATTACH
                self.ci.HandleCommand("thread return 0", ret, False)
            return
        if bp_id == self.anti_mach_bp_id:
            cnt_ptr = frame.FindRegister("x3").GetValueAsUnsigned()
            if cnt_ptr:
                err = lldb.SBError()
                self.process.WriteMemory(cnt_ptr, b"\x00\x00\x00\x00", err)
            self.ci.HandleCommand("thread return 0", ret, False)
            return
        if self.setsid_bp_ids and bp_id in self.setsid_bp_ids and self.fork_mode == "identity":
            fake_sid = self.process.GetProcessID() or 1
            self.ci.HandleCommand("thread return {}".format(fake_sid), ret, False)
            return
        if self.direct_syscall_bp_ids and bp_id in self.direct_syscall_bp_ids:
            x16 = frame.FindRegister("x16").GetValueAsUnsigned()
            x0 = frame.FindRegister("x0").GetValueAsUnsigned()
            if x16 == 26 and x0 == 31:  # ptrace(PT_DENY_ATTACH) via inline svc
                pc = frame.GetPC()
                self.ci.HandleCommand("register write x0 0", ret, False)
                self.ci.HandleCommand("register write pc {:#x}".format(pc + 4), ret, False)
            return
        if self.syscall_bp_ids and bp_id in self.syscall_bp_ids:
            num = frame.FindRegister("x0").GetValueAsUnsigned()
            if (num == self._SYS_PTRACE and self.anti_ptrace_bp_id
                    and self._syscall_args(frame, 1)[0] == 31):
                self.ci.HandleCommand("thread return 0", ret, False)  # avoid the kill
            elif num == self._SYS_SYSCTL and (self._scrub_ptraced or self._scrub_parent):
                self._arm_step_scrub_syscall(thread, "sysctl")
            elif num == self._SYS_CSOPS and self.anti_csops_bp_id:
                self._arm_step_scrub_syscall(thread, "csops")
            return
        if bp_id == self.anti_sysctl_bp_id:
            self._arm_step_scrub(thread, "sysctl")
            return
        if bp_id == self.anti_csops_bp_id:
            self._arm_step_scrub(thread, "csops")
            return
        if self._flag_scrub_returns and bp_id in self._flag_scrub_returns:
            # A return hook armed by a prior non-step hit fired during the
            # step; scrub now and retire it.
            message = self._consume_flag_scrub_return(bp_id, thread)
            if message:
                self._step_cloak_messages.append("[anti-debug] " + message)

    def set_pc(self, addr: int) -> Tuple[bool, str]:
        """Set the ARM64 program counter without resuming execution."""
        error = self._instruction_address_error(addr)
        if error:
            return False, error
        frame = self.frame()
        if frame is None or frame.GetFrameID() != 0:
            return False, "Return to frame 0 to set the program counter."
        if not frame.SetPC(addr) or self.pc() != addr:
            return False, "could not set pc to {:#x}".format(addr)
        return True, "pc set to {:#x}".format(addr)

    def in_user_step(self) -> bool:
        return self._step_active

    def cancel_user_step(self) -> None:
        self._step_active = False
        self._step_target_depth = None
        self._step_call = None
        self._entered_call = None
        self._pending_step_scrubs = None
        self._step_plan_active = False
        self._step_plan_depth = None
        previous = getattr(self, "_step_hardware_policy", None)
        if previous is not None:
            result = lldb.SBCommandReturnObject()
            if self.process and self.process.GetState() == lldb.eStateStopped:
                # Discard a suspended wrapper step (including private children)
                # before restoring the policy. Completed plans have no index 1.
                self.ci.HandleCommand("thread plan discard 1", result, False)
            self.ci.HandleCommand("settings set target.require-hardware-breakpoint " + previous,
                                  result, False)
            self._step_hardware_policy = None

    def drain_step_cloak_messages(self):
        messages = self._step_cloak_messages
        self._step_cloak_messages = []
        return messages

    def _process_cloak_step_stop(self, thread):
        """Apply all composite entry/return rewrites without a free continue.

        This runs before single-instruction completion as well as bounded
        step-out progress. LLDB may report only plan-complete at an API's PC,
        so constituent hooks need the same address matching as new cloak hooks.
        """
        self.script_exec.payloads.apply_stop()
        self.auto_clock.apply_stop()
        self.timing.require_ready()
        messages, _ = self.timing.apply_stop()
        self._step_cloak_messages.extend(messages)
        cloak = self.analysis_cloak
        if not cloak.enabled:
            return
        legacy_ids = {
            self.anti_ptrace_bp_id, self.anti_mach_bp_id,
            self.anti_sysctl_bp_id, self.anti_csops_bp_id,
        } - {0}
        for group in (self.syscall_bp_ids, self.setsid_bp_ids,
                      self.direct_syscall_bp_ids,
                      self._flag_scrub_returns):
            legacy_ids.update(group or ())
        candidates = set(cloak._entry_hooks) | set(cloak._return_hooks) | legacy_ids
        ids = set()
        if thread.GetStopReason() == lldb.eStopReasonBreakpoint:
            ids.update(thread.GetStopReasonDataAtIndex(i)
                       for i in range(0, thread.GetStopReasonDataCount(), 2))
        # Instruction steps may land at the same PC with a plan-complete stop,
        # rather than a breakpoint stop. Those calls still need interception.
        pc = thread.GetFrameAtIndex(0).GetPC()
        stop_key = (self.process.GetStopID(), thread.GetThreadID(), pc)
        if self._step_cloak_handled_stop == stop_key:
            return
        for bp_id in candidates:
            bp = self.target.FindBreakpointByID(bp_id)
            if not bp.IsValid() or not bp.IsEnabled():
                continue
            # A plan-complete stop does not run LLDB's breakpoint filters.
            # Preserve thread-owned return hooks at shared caller addresses;
            # unrestricted entry hooks still apply to every thread.
            if bp.GetThreadID() not in (lldb.LLDB_INVALID_THREAD_ID,
                                        thread.GetThreadID()):
                continue
            if any(
                    bp.GetLocationAtIndex(i).IsEnabled()
                    and bp.GetLocationAtIndex(i).GetLoadAddress() == pc
                    for i in range(bp.GetNumLocations())):
                ids.add(bp_id)
        syscall_handled = False
        for bp_id in sorted(ids & candidates):
            # syscall and __syscall can be two IDs for the same entry site.
            # Decode the call once, before any thread-return changes its frame.
            is_syscall = bp_id in (self.syscall_bp_ids or ())
            if is_syscall and syscall_handled:
                continue
            depth_before = thread.GetNumFrames()
            message = cloak.handle_hit(bp_id, resume=False)
            if message is None and bp_id in legacy_ids:
                self._defense_step_action(bp_id, thread)
                syscall_handled |= is_syscall
            if thread.GetNumFrames() < depth_before:
                # `thread return` used by IOKit invalidates LLDB's active plan.
                self._step_plan_active = False
            if message:
                self._step_cloak_messages.append("[anti-analysis] " + message)
            ok, error = cloak.validate_resume()
            if not ok:
                self.cancel_user_step()
                raise RuntimeError(error)
            if thread.GetFrameAtIndex(0).GetPC() != pc:
                # A fake-the-call handler has already returned to the caller.
                # Remaining entry IDs describe the old PC and must not apply
                # to the new caller frame.
                break
        self._step_cloak_handled_stop = (
            self.process.GetStopID(), thread.GetThreadID(),
            thread.GetFrameAtIndex(0).GetPC())

    def step_in_source(self) -> None:
        if self.auto_clock.enabled:
            raise RuntimeError("automatic clocks require instruction stepping")
        if self.timing.enabled:
            raise RuntimeError("timing rules require instruction stepping")
        if self.analysis_cloak.enabled:
            raise RuntimeError("source-level stepping cannot guarantee text integrity; use instruction stepping")
        t = self._thread()
        if t:
            self._run_execution(t.StepInto)

    def step_over_source(self) -> None:
        if self.auto_clock.enabled:
            raise RuntimeError("automatic clocks require instruction stepping")
        if self.timing.enabled:
            raise RuntimeError("timing rules require instruction stepping")
        if self.analysis_cloak.enabled:
            raise RuntimeError("source-level stepping cannot guarantee text integrity; use instruction stepping")
        t = self._thread()
        if t:
            self._run_execution(t.StepOver)

    def interrupt(self) -> None:
        if self.process:
            self.process.Stop()

    def _thread(self) -> Optional[lldb.SBThread]:
        if not self.process or not self.process.IsValid():
            return None
        t = self.process.GetSelectedThread()
        return t if t and t.IsValid() else None

    def frame(self) -> Optional[lldb.SBFrame]:
        t = self._thread()
        if not t:
            return None
        f = t.GetSelectedFrame()
        return f if f and f.IsValid() else None

    def pc(self) -> Optional[int]:
        f = self.frame()
        return f.GetPC() if f else None

    def sp(self) -> Optional[int]:
        f = self.frame()
        return f.GetSP() if f else None

    def write_memory(self, addr: int, data: bytes, track: bool = True) -> Tuple[bool, str]:
        if not self.process:
            return False, "no process"
        state = self.process.GetState()
        if state != lldb.eStateStopped:
            return False, "process not stopped (state={})".format(
                lldb.SBDebugger.StateAsCString(state))
        orig = self.read_memory(addr, len(data))
        if track and (not data or len(orig) != len(data)):
            return False, "Could not read all original bytes. Memory edit refused."
        err = lldb.SBError()
        n = self.process.WriteMemory(addr, data, err)
        check = self.read_memory(addr, len(data))
        if not err.Success() or n != len(data) or check != data:
            message = (err.GetCString() or "write failed") if not err.Success() else (
                f"partial write: {n}/{len(data)} bytes" if n != len(data)
                else "Written memory did not match the requested bytes")
            # A short write may have already modified part of the range.
            # GUI edits, undo and the headless interface must all restore it.
            if track and check != orig:
                restored, reason = self.write_memory(addr, orig, track=False)
                if not restored:
                    message += ". Could not restore the original memory: " + reason
            return False, message
        if track and self.state and orig and len(orig) >= len(data):
            self._record_patch(addr, orig[:len(data)], data)
        return True, "wrote {} byte(s) at {:#x}".format(n, addr)

    def _record_patch(self, addr: int, orig: bytes, new: bytes) -> None:
        if not self.state:
            return
        from .patch_export import normalized
        rows = normalized(self.state.patches + [Patch(addr=addr, orig=orig, new=new)])
        self.state.patches = [Patch(addr=r['address'], orig=bytes(r['original']), new=bytes(r['new'])) for r in rows]

    def revert_patch(self, index: int) -> Tuple[bool, str]:
        if not self.state or not (0 <= index < len(self.state.patches)):
            return False, "no such patch"
        p = self.state.patches[index]
        if self.read_memory(p.addr, len(p.new)) != p.new:
            return False, 'live bytes changed since the patch; revert refused'
        ok, msg = self.write_memory(p.addr, p.orig, track=False)
        if ok:
            del self.state.patches[index]
            return True, "reverted {} byte(s) at {:#x}".format(len(p.orig), p.addr)
        return False, "revert failed: {}".format(msg)

    def write_register(self, name: str, value: int) -> Tuple[bool, str]:
        f = self.frame()
        if f is None:
            return False, "no frame"
        reg = f.FindRegister(name)
        if not reg.IsValid():
            return False, "unknown register {}".format(name)
        err = lldb.SBError()
        ok = reg.SetValueFromCString("{:#x}".format(value), err)
        if not ok or not err.Success():
            return False, err.GetCString() or "register write refused"
        check = f.FindRegister(name).GetValueAsUnsigned()
        if check != value:
            return False, "verify failed: wrote {:#x} but read back {:#x}".format(value, check)
        return True, "wrote {} = {:#x}".format(name, value)

    def read_memory(self, addr: int, size: int) -> bytes:
        if not self.process or size <= 0 or addr < 0 or addr + size > 1 << 64:
            return b""
        err = lldb.SBError()
        data = self.process.ReadMemory(addr, size, err)
        # LLDB can return the complete readable prefix AND an error for the
        # first unmapped byte. Retrying with half the size discards valid bytes.
        if data or err.Success():
            return data or b""
        # Some process plugins reject the entire request across a boundary.
        # Retry only the known readable span, never skip a hole.
        region = lldb.SBMemoryRegionInfo()
        if (self.process.GetMemoryRegionInfo(addr, region).Success() and region.IsReadable()
                and region.GetRegionBase() <= addr < region.GetRegionEnd() < addr + size):
            return self.process.ReadMemory(addr, region.GetRegionEnd() - addr, lldb.SBError()) or b""
        return b""

    def read_around(self, addr: int, before: int, total: int) -> Tuple[int, bytes]:
        """Read `total` bytes around `addr`, with about `before` bytes ahead of
        it, stitching across adjacent readable regions."""
        if not self.process or not self.process.IsValid():
            return addr, b""
        info = lldb.SBMemoryRegionInfo()
        err = self.process.GetMemoryRegionInfo(addr, info)
        if not err.Success() or not info.IsReadable():
            return addr, b""
        aligned = addr & ~0xF
        desired_base = aligned - before
        base = max(info.GetRegionBase(), desired_base) & ~0xF
        return base, self._read_stitched(base, total)

    def _read_stitched(self, base: int, total: int) -> bytes:
        out = bytearray()
        addr = base
        while len(out) < total:
            want = total - len(out)
            info = lldb.SBMemoryRegionInfo()
            err = self.process.GetMemoryRegionInfo(addr, info)
            if not err.Success():
                break
            if not info.IsReadable():
                # Skipping a gap would label later bytes with the wrong base.
                break
            region_end = info.GetRegionEnd()
            chunk_size = min(want, region_end - addr)
            if chunk_size <= 0:
                break
            data = self.read_memory(addr, chunk_size)
            if not data:
                break
            out.extend(data)
            addr += len(data)
            if len(data) < chunk_size:
                break
        return bytes(out)

    hw_breakpoints: bool = False
    anti_ptrace_bp_id: int = 0
    anti_csops_bp_id: int = 0
    # One shared sysctl breakpoint drives two independent scrubs, tracked by
    # these owner flags: P_TRACED (anti_sysctl) and the parent-name scrub
    # (anti_parent). The breakpoint is armed while either owner is on.
    anti_sysctl_bp_id: int = 0
    _scrub_ptraced: bool = False
    _scrub_parent: bool = False
    # not a breakpoint: a flag. When on, an EXC_BREAKPOINT (brk the target set
    # on itself, not one of ours) is forwarded to the target's own SIGTRAP
    # handler instead of stopping, defeating self-trap debugger checks.
    anti_sigtrap_on: bool = False
    # libc syscall()/__syscall() hook, auto-armed while any of the ptrace/flag
    # defenses is on, so the same checks issued through the syscall() wrapper
    # (bypassing the libc symbol and the __text svc scan) are still neutralised.
    syscall_bp_ids: Optional[List[int]] = None
    # Return-address hooks waiting to scrub a flag out of a syscall's output
    # buffer once the call fills it: {ret_bp_id: (kind, buffer_addr)}.
    _flag_scrub_returns: Optional[Dict[int, tuple]] = None
    # Retained separately from LLDB's object, which may already be auto-deleted
    # by the time a shared-site stop reports its ID.
    _flag_scrub_return_threads: Optional[Dict[int, int]] = None
    # scrubs deferred while a user step runs: [(frame_depth_at_call, kind, buf)].
    # We can't Continue mid-step, so instead of a return hook we let the
    # step's own StepOut run the call, then scrub once its frame has returned.
    _pending_step_scrubs: Optional[List[tuple]] = None
    anti_mach_bp_id: int = 0
    direct_syscall_bp_ids: Optional[List[int]] = None
    fork_bp_ids: Optional[List[int]] = None
    fork_mode: str = "off"
    exec_bp_ids: Optional[Dict[int, str]] = None
    exec_interactive: bool = False
    fork_interactive: bool = False
    _fork_shield_hw_bp: int = 0
    _fork_shield_saved: Optional[List[int]] = None

    def toggle_breakpoint_at(self, addr: int) -> Tuple[str, int]:
        assert self.target is not None
        for i in range(self.target.GetNumBreakpoints()):
            bp = self.target.GetBreakpointAtIndex(i)
            for j in range(bp.GetNumLocations()):
                loc = bp.GetLocationAtIndex(j)
                if loc.GetLoadAddress() == addr:
                    bp_id = bp.GetID()
                    if bp.GetNumLocations() > 1:
                        raise ValueError("This breakpoint has multiple locations. Manage it in Breakpoints.")
                    self.delete_breakpoint(bp_id)
                    return ("removed", bp_id)
        error = self._instruction_address_error(addr)
        if error:
            raise ValueError(error)
        if self.hw_breakpoints or self.analysis_cloak.enabled:
            bp = self.create_hardware_breakpoint_by_address(addr)
            return ("added (HW)", bp.GetID())
        bp = self.target.BreakpointCreateByAddress(addr)
        return ("added", bp.GetID())

    def delete_breakpoint(self, bp_id: int) -> bool:
        deleted = self.target.BreakpointDelete(bp_id)
        if deleted or not self.target.FindBreakpointByID(bp_id).IsValid():
            self.hardware_bp_ids.discard(bp_id)
        return deleted

    def create_hardware_breakpoint_by_address(self, addr: int):
        """Require hardware backing; never silently degrade to text patching."""
        from .breakpoints import create_hardware_breakpoint
        reserve = int(self.analysis_cloak.enabled and self._step_active
                      and self._step_target_depth is not None)
        bp = create_hardware_breakpoint(self.target, self.ci, "-a {:#x}".format(addr), reserve=reserve)
        self.hardware_bp_ids.add(bp.GetID())
        return bp

    def enable_anti_ptrace(self) -> Tuple[bool, str]:
        if not self.target or not self.target.IsValid():
            return False, "no target"
        if self.anti_ptrace_bp_id:
            return True, "already enabled"
        bp = self.target.BreakpointCreateByName("ptrace")
        if not bp.IsValid():
            return False, "ptrace symbol not found"
        self.anti_ptrace_bp_id = bp.GetID()
        self._sync_syscall_bp()
        return True, "PT_DENY_ATTACH bypass armed (bp #{})".format(bp.GetID())

    def disable_anti_ptrace(self) -> Tuple[bool, str]:
        if not self.target or not self.anti_ptrace_bp_id:
            return True, "already disabled"
        self.delete_breakpoint(self.anti_ptrace_bp_id)
        self.anti_ptrace_bp_id = 0
        self._sync_syscall_bp()
        return True, "PT_DENY_ATTACH bypass disabled"

    # -- parent-identity cloak ------------------------------------------------
    # A sample that reads its parent's name -- via getppid() then
    # sysctl(KERN_PROC_PID, ppid), or by pulling e_ppid straight out of its own
    # kinfo_proc -- sees "debugserver"/"lldb" and knows it's debugged. Both paths
    # end in a sysctl(KERN_PROC_PID) whose p_comm we can rewrite, so instead of
    # faking getppid (which would lie to every legitimate caller) we scrub the
    # debugger's *name* out of the sysctl result. getppid is left untouched.

    def enable_anti_parent(self) -> Tuple[bool, str]:
        if not self.target or not self.target.IsValid():
            return False, "no target"
        self._scrub_parent = True
        ok, why = self._ensure_sysctl_bp()
        if not ok:
            self._scrub_parent = False
            return False, why
        self._sync_syscall_bp()
        return True, "parent cloak armed: debugger names scrubbed from sysctl(KERN_PROC) results"

    def disable_anti_parent(self) -> Tuple[bool, str]:
        self._scrub_parent = False
        self._maybe_release_sysctl_bp()
        self._sync_syscall_bp()
        return True, "parent cloak disabled"

    # -- SIGTRAP self-trap forwarder ------------------------------------------
    # A sample installs its own SIGTRAP handler then executes brk #0. Undebugged,
    # the kernel turns that into SIGTRAP and the handler runs; under a debugger
    # the EXC_BREAKPOINT is caught and the handler never fires, so the sample
    # knows it's watched (and we'd re-trap on the same brk forever). When armed,
    # we do what the kernel would: run the target's own SIGTRAP handler. Not a
    # breakpoint -- just a flag consulted on every exception stop.

    def enable_anti_sigtrap(self) -> Tuple[bool, str]:
        if not self.target or not self.target.IsValid():
            return False, "no target"
        self.anti_sigtrap_on = True
        return True, "self-trap forwarder armed: brk #0 routed to the target's SIGTRAP handler"

    def disable_anti_sigtrap(self) -> Tuple[bool, str]:
        if self.self_trap.active:
            return False, "finish the in-flight signal handler or restart before disabling forwarding"
        self.anti_sigtrap_on = False
        return True, "self-trap forwarder disabled"

    def _read_signal_handler(self, signo: int) -> Optional[int]:
        """The target's registered handler for `signo`, read via in-process
        sigaction. None if unreadable; 0 == SIG_DFL, 1 == SIG_IGN.

        Run through the command interpreter (which falls back to C++ for this C
        frame, where SBFrame.EvaluateExpression does not) with breakpoints off so
        the injected malloc/sigaction call can't re-enter a defense hook."""
        expr = ("expression -l c++ --ignore-breakpoints true -- "
                "void *b=(void*)malloc(16);"
                "((int(*)(int,void*,void*))sigaction)({},(void*)0,b);"
                "void *h=*(void**)b;((void(*)(void*))free)(b);h").format(signo)
        ret = lldb.SBCommandReturnObject()
        self.ci.HandleCommand(expr, ret, False)
        if not ret.Succeeded():
            return None
        m = re.search(r"=\s*(0x[0-9a-fA-F]+)", ret.GetOutput() or "")
        if not m:
            return None
        return int(m.group(1), 16)

    def handle_self_trap(self, thread) -> Optional[str]:
        return self.self_trap.forward(thread)

    def enable_anti_mach_ports(self) -> Tuple[bool, str]:
        if not self.target or not self.target.IsValid():
            return False, "no target"
        if self.anti_mach_bp_id:
            return True, "already enabled"
        bp = self.target.BreakpointCreateByName("task_get_exception_ports")
        if not bp.IsValid():
            return False, "task_get_exception_ports symbol not found"
        self.anti_mach_bp_id = bp.GetID()
        return True, "Mach exception port cloak armed (bp #{})".format(bp.GetID())

    def disable_anti_mach_ports(self) -> Tuple[bool, str]:
        if not self.target or not self.anti_mach_bp_id:
            return True, "already disabled"
        self.delete_breakpoint(self.anti_mach_bp_id)
        self.anti_mach_bp_id = 0
        return True, "Mach exception port cloak disabled"

    def handle_anti_mach_hit(self, bp_id: int) -> Optional[str]:
        if bp_id != self.anti_mach_bp_id or not self.process:
            return None
        thread = self.process.GetSelectedThread()
        if not thread or not thread.IsValid():
            return None
        frame = thread.GetFrameAtIndex(0)
        if not frame or not frame.IsValid():
            return None
        masks_cnt_ptr = frame.FindRegister("x3").GetValueAsUnsigned()
        if masks_cnt_ptr:
            err = lldb.SBError()
            self.process.WriteMemory(masks_cnt_ptr, b"\x00\x00\x00\x00", err)
        ret = lldb.SBCommandReturnObject()
        self.ci.HandleCommand("thread return 0", ret, False)
        self.cont()
        return "cloaked task_get_exception_ports (returned 0 masks)"

    # -- sysctl(P_TRACED) / csops(CS_DEBUGGED) flag scrubbing -----------------
    # Both checks read a real kernel result we must let through, then test one
    # bit. We can't fake the whole call like ptrace; instead we tag the relevant
    # call at entry, let it run, and clear the offending bit in its output buffer
    # on return so the caller sees a clean flag.

    _P_TRACED = 0x00000800       # extern_proc.p_flag, offset 32 in kinfo_proc
    _KINFO_PROC_PFLAG_OFF = 32
    _CS_DEBUGGED = 0x10000000
    _CS_OPS_STATUS = 0
    _CTL_KERN = 1
    _KERN_PROC = 14
    _KERN_PROC_PID = 1

    def _clear_flag_scrub_returns(self) -> None:
        """Drop pending return-address hooks. Called on (re)launch so a
        hook armed but never reached (process died mid-call) can't fire in a
        fresh run -- with ASLR off its address recurs -- and scrub a stale
        buffer. The entry breakpoints stay; only the transient returns go."""
        if self._flag_scrub_returns and self.target and self.target.IsValid():
            for bp_id in list(self._flag_scrub_returns):
                self.delete_breakpoint(bp_id)
        self._flag_scrub_returns = None
        self._flag_scrub_return_threads = None

    def _ensure_sysctl_bp(self) -> Tuple[bool, str]:
        """Arm the shared sysctl breakpoint if not already armed."""
        if self.anti_sysctl_bp_id:
            return True, "already armed"
        bp = self.target.BreakpointCreateByName("sysctl")
        if not bp.IsValid():
            return False, "sysctl symbol not found"
        self.anti_sysctl_bp_id = bp.GetID()
        return True, "armed"

    def _maybe_release_sysctl_bp(self) -> None:
        """Delete the shared sysctl breakpoint once no owner needs it."""
        if (not self._scrub_ptraced and not self._scrub_parent
                and self.anti_sysctl_bp_id and self.target):
            self.delete_breakpoint(self.anti_sysctl_bp_id)
            self.anti_sysctl_bp_id = 0

    def enable_anti_sysctl(self) -> Tuple[bool, str]:
        if not self.target or not self.target.IsValid():
            return False, "no target"
        self._scrub_ptraced = True
        ok, why = self._ensure_sysctl_bp()
        if not ok:
            self._scrub_ptraced = False
            return False, why
        self._sync_syscall_bp()
        return True, "sysctl(P_TRACED) scrub armed"

    def disable_anti_sysctl(self) -> Tuple[bool, str]:
        self._scrub_ptraced = False
        self._maybe_release_sysctl_bp()
        self._sync_syscall_bp()
        return True, "sysctl(P_TRACED) scrub disabled"

    def enable_anti_csops(self) -> Tuple[bool, str]:
        if not self.target or not self.target.IsValid():
            return False, "no target"
        if self.anti_csops_bp_id:
            return True, "already enabled"
        bp = self.target.BreakpointCreateByName("csops")
        if not bp.IsValid():
            return False, "csops symbol not found"
        self.anti_csops_bp_id = bp.GetID()
        self._sync_syscall_bp()
        return True, "csops(CS_DEBUGGED) scrub armed (bp #{})".format(bp.GetID())

    def disable_anti_csops(self) -> Tuple[bool, str]:
        if not self.target or not self.anti_csops_bp_id:
            return True, "already disabled"
        self.delete_breakpoint(self.anti_csops_bp_id)
        self.anti_csops_bp_id = 0
        self._sync_syscall_bp()
        return True, "csops(CS_DEBUGGED) scrub disabled"

    _KINFO_PROC_SIZE = 648   # sizeof(struct kinfo_proc) on macOS arm64

    def _arm_return_scrub(self, thread, kind: str, buf: int, oldlenp: int = 0) -> None:
        ret_addr = thread.GetFrameAtIndex(0).FindRegister("lr").GetValueAsUnsigned()
        if not ret_addr:
            return
        try:
            bp = (self.create_hardware_breakpoint_by_address(ret_addr)
                  if self.analysis_cloak.enabled
                  else self.target.BreakpointCreateByAddress(ret_addr))
        except RuntimeError as error:
            self.analysis_cloak._critical(
                str(error) + "; restart at entry after reducing hardware sites")
            return
        # Consume explicitly: one-shot hardware stops can lose their ID in LLDB.
        bp.SetThreadID(thread.GetThreadID())
        if self._flag_scrub_returns is None:
            self._flag_scrub_returns = {}
        if self._flag_scrub_return_threads is None:
            self._flag_scrub_return_threads = {}
        self._flag_scrub_returns[bp.GetID()] = (kind, buf, oldlenp)
        self._flag_scrub_return_threads[bp.GetID()] = thread.GetThreadID()

    def _consume_flag_scrub_return(self, bp_id, thread) -> Optional[str]:
        owner = (self._flag_scrub_return_threads or {}).get(bp_id)
        if owner is None:
            if self.analysis_cloak.enabled:
                self.analysis_cloak._critical(
                    "flag return hook missing thread ownership; cloak failed")
            return None
        if thread.GetThreadID() != owner:
            return None
        kind, buf, oldlenp = self._flag_scrub_returns.pop(bp_id)
        self._flag_scrub_return_threads.pop(bp_id)
        from .breakpoints import remember_hardware_return
        remember_hardware_return(self, bp_id)
        self.delete_breakpoint(bp_id)
        return self._scrub_flag(kind, buf, oldlenp) or ""

    def _scrub_debugger_name(self, buf: int, oldlenp: int) -> Optional[str]:
        """Rewrite a debugger process name (p_comm) in a returned kinfo_proc to
        'launchd'. Scans the buffer rather than trusting a hardcoded p_comm
        offset, and only touches a name that actually matches a debugger."""
        err = lldb.SBError()
        length = self._KINFO_PROC_SIZE
        if oldlenp:
            n = self._read_uint(oldlenp, 8)
            if n:
                length = min(int(n), 4096)
        data = self.process.ReadMemory(buf, length, err)
        if not err.Success() or not data:
            return None
        start = 0
        while start < len(data):
            end = data.find(b"\0", start)
            if end < 0:
                break
            field = data[start:end]
            name = field.decode("utf-8", errors="ignore")
            if field and contains_marker(name, TOOL_MARKERS):
                replacement = b"launchd"[:len(field)] + b"\0"
                replacement += b"\0" * (len(field) + 1 - len(replacement))
                written = self.process.WriteMemory(buf + start, replacement, err)
                if err.Success() and written == len(replacement):
                    return "scrubbed debugger name '{}' from sysctl(KERN_PROC) result".format(name)
                return None
            start = end + 1
        return ""

    def _read_uint(self, addr: int, size: int) -> Optional[int]:
        err = lldb.SBError()
        data = self.process.ReadMemory(addr, size, err)
        if not err.Success() or not data:
            return None
        return int.from_bytes(data, "little")

    def _scrub_flag(self, kind: str, buf: int, oldlenp: int = 0) -> Optional[str]:
        err = lldb.SBError()
        if kind == "sysctl":
            msgs = []
            if self._scrub_ptraced:
                addr = buf + self._KINFO_PROC_PFLAG_OFF
                data = self.process.ReadMemory(addr, 4, err)
                if err.Success() and data:
                    flag = int.from_bytes(data, "little")
                    if flag & self._P_TRACED:
                        written = self.process.WriteMemory(
                            addr, (flag & ~self._P_TRACED).to_bytes(4, "little"), err)
                        if err.Fail() or written != 4:
                            raise RuntimeError('cannot scrub P_TRACED; target remains stopped')
                        self.record_event('DEFENSE','scrubbed P_TRACED',defense='flag_scrubs',
                            original=hex(flag),replacement=hex(flag & ~self._P_TRACED),address=hex(addr))
                        msgs.append("scrubbed P_TRACED from sysctl(KERN_PROC) result")
            if self._scrub_parent:
                m = self._scrub_debugger_name(buf, oldlenp)
                if m:
                    msgs.append(m)
            return "; ".join(msgs)
        if kind == "csops":
            data = self.process.ReadMemory(buf, 4, err)
            if not err.Success() or not data:
                return None
            flag = int.from_bytes(data, "little")
            if not (flag & self._CS_DEBUGGED):
                return ""
            written = self.process.WriteMemory(buf, (flag & ~self._CS_DEBUGGED).to_bytes(4, "little"), err)
            if err.Fail() or written != 4:
                raise RuntimeError('cannot scrub CS_DEBUGGED; target remains stopped')
            self.record_event('DEFENSE','scrubbed CS_DEBUGGED',defense='flag_scrubs',
                original=hex(flag),replacement=hex(flag & ~self._CS_DEBUGGED),address=hex(buf))
            return "scrubbed CS_DEBUGGED from csops(CS_OPS_STATUS) result"
        return None

    def handle_flag_scrub_hit(self, bp_id: int) -> Optional[str]:
        """Entry side tags a P_TRACED/CS_DEBUGGED query and arms a return-address
        return hook; return side clears the bit in the now-filled buffer. Returns a
        message to log, "" for handled-but-silent, or None if not ours."""
        if not self.process:
            return None
        thread = self.process.GetSelectedThread()
        if not thread or not thread.IsValid():
            return None
        # Return side: a tagged call has come back.
        if self._flag_scrub_returns and bp_id in self._flag_scrub_returns:
            msg = self._consume_flag_scrub_return(bp_id, thread)
            if msg is not None:
                self.cont()
            return msg
        frame = thread.GetFrameAtIndex(0)
        if not frame or not frame.IsValid():
            return None
        if bp_id == self.anti_sysctl_bp_id:
            mib = frame.FindRegister("x0").GetValueAsUnsigned()
            namelen = frame.FindRegister("x1").GetValueAsUnsigned()
            oldp = frame.FindRegister("x2").GetValueAsUnsigned()
            oldlenp = frame.FindRegister("x3").GetValueAsUnsigned()
            if mib and oldp and namelen >= 3:
                err = lldb.SBError()
                head = self.process.ReadMemory(mib, 12, err)
                if err.Success() and head and len(head) == 12:
                    name = [int.from_bytes(head[i:i + 4], "little") for i in (0, 4, 8)]
                    # {CTL_KERN, KERN_PROC, KERN_PROC_PID, ...} is the per-process
                    # query that carries both P_TRACED and the parent's p_comm.
                    # Both scrubs only act when their marker is present, so arming
                    # on every such query (own pid or parent pid) is harmless.
                    if (name[0] == self._CTL_KERN and name[1] == self._KERN_PROC
                            and name[2] == self._KERN_PROC_PID):
                        self._arm_return_scrub(thread, "sysctl", oldp, oldlenp)
            self.cont()
            return ""
        if bp_id == self.anti_csops_bp_id:
            ops = frame.FindRegister("x1").GetValueAsUnsigned()
            useraddr = frame.FindRegister("x2").GetValueAsUnsigned()
            if useraddr and ops == self._CS_OPS_STATUS:
                self._arm_return_scrub(thread, "csops", useraddr)
            self.cont()
            return ""
        return None

    # -- syscall() wrapper multiplexer ----------------------------------------
    # ptrace / sysctl / csops issued via the libc syscall() wrapper skip both the
    # symbol hooks above and the __text svc scan (the svc lives in libsystem).
    # We hook syscall()/__syscall() itself; the BSD number is in x0 and the real
    # args are shifted up one register (x0=number, x1=arg0, ...). We dispatch to
    # the same neutralisations, gated on which defenses are actually on.
    _SYS_PTRACE = 26
    _SYS_CSOPS = 169
    _SYS_SYSCTL = 202

    def _syscall_wanted(self) -> bool:
        return bool(self.anti_ptrace_bp_id or self._scrub_ptraced
                    or self._scrub_parent or self.anti_csops_bp_id)

    def _sync_syscall_bp(self) -> None:
        """Arm the syscall()/__syscall() hook while any ptrace/flag defense is on,
        release it once none are. Called from each of those enables/disables."""
        if not self.target or not self.target.IsValid():
            return
        want = self._syscall_wanted()
        if want and not self.syscall_bp_ids:
            ids = []
            for sym in ("syscall", "__syscall"):
                bp = self.target.BreakpointCreateByName(sym, "libsystem_kernel.dylib")
                if not bp.IsValid():
                    bp = self.target.BreakpointCreateByName(sym)
                # Loader stops precede libSystem. Keep ownership of valid
                # deferred hooks so they are handled and hidden once resolved.
                if bp.IsValid():
                    ids.append(bp.GetID())
            self.syscall_bp_ids = ids or None
        elif not want and self.syscall_bp_ids:
            for bp_id in self.syscall_bp_ids:
                self.delete_breakpoint(bp_id)
            self.syscall_bp_ids = None

    def _syscall_args(self, frame, n: int) -> List[int]:
        """The first n arguments of a libc syscall() call. syscall(int, ...) is
        variadic, and on arm64 Darwin variadic args are passed on the stack, so
        arg i is *(uint64*)(sp + 8*i) -- not in x1.., which hold stale values."""
        sp = frame.FindRegister("sp").GetValueAsUnsigned()
        return [self._read_uint(sp + 8 * i, 8) or 0 for i in range(n)]

    def handle_syscall_hit(self, bp_id: int) -> Optional[str]:
        """A syscall()/__syscall() call: neutralise ptrace-deny / sysctl-P_TRACED
        / csops-CS_DEBUGGED issued this way. Always resumes (returns "" for the
        ones we let pass), so we never stop on an unrelated syscall()."""
        if not self.syscall_bp_ids or bp_id not in self.syscall_bp_ids or not self.process:
            return None
        thread = self.process.GetSelectedThread()
        if not thread or not thread.IsValid():
            return None
        frame = thread.GetFrameAtIndex(0)
        if not frame or not frame.IsValid():
            return None
        num = frame.FindRegister("x0").GetValueAsUnsigned()
        if num == self._SYS_PTRACE and self.anti_ptrace_bp_id:
            if self._syscall_args(frame, 1)[0] == 31:  # PT_DENY_ATTACH
                ret = lldb.SBCommandReturnObject()
                self.ci.HandleCommand("thread return 0", ret, False)
                self.cont()
                return "blocked ptrace(PT_DENY_ATTACH) via syscall()"
        elif num == self._SYS_SYSCTL and (self._scrub_ptraced or self._scrub_parent):
            mib, namelen, oldp, oldlenp = self._syscall_args(frame, 4)
            if mib and oldp and namelen >= 3:
                err = lldb.SBError()
                head = self.process.ReadMemory(mib, 12, err)
                if err.Success() and head and len(head) == 12:
                    name = [int.from_bytes(head[i:i + 4], "little") for i in (0, 4, 8)]
                    if (name[0] == self._CTL_KERN and name[1] == self._KERN_PROC
                            and name[2] == self._KERN_PROC_PID):
                        self._arm_return_scrub(thread, "sysctl", oldp, oldlenp)
        elif num == self._SYS_CSOPS and self.anti_csops_bp_id:
            _pid, ops, useraddr = self._syscall_args(frame, 3)
            if useraddr and ops == self._CS_OPS_STATUS:
                self._arm_return_scrub(thread, "csops", useraddr)
        self.cont()
        return ""

    def enable_direct_syscall_scan(self) -> Tuple[bool, str]:
        if not self.target or not self.target.IsValid():
            return False, "no target"
        if self.direct_syscall_bp_ids is None:
            self.direct_syscall_bp_ids = []
        if self.direct_syscall_bp_ids:
            return True, "already armed"
        exec_name = self.target.GetExecutable().GetFilename() or ""
        exec_mod = None
        for i in range(self.target.GetNumModules()):
            m = self.target.GetModuleAtIndex(i)
            if m.GetFileSpec().GetFilename() == exec_name:
                exec_mod = m
                break
        if exec_mod is None:
            return False, "target executable module not found"
        text_bytes = b""
        text_load = 0
        for i in range(exec_mod.GetNumSections()):
            sec = exec_mod.GetSectionAtIndex(i)
            if sec.GetName() != "__TEXT":
                continue
            for j in range(sec.GetNumSubSections()):
                sub = sec.GetSubSectionAtIndex(j)
                if sub.GetName() == "__text":
                    text_load = sub.GetLoadAddress(self.target)
                    err = lldb.SBError()
                    raw = sub.GetSectionData().ReadRawData(err, 0, sub.GetByteSize())
                    if err.Success() and raw:
                        text_bytes = bytes(raw)
                    break
            break
        if not text_bytes:
            return False, "could not read __text"
        if text_load == 0 or text_load == lldb.LLDB_INVALID_ADDRESS:
            return False, "target __text not mapped yet — launch the process first"
        svc_pattern = b"\x01\x10\x00\xd4"
        found = []
        for off in range(0, len(text_bytes) - 3, 4):
            if text_bytes[off:off + 4] == svc_pattern:
                svc_addr = text_load + off
                try:
                    bp = (self.create_hardware_breakpoint_by_address(svc_addr)
                          if self.analysis_cloak.enabled
                          else self.target.BreakpointCreateByAddress(svc_addr))
                except RuntimeError as error:
                    self.disable_direct_syscall_scan()
                    return False, str(error)
                if bp.IsValid():
                    self.direct_syscall_bp_ids.append(bp.GetID())
                    found.append(svc_addr)
        self.direct_syscall_requested = True
        return True, "direct-syscall scan: {} svc #0x80 site(s) armed in target __text".format(len(found))

    def disable_direct_syscall_scan(self) -> Tuple[bool, str]:
        self.direct_syscall_requested = False
        if not self.target or not self.direct_syscall_bp_ids:
            return True, "already disabled"
        for bp_id in self.direct_syscall_bp_ids:
            self.delete_breakpoint(bp_id)
        self.direct_syscall_bp_ids = []
        return True, "direct-syscall scan disabled"

    def scan_live_syscalls(self, address, size):
        """Explicit, bounded scan of unpacked code or a newly loaded image."""
        if address % 4 or not 0 < size <= 1024*1024:
            raise ValueError('select an aligned executable range of at most 1 MiB')
        info = lldb.SBMemoryRegionInfo()
        error = self.process.GetMemoryRegionInfo(address,info)
        if error.Fail() or not info.IsExecutable() or address + size > info.GetRegionEnd():
            raise ValueError('the selected range must be inside one executable memory region')
        data = self.read_memory(address,size)
        if len(data) != size:
            raise ValueError('could not read the complete selected code range')
        existing = {self.target.FindBreakpointByID(bid).GetLocationAtIndex(0).GetLoadAddress()
                    for bid in (self.direct_syscall_bp_ids or [])}
        sites = [address+i for i in range(0,len(data)-3,4)
                 if data[i:i+4] == b'\x01\x10\x00\xd4' and address+i not in existing]
        created = []
        try:
            for site in sites:
                created.append(self.create_hardware_breakpoint_by_address(site).GetID())
        except Exception:
            for bid in created:
                self.delete_breakpoint(bid)
            raise
        self.direct_syscall_bp_ids = list(self.direct_syscall_bp_ids or []) + created
        self.direct_syscall_requested = True
        self.record_event('DEFENSE','scanned live executable memory for inline syscalls',
            pc=address,bytes_scanned=size,sites=len(created),defense='deny_attach')
        return {'bytes_scanned':size,'sites':len(created),'scope':'selected live region'}

    def handle_direct_syscall_hit(self, bp_id: int) -> Optional[str]:
        if not self.direct_syscall_bp_ids or bp_id not in self.direct_syscall_bp_ids:
            return None
        if not self.process:
            return None
        thread = self.process.GetSelectedThread()
        if not thread or not thread.IsValid():
            return None
        frame = thread.GetFrameAtIndex(0)
        if not frame or not frame.IsValid():
            return None
        x16 = frame.FindRegister("x16").GetValueAsUnsigned()
        x0 = frame.FindRegister("x0").GetValueAsUnsigned()
        pc = frame.GetPC()
        ret = lldb.SBCommandReturnObject()
        if x16 == 26 and x0 == 31:
            self.ci.HandleCommand("register write x0 0", ret, False)
            self.ci.HandleCommand("register write pc {:#x}".format(pc + 4), ret, False)
            self.record_event('DEFENSE','blocked inline PT_DENY_ATTACH',defense='deny_attach',original={'x16':26,'x0':31},replacement={'x0':0,'pc':hex(pc+4)},pc=pc)
            self.cont()
            return "blocked direct ptrace(PT_DENY_ATTACH) svc at {:#x}".format(pc)
        self.cont()
        return "direct svc #{} passed (op={:#x})".format(x16, x0)

    _FORK_SYMBOLS = ("fork", "vfork")
    _SETSID_SYMBOLS = ("setsid",)
    setsid_bp_ids: Optional[List[int]] = None
    _EXEC_SYMBOLS = ("system", "popen", "execve", "execvp",
                     "posix_spawn", "posix_spawnp") + tuple(OSA_CALLS)

    def enable_fork_identity(self) -> Tuple[bool, str]:
        if not self.target or not self.target.IsValid():
            return False, "no target"
        if self.fork_bp_ids is None:
            self.fork_bp_ids = []
        if self.setsid_bp_ids is None:
            self.setsid_bp_ids = []
        if self.fork_bp_ids:
            self.fork_mode = "identity"
            return True, "fork identity already armed"
        for name in self._FORK_SYMBOLS:
            bp = self.target.BreakpointCreateByName(name)
            if bp.IsValid():
                self.fork_bp_ids.append(bp.GetID())
        for name in self._SETSID_SYMBOLS:
            bp = self.target.BreakpointCreateByName(name)
            if bp.IsValid():
                self.setsid_bp_ids.append(bp.GetID())
        self.fork_mode = "identity"
        return True, "fork identity armed (fork+setsid faked; use direct-syscall scan for inline svc)"

    def disable_fork_identity(self) -> Tuple[bool, str]:
        if not self.target:
            self.fork_mode = "off"
            return True, "fork identity already off"
        for bp_id in (self.fork_bp_ids or []):
            self.delete_breakpoint(bp_id)
        for bp_id in (self.setsid_bp_ids or []):
            self.delete_breakpoint(bp_id)
        self.fork_bp_ids = []
        self.setsid_bp_ids = []
        self.fork_mode = "off"
        self.fork_interactive = False
        return True, "fork identity disabled"

    def handle_setsid_hit(self, bp_id: int) -> Optional[str]:
        if not self.setsid_bp_ids or bp_id not in self.setsid_bp_ids or not self.process:
            return None
        if self.fork_mode != "identity":
            return None
        fake_sid = self.process.GetProcessID() or 1
        ret = lldb.SBCommandReturnObject()
        self.ci.HandleCommand("thread return {}".format(fake_sid), ret, False)
        self.cont()
        return "identity: setsid() faked, returned {} (real call would fail)".format(fake_sid)

    def peek_fork_hit(self, bp_id: int) -> Optional[str]:
        """If stopped on a fork/vfork breakpoint, return its name without acting,
        so the caller can prompt for parent-vs-child. None otherwise."""
        if not self.fork_bp_ids or bp_id not in self.fork_bp_ids or not self.process:
            return None
        thread = self.process.GetSelectedThread()
        if not thread or not thread.IsValid():
            return None
        frame = thread.GetFrameAtIndex(0)
        return frame.GetFunctionName() or "fork"

    def resolve_fork(self, decision: str = "parent") -> None:
        if decision not in ("parent", "child"):
            raise ValueError("invalid fork decision")
        return self._resolve_decision(lambda: self._resolve_fork(decision))

    def _resolve_fork(self, decision):
        """parent: let the real fork happen (child runs untraced, we stay on the
        parent). child: fake the return as 0 so the current process walks the
        child code path in-process, where it stays traceable."""
        if not self.process:
            return
        if decision == "child":
            ret = lldb.SBCommandReturnObject()
            self.ci.HandleCommand("thread return 0", ret, False)
            if not ret.Succeeded():
                raise RuntimeError("could not enter child path: " + (ret.GetError() or "return failed"))
            self.cont()
            return
        # A real fork copies our breakpoints into the child, which then dies on
        # the first inherited trap before it can exec. Lift every breakpoint
        # across the fork so the child's memory is clean, and catch the parent's
        # return with a hardware breakpoint (not inherited by the child). The
        # saved breakpoints go back on the next stop, in finish_fork_shield.
        if not self._arm_fork_shield():
            self.cont()
            return
        self.cont()

    def _arm_fork_shield(self) -> bool:
        if not self.target:
            return False
        thread = self.process.GetSelectedThread()
        frame = thread.GetFrameAtIndex(0) if thread and thread.IsValid() else None
        ret_addr = frame.FindRegister("lr").GetValueAsUnsigned() if frame else 0
        if not ret_addr:
            return False
        n_before = self.target.GetNumBreakpoints()
        try:
            hw_bp = self.create_hardware_breakpoint_by_address(ret_addr)
        except RuntimeError:
            return False
        saved = []
        for i in range(n_before):
            bp = self.target.GetBreakpointAtIndex(i)
            if bp.IsEnabled():
                bp.SetEnabled(False)
                saved.append(bp.GetID())
        self._fork_shield_hw_bp = hw_bp.GetID()
        self._fork_shield_saved = saved
        return True

    def in_fork_shield(self) -> bool:
        return self._fork_shield_hw_bp != 0

    def finish_fork_shield(self) -> None:
        """Back in the parent after the real fork: drop the temporary hardware
        breakpoint and re-arm everything we lifted."""
        if self.target:
            if self._fork_shield_hw_bp:
                self.delete_breakpoint(self._fork_shield_hw_bp)
            for bid in (self._fork_shield_saved or []):
                bp = self.target.FindBreakpointByID(bid)
                if bp.IsValid():
                    bp.SetEnabled(True)
        self._fork_shield_hw_bp = 0
        self._fork_shield_saved = None

    def handle_fork_hit(self, bp_id: int) -> Optional[str]:
        if not self.fork_bp_ids or bp_id not in self.fork_bp_ids or not self.process:
            return None
        if self.fork_mode != "identity" or self.fork_interactive:
            return None
        thread = self.process.GetSelectedThread()
        if not thread or not thread.IsValid():
            return None
        frame = thread.GetFrameAtIndex(0)
        fname = frame.GetFunctionName() or "fork"
        context = self.process_call_context(thread)
        ret = lldb.SBCommandReturnObject()
        self.ci.HandleCommand("thread return 0", ret, False)
        if ret.Succeeded():
            self.record_event('PROCESS', fname, outcome='Simulated', decision='Automatic child path', **context)
        self.cont()
        return "identity: {}() returned 0, parent takes child code path".format(fname)

    def enable_exec_sandbox(self) -> Tuple[bool, str]:
        if not self.target or not self.target.IsValid():
            return False, "no target"
        if self.exec_bp_ids is None:
            self.exec_bp_ids = {}
        if self.exec_bp_ids:
            return True, "already enabled"
        for name in self._EXEC_SYMBOLS:
            if name in OSA_CALLS:
                before = {self.target.GetBreakpointAtIndex(i).GetID()
                          for i in range(self.target.GetNumBreakpoints())}
                result = lldb.SBCommandReturnObject()
                self.ci.HandleCommand('breakpoint set --name {} --shlib OpenScripting --skip-prologue false'.format(name), result, False)
                created = [self.target.GetBreakpointAtIndex(i)
                           for i in range(self.target.GetNumBreakpoints())
                           if self.target.GetBreakpointAtIndex(i).GetID() not in before]
                if not result.Succeeded() or len(created) != 1:
                    for item in created:
                        self.target.BreakpointDelete(item.GetID())
                    self.disable_exec_sandbox()
                    return False, 'could not arm OSA execution gate: ' + (result.GetError() or name)
                bp = created[0]
            else:
                bp = self.target.BreakpointCreateByName(name)
            if bp.IsValid():
                self.exec_bp_ids[bp.GetID()] = name
        try:
            self.script_exec.payloads.enable()
        except RuntimeError as error:
            self.disable_exec_sandbox()
            return False, str(error)
        return True, "exec sandbox armed ({} symbol(s))".format(len(self.exec_bp_ids))

    def disable_exec_sandbox(self) -> Tuple[bool, str]:
        if not self.target or not self.exec_bp_ids:
            return True, "already disabled"
        for bp_id in self.exec_bp_ids:
            self.delete_breakpoint(bp_id)
        self.exec_bp_ids = {}
        self.script_exec.reset()
        return True, "exec sandbox disabled"

    def _read_full_cstr(self, addr: int, cap: int = 1 << 20) -> str:
        """Whole C string at addr, up to cap bytes. Unlike the tracer's 256-byte
        preview this keeps everything, so a dropper's inline script survives."""
        if not addr or not self.process:
            return ""
        err = lldb.SBError()
        s = self.process.ReadCStringFromMemory(addr, cap, err)
        return s if (err.Success() and s) else ""

    def _read_argv(self, addr: int, max_args: int = 8192) -> List[str]:
        """Walk a NULL-terminated char** and read each argument in full. This is
        where osascript -e <script> or sh -c <script> hides the real payload."""
        if not addr or not self.process:
            return []
        out: List[str] = []
        err = lldb.SBError()
        for i in range(max_args):
            slot = self.process.ReadPointerFromMemory(addr + i * 8, err)
            if not err.Success() or slot == 0:
                break
            out.append(self._read_full_cstr(slot))
        return out

    def _capture_exec(self, bp_id: int) -> Optional[dict]:
        """Full argument capture for the exec BP we're paused on. Reads the whole
        command string and, for exec/posix_spawn, the entire argv vector."""
        if not self.exec_bp_ids or bp_id not in self.exec_bp_ids or not self.process:
            return None
        name = self.exec_bp_ids[bp_id]
        if name in OSA_CALLS:
            return self.script_exec.capture(bp_id)
        thread = self.process.GetSelectedThread()
        if not thread or not thread.IsValid():
            return None
        frame = thread.GetFrameAtIndex(0)

        def reg(n: str) -> int:
            r = frame.FindRegister(n)
            return r.GetValueAsUnsigned() if r.IsValid() else 0

        if name in ("system", "popen"):
            return {"sym": name, "path": None,
                    "cmd": self._read_full_cstr(reg("x0")), "argv": None}
        if name in ("execve", "execvp"):
            return {"sym": name, "path": self._read_full_cstr(reg("x0")),
                    "cmd": None, "argv": self._read_argv(reg("x1"))}
        if name.startswith("posix_spawn"):
            return {"sym": name, "path": self._read_full_cstr(reg("x1")),
                    "cmd": None, "argv": self._read_argv(reg("x4"))}
        return {"sym": name, "path": self._read_full_cstr(reg("x0")),
                "cmd": None, "argv": None}

    @staticmethod
    def _exec_preview(cap: dict) -> str:
        if cap["cmd"] is not None:
            return cap["cmd"] or "<unreadable>"
        parts = [cap["path"] or "<unreadable>"]
        argv = cap["argv"] or []
        rest = argv[1:] if (argv and argv[0] == cap["path"]) else argv
        if rest:
            parts.append(" ".join(rest))
        return " ".join(parts)

    @staticmethod
    def exec_payload_len(cap: dict) -> int:
        if cap.get('kind') == 'osa':
            return cap.get('payload_bytes') or 0
        if cap["cmd"] is not None:
            return len(cap["cmd"])
        return len(cap["path"] or "") + sum(len(a) for a in (cap["argv"] or []))

    def peek_exec_hit(self, bp_id: int) -> Optional[Tuple[str, str]]:
        """If stopped at an exec BP, return (symbol, preview) without continuing.
        The preview now includes argv, so callers see the start of the actual
        payload rather than just the interpreter path. Caller decides what next."""
        cap = self._capture_exec(bp_id)
        if cap is None:
            return None
        return cap["sym"], self._exec_preview(cap)

    def _dumps_dir(self) -> str:
        """Keep artifacts from separate runs and attached processes distinct."""
        if getattr(self, 'run', None):
            return str(self.run.artifacts)
        if self.state:
            return self.state.dumps_dir()
        return os.path.join(STATE_DIR, "unknown", "dumps")

    def dump_exec_payload(self, bp_id: int) -> Optional[Tuple[str, int]]:
        """Save captured input and any readable OSA companion; return raw (path, bytes)."""
        cap = self._capture_exec(bp_id)
        if cap is None:
            return None
        if cap.get('kind') == 'osa':
            import tempfile
            payload = self.script_exec.payload_for_dump()
            directory = self._dumps_dir()
            os.makedirs(directory, exist_ok=True)
            fd, path = tempfile.mkstemp(prefix='{}-pid{}-{}-'.format(
                time.strftime('%Y%m%d-%H%M%S'), self.process.GetProcessID(), cap['sym']),
                suffix=payload.suffix, dir=directory)
            try:
                with os.fdopen(fd, 'wb') as output:
                    if output.write(payload.data) != len(payload.data):
                        raise OSError('incomplete script payload dump')
            except Exception:
                os.unlink(path)
                raise
            details = {'raw_path': path, 'raw_bytes': len(payload.data)}
            content = self.script_exec.pending['content']
            if content.kind != 'unavailable':
                if payload.suffix == '.applescript.txt' and content.kind == 'source':
                    details.update(content_path=path, content_bytes=len(payload.data))
                else:
                    content_path = path + '.applescript.txt'
                    created = False
                    try:
                        content_fd = os.open(content_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        created = True
                        with os.fdopen(content_fd, 'wb') as output:
                            body = content.dump_bytes()
                            if output.write(body) != len(body):
                                raise OSError('incomplete readable script dump')
                        details.update(content_path=content_path, content_bytes=len(body))
                    except OSError as error:
                        if created:
                            os.unlink(content_path)
                        details['content_error'] = 'Readable dump failed: ' + str(error)
            else:
                details['content_error'] = content.note
            self.script_exec.pending['dump'] = details
            return path, len(payload.data)
        lines = ["symbol: {}".format(cap["sym"])]
        if cap["path"] is not None:
            lines.append("path: {}".format(cap["path"]))
        if cap["cmd"] is not None:
            lines.append("command:")
            lines.append(cap["cmd"])
        if cap["argv"] is not None:
            lines.append("argv ({} entries):".format(len(cap["argv"])))
            for i, a in enumerate(cap["argv"]):
                lines.append("  [{}] {}".format(i, a))
        body = "\n".join(lines) + "\n"
        dumps = self._dumps_dir()
        os.makedirs(dumps, exist_ok=True)
        pid = self.process.GetProcessID() if self.process else 0
        stamp = time.strftime("%Y%m%d-%H%M%S")
        path = os.path.join(dumps, "{}-pid{}-{}.txt".format(stamp, pid, cap["sym"]))
        n = 0
        while os.path.exists(path):
            n += 1
            path = os.path.join(
                dumps, "{}-pid{}-{}-{}.txt".format(stamp, pid, cap["sym"], n))
        with open(path, "w") as f:
            f.write(body)
        return path, len(body)

    def resolve_exec(self, decision: str = "block", name: str = "") -> bool:
        if decision not in ('block', 'fake', 'allow'):
            raise ValueError('invalid exec decision')
        return self._resolve_decision(lambda: self._resolve_exec(decision, name))

    def _resolve_exec(self, decision, name):
        if not self.process or self.process.GetState() != lldb.eStateStopped:
            raise RuntimeError('exec decision requires a stopped process')
        if name in OSA_CALLS:
            self.script_exec.resolve(decision)
            if self.script_exec.find_hit() is not None:
                return False
            self.cont()
            return True
        ret = lldb.SBCommandReturnObject()
        if decision == "block":
            self.ci.HandleCommand("thread return -1", ret, False)
        elif decision == "fake":
            self.ci.HandleCommand(
                "thread return {}".format(self._exec_success_value(name)), ret, False)
        if decision != 'allow' and not ret.Succeeded():
            raise RuntimeError('could not resolve exec call: ' + (ret.GetError() or 'return failed'))
        self.cont()
        return True

    @staticmethod
    def _exec_success_value(name: str) -> int:
        # What each call returns on success: system(3) and posix_spawn(2) return
        # 0, so a sample that checks only the return code believes the command
        # ran. popen returns an unfakeable FILE* and execve does not return on
        # success, so 0 is the best available for those.
        return 0

    EXEC_LARGE_PAYLOAD = 200

    def autodump_large_exec(self, bp_id: int) -> Optional[Tuple[str, int]]:
        """Dump the full payload only when it's too big to fit the preview, so a
        20kb dropper script is never silently lost whatever the caller decides."""
        cap = self._capture_exec(bp_id)
        if cap is None or self.exec_payload_len(cap) <= self.EXEC_LARGE_PAYLOAD:
            return None
        return self.dump_exec_payload(bp_id)

    def handle_exec_hit(self, bp_id: int) -> Optional[str]:
        cap = self._capture_exec(bp_id)
        if cap is None:
            return None
        if self.exec_interactive:
            return None
        name = cap["sym"]
        note = ""
        dumped = self.autodump_large_exec(bp_id)
        if dumped:
            note = " — full payload ({} B) → {}".format(dumped[1], dumped[0])
        context = self.process_call_context(self.process.GetSelectedThread())
        if dumped:
            context['dump_path'] = dumped[0]
            if name in OSA_CALLS:
                context.update(self.script_exec.pending['dump'])
        command = self._exec_preview(cap)
        self.resolve_exec("block", name)
        self.record_event('PROCESS', name, command=command, decision='Automatic block', outcome='Blocked', **context)
        return 'blocked {}("{}") — returned {}{}'.format(
            name, self._exec_preview(cap)[:120], -128 if name in OSA_CALLS else -1, note)

    def handle_anti_ptrace_hit(self, bp_id: int) -> Optional[str]:
        if bp_id != self.anti_ptrace_bp_id or not self.process:
            return None
        thread = self.process.GetSelectedThread()
        if not thread or not thread.IsValid():
            return None
        frame = thread.GetFrameAtIndex(0)
        if not frame or not frame.IsValid():
            return None
        req = frame.FindRegister("x0").GetValueAsUnsigned()
        PT_DENY_ATTACH = 31
        if req != PT_DENY_ATTACH:
            self.cont()
            return "ptrace(op={}) allowed through".format(req)
        ret = lldb.SBCommandReturnObject()
        self.ci.HandleCommand("thread return 0", ret, False)
        self.record_event('DEFENSE','blocked PT_DENY_ATTACH',defense='deny_attach',original={'request':req},replacement={'return':0})
        self.cont()
        return "blocked ptrace(PT_DENY_ATTACH) — returned 0 without syscall"

    def breakpoints(self, exclude_ids: Optional[set] = None) -> List[Tuple[int, int, str, int, bool, str]]:
        out: List[Tuple[int, int, str, int, bool, str]] = []
        if not self.target:
            return out
        skip = exclude_ids or set()
        for i in range(self.target.GetNumBreakpoints()):
            bp = self.target.GetBreakpointAtIndex(i)
            bp_id = bp.GetID()
            if bp_id in skip:
                continue
            addr = 0
            desc = ""
            if bp.GetNumLocations() > 0:
                loc = bp.GetLocationAtIndex(0)
                addr = loc.GetLoadAddress()
                if addr == lldb.LLDB_INVALID_ADDRESS:
                    addr = 0
                desc = str(loc.GetAddress().GetSymbol().GetName() or "")
            cmd_list = lldb.SBStringList()
            bp.GetCommandLineCommands(cmd_list)
            out.append((bp_id, addr, desc, cmd_list.GetSize(), bp.IsEnabled(), bp.GetCondition() or ""))
        return out

    def bp_commands(self, bp_id: int) -> List[str]:
        if not self.target:
            return []
        bp = self.target.FindBreakpointByID(bp_id)
        if not bp.IsValid():
            return []
        sl = lldb.SBStringList()
        bp.GetCommandLineCommands(sl)
        return [sl.GetStringAtIndex(i) for i in range(sl.GetSize())]

    def set_bp_commands(self, bp_id: int, commands: List[str]) -> bool:
        if not self.target:
            return False
        bp = self.target.FindBreakpointByID(bp_id)
        if not bp.IsValid():
            return False
        sl = lldb.SBStringList()
        for line in commands:
            if line.strip():
                sl.AppendString(line)
        bp.SetCommandLineCommands(sl)
        return True

    def set_bp_condition(self, bp_id: int, cond: str) -> bool:
        if not self.target:
            return False
        bp = self.target.FindBreakpointByID(bp_id)
        if not bp.IsValid():
            return False
        bp.SetCondition(cond or None)
        return True

    def set_bp_enabled(self, bp_id: int, enabled: bool) -> bool:
        if not self.target:
            return False
        bp = self.target.FindBreakpointByID(bp_id)
        if not bp.IsValid():
            return False
        bp.SetEnabled(enabled)
        return True

    def threads(self) -> List[Tuple[int, int, str, int, str]]:
        out: List[Tuple[int, int, str, int, str]] = []
        if not self.process or not self.process.IsValid():
            return out
        selected_tid = self.process.GetSelectedThread().GetThreadID()
        for i in range(self.process.GetNumThreads()):
            th = self.process.GetThreadAtIndex(i)
            frame = th.GetFrameAtIndex(0)
            pc = frame.GetPC() if frame and frame.IsValid() else 0
            func = ""
            if frame and frame.IsValid():
                func = frame.GetFunctionName() or frame.GetSymbol().GetName() or ""
            name = th.GetName() or th.GetQueueName() or ""
            marker = "*" if th.GetThreadID() == selected_tid else " "
            out.append((th.GetThreadID(), th.GetIndexID(), "{}{}".format(marker, name), pc, func))
        return out

    def select_thread(self, thread_id: int) -> bool:
        if not self.process:
            return False
        return self.process.SetSelectedThreadByID(thread_id)

    def select_stopped_thread(self) -> bool:
        """Select the thread that actually caused the stop. With several threads
        lldb often leaves a parked one selected, so a breakpoint hit on a worker
        looks like a reason-less stop and the handlers reading GetSelectedThread()
        miss it. Prefer a breakpoint thread, then any with a real stop reason,
        else leave it. Returns True if it changed."""
        if not self.process or not self.process.IsValid():
            return False
        sel = self.process.GetSelectedThread()
        if (sel and sel.IsValid() and sel.GetStopReason() == lldb.eStopReasonBreakpoint
                and next(breakpoint_locations(sel), None)):
            return False
        best = None
        for i in range(self.process.GetNumThreads()):
            th = self.process.GetThreadAtIndex(i)
            if not th.IsValid():
                continue
            reason = th.GetStopReason()
            if reason == lldb.eStopReasonBreakpoint and next(breakpoint_locations(th), None):
                best = th
                break
            if best is None and reason not in (
                lldb.eStopReasonNone, lldb.eStopReasonInvalid,
            ):
                best = th
        if best is None:
            return False
        if sel and sel.IsValid() and best.GetThreadID() == sel.GetThreadID():
            return False
        return self.process.SetSelectedThreadByID(best.GetThreadID())

    def modules(self, *, with_paths=False):
        """Use LLDB's image header as the base. Size sums loaded sections, not holes."""
        out = []
        if not self.target:
            return []
        for i in range(self.target.GetNumModules()):
            m = self.target.GetModuleAtIndex(i)
            name = m.GetFileSpec().GetFilename() or ""
            header = m.GetObjectFileHeaderAddress().GetLoadAddress(self.target)
            base = header if header != lldb.LLDB_INVALID_ADDRESS else 0
            size = 0
            for s in range(m.GetNumSections()):
                sec = m.GetSectionAtIndex(s)
                la = sec.GetLoadAddress(self.target)
                if la != lldb.LLDB_INVALID_ADDRESS and la != 0:
                    if header == lldb.LLDB_INVALID_ADDRESS and (base == 0 or la < base):
                        base = la
                    size += sec.GetByteSize()
            triple = m.GetTriple() or ""
            row = (name, base, size, triple)
            out.append(row + (str(m.GetFileSpec()),) if with_paths else row)
        return sorted(out, key=lambda row: (row[1], row[0]))

    _STRING_SECTIONS = (
        "__cstring", "__oslogstring", "__ustring",
        "__objc_methname", "__objc_classname", "__objc_methtype",
        "__const",
    )

    def scan_live_strings(self, min_len=8, budget_bytes=512*1024*1024, cancelled=None,
                          encoding='utf8', address=None, size=None):
        from .scanning import live_strings
        return live_strings(self, min_len, budget_bytes, cancelled, encoding, address, size)

    def extract_strings(self, min_len: int = 5, limit: Optional[int] = None, *,
                        with_encoding=False, offset=0, query=''):
        """Return (load address, text) pairs, optionally including the encoding."""
        if min_len < 1:
            raise ValueError('Minimum string length must be positive')
        if not self.target or not self.target.IsValid():
            return []
        exec_mod = self.target.FindModule(self.target.GetExecutable())
        if not exec_mod.IsValid():
            return []
        needle = query.casefold()
        matches = (row for s in range(exec_mod.GetNumSections())
                   for row in self._image_strings_in(exec_mod.GetSectionAtIndex(s), min_len)
                   if not needle or needle in row[1].casefold())
        page = islice(matches, offset, None if limit is None else offset + limit)
        return list(page) if with_encoding else [(addr, text) for addr, text, _ in page]

    def _image_strings_in(self, sec, min_len):
        if sec.GetNumSubSections() > 0:
            for i in range(sec.GetNumSubSections()):
                yield from self._image_strings_in(sec.GetSubSectionAtIndex(i), min_len)
            return
        name = sec.GetName() or ""
        if name not in self._STRING_SECTIONS or not sec.GetByteSize():
            return
        load = sec.GetLoadAddress(self.target)
        if load == lldb.LLDB_INVALID_ADDRESS or load == 0:
            return
        err = lldb.SBError()
        data = sec.GetSectionData().ReadRawData(err, 0, sec.GetByteSize())
        if not err.Success() or not data:
            return
        from .scanning import image_strings
        yield from image_strings(bytes(data), load, min_len, wide=name == '__ustring')

    def handle_command(self, cmd: str) -> Tuple[bool, str, str]:
        try:
            self.require_decision_resolved()
        except RuntimeError as error:
            return False, "", str(error) + " Inspect using the debugger panes or structured commands."
        ret = lldb.SBCommandReturnObject()
        self.ci.HandleCommand(cmd, ret, False)
        return (ret.Succeeded(), ret.GetOutput() or "", ret.GetError() or "")

    def backtrace(self, limit=None) -> List[Tuple[int, int, str, str]]:
        out: List[Tuple[int, int, str, str]] = []
        thread = self._thread()
        if not thread:
            return out
        count = thread.GetNumFrames()
        for i in range(count if limit is None else min(count, limit)):
            f = thread.GetFrameAtIndex(i)
            if not f.IsValid():
                break
            pc = f.GetPC()
            fn = f.GetFunctionName() or (f.GetSymbol().GetName() if f.GetSymbol().IsValid() else "") or "?"
            mod = ""
            m = f.GetModule()
            if m.IsValid():
                mod = m.GetFileSpec().GetFilename() or ""
            out.append((i, pc, fn, mod))
        return out

    def memory_search(self, needle, max_hits=32, total_budget_bytes=4*1024*1024*1024,
                      scope="target", cancelled=None, address=None, size=None):
        """Search the main image and private regions, or every readable image with scope=all."""
        from .scanning import search
        return search(self, needle, max_hits, total_budget_bytes, scope, cancelled, address, size)
