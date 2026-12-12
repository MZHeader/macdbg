"""Pause once before a process exits, while its frames and memory still exist."""
import lldb

from .breakpoints import breakpoint_locations, hook_status


# Restrict names to their providers. An unqualified "exit" also matches
# unrelated C++ methods in dyld, with a different calling convention.
_PROVIDERS = {
    'exit': 'libsystem_c.dylib',
    '_Exit': 'libsystem_c.dylib',
    'quick_exit': 'libsystem_c.dylib',
    'abort': 'libsystem_c.dylib',
    '_exit': 'libsystem_kernel.dylib',
}


class ExitWatch:
    def __init__(self, debugger):
        self.dbg = debugger
        self.enabled = False
        self.ids = {}
        self.hit = None

    def _remove(self):
        for bid in list(self.ids):
            if not self.dbg.delete_breakpoint(bid) and self.dbg.target.FindBreakpointByID(bid).IsValid():
                raise RuntimeError('Could not remove exit breakpoint #{}'.format(bid))
            del self.ids[bid]

    def configure(self, enabled):
        if not isinstance(enabled, bool):
            raise ValueError('Expected an enabled boolean')
        if not self.dbg.process or self.dbg.process.GetState() != lldb.eStateStopped:
            raise ValueError('Pause the target before changing exit stops')
        if enabled == self.enabled:
            return
        if enabled:
            self.arm()
        else:
            self._remove()
            self.enabled = False

    def arm(self):
        self._remove()
        self.enabled = False
        self.hit = None
        try:
            for name, provider in _PROVIDERS.items():
                bp = self.dbg.target.BreakpointCreateByName(name, provider)
                if not bp.IsValid():
                    raise RuntimeError('Could not create an exit breakpoint for ' + name)
                self.ids[bp.GetID()] = name
        except Exception:
            self._remove()
            raise
        self.enabled = True

    def status(self):
        hooks = [hook_status(self.dbg.target.FindBreakpointByID(bid), name)
                 for bid, name in self.ids.items()]
        unresolved = [hook['name'] for hook in hooks if not hook['resolved']]
        return {'enabled': self.enabled, 'triggered': self.hit is not None,
                'requested': len(self.ids), 'resolved': len(self.ids) - len(unresolved),
                'unresolved': unresolved, 'hooks': hooks}

    def observe(self, *, before_entry=False):
        d = self.dbg
        if not self.ids or d.process.GetState() != lldb.eStateStopped:
            return False
        thread = d.process.GetSelectedThread()
        if not thread.IsValid() or thread.GetStopReason() != lldb.eStopReasonBreakpoint:
            return False
        for bid, _ in breakpoint_locations(thread):
            name = self.ids.get(bid)
            if not name:
                continue
            info = d.process_call_context(thread)
            before_entry = before_entry or bool(d.entry_plan.bp)
            info['exit_frames'] = [
                {'pc': hex(pc), 'function': fn[:256], 'module': module[:128]}
                for _, pc, fn, module in d.backtrace(limit=12)
            ]
            message = ('Startup · ' if before_entry else '') + 'Before ' + name
            if name != 'abort':
                reg = thread.GetFrameAtIndex(0).FindRegister('x0')
                if reg.IsValid() and reg.GetError().Success():
                    info['requested_code'] = reg.GetValueAsUnsigned() & 0xff
                    message += ' · requested code {}'.format(info['requested_code'])
            self.hit = dict(info, stop_id=d.process.GetStopID(), reason='before_exit', before_entry=before_entry,
                            symbol=name, text='[stop] ' + message)
            # exit() often calls _exit(). A single F9 should finish the run.
            self._remove()
            return True
        return False
