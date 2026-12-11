"""Thread/stack-owned return observations shared by tracing and memory tracking."""
import lldb


class ReturnHooks:
    def __init__(self, debugger, limit=128):
        self.debugger, self.limit = debugger, limit
        self.pending = {}
        self.sequence = 0
        self.retired = set()

    def ids(self):
        return set(self.pending)

    def clear(self):
        for bid in list(self.pending):
            self.debugger.delete_breakpoint(bid)
        self.pending.clear()
        self.retired.clear()

    def arm(self, frame, payload, go=False):
        if len(self.pending) >= self.limit:
            raise RuntimeError('pending return observation limit reached')
        address = frame.FindRegister('lr').GetValueAsUnsigned()
        if not address:
            raise RuntimeError('return address unavailable')
        bp = self.debugger.create_hardware_breakpoint_by_address(address)
        tid = frame.GetThread().GetThreadID()
        goroutine = frame.FindRegister('x28').GetValueAsUnsigned() if go else 0
        high = self.debugger.read_memory(goroutine + 8, 8) if goroutine else b''
        if go and (not goroutine or len(high) != 8):
            self.debugger.delete_breakpoint(bp.GetID())
            raise RuntimeError('Go goroutine stack identity unavailable')
        if not go:
            bp.SetThreadID(tid)
        self.sequence += 1
        self.pending[bp.GetID()] = dict(tid=tid, sp=frame.FindRegister('sp').GetValueAsUnsigned(),
            address=address, payload=payload, invocation=self.sequence, goroutine=goroutine,
            stack_offset=int.from_bytes(high, 'little') - frame.FindRegister('sp').GetValueAsUnsigned() if go else None)
        return self.sequence

    def consume(self, thread):
        if thread.GetStopReason() != lldb.eStopReasonBreakpoint:
            return []
        frame = thread.GetFrameAtIndex(0)
        pc, sp = frame.GetPC(), frame.FindRegister('sp').GetValueAsUnsigned()
        # Match our ownership, not just LLDB's list: different logical return
        # hooks can share a single hardware site on different threads.
        def owner(item):
            if not item.get('goroutine'):
                return item['tid'] == thread.GetThreadID() and item['sp'] == sp
            goroutine = frame.FindRegister('x28').GetValueAsUnsigned()
            if goroutine != item['goroutine']:
                return False
            high = self.debugger.read_memory(goroutine + 8, 8)
            return len(high) == 8 and int.from_bytes(high, 'little') - sp == item['stack_offset']
        matches = [(bid, item) for bid, item in self.pending.items() if item['address'] == pc and owner(item)]
        if not matches:
            return []
        self.retired = {bid for bid, _ in matches}
        # Tail-recursive calls can share SP/LR. Report each observed invocation.
        from .breakpoints import remember_hardware_return
        for bid, _ in matches:
            remember_hardware_return(self.debugger, bid)
            self.debugger.delete_breakpoint(bid)
            del self.pending[bid]
        return [item for _, item in reversed(matches)]
