from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional

import lldb


@dataclass
class StopEvent:
    state: int
    description: str
    process_id: int = 0
    stop_id: int = 0
    observed_ns: int = 0


@dataclass
class OutputEvent:
    text: str
    is_error: bool = False
    process_id: int = 0


def process_output(process, *, final=False):
    """LLDB can coalesce several writes into one notification. Limit work
    while running so a noisy target cannot starve interrupts or deadlines.
    Drain all remaining text before reporting exit.
    """
    pid = process.GetProcessID()
    for read, is_error in ((process.GetSTDOUT, False), (process.GetSTDERR, True)):
        remaining = 256 * 1024
        while final or remaining > 0:
            chunk = read(16384)
            if not chunk:
                break
            yield OutputEvent(chunk, is_error, pid)
            remaining -= len(chunk)


class EventPump:
    def __init__(
        self,
        listener: lldb.SBListener,
        on_stop: Callable[[StopEvent], None],
        on_output: Callable[[OutputEvent], None],
    ) -> None:
        self.listener = listener
        self.on_stop = on_stop
        self.on_output = on_output
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="lldb-events", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)

    def _run(self) -> None:
        event = lldb.SBEvent()
        while not self._stop.is_set():
            if not self.listener.WaitForEvent(1, event):
                continue
            observed_ns = time.monotonic_ns()
            if lldb.SBProcess.EventIsProcessEvent(event):
                etype = event.GetType()
                proc = lldb.SBProcess.GetProcessFromEvent(event)
                state = (lldb.SBProcess.GetStateFromEvent(event)
                         if etype & lldb.SBProcess.eBroadcastBitStateChanged else None)
                if proc and proc.IsValid() and (
                        etype & (lldb.SBProcess.eBroadcastBitSTDOUT | lldb.SBProcess.eBroadcastBitSTDERR)
                        or state in (lldb.eStateStopped, lldb.eStateExited, lldb.eStateCrashed)):
                    for output in process_output(proc, final=state == lldb.eStateExited):
                        self.on_output(output)
                if state is not None:
                    if state == lldb.eStateStopped and lldb.SBProcess.GetRestartedFromEvent(event):
                        continue
                    desc = lldb.SBDebugger.StateAsCString(state)
                    process_id = (proc.GetProcessID()
                                  if proc and proc.IsValid() else 0)
                    stop_id = (proc.GetStopID()
                               if (proc and proc.IsValid()
                                   and state == lldb.eStateStopped) else 0)
                    self.on_stop(StopEvent(
                        state=state,
                        description=desc,
                        process_id=process_id,
                        stop_id=stop_id,
                        observed_ns=observed_ns,
                    ))
