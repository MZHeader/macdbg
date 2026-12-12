---
name: macdbg-agent
description: Drive macdbg through agent.sh to launch or attach to macOS processes, inspect stops, trace calls, and use anti-debug defenses. Use for debugging a target, not ordinary edits to macdbg's source.
---

# Drive macdbg

Run `./agent.sh` from the macdbg checkout. It starts a headless LLDB daemon;
subsequent commands address that session by name. No GUI or MCP server is needed.
Requires Apple Silicon, an ARM64 executable and Xcode command-line tools
(`xcrun lldb -P` must work). LLDB must select an ARM64 slice of a universal binary.
Use the host or guest authorized for the target. `exec_sandbox` intercepts calls;
it does not isolate filesystem or network access.

## Start and inspect

```sh
./agent.sh list
./agent.sh start --session inspect /path/to/program arg1
./agent.sh cmd inspect status
./agent.sh cmd inspect registers
./agent.sh cmd inspect instruction
./agent.sh cmd inspect disasm --json '{"count":32}'
```

`list` returns an array of session records; use `alive` to distinguish live
sessions from old records. `logs` prints plain text. Other commands return JSON objects.
Choose an unused session name. Start returns `session`, daemon `pid`, and `boot`;
check `ok` and `boot.event` before proceeding. A normal launch stops at entry.
After updating macdbg, start a fresh session to load the new commands.
The `restart` command relaunches the target in the same daemon.
For a target that exits early, put `--pause-on-exit` before the executable.
Check `boot.stop.reason` for `before_exit` before assuming main was reached.
See [Inspection stops](references/commands.md#inspection-stops) for retained frames and query pauses.
For checks in constructors, use `start --stop-at loader --session inspect /path/to/program`.
This stops before initializers; arm `anti_ptrace` or
`exec_sandbox` before continuing. `status.before_initializers` confirms the
initial loader stop. Cloak and automatic clocks still require the main entry stop.
For an existing process, use `start --session inspect --attach 1234` without a
program path. Put `--session`, `--attach`, and `--boot-timeout` before the program;
anything after its path is a target argument. Use short session names made from
letters, digits, `_`, and `-`, starting with a letter (maximum 40 characters).

## Read a stop

Use `instruction` for the selected instruction, call arguments and memory
operands. Check `live` before interpreting register-dependent values. `pc` is
the live program counter. `frame_pc` belongs to the inspected frame. At an
unknown call, `call_registers` shows x0–x7 without guessing a signature.

Use [Code navigation](references/commands.md#code-navigation) for `symbols`,
`references` and `graph`. For a large image, pass `query` and `limit` to
`extract_strings`. Use the command's own `next` cursor when paging.

Use `step_in`, `step_over` or `step_out` for a single action. Check the event
and PC after each step. In stripped code, Step Out can use a verified return
immediately after Step Into. If the caller is unknown, the command can fail
with the process still paused.

Use `instruction_trace` for [instruction history](references/commands.md#instruction-history).
Only `instruction_trace_run` advances execution among the recording commands.
For API tracing, compare `tracer_config.active_hooks[].lldb_hits` with the
recorded events and check `trace_hits.unconfirmed_peers` for possible gaps.

## Configure before continuing

Enable only the defenses needed for the task. These examples require the initial
entry stop; attach sessions cannot enable entry-only modes.

```sh
./agent.sh cmd inspect defense_enable --json '{"name":"analysis_cloak"}'
./agent.sh cmd inspect defense_enable --json '{"name":"auto_clock"}'
./agent.sh cmd inspect status
./agent.sh cmd inspect clock_status
```

Check each command's `ok`, then `defenses.analysis_cloak_safe` and
`clock_status.safe`. A safe clock hook does not mean every counter is covered;
also inspect `counter_coverage_complete` and `coverage_notes`.

Read the relevant reference before using its mode:

- [Defenses](references/defenses.md): choose toggles, check readiness, handle integrity errors.
- [Automatic clocks](references/automatic-clocks.md): compensate pauses without locating a timing check.
- [Timing rules](references/timing-rules.md): change a register or branch at a verified decision site.
- [Exec and scripts](references/exec-sandbox.md): stop before execution, inspect and dump content, decide what runs.
- [Commands](references/commands.md): arguments, return fields, tracing and raw LLDB examples.

## Run, read the result, then choose the next action

```sh
./agent.sh cmd inspect continue --timeout 15
```

| Response | Next action |
| --- | --- |
| `ok:false` | Read `error` or `message`; do not assume the requested change happened. |
| `event:stop` | Inspect `stop` for reason/PC/thread. Some interrupt responses contain only text; use `status` and `backtrace` to get the current context. |
| `event:running` | The target is still executing. Use `wait --timeout 15`, or `interrupt` to stop it. Do not issue another continue. |
| `event:pending_decision` | Read `decision.kind`, `symbol`, and `command`; use `decide_exec` or `decide_fork`. Continue/step will be refused. |
| `event:exited` | Read `exit.code` and `console`; the daemon remains alive until stopped. |
| `event:terminated` | Read `lldb_state` and `console`; the process crashed, detached, or became invalid. |

`status` reports `process_state`, `pc`, `pending_decision` and `defenses`.
While `awaiting_event` is true, the PC is unavailable and readiness checks
are deferred. Recheck them at the next stop. To pause a running target:

```sh
./agent.sh cmd inspect interrupt
./agent.sh cmd inspect wait --timeout 15
./agent.sh cmd inspect status
./agent.sh cmd inspect registers
./agent.sh cmd inspect backtrace
```

After a timed resume has returned, `wait` consumes the interrupt's stop event;
polling status alone can leave LLDB reporting stale running state. If a resume
call is still in flight in another client, let that call return the stop instead
of sending a second wait. Handle the returned event: the target can exit before
the interrupt arrives. Check `process_state` before inspecting frames.

For ordinary resumes, `--timeout` bounds the wait for a stop. Execution can
continue after the timeout. Omitting it waits indefinitely. Use `seconds` in
the JSON for `instruction_trace_run`. On inspection commands, `--timeout` bounds
the client's response wait (60 seconds by default). A timed-out memory scan can
still occupy the daemon. Prefer bounded scans. See [Commands](references/commands.md).

The daemon accepts `status` and `interrupt` from a second client during a resume
wait. Other concurrent commands return `session busy`. During a slow ordinary
command, even status/interrupt can queue. Do not resend a timed-out mutation
without checking whether it already took effect.

## Finish or hand off

```sh
./agent.sh cmd inspect save
./agent.sh stop inspect
./agent.sh list
```

Stop sessions you created when finished, unless the user wants one left open.
For a handoff, report the session, process state, stop location, enabled defenses,
and dump paths. `stop` saves state and kills a launched target or detaches from
an attached one. `restart` kills/relaunches the same target, clears pending
choices, and preserves requested defenses; it is unavailable for attach sessions.
New sessions start with defenses off. Use status to check what survived a restart.

For startup/connection failures use `./agent.sh logs inspect -n 80` and `list`.
If using `MACDBG_STATE_DIR`, keep it absolute and short (for example `/tmp/md-run`)
and set the same value on every call; macOS Unix-socket paths are limited.
