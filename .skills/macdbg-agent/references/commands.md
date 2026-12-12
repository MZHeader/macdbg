# Command reference

All rows below use `./agent.sh cmd SESSION COMMAND --json 'ARGS'`.
Omit `--json` for commands without arguments. Addresses and integer fields accept
JSON numbers or numeric strings such as `"0x100004000"`. Use runtime addresses
from the current session; ASLR makes addresses from a previous launch unreliable.

## Run evidence

Launch uses a minimal environment. Place `--cwd`, repeatable `--env NAME=value` or `--inherit-env` before the executable. Restart creates a new run. Check `status.run_id` and `restart_warnings` before reusing results. Retire trace cursors on a new run. Use the structured restart command for relaunches.

```sh
./agent.sh cmd inspect investigation --json '{"operation":"list"}'
./agent.sh cmd inspect investigation --json '{"operation":"export"}'
./agent.sh cmd inspect investigation --json '{"operation":"notes"}'
```

See [Investigations](../../../docs/investigations.md) for comparison, notes exchange, memory evidence and patch actions. Memory searches and live string scans accept `addr` plus `size` for a range. Check `coverage.reason` and the byte count. Live string encodings include `utf8`, `utf16` and `both`.

## Inspect and edit a stopped process

| Command | Arguments / result |
| --- | --- |
| `registers` | Each row has `name`, `value` and `annotation`. Integer values are hex strings. Floating-point aliases use LLDB's display format. SIMD vectors show 16 hex bytes in LLDB byte order. |
| `threads` | Each row gives `tid`, LLDB's thread number in `index`, `name`, `pc` and `function`. |
| `select_thread` | `{"thread_id":1234}`; use `tid`, not the display index. |
| `backtrace` | `frames[]`: `index`, `pc`, `function`, `module`. |
| `modules` | Each row gives `name`, `path`, image header load address in `base`, sum of loaded section sizes in `size`, and `triple`. |
| `disasm` | `{"addr":"0x100004000","count":32}` → `instructions[]`. Omit the address for the current PC. Use a 4-byte aligned address and a count of 1–4096. The window stays inside the containing function or section when resolved. |
| `read_memory` | `{"addr":"0x100004000","size":64}` → `hex`, `bytes_read`, `complete`, optional `ascii`. Read 1 byte to 16 MiB per request while stopped. |
| `write_memory` | `{"addr":"0x100004000","hex":"00000000"}`. Changes live memory; restart reloads the binary. |
| `write_register` | `{"name":"w8","value":0}`. |
| `set_pc` | `{"addr":"0x100004000"}`; changes PC without running. |
| `memory_search` | `{"needle_ascii":"marker","scope":"target","max_hits":16,"budget_bytes":16777216}` → hex-string `hits[]`, `bytes_scanned`. `needle_hex` and `scope:"all"` are alternatives. |
| `extract_strings` | `{"min_len":5}` → `strings[]` with `addr`, `text` and `encoding` from executable sections. |
| `scan_live_strings` | `{"min_len":8,"budget_bytes":16777216}` → same shape; live process memory, usually while stopped. |

`step_in`, `step_over`, and `step_out` accept `--timeout 15`. Source-level
`step_in_source` / `step_over_source` are refused by cloak and timing modes.
After stepping out of a decoder, inspect `registers`, then read the returned
buffer using its pointer and a verified length. Memory reads can be short;
check the returned hex length before treating a buffer as complete.

While stopped, `status.pc` is the live PC of the selected thread. After an LLDB
frame selection, `frame_index` and `frame_pc` on `status`, `registers` and `disasm`
identify the inspected frame. Unwinding can leave some registers unavailable.

At a call, `x0`–`x7` show the current integer and pointer registers. They do
not establish a function's signature or argument count. Pointer hints follow
up to two additional pointers and preview up to 64 bytes per address. A trailing
ellipsis marks an incomplete preview. Verify important bytes with `read_memory`.

LLDB can lose its selected frame after an interrupt. `registers` selects a valid
thread when necessary; alternatively use `threads` and `select_thread` before
requesting a backtrace. An empty frame list alone does not prove the process exited.

## Breakpoints

```sh
./agent.sh cmd SESSION breakpoint_toggle --json '{"addr":"0x100004000"}'
./agent.sh cmd SESSION breakpoint_list
./agent.sh cmd SESSION breakpoint_condition --json '{"bp_id":3,"condition":"x0 == 5"}'
./agent.sh cmd SESSION breakpoint_enable --json '{"bp_id":3,"enabled":false}'
./agent.sh cmd SESSION breakpoint_delete --json '{"bp_id":3}'
```

`breakpoint_toggle` returns `action` and `bp_id`. Calling it again removes a
single-location breakpoint. In `breakpoint_list.breakpoints[]`, inspect
`locations` for individual addresses, enabled states and resolution. Use
`breakpoint_delete` with the logical ID to remove all locations together.
`breakpoint_commands` takes
`{"bp_id":3,"commands":["register read x0"]}`.
Internal defense/tracer IDs are hidden by default and reject structured edits.
Manage their owner with `defense_disable` / `tracer_disable` instead.

## Inspection stops

For an early exit, use `./agent.sh start --session inspect --pause-on-exit /path/to/program`.
The first supported exit call pauses once per run, even in an initializer.
Check `boot.stop` or the next `event:stop` for `reason:"before_exit"`, `symbol`,
`requested_code` when available and `exit_frames`. Inspect memory or the live
backtrace before continuing. Restart rearms the stop.

If the program has already exited and `exit.exited_before_entry` is true, use
`restart` with `{"at_loader":true,"run_id":"ID_FROM_EXIT"}`. Copy the ID
from `exit.run_id`. On reconnect, `status` reports the same `run_id`,
`exit_code` and `exited_before_entry`. A stale ID is rejected. This reuses the launch inputs and
keeps the loader as the first stop on later restarts. Verify
`status.before_initializers` and review the active settings before continuing.

While stopped, use `exit_watch` with `{"enabled":true}` or `{"enabled":false}`.
Omit arguments for status. Unresolved names can resolve when libraries load.
Forced termination and fatal signals can end the process without a library call.

To pause at supported environment queries with a direct executable caller,
start tracing with `{"preset":"environment","pause_on_query":true}`.
Look for `reason:"environment_query"`. For both stop types `call_site` is the
verified call instruction when available, and `caller` is the unwound return address.
Continue lets the call proceed. See [coverage limits](../../../docs/analysis-stops.md).

## Tracing

Use `tracer_enable` with `{"preset":"environment"}` to observe system and environment queries.
Check `tracer_config.active_hooks` for `state`, `resolved` and `locations`.
`locations` counts known addresses, including disabled sites. `resolved` counts
installed sites. States are `ready`, `pending`, `partial`, `disabled` and `missing`.
A named query records the key.
This preset does not read the returned environment string. Ordinary runtime code
also makes these calls. Review caller context before attributing intent.

```sh
./agent.sh cmd SESSION tracer_enable --json '{"hardware":true}'
./agent.sh cmd SESSION tracer_depth --json '{"depth":5}'
./agent.sh cmd SESSION continue --timeout 15
./agent.sh cmd SESSION trace_hits --json '{"since":0}'
./agent.sh cmd SESSION tracer_disable
```

Enable before the calls you want to observe; nothing is captured retroactively.
Each hit has `n`, `category` (`FILE`, `NET`, `PROC`), `call`, timestamp, PID/TID,
caller location and raw argument registers. By default the trace records API entry.
Request `"returns":true` for supported file and network results.
Reuse the highest `n` as the next `since`
cursor. The response retains the latest 2,000 hits; check `first_available` for a
gap and read `path` for the full JSONL log. `total` counts all recorded hits.
Hardware mode preserves code bytes but has finite
slots. A resume response's `console` also contains stop/defense diagnostics.

## Raw LLDB when the wrapper has no command

```sh
./agent.sh cmd SESSION raw --json '{"command":"image lookup -n main"}'
./agent.sh cmd SESSION raw --json '{"command":"image lookup -a 0x100004000"}'
./agent.sh cmd SESSION raw --json '{"command":"image lookup --verbose --address 0x100004000"}'
./agent.sh cmd SESSION raw --json '{"command":"disassemble -s 0x100004000 -c 16"}'
./agent.sh cmd SESSION raw --json '{"command":"memory read -f x -c 4 0x100004000"}'
```

Returns `ok`, `output`, and `error_output`. For symbol breakpoints use
`breakpoint set -n SYMBOL`; with the cloak enabled, resolve the address first
and use `breakpoint_toggle` so the breakpoint is hardware-backed.

Objective-C inspection such as `expression -l objc -O -- [NSApp delegate]`
executes target code. It can invoke side effects or disturb runtime locks;
it is not equivalent to a memory read. Raw continue, thread return, register
writes and breakpoint edits bypass wrapper checks. Do not use them to cross a
pending execution decision or repair a missing internal hook.
