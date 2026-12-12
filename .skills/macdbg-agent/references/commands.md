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
| `disasm` | `{"addr":"0x100004000","count":32}` → `instructions[]`. Omit the address for the selected frame's PC. Use a 4-byte aligned address and a count of 1–4096. The window stays inside the containing function or section when resolved. |
| `instruction` | Omit arguments for the selected frame or pass `{"addr":"main+4"}`. Check `live`, `location`, `mn`, `ops`, `lines` and `links`. See [Code navigation](#code-navigation). |
| `read_memory` | `{"addr":"0x100004000","size":64}` → `hex`, `bytes_read`, `complete`, optional `ascii`. Read 1 byte to 16 MiB per request while stopped. |
| `write_memory` | `{"addr":"0x100004000","hex":"00000000"}`. Changes live memory; restart reloads the binary. |
| `write_register` | `{"name":"w8","value":0}`. |
| `set_pc` | `{"addr":"0x100004000"}`; changes PC without running. |
| `memory_search` | `{"needle_ascii":"marker","scope":"target","max_hits":16,"budget_bytes":16777216}` → hex-string `hits[]`, `bytes_scanned`. `needle_hex` and `scope:"all"` are alternatives. |
| `extract_strings` | `{"min_len":5,"query":"example","offset":0,"limit":50}` → `strings[]` with `addr`, `text` and `encoding`. The case-insensitive substring filter runs before paging. `offset` counts matches. `limit` accepts 1–4,000. Omit it for all remaining matches. |
| `scan_live_strings` | `{"min_len":8,"budget_bytes":16777216}` → same shape; live process memory, usually while stopped. |

`step_in`, `step_over`, and `step_out` accept `--timeout 15`. In stripped
code, Step Over can use the return address verified at callee entry. Step Out
can use the same evidence immediately after Step Into if the stop, frame
and registers still match. If LLDB cannot unwind and no verified return is
available, Step Out returns `ok:false`. Check `status` before resuming.
Source-level `step_in_source` / `step_over_source` are refused by cloak and timing modes.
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

## Code navigation

Pause and wait for the stop before querying code. These commands leave the
selected frame and live PC unchanged. `instruction`, `graph` and `references`
default to the selected frame's PC. Supply either `addr` or `address` for a
number, symbol, `module!symbol`, integer register or an offset such as
`$pc+4`. Instruction and graph addresses must be 4-byte aligned.
The four navigation commands report `run_id`, `stop_id`, `thread_id`,
`pc`, `frame_index` and `frame_pc`. Keep 64-bit register values as hex
strings when passing them between tools.

```sh
./agent.sh cmd inspect instruction
./agent.sh cmd inspect symbols --json '{"query":"main","limit":20}'
./agent.sh cmd inspect references --json '{"addr":"main"}'
./agent.sh cmd inspect graph --json '{"addr":"$pc","limit":128}'
./agent.sh cmd inspect extract_strings --json '{"query":"example","limit":50}'
```

For `instruction`, `live:true` requires frame zero at the live PC. Known
calls provide `arguments[]` with `name`, `register`, `value` and `preview`.
Unknown calls provide `call_registers[]`. Values are hex strings or null
when unavailable. The `memory` object includes `address`, `access`, `size`,
`hex`, `bytes_read` and `complete`. Store previews show bytes before the write.
For an indirect branch, `target_value` preserves the raw register and
`target` gives the destination preview when available. Only a verified
step establishes an observed edge.

| Command | Paging and coverage |
| --- | --- |
| `symbols` | `rows[]` contains names, addresses, modules and kinds. `query` is a case-insensitive substring. `limit` is 1–500. `offset` counts symbols scanned, including nonmatches. |
| `references` | `rows[]` reports source `addr`, `target` and evidence `kind`. `offset` counts bytes in the module's code section. Pass the returned `address` as `expected_address` on the next page to detect a changed expression. Check `coverage_complete` even on the last page. |
| `graph` | Returns `blocks`, `edges`, `coverage` and `truncated`. `limit` is 16–16,384 instructions. Omit `offset` for the selected page. `previous` and `next` are byte offsets from `start`. A null edge destination is unresolved. |

Symbols and references default to the executable. Use `module` for another
loaded image, preferably its full path. Keep the same query and pass `next`
as `offset` until `complete` is true, or until `next` is null for graphs.
An empty page can have a successor. Restart paging if the run, stop, thread
or inspected frame changes.

## Instruction history

Start recording at a stop. `instruction_trace_run` executes instructions.
Use frame zero and set both a step budget and a time budget.

```sh
./agent.sh cmd inspect instruction_trace --json '{"action":"start","vectors":true}'
./agent.sh cmd inspect instruction_trace_run --json '{"count":8,"seconds":5}'
./agent.sh cmd inspect instruction_trace --json '{"action":"query","offset":0,"limit":20}'
./agent.sh cmd inspect instruction_trace --json '{"action":"stop"}'
```

Check the returned event after a run. `count` accepts 1–100,000 and
`seconds` accepts a positive value up to 300. An optional `until` takes
an aligned numeric address. The run can stop early at a breakpoint.
Use `instruction_trace` without arguments for status. Query pages contain
`rows`, `next` and `complete`. Use `{"action":"read","index":1}` for one
record. The record count includes events as well as instructions.
Only `outcome:"stepped"` confirms completion. A gap means intervening
instructions were not recorded. See [Instruction history](../../../docs/historical-debugging.md)
for filters, saved logs and export.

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
Check `tracer_config.active_hooks` for `state`, `resolved`, `locations` and `lldb_hits`.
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
LLDB counts breakpoint hits before caller filtering. One operation can
produce multiple entry stops. Pair entries and returns by `epoch`, `pid` and
`invocation`. If a task moved threads, the return's `tid` identifies the
return thread and `entry_tid` preserves the original thread.

In `trace_hits`, `unconfirmed_peers` counts threads seen at trace sites
without a confirmed hit. Check `hits[].unconfirmed_threads` for their TIDs
and PCs. These observations do not increase `total`.

Reuse the highest `n` as `since` within the same `epoch`. Reset the cursor
when the epoch changes. The live window holds up to 2,000 events and can
evict large entries sooner. If `first_available` exceeds `since + 1`, use
`path` for the full JSONL log.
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
