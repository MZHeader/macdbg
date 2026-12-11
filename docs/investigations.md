# Investigations in macdbg

## Launch and restart

Open Target starts with a minimal environment. macdbg supplies PATH and LANG. Add one NAME=value per line under Environment or explicitly opt into inheritance. The working directory defaults to the debugger's working directory. Profiles save the directory and inheritance choice. Re-enter additional variables when reopening a profile. Restart uses the current launch options.

```sh
./agent.sh start --session inspect --stop-at loader --cwd /private/tmp --env MODE=demo /absolute/path/to/benign-fixture
./agent.sh status inspect
```

Use `--inherit-env` only when needed. The inherited environment omits debugger plumbing. Run metadata contains variable names. Arguments, console output, captured buffers, debugger commands and dumped files can contain sensitive data. CLI values can also be visible in shell history or process listings.

**Use a separate analysis environment for untrusted programs.** Execution interception and network simulation leave ordinary host access available. Native DNS resolution can occur before redirection. Unmatched traffic uses the normal network stack.

Restart checks the executable before ending the old process. Open a changed file as a new sample. Each successful launch or attach starts a separate run. Restart clears search results and process-bound trace bindings, stops network simulation and disables the executable mapping monitor. Review the warning in the analysis strip or `status.restart_warnings` and configure the new run before resuming. Use Restart for relaunches. Arbitrary LLDB scripting can still change process state outside macdbg's lifecycle.

## Investigate a stop

- **Threads → Select thread** changes the execution thread. **Call stack → Inspect frame** shows the caller's available registers, stack and disassembly while execution stays at frame 0. Choose **Frame 0** to return to live registers. Double-clicking a row still navigates without selecting the thread.
- **Notes** manages bookmarks and comments. Right-click disassembly to copy the runtime address, unslid address or module plus offset. The notes JSON includes the image UUID and offset for use with static tools. Import checks the binary hash and resolves each image before merging. A matching kind and location replaces the existing text. Keep an export before merging. No IDA plugin is required.
- **History** verifies the recording's sample hash, image UUID, offset and instruction bytes before following a recorded PC. Older recordings without portable locations remain readable.
- **Memory map → Find / Strings** restricts scanning to that region. **Strings** offers UTF-8, UTF-16 LE or both for live memory. Live extraction is heuristic and capped at 4,000 strings. Review the PID, stop, limits and error counts. A partial scan cannot establish absence. For snapshots select bytes in a dump, capture a baseline, compare, then export the full before and after buffers. The table shows at most 512 changed rows.
- **Patches** separates active edits from saved patches. Revert checks the run and current bytes. On a clean launch, Reapply saved verifies the source and live originals. Runtime-only changes cannot be replayed as file patches. Discard saved removes the saved set. Export a manifest to keep independent versions.
- **Attach** uses a separate breakpoint list for the sample and shares module-relative notes. An attach hash identifies the file on disk at attachment. It cannot establish that process memory matches the current file. When the executable is unreadable, the run records that limitation.

## Compare and export

Open **Runs** to select a baseline and comparison run. The table counts observations by category, outcome and subject across the recorded logs. For example, a blocked launch and an observed launch count separately. Compare equivalent capture settings and inspect raw records before drawing conclusions. Transient identifiers, formatting and capture limits can affect counts. Comparison does not reconstruct event order.

Use **Activity → Export investigation** for the current run, or **Runs → Export comparison run** for the selected run. For a stable snapshot, pause or finish the target first. Clear Trace resets the live table and preserves earlier log segments for export. The local directory contains a static report, a SHA-256 manifest, sample and module metadata, notes, console output, analysis events, API trace and run artifacts. Files deliberately exported elsewhere stay at the chosen locations. Raw evidence can include captured executable content. Treat it as untrusted.

The default storage root is `~/.macdbg`. Set `MACDBG_STATE_DIR` before launch to use a different root. Runs live in `runs/<id>`, exports in `exports/`, and shared sample settings in the per-binary directory. Review disk usage periodically. No automatic upload or retention expiry is configured.

## Headless commands

```sh
./agent.sh cmd inspect investigation --json '{"operation":"list"}'
./agent.sh cmd inspect investigation --json '{"operation":"export"}'
./agent.sh cmd inspect investigation --json '{"operation":"compare","left":"BASELINE_RUN_ID","right":"COMPARISON_RUN_ID","offset":0}'
./agent.sh cmd inspect investigation --json '{"operation":"notes"}'
./agent.sh cmd inspect investigation --json '{"operation":"notes_export"}'
./agent.sh cmd inspect investigation --json '{"operation":"notes_import","path":"/absolute/path/to/notes.json"}'
./agent.sh cmd inspect scan_live_strings --json '{"encoding":"both","budget_bytes":16777216}'
./agent.sh stop inspect
```

For a region scan pass `addr` and `size` to `memory_search` or `scan_live_strings`. Inspect `coverage` for the stop identity, bytes read, skipped regions and the stopping reason. Pass a snapshot ID to `memory_export`. The `investigation` operations `location` and `annotate` take an address. Annotate also takes a kind of `comment` or `bookmark` and text. Use empty text to delete the note. The `patch_action` command accepts the current `run_id` and one of `list`, `revert`, `reapply` or `discard` as its operation. Supply the token from list when reverting.
