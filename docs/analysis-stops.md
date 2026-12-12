# Investigating early exits and environment checks

**Use an isolated analysis system for untrusted targets.** macdbg runs the target with real host access. Both options below are off by default. They pause execution for inspection and leave the program's answers and exit status alone. A breakpoint can still affect timing and code bytes.

## If the target disappears before you can inspect it

If the process already exited before the requested entry stop, choose **Restart at loader** on the CPU exit screen. This starts a new run with the same launch arguments, environment and working directory. It pauses before initializers. Review **Analysis Setup** before continuing. Subsequent restarts keep the loader as the first stop until you open the target again. The original run retains its output, exit code and end time.

1. In the launch dialog, open **Analysis Setup → Processes** and select **Pause before exit**. Choose **Use for launch**, then **Launch**. A preselected exit stop is armed before initializers, even if the requested first stop is program entry.
2. At a stop, inspect the stack and memory. **Inspect exit caller** follows a verified call instruction in the main executable when available. Otherwise it follows the unwound return address. F5 returns to the live PC.
3. Continue when ready. Activity retains the requested code, when available, and up to 12 stack frames under **Call stack before exit**. Exporting the investigation includes those frames in `activity.jsonl`. Compare the requested code with the final process status.

The first observed call to `exit`, `_exit`, `_Exit`, `quick_exit` or `abort` consumes the stop for that run. This avoids repeated pauses inside cleanup. Restart rearms it. Opening a new target uses its own launch settings. You can also toggle it while stopped. A normal return from main can reach `exit` without a remaining application caller.

**Boundaries.** A forced kill, fatal signal, kernel termination, direct system call, unresolved symbol or a process outside this session may never reach these library breakpoints. An initializer can run before main. If it exits early, settings that require program entry have not run. Choose **Loader** to inspect startup first.

## If the target runs but changes behavior

Open **API Trace → Configure → Environment queries**. Turn on **Pause on environment queries called directly by the target**, apply the configuration and start tracing. **Inspect query caller** lets you examine the calling code without moving execution. Review the surrounding calls and subsequent behavior in **Activity Timeline**.

The preset includes process, debugger, hardware, locale, language and time-zone queries. It records the names supplied to `getenv` and `sysctlbyname` and does not fetch returned preference or environment strings. Other evidence can still contain sensitive data. Check **Configure → Hook locations** for unresolved symbols. The preset is separate from the standard trace.

**Hook locations** shows resolved sites over known locations. **Pending** means LLDB has yet to install a site, which is common in the loader. **Partial** means only some locations resolved. **Disabled** means the breakpoint or all its locations are disabled. **Missing** means the breakpoint itself is gone. Check coverage again at the stop of interest before interpreting a quiet trace.

The extra pause applies when the first unwound caller belongs to the executable. Nested framework calls can still appear in the trace. Ambiguous callers, inlined operations and missing symbols limit coverage. Explicit stepping, user breakpoints and existing interception policies can take precedence. A query by itself establishes neither motive nor success.

## Verification on ARM64 macOS 27.2.1

The local Core Foundation fixture resolved all 12 preset names. The smaller C fixture resolved eight. In the latter run, four direct calls paused and five additional nested calls appeared only in the trace. The dummy environment value was absent from the API records. The fixtures made ordinary API calls independent of any detected host property.

The GUI and agent stopped before the initializer's `_exit` call. After the process terminated, the saved stack still identified the initializer in Activity and in the exported JSONL. Normal return, `exit`, `_Exit` and `quick_exit` also retained the expected final status. The `abort` symbol resolved on the host. Its stop metadata was tested with a simulated thread to avoid deliberately crashing a process.

## What the evidence supports

| Behavior | macdbg coverage and limits |
| --- | --- |
| Refusing attachment or checking debugger state | Existing controls cover selected debugger checks. Loader stops let the analyst inspect startup. The query preset observes supported API entries. A session cannot recover calls that already executed before attachment. |
| Exiting during initialization | Verified on a local initializer that prints a marker and requests status 23. The GUI and agent paused before main and preserved the initializer's frame. |
| Changing behavior based on the host | The query preset can pause on a direct native lookup. Verified on a dummy environment key, an OS name query and three Core Foundation preference calls. It does not reproduce an unknown host identity or unlock host-bound data. |
| Measuring pauses or checking code integrity | Existing clock, timing and integrity regression tests exercise supported measurements and breakpoint types. Check the reported counter coverage. Real sleeps, external time sources and unobserved code remain outside that guarantee. |
| Deliberate traps or exceptions | The existing signal tests distinguish a handled trap from an unhandled trap and a lock assertion. Treat unexpected exceptions as real stops. |
| Script and child-process stages | Existing process decisions can capture supported launch and OSA calls. Running a child or a separate interpreter does not automatically extend the parent's query or exit stops to it. |
| Selecting a payload on a remote server | A local process trace cannot show the server's decision or recover a stage the server never sent. |

## Research behind the checks

The examples below describe published behavior. No malware samples were downloaded or run for this review.

- Securelist reported both debugger and virtualization checks in a later MacSync dropper on 24 September 2026. This makes the process and stage being observed important. [https://securelist.com/macsync-new-version/121383/](https://securelist.com/macsync-new-version/121383/)
- Jamf described PamStealer's host-dependent configuration and separate anti-debugging checks on 2 July 2026. A quiet run can reflect configuration failure. [https://www.jamf.com/blog/pamstealer-macos-infostealer-applescript-rust/](https://www.jamf.com/blog/pamstealer-macos-infostealer-applescript-rust/)
- Objective-See documented early exits in DigitalStealer's script stage. Native API coverage in a later binary cannot establish what happened in the installer. [https://objective-see.org/blog/blog_0x84.html](https://objective-see.org/blog/blog_0x84.html)
- Microsoft described browser fingerprinting evaluated remotely in a macOS ClickFix campaign. [https://www.microsoft.com/en-us/security/blog/2026/08/05/macos-clickfix-campaign-learned-hide/](https://www.microsoft.com/en-us/security/blog/2026/08/05/macos-clickfix-campaign-learned-hide/)
- MITRE ATT&CK separates debugger detection from broader environmental checks. [https://attack.mitre.org/techniques/T1622/](https://attack.mitre.org/techniques/T1622/) and [https://attack.mitre.org/techniques/T1497/](https://attack.mitre.org/techniques/T1497/)

See the [fixture guide](testing.md#analyst-workflow-checks) for benign tests and the [headless command reference](../.skills/macdbg-agent/references/commands.md#inspection-stops) for the equivalent agent controls.
