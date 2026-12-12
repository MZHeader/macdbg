# macdbg

macdbg is a graphical front end to LLDB for ARM64 macOS binaries. Step through instructions, inspect registers and memory, and trace file, process and network calls.

![macdbg paused at strcmp with both arguments pointing to “Quiet Harbor” and the matching 12 bytes selected in memory](docs/img/gui-main.png)

## Quick start

Requires an Apple Silicon Mac and the Xcode Command Line Tools (`xcode-select --install`).

[Download the latest release](https://github.com/MZHeader/macdbg/releases/latest), extract the ARM64 ZIP and open `macdbg.app`. Keep the app in the extracted folder alongside `GUI/` and `macdbg/`.

You can also launch macdbg directly from a clone.

```sh
git clone https://github.com/MZHeader/macdbg.git
cd macdbg
open macdbg.app
```

Choose **File → Open Target** or **File → Attach to Process**. Select an instruction, press **F2** to set a breakpoint, then **F9** to continue.

If the interface opens in a browser, [install pywebview for a native window](GUI/README-GUI.md#native-window).

**For malware analysis, use an isolated Mac or VM.** Programs you launch have access to the host.

## Follow a file read

The [GUI walkthrough](GUI/README-GUI.md#follow-a-file-read) shows how the title `Quiet Harbor` gets from a 78-byte read of `tracks.txt` to the `strcmp` call above.

| Activity Timeline | API Trace |
| --- | --- |
| [![Opening library/tracks.txt and its caller address](docs/img/gui-activity.png)](docs/img/gui-activity.png) | [![The 78 bytes returned by read, including Quiet Harbor](docs/img/gui-trace.png)](docs/img/gui-trace.png) |

## Headless use

Use the [JSON interface](.skills/macdbg-agent/references/commands.md) to drive macdbg from scripts.

```sh
./agent.sh start --session demo /path/to/binary
./agent.sh cmd demo registers
./agent.sh stop demo
```

[GUI guide](GUI/README-GUI.md) · [Instruction history](docs/historical-debugging.md) · [Investigations and exports](docs/investigations.md) · [Tests and coverage](docs/testing.md)
