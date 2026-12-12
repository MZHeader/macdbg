# macdbg GUI

## Launch

Open `macdbg.app` in Finder or run one of the following commands from the repository root. Keep the app beside `GUI/` and `macdbg/`.

```sh
open macdbg.app --args /path/to/binary
GUI/run.sh /path/to/binary arg1 "two words"
GUI/run.sh --attach 12345
GUI/run.sh --stop-at loader /path/to/binary
```

**Open Target** starts with a minimal environment. Set the working directory and any extra variables in the launch dialog. Choose **Loader** to pause before initializers. **Restart** creates a new run and stops network simulation. See [launch settings and restart behavior](../docs/investigations.md#launch-and-restart).

### Native window

macdbg opens a native WKWebView window when it finds pywebview. Otherwise it opens in Chromium or Safari. The launcher checks `~/.macdbg/venv` automatically.

```sh
python3 -m venv ~/.macdbg/venv
~/.macdbg/venv/bin/python3 -m pip install pywebview
```

Set `MACDBG_PYTHON` to use a specific interpreter. For an offline Mac, copy the [ARM64 dependency bundle](https://github.com/MZHeader/macdbg/releases/tag/native-deps) for the installed Python version. For example, with Python 3.13, run these commands from the repository root.

```sh
export MACDBG_PYTHON=/path/to/python3.13
GUI/get-native-deps.sh ./pywebview-macos-arm64-cp313.tar.gz
```

If the app fails to open, check `~/.macdbg/launch.log`. To rebuild the launcher, run `GUI/build_app.sh`.

## Inspect a stop

The **CPU** view shows the current instruction, registers, four memory tabs and the stack. Amber highlights mark register changes on the same thread and frame. Right-click a register to follow its value in memory. For calls with an unknown signature, **Show x0–x7** reveals the raw register values.

Use **Call Stack → Inspect frame** to browse a caller. The status bar keeps the live PC visible. Some registers are unavailable in older frames. **F5** returns to frame 0.

- In **Breakpoints**, set conditions and commands, choose hardware breakpoints or add memory watchpoints. macdbg saves breakpoints, comments and bookmarks per binary.
- **Graph** shows control flow. **Symbols** and **References** search the selected module. Inferred destinations are labelled separately from observed jumps.
- **Instruction History** shows recorded register and memory changes. Browsing a recording leaves the live process untouched. See [recording and patch export](../docs/historical-debugging.md).
- **Analysis Setup** groups launch and process controls. If you dismiss a decision with **Esc**, the program stays paused. Choose **Review decision** to reopen it.

## Follow a file read

In this example, a small catalog program searches a text file for a track title. All three screenshots come from the same run.

1. Before running the code of interest, open **API Trace → Configure**, enable **Capture returns and read/decrypted buffers**, then choose **Apply**. Click **Start trace** or press **⌘T**. Opening the table alone leaves tracing off.
2. In **Activity Timeline**, select the `open` call for `library/tracks.txt`. It returned file descriptor `3`. **Follow in CPU** takes you to the recorded caller while the target is paused.

   ![The catalog opens library/tracks.txt and receives descriptor 3](../docs/img/gui-activity.png)

3. In **API Trace → Calls**, open **Details** on the corresponding `read`. The buffer had room for 511 bytes. The call returned 78, including the title `Quiet Harbor`.

   ![The read entry, return value and six track titles](../docs/img/gui-trace.png)

4. At the `strcmp` breakpoint, `x0` and `x1` hold different addresses. Both point to the same text. The selected bytes in **Memory 1** show that title in the original file buffer.

   ![The comparison in find_track with the title selected in memory](../docs/img/gui-main.png)

**Entry only** means the return value was not observed. **Raw events** preserves event order. Use **Export JSONL** to save the trace. See [capture limits](../docs/testing.md#connectivity-simulation-and-capture-boundaries) and [investigation exports](../docs/investigations.md).

## Navigation

| Action | Default shortcut |
| --- | --- |
| Open target | F3 |
| Toggle breakpoint | F2 |
| Continue / pause | F9 / ⌘B |
| Step in / over / out | F7 / F8 / F6 |
| Return to the live PC | F5 |
| Go to an address or symbol | ⌘G |
| Back / forward | ⌥← / ⌥→ |
| Show or hide the sidebar | ⌘⇧B |
| Focus a pane / restore layout | ⌘⇧F / Esc |
| Zoom in / out / reset | ⌘+ / ⌘− / ⌘0 |

Double-click a pane header to expand it. **Settings** lists the active bindings, including the x64dbg-style profile. **Command Palette** searches actions. The console accepts LLDB commands and supports history and tab completion.
