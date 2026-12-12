# Testing macdbg

Tests use benign, locally compiled fixtures. Run on an authorized macOS host with Xcode command-line tools; no malware or external network endpoint is needed.

Build the fixtures:

```sh
make -C tests/integration
```

Use system Python and LLDB's bundled Python bindings. Keep generated session data in a short disposable path:

```sh
export PYTHONPATH="$(xcrun lldb -P):$PWD"
export MACDBG_STATE_DIR=/private/tmp/macdbg-tests
export PYTHONDONTWRITEBYTECODE=1
/usr/bin/python3 -m unittest discover -s tests -t . -v
node tests/test_workspace_model.js
```

Integration tests start and stop their own LLDB sessions. The workflow tests cover classic exec decisions, early initializers, process states, persistence, navigation, HTTP credentials, and interposer semantics. Existing integration modules cover cloak identity and integrity, automatic clocks, timing rules, OSA execution, and framework interactions.

The historical-debugging tests are `tests.integration.test_instruction_trace` and `tests.integration.test_recording_lifecycle`: real register/memory transitions, bounded recording, previous-write search, saved history, interruption, restart, disk errors and GUI-worker deadlines. `tests.integration.test_patch_workflow` assembles and runs a changed fixture, exports a signed copy, replays a hash-bound manifest, and rejects stale previews and invalid originals. `tests.integration.test_environment_tools` checks native signal context, loopback HTTP simulation, reachability flags, late executable mappings, API-trace coexistence and independent child attachment. All generated copies and session data are temporary.

For builds outside the checkout, use `make -C tests/integration BUILD=/private/tmp/macdbg-check/build` and set `MACDBG_FIXTURE_DIR=/private/tmp/macdbg-check/build` when running tests. Keep `MACDBG_STATE_DIR` in the same disposable tree. Close native windows and stop test sessions before removing it.

`tests.test_http_capture` and `tests.test_network_capture` cover HTTP framing, payload limits, binary/form/JSON/multipart bodies, missing memory, socket/TLS lifecycle, and nested write observations. `tests.integration.test_http_capture` uses the ARM64 `http_fixture` and a loopback server to verify POST headers/body bytes through Foundation, separate upload data, unchanged body streams, split socket writes, and HTTPS. The HTTPS case creates a temporary test certificate; only that fixture's loopback HTTPS mode accepts its self-signed certificate. All server, certificate and session resources are cleaned by the tests.

## LLDB parity

Run `/usr/bin/python3 -m unittest -v tests.integration.test_lldb_parity` after building the fixtures. The tests compare registers, memory and image addresses at the same stop. `transfer_fixture` checks acquire/release and SIMD transfers against LLDB memory reads before and after each step. `dispatch_fixture` calls two arithmetic functions through one indirect call site. It omits local symbols and function starts to exercise stepping when LLDB cannot unwind the caller.

In API Trace, **Possible gaps** identifies stops where another thread was at a trace site without a confirmed LLDB hit. The details and JSONL record include that thread's ID and PC. It does not add an entry to the trace. **Configure → Hook locations** shows LLDB's breakpoint counts before caller filtering.

## Analyst workflow checks

See [Investigating early exits and environment checks](analysis-stops.md) for GUI controls, coverage limits and the research review. Run `tests.integration.test_analysis_stops` with the fixture setup above. It exercises a constructor exit, normal return, explicit and immediate exits, restart, caller capture, coexistence with user breakpoints, query filtering and evidence export.

The [December 2026 review](review-2026-12-12.md) records the observed failures, checks and timing measurements.

Use the ARM64 `workflow_fixture` in a fresh state directory. Keep the same `MACDBG_STATE_DIR` across launches when checking persistence. Node is only needed to test the frontend model.

| Exercise | Expected evidence |
| --- | --- |
| Launch with `io`, go to `workflow_marker`, press F2, quit, reopen and press F9 | The saved breakpoint stops at the marker. Another F9 shows exit code 0. **View console** shows `WORKFLOW_COMPLETE`. |
| Launch with `exec` and select **Intercept execution** and **Prompt on execution** under **Analysis Setup → Processes** | **Inspect caller** selects the call instruction when verified. **Review decision → Block** records a blocked `printf` in Activity. The target returns 255. The command text appears as evidence even when blocked. |
| Launch with `output` and continue | The run's console log contains 131,072 consecutive As followed by `END-OF-FIXTURE`. The agent and GUI tests verify the full sequence. |
| Launch with `queries` and add `MACDBG_FIXTURE_KEY=benign-marker` under Environment | In **API Trace → Configure**, apply **Environment queries**, start tracing and continue. Check for the key name, `uname`, `getppid`, and a named system query. The target prints `QUERIES_COMPLETE`. Frameworks can generate additional calls. |

The environment preset records entries only. Check **Configure → Hook locations** while tracing. A resolved symbol can have several locations. A zero count means that hook currently has no resolved location. The default trace omits these frequently called APIs. The preset does not collect the string returned by `getenv`. Other captures, console output, and command arguments may contain sensitive data.

### Interpreting coverage

- [MITRE's debugger detection guidance](https://attack.mitre.org/detectionstrategies/DET0371/) and [system check guidance](https://attack.mitre.org/detectionstrategies/DET0168/) motivate checking the order and caller of queries. Ordinary frameworks make many of the same requests. Correlate calls with a later branch, exit or process decision before inferring intent.
- [Unit 42's XCSSET analysis](https://unit42.paloaltonetworks.com/xcsset-v40-malware-analysis/) describes compiled scripts and environment checks. Test these areas separately with `test_script_exec`, `test_framework_interop` and the query fixture. The tests establish behavior on those fixtures only. A reconstructed script can omit details. Preserve the original captured bytes.
- [Microsoft's macOS ClickFix analysis](https://www.microsoft.com/en-us/security/blog/2026/08/05/macos-clickfix-campaign-learned-hide/) documents server-side filtering before local execution. A trace of a launched binary cannot establish what an earlier browser session received. macdbg also cannot establish the absence of checks in unobserved children, earlier initializers or code outside the selected hooks.

## Go and Rust network regression tests

The optional language fixtures read and write a benign marker file, then POST a fixed form to loopback or `connectivity.macdbg.invalid`. They disable proxies and use HTTP/1.1. TLS verification stays enabled; the tests generate a temporary CA and server certificate and explicitly supply that CA to the clients. Nothing is installed in the system trust store.

Build with the installed ARM64 Go and Rust toolchains. Cargo downloads the locked test dependencies on the first build. Keep binaries and caches together outside the checkout:

```sh
export MACDBG_REVIEW_DIR=/private/tmp/macdbg-languages
mkdir -p "$MACDBG_REVIEW_DIR/build"
make -C tests/integration BUILD="$MACDBG_REVIEW_DIR/build"
GOCACHE="$MACDBG_REVIEW_DIR/go-cache" go build \
  -o "$MACDBG_REVIEW_DIR/build/go_fixture" tests/integration/language_fixtures/go_fixture.go
CARGO_HOME="$MACDBG_REVIEW_DIR/cargo-cache" CARGO_TARGET_DIR="$MACDBG_REVIEW_DIR/rust-target" \
  cargo build --locked --release --manifest-path tests/integration/language_fixtures/rust/Cargo.toml
export MACDBG_GO_FIXTURE="$MACDBG_REVIEW_DIR/build/go_fixture"
export MACDBG_RUST_FIXTURE="$MACDBG_REVIEW_DIR/rust-target/release/macdbg-review-rust"
export MACDBG_FIXTURE_DIR="$MACDBG_REVIEW_DIR/build"
export MACDBG_STATE_DIR="$MACDBG_REVIEW_DIR/state"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$(xcrun lldb -P):$PWD"
/usr/bin/python3 -m unittest tests.integration.test_language_network \
  tests.integration.test_environment_tools -v
```

The language suite checks long file paths, HTTP and HTTPS headers and bodies, response bytes, exact-domain simulation and rejection of an untrusted responder certificate. Language tests skip when their fixture environment variables are absent. The environment suite also checks invalid TLS configuration rollback and shutdown with a stalled TLS handshake.

For loopback tests, the server must receive exactly one request with the expected path and body. Go can re-enter its TLS writer before that request completes. The Go TLS tests check the distinct entry stops against LLDB's hit count and verify the payload at each entry. A return event must never duplicate the outbound record.

The 2026-10-27 review used ARM64 macOS 27.0.1, Go 1.27.3, Rust 1.98.1, reqwest 0.12.28 and rustls 0.23.46. It found and fixed missing Go file events when LLDB could not unwind libc trampolines, missing Rust plaintext at demangled/vectored writer symbols, duplicate outbound requests on return events, and 256-byte pathname truncation. The HTTPS responder was added in that review.

## Connectivity simulation and capture boundaries

Configure while the target is paused, before its DNS lookup. A headless HTTPS example is:

```sh
./agent.sh cmd SESSION offline_network --json '{"rules":[{"host":"connectivity.macdbg.invalid","port":443,"body":"fixture-online","tls_cert":"/absolute/server.crt","tls_key":"/absolute/server.key"}]}'
./agent.sh cmd SESSION tracer_enable
./agent.sh cmd SESSION continue --timeout 15
./agent.sh cmd SESSION trace_hits
./agent.sh cmd SESSION analysis_events
```

The GUI exposes the same certificate/key fields in **Environment → Offline connectivity**. Port 443 requires TLS credentials. For TLS on another port, specify `"tls":true`. Certificates must cover the original hostname and be trusted by the target. This is a real TLS handshake, not a certificate/pinning bypass. `analysis_events` records the configured hostname, redirection and local response; colocated API entry hooks can see rewritten DNS/connect arguments. Unmatched traffic follows the normal stack.

| Surface | Verified coverage / boundary |
| --- | --- |
| C/libc, Go and Rust file access | Observed paths through supported libc calls, including Go calls with unavailable caller stacks. Events describe attempts; enable returns for results. |
| Foundation HTTP/HTTPS capture | Request URL, headers and in-memory body captured before encryption. Streams are not consumed. |
| Go `crypto/tls` and Rust rustls | HTTP/1.1 request plaintext when writer symbols resolve. Rust scalar/vectored writes share the connection's sink identity. |
| Incoming traffic | Optional hardware return hooks capture socket read buffers and supported C TLS read buffers. Go/Rust decrypted TLS response hooks are not implemented. |
| HTTP/HTTPS simulation | Exact `getaddrinfo` names and IPv4 `connect` destinations. Go's default Darwin resolver and reqwest's tested resolver work; custom DNS, `connectx`/Network.framework and proxy routing are not redirected. |
| Stripping/optimization | Libc file/socket hooks remain useful. Internal TLS plaintext hooks need surviving symbols and non-inlined code; check `tracer_config.active_hooks` location counts. No generic stripped-Go/rustls plaintext recovery is provided. |
| Protocols and isolation | HTTP/2, QUIC and application encryption are not decoded. This feature is not a network sandbox. |

The Go internal ABI and Rust native ABI are not stable contracts; re-run these fixtures when toolchains or TLS libraries change. References: https://go.dev/src/cmd/compile/abi-internal and https://doc.rust-lang.org/reference/items/functions.html#extern-function-qualifier.

After the run, `MACDBG_STATE_DIR=/private/tmp/macdbg-tests ./agent.sh list` should have no live sessions. The fixture build in `tests/integration/build/` and the temporary session directory are disposable. `make -C tests/integration clean` removes the fixture build.

For a native GUI check, launch `GUI/run.sh tests/integration/build/workflow_fixture`. Add a breakpoint, quit with Cmd+Q, and reopen the same target: the breakpoint should return and the old backend should have exited. Repeat using the window close button. Confirm Go To accepts `workflow_marker` and `$pc + 4`, and a finished target shows Exited with Restart available.

To regenerate the shipped fork-tree interposer:

```sh
clang -arch arm64 -arch x86_64 -mmacosx-version-min=11.0 -std=c11 -O2 -Wall -Wextra -dynamiclib macdbg/native/interpose.c -o macdbg/native/interpose.dylib
```
