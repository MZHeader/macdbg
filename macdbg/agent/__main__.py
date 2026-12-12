from __future__ import annotations

"""CLI front-end for the headless macdbg agent.

Run from the checkout with ./agent.sh.

    ./agent.sh start --session inspect /path/to/program
    ./agent.sh status inspect
    ./agent.sh cmd inspect instruction
    ./agent.sh cmd inspect symbols --json '{"query":"main"}'
    ./agent.sh stop inspect
"""

import argparse
import fcntl
import json
import math
import os
import socket
import subprocess
import sys
import time
from typing import Optional

SESSIONS_ROOT = os.path.join(os.path.abspath(os.path.expanduser(
    os.environ.get("MACDBG_STATE_DIR", "~/.macdbg"))), "agent-sessions")

# AF_UNIX sockaddr paths are limited to ~104 bytes on macOS; a session name
# long enough to blow that budget makes the daemon die at bind() with an
# opaque "exited during startup" error. Keep well under it.
_MAX_SESSION_NAME_LEN = 40


def _session_name_error(name: str) -> Optional[str]:
    """None if `name` is safe to use as a literal path component under
    SESSIONS_ROOT; otherwise a human-readable reason it was rejected."""
    if not name:
        return "session name must not be empty"
    if name in (".", ".."):
        return "session name must not be '.' or '..'"
    # A name containing a path separator (or that os.path.join would resolve
    # outside SESSIONS_ROOT via '..' components, or an absolute path that
    # discards the root entirely) lets the caller create/overwrite files
    # anywhere they can write -- e.g. --session /Users/x/.ssh.
    if os.path.basename(name) != name:
        return "session name must not contain path separators ({!r})".format(name)
    if len(name) > _MAX_SESSION_NAME_LEN:
        return "session name too long (max {} chars) -- the control socket " \
               "path has a fixed OS limit".format(_MAX_SESSION_NAME_LEN)
    return None


def _session_dir(name: str) -> str:
    return os.path.join(SESSIONS_ROOT, name)


def _read_meta(name: str) -> Optional[dict]:
    path = os.path.join(_session_dir(name), "meta.json")
    try:
        with open(path) as f:
            meta = json.load(f)
    except (OSError, ValueError):
        # ValueError covers json.JSONDecodeError -- a corrupted/truncated
        # meta.json (e.g. a daemon killed mid-write) must read as "no usable
        # session", not crash every command that touches it.
        return None
    if not isinstance(meta, dict) or "pid" not in meta or "socket" not in meta:
        return None
    return meta


def _cleanup_session_files(sdir: str) -> None:
    for fn in ("meta.json", "ctl.sock"):
        try:
            os.remove(os.path.join(sdir, fn))
        except OSError:
            pass


def _terminate_and_reap(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    else:
        proc.wait()


def _session_socket_in_use(sdir: str) -> bool:
    path = os.path.join(sdir, "ctl.sock")
    if not os.path.lexists(path):
        return False
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        try:
            probe.connect(path)
        except (FileNotFoundError, ConnectionRefusedError):
            return False
        except OSError:
            # A busy or inaccessible listener is unsafe to replace.
            return True
        return True


def cmd_start(ns) -> int:
    if ns.attach is not None and not 0 < ns.attach <= 0x7fffffff:
        print(json.dumps({"ok": False, "error": "Enter a valid positive PID."}))
        return 1
    timeout = getattr(ns, "boot_timeout", 30)
    if not math.isfinite(timeout) or timeout <= 0:
        print(json.dumps({"ok": False, "error": "--boot-timeout must be finite and positive"}))
        return 1
    if ns.attach is not None and ns.program:
        print(json.dumps({"ok": False, "error":
                           "give either a program path or --attach <pid>, not both "
                           "(--attach {} would win and {!r} would be silently ignored)".format(
                               ns.attach, ns.program)}))
        return 1
    # Millisecond timestamp + pid: two `start` calls (even auto-named,
    # even from concurrent processes) essentially cannot collide, unlike the
    # old whole-second default which made rapid successive starts fail with
    # a spurious "already running" against a pid the caller never chose.
    name = ns.session or "s{}_{}".format(int(time.time() * 1000), os.getpid())
    name_err = _session_name_error(name)
    if name_err:
        print(json.dumps({"ok": False, "error": name_err}))
        return 1
    sdir = _session_dir(name)
    # Check the actual byte length before launching any target. Darwin's
    # sockaddr_un.sun_path has room for 104 bytes including the terminator.
    if len(os.fsencode(os.path.join(sdir, "ctl.sock"))) >= 104:
        print(json.dumps({"ok": False, "error":
                          "Control socket path too long. Shorten MACDBG_STATE_DIR or --session."}))
        return 1
    try:
        os.makedirs(sdir, mode=0o700, exist_ok=True)
        if os.path.islink(sdir):
            raise OSError("Session directories cannot be symbolic links.")
        os.chmod(sdir, 0o700)
    except OSError as error:
        print(json.dumps({"ok": False, "error": str(error)}))
        return 1
    with open(os.path.join(sdir, ".lifecycle.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if _session_socket_in_use(sdir):
            print(json.dumps({"ok": False, "error": f"Session {name!r} already running or control socket unavailable"}))
            return 1
        _cleanup_session_files(sdir)
        return _cmd_start_locked(ns, name, sdir)


def _cmd_start_locked(ns, name: str, sdir: str) -> int:
    log_path = os.path.join(sdir, "daemon.log")

    here = os.path.dirname(os.path.abspath(__file__))
    repo_root = os.path.dirname(os.path.dirname(here))
    argv = [sys.executable, "-m", "macdbg.agent.server", "--session-dir", sdir]
    argv += ["--stop-at", getattr(ns, "stop_at", "entry")]
    if getattr(ns, "pause_on_exit", False):
        argv.append("--pause-on-exit")
    if getattr(ns, 'inherit_env', False):
        argv.append('--inherit-env')
    if getattr(ns, 'cwd', None):
        argv += ['--cwd', ns.cwd]
    for entry in getattr(ns, 'env', []):
        argv += ['--env', entry]
    if ns.attach is not None:
        argv += ["--attach", str(ns.attach)]
    elif ns.program:
        argv += ["--program", ns.program, "--"] + ns.args
    log = open(log_path, "ab")
    try:
        proc = subprocess.Popen(argv, stdout=log, stderr=log, cwd=repo_root,
                                start_new_session=True)
    finally:
        log.close()
    deadline = time.monotonic() + ns.boot_timeout
    meta_published = False
    try:
        while time.monotonic() < deadline:
            meta = _read_meta(name)
            if meta and meta["pid"] == proc.pid:
                meta_published = True
                break
            if proc.poll() is not None:
                print(json.dumps({"ok": False, "error":
                                   "daemon exited during startup (see {})".format(log_path)}))
                return 1
            time.sleep(0.1)
        else:
            print(json.dumps({"ok": False, "error":
                               "daemon did not start within {}s".format(
                                   ns.boot_timeout)}))
            return 1
    finally:
        if not meta_published:
            _terminate_and_reap(proc)
            _cleanup_session_files(sdir)

    from .client import send_command, ClientError
    try:
        resp = send_command(meta["socket"], "boot", recv_timeout=5)
        boot = resp.get("boot") or {"ok": False, "error": "Missing debugger startup state"}
    except ClientError as error:
        boot = {"ok": False, "error": str(error)}
    boot_ok = bool(boot.get("ok"))
    if not boot_ok:
        # A session whose target never loaded (bad path, bad pid, ...) is
        # useless -- don't leave its daemon running forever waiting for a
        # caller to remember to `stop` it.
        try:
            send_command(meta["socket"], "quit", recv_timeout=2)
            proc.wait(timeout=5)
        except (ClientError, subprocess.TimeoutExpired):
            _terminate_and_reap(proc)
        _cleanup_session_files(sdir)
    print(json.dumps({"ok": boot_ok, "session": name, "session_dir": sdir,
                       "pid": meta["pid"], "boot": boot}))
    return 0 if boot_ok else 1


def cmd_cmd(ns) -> int:
    name_err = _session_name_error(ns.session)
    if name_err:
        print(json.dumps({"ok": False, "error": name_err}))
        return 1
    meta = _read_meta(ns.session)
    if not meta:
        print(json.dumps({"ok": False, "error": "unknown session {!r}".format(ns.session)}))
        return 1
    try:
        args = json.loads(ns.json) if ns.json else {}
    except ValueError as e:
        print(json.dumps({"ok": False, "error": "invalid --json: {}".format(e)}))
        return 1
    if not isinstance(args, dict):
        print(json.dumps({"ok": False, "error": "--json must be a JSON object, got {}".format(
            type(args).__name__)}))
        return 1
    if ns.timeout is not None and (not math.isfinite(ns.timeout) or ns.timeout < 0):
        # socket.settimeout() raises ValueError on a negative value, and
        # there's no "-1 means infinite" convention documented anywhere for
        # this CLI -- reject it here with a clean error instead of letting
        # an uncaught ValueError traceback out of send_command below.
        print(json.dumps({"ok": False, "error": "--timeout must be finite and non-negative"}))
        return 1
    if ns.timeout is not None:
        args.setdefault("timeout", ns.timeout)
    from .client import send_command, ClientError, _RESUME_COMMANDS
    if ns.command in _RESUME_COMMANDS:
        # A resume command with no --timeout is a deliberate "block until
        # the target actually stops" request -- don't second-guess it. One
        # WITH --timeout should get some grace over the daemon's own
        # deadline so a slow-but-alive daemon isn't cut off right as it's
        # about to answer.
        recv_timeout = ns.timeout + 10 if ns.timeout is not None else None
    else:
        # Every non-resume command normally answers in well under a second
        # -- EXCEPT a few (memory_search with scope="all", scan_live_strings
        # on a large process) that can legitimately run tens of seconds.
        # Without any bound, a daemon that's alive but wedged on something
        # else (verified: SIGSTOP) hangs `status`/`interrupt`/etc. forever;
        # with too tight a fixed bound, a *healthy* daemon still computing a
        # slow-but-correct answer gets a spurious client-side timeout
        # instead (measured: a cold scope="all" scan can take ~35s). Let an
        # explicit --timeout raise the bound for exactly those commands;
        # otherwise fall back to a default generous enough to cover the
        # slow-but-healthy case on this host.
        # socket.settimeout(0.0) means non-blocking (not "give up almost
        # immediately"), so an exact 0 would put the very first recv into
        # non-blocking mode and spuriously fail against a perfectly healthy
        # daemon that just hasn't answered yet -- floor it just above zero.
        recv_timeout = max(ns.timeout, 0.01) if ns.timeout is not None else 60
    try:
        resp = send_command(meta["socket"], ns.command, args, recv_timeout=recv_timeout)
    except ClientError as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        return 1
    print(json.dumps(resp))
    return 0 if resp.get("ok", True) else 1


def cmd_status(ns) -> int:
    ns.command, ns.json, ns.timeout = "status", None, None
    return cmd_cmd(ns)


def cmd_interrupt(ns) -> int:
    ns.command, ns.json, ns.timeout = "interrupt", None, None
    return cmd_cmd(ns)


def cmd_stop(ns) -> int:
    name_err = _session_name_error(ns.session)
    if name_err:
        print(json.dumps({"ok": False, "error": name_err}))
        return 1
    sdir = _session_dir(ns.session)
    if os.path.isdir(sdir):
        with open(os.path.join(sdir, ".lifecycle.lock"), "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return _stop_locked(ns.session, sdir)
    print(json.dumps({"ok": True, "note": "no such session (already gone)"}))
    return 0


def _stop_locked(name: str, sdir: str) -> int:
    from .client import send_command, ClientError

    # The socket belongs to this session. A PID left on disk can be reused.
    socket_path = os.path.join(sdir, "ctl.sock")
    try:
        response = send_command(socket_path, "quit", recv_timeout=2)
    except ClientError as error:
        if not isinstance(error.__cause__, (FileNotFoundError, ConnectionRefusedError)):
            print(json.dumps({"ok": False, "error": str(error)}))
            return 1
        _cleanup_session_files(sdir)
    else:
        if not response.get("ok"):
            print(json.dumps(response))
            return 1
        deadline = time.monotonic() + 5
        while os.path.exists(os.path.join(sdir, "meta.json")) or os.path.exists(socket_path):
            if time.monotonic() >= deadline:
                print(json.dumps({"ok": False, "error": "Daemon acknowledged shutdown but has not finished"}))
                return 1
            time.sleep(0.1)
    print(json.dumps({"ok": True, "session": name}))
    return 0


def cmd_list(ns) -> int:
    out = []
    if os.path.isdir(SESSIONS_ROOT):
        for name in sorted(os.listdir(SESSIONS_ROOT)):
            meta = _read_meta(name)
            if not meta:
                continue
            out.append({"session": name, "pid": meta["pid"],
                        "alive": _session_socket_in_use(_session_dir(name)),
                        "program": meta.get("program"), "attach_pid": meta.get("attach_pid")})
    print(json.dumps(out))
    return 0


def cmd_logs(ns) -> int:
    name_err = _session_name_error(ns.session)
    if name_err:
        print(json.dumps({"ok": False, "error": name_err}))
        return 1
    path = os.path.join(_session_dir(ns.session), "daemon.log")
    try:
        with open(path) as f:
            lines = f.readlines()
    except OSError as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        return 1
    n = max(0, ns.lines)
    sys.stdout.write("".join(lines[-n:] if n else []))
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="macdbg-agent")
    sub = p.add_subparsers(dest="action", required=True)

    sp = sub.add_parser("start", help="launch/attach a target and start a session daemon")
    sp.add_argument("program", nargs="?")
    sp.add_argument("args", nargs=argparse.REMAINDER)
    sp.add_argument("--attach", type=int, default=None)
    sp.add_argument("--session", default=None, help="session name (default: auto-generated)")
    sp.add_argument('--cwd', help='Target working directory')
    sp.add_argument('--env', action='append', default=[], help='Set target NAME=value (repeatable)')
    sp.add_argument('--inherit-env', action='store_true', help='Inherit the debugger environment')
    sp.add_argument("--boot-timeout", type=float, default=30.0)
    sp.add_argument("--pause-on-exit", action="store_true",
                    help="Pause before the first supported exit or abort call, including initializers")
    sp.add_argument("--stop-at", choices=("entry", "loader"), default="entry",
                    help="loader stops before initializers; entry advances to main")
    sp.set_defaults(func=cmd_start)

    sp = sub.add_parser(
        "cmd", help="send one command to a running session",
        epilog="Inspect a stop with instruction, disasm, registers, graph, references or symbols. "
               "Use extract_strings with query, offset and limit to page image strings. "
               "See .skills/macdbg-agent/references/commands.md for examples and instruction history.")
    sp.add_argument("session")
    sp.add_argument("command")
    sp.add_argument("--json", default=None, help="JSON object of command arguments")
    sp.add_argument("--timeout", type=float, default=None,
                    help="for resume commands: max seconds to wait for the next stop. "
                         "For any other command: max seconds the CLIENT waits for a "
                         "response (default 60s) -- this only bounds our own wait, it "
                         "does not tell the daemon to abort a slow-but-legitimate scan")
    sp.set_defaults(func=cmd_cmd)

    sp = sub.add_parser("status", help="shorthand for `cmd <session> status`")
    sp.add_argument("session")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("interrupt", help="shorthand for `cmd <session> interrupt`")
    sp.add_argument("session")
    sp.set_defaults(func=cmd_interrupt)

    sp = sub.add_parser("stop", help="shut down a session (saves state, kills/detaches target)")
    sp.add_argument("session")
    sp.set_defaults(func=cmd_stop)

    sp = sub.add_parser("list", help="list known sessions")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("logs", help="show the daemon's stderr/stdout log for a session")
    sp.add_argument("session")
    sp.add_argument("-n", "--lines", type=int, default=100)
    sp.set_defaults(func=cmd_logs)

    ns = p.parse_args()
    return ns.func(ns)


if __name__ == "__main__":
    sys.exit(main())
