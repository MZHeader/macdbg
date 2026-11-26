"""Darwin guest-tool pathname probes handled by Analysis cloak."""
import errno
import os
import posixpath
import struct


# Vendor guest locations: https://knowledge.broadcom.com/external/article/313512/
# and https://kb.parallels.com/en/129918. Directory rules include descendants.
TOOL_DIRECTORIES = (
    b"/library/application support/vmware tools",
    b"/library/application support/parallels tools",
    b"/library/parallels guest tools",
)
TOOL_FILES = frozenset({
    b"/usr/bin/prl_cc", b"/usr/bin/prl_tools_service", b"/usr/sbin/prl_tools_service",
    b"/dev/vmci", b"/dev/prl_ve", b"/dev/prl_pmem",
})

# Raw wrappers in libsystem_kernel. The public open/fopen APIs converge here.
PATH_REGISTERS = {
    "__open": "x0", "__open_nocancel": "x0",
    "__openat": "x1", "__openat_nocancel": "x1",
    "stat": "x0", "lstat": "x0", "fstatat": "x1",
    "access": "x0", "faccessat": "x1",
}


def hidden_vm_path(path):
    if not path.startswith(b"/") or b".." in path.split(b"/"):
        # Resolving a parent component can require following a target symlink.
        return False
    path = posixpath.normpath(b"/" + path.lstrip(b"/")).lower()
    return path in TOOL_FILES or any(
        path == root or path.startswith(root + b"/") for root in TOOL_DIRECTORIES)


def create_probe_hook(debugger, name):
    import lldb
    target = debugger.target
    kernel = target.FindModule(lldb.SBFileSpec("/usr/lib/system/libsystem_kernel.dylib"))
    start = kernel.FindSymbol(name, lldb.eSymbolTypeCode).GetStartAddress().GetLoadAddress(target)
    if start == lldb.LLDB_INVALID_ADDRESS:
        raise ValueError("system wrapper not found")
    # Hook the SVC itself, leaving API entry breakpoints available for tracing.
    # Darwin stubs load x16, issue svc #0x80, then branch on carry clear
    # (success). Only this verified layout has the error path at svc + 8.
    code = debugger.read_memory(start, 12)
    if len(code) == 12:
        mov, svc, branch = struct.unpack("<III", code)
        if (mov & 0xffe0001f == 0xd2800010 and svc == 0xd4001001
                and branch & 0xff00001f == 0x54000003):
            return target.BreakpointCreateByAddress(start + 4)
    raise ValueError("unrecognized ARM64 syscall wrapper")


def mask_probe(debugger, frame, name):
    import lldb
    pointer = frame.FindRegister(PATH_REGISTERS[name]).GetValueAsUnsigned()
    if not pointer:
        return ""
    error = lldb.SBError()
    value = debugger.process.ReadCStringFromMemory(pointer, 1025, error)
    if not error.Success() or not value:
        return ""
    path = os.fsencode(value)
    if len(path) >= 1024 or not hidden_vm_path(path):
        return ""
    # LLDB can return a partial string at the end of a readable region.
    if debugger.process.ReadMemory(pointer + len(path), 1, error) != b"\0" or error.Fail():
        return ""

    # Feed ENOENT to the wrapper's native error handler. It sets the calling
    # thread's errno and returns -1 without opening a file or writing stat data.
    pc = frame.GetPC()
    thread = frame.GetThread()
    result = frame.FindRegister("x0")
    original = result.GetValueAsUnsigned()
    if (not result.SetValueFromCString(str(errno.ENOENT))
            or frame.FindRegister("x0").GetValueAsUnsigned() != errno.ENOENT
            or not frame.SetPC(pc + 8) or thread.GetFrameAtIndex(0).GetPC() != pc + 8):
        current = thread.GetFrameAtIndex(0)
        restored = current.FindRegister("x0").SetValueFromCString(str(original))
        restored_pc = current.SetPC(pc)
        if not restored or not restored_pc:
            raise ValueError("could not restore registers after failed ENOENT rewrite")
        raise ValueError("could not direct syscall to its ENOENT error path")
    message = "masked {}({!r}) with ENOENT".format(name, value)
    debugger.record_event("DEFENSE", message, defense="analysis_cloak",
                          original={"call": name, "path": value},
                          replacement={"return": -1, "errno": errno.ENOENT},
                          tid=thread.GetThreadID(), pc=pc)
    return message
