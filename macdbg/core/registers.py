from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

import lldb

from .arm64_operands import register_value
from .pointer_preview import Preview, preview_address


def integer_bits(value: int, width: int) -> int:
    """Accept either signed or unsigned input if it fits the register."""
    if not -(1 << (width - 1)) <= value < 1 << width:
        raise ValueError("Value does not fit register width")
    return value & ((1 << width) - 1)


def register_bytes(frame, name: str) -> bytes:
    if name in ('w29', 'w30'):
        return register_bytes(frame, 'x' + name[1:])[:4]
    register = frame.FindRegister(name)
    size = register.GetByteSize() if register.IsValid() else 0
    if not 1 <= size <= 16:
        raise ValueError('Unsupported register')
    error = lldb.SBError()
    data = register.GetData().ReadRawData(error, 0, size)
    if error.Fail() or not data or len(data) != size:
        raise ValueError('Cannot read the full register')
    return bytes(data)


def edit_bytes(debugger, name: str, data: bytes):
    """Apply a user edit and verify the full physical register, including aliases."""
    if not re.fullmatch(r'(?:[xwvsdqhb]\d+|pc|sp|fp|lr|cpsr|fpsr|fpcr)', name):
        raise ValueError('Unknown register')
    frame = debugger.frame()
    if not frame or frame.GetFrameID() != 0:
        raise ValueError('Return to frame 0 to edit live registers')
    if len(data) != len(register_bytes(frame, name)):
        raise ValueError('Incorrect register size')
    parent = name
    if re.fullmatch(r'w\d+', name):
        parent = 'x' + name[1:]
        data += b'\0' * 4  # A W write clears the upper half of its X register.
    elif re.fullmatch(r'[sdqhb]\d+', name):
        parent = 'v' + name[1:]
    before = register_bytes(frame, parent)
    after = data + before[len(data):]

    def install(raw):
        if parent == 'pc':
            ok, error = debugger.set_pc(int.from_bytes(raw, 'little'))
        else:
            literal = ('"{'+' '.join(f'0x{b:02x}' for b in raw)+'}"' if len(raw) > 8
                       else hex(int.from_bytes(raw, 'little')))
            result = lldb.SBCommandReturnObject()
            debugger.ci.HandleCommand(f'register write {parent} {literal}', result, False)
            ok, error = result.Succeeded(), result.GetError()
        if not ok:
            raise ValueError(error or 'Register write refused')
        if register_bytes(debugger.frame(), parent) != raw:
            raise ValueError(f'LLDB did not retain the requested {parent} value')

    try:
        install(after)
    except Exception as error:
        try:
            if register_bytes(debugger.frame(), parent) != before:
                install(before)
        except Exception as rollback:
            raise RuntimeError(f'{error}. Could not verify restoration of {parent}: {rollback}') from error
        raise
    return parent, before, after


def read_unsigned(frame, name: str) -> Optional[int]:
    """Read an integer register without treating an LLDB error as zero."""
    def read(key):
        register = frame.FindRegister(key)
        if not register.IsValid():
            return None
        error = lldb.SBError()
        value = register.GetValueAsUnsigned(error)
        return value if error.Success() else None

    return register_value(read, name)


def _display_value(reg, name: str) -> str:
    # LLDB represents NEON vectors as aggregates. GetValue() alone is empty.
    # Keep the byte order used by LLDB's register read and the edit dialog.
    if re.fullmatch(r'[vq]\d+', name) and reg.GetByteSize() == 16:
        error = lldb.SBError()
        data = reg.GetData().ReadRawData(error, 0, 16)
        if error.Success() and data and len(data) == 16:
            return '{' + bytes(data).hex(' ') + '}'
    return reg.GetValue() or ''


@dataclass
class RegRow:
    name: str
    value: str
    changed: bool
    annotation: str = ""
    string: Optional[str] = None


_PRIORITY = (
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
    "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
    "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
    "x24", "x25", "x26", "x27", "x28", "fp", "lr", "sp", "pc", "cpsr",
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    "rip", "rflags",
)


# Condition-flag layouts: bit position for each NZCV / status flag. arm64 packs
# them in cpsr; x86-64 in rflags. Shown decoded next to the register and
# toggled from its right-click menu so branch decisions can be flipped live.
CPSR_FLAGS = (("N", 31), ("Z", 30), ("C", 29), ("V", 28))
RFLAGS_FLAGS = (("O", 11), ("S", 7), ("Z", 6), ("C", 0))


def flag_layout_for(reg_name: str):
    n = reg_name.lower()
    if n == "cpsr":
        return CPSR_FLAGS
    if n in ("rflags", "eflags"):
        return RFLAGS_FLAGS
    return None


def _decode_flags(val_str: str, layout) -> str:
    try:
        v = int(val_str, 16) if val_str.lower().startswith("0x") else int(val_str)
    except ValueError:
        return ""
    # Upper-case letter = set, lower-case = clear, so state reads at a glance.
    return "".join(name if (v >> bit) & 1 else name.lower() for name, bit in layout)


def collect(
    frame: Optional[lldb.SBFrame],
    prev: Dict[str, str],
    read_mem: Optional[Callable[[int, int], bytes]] = None,
    target: Optional[lldb.SBTarget] = None,
    annot_cache: Optional[Dict[int, Preview]] = None,
) -> List[RegRow]:
    if frame is None or not frame.IsValid():
        return []
    seen: Dict[str, str] = {}
    for set_ in frame.GetRegisters():
        for reg in set_:
            name = reg.GetName()
            if not name:
                continue
            val = _display_value(reg, name)
            # Some Apple CPUs expose entire optional banks without a saved
            # context. Do not fill the pane with their empty placeholders.
            if not val and re.fullmatch(r'z\d+|p\d+|svcr|tpidr2|svl|za|zt0', name):
                continue
            seen[name] = val

    cache = {} if annot_cache is None else annot_cache

    def annotate(name: str, val: str) -> Preview:
        layout = flag_layout_for(name)
        if layout is not None:
            return Preview(_decode_flags(val, layout))
        if not read_mem or not re.fullmatch(r'x\d+|fp|lr|sp|pc', name):
            return Preview()
        try:
            address = int(val, 0)
        except ValueError:
            return Preview()
        if address not in cache:
            cache[address] = preview_address(address, target, read_mem)
        return cache[address]

    rows = []
    for name in dict.fromkeys((*_PRIORITY, *seen)):
        if name in seen:
            value = seen[name]
            hint = annotate(name, value)
            rows.append(RegRow(name, value, name in prev and prev[name] != value,
                               hint.text, hint.string))
    return rows


def snapshot(rows: List[RegRow]) -> Dict[str, str]:
    return {r.name: r.value for r in rows}
