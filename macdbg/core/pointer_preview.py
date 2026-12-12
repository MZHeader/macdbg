"""Bounded, read-only hints for register, stack and instruction values."""
from __future__ import annotations

import json
from typing import NamedTuple, Optional

import lldb


class Preview(NamedTuple):
    text: str = ""
    string: Optional[str] = None  # Only a complete NUL-terminated string is copyable.


def _location(target, address):
    if not target or not target.IsValid():
        return "", False
    resolved = target.ResolveLoadAddress(address)
    if not resolved.IsValid():
        return "", False
    code = resolved.GetSection().GetSectionType() == lldb.eSectionTypeCode
    symbol = resolved.GetSymbol()
    if not symbol.IsValid() or not symbol.GetName():
        return "", code
    code = code or symbol.GetType() in (lldb.eSymbolTypeCode, lldb.eSymbolTypeTrampoline)
    start = symbol.GetStartAddress().GetLoadAddress(target)
    offset = address - start
    if not 0 <= offset <= 0x100000:
        return "", code
    module = resolved.GetModule().GetFileSpec().GetFilename()
    name = symbol.GetName()
    if module and module != target.GetExecutable().GetFilename():
        name = module + "`" + name
    return (f"{name}+{offset:#x}" if offset else name), code


def preview_address(address, target, read_mem, *, seen=()):
    """Show at most two pointer hops. Never clear tag bits or run target code."""
    if not 0x10000 <= address < 1 << 56:
        return Preview()
    if address in seen:
        return Preview("(cycle)")
    name, code = _location(target, address)
    if code or read_mem is None:
        return Preview(name)
    data = read_mem(address, 64)
    if not data:
        return Preview(name)

    raw, nul, _ = data.partition(b"\0")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = ""
    if len(text) >= (4 if nul else 12) and all(c.isprintable() or c in "\r\n\t" for c in text):
        quoted = json.dumps(text, ensure_ascii=False) + ("" if nul else "…")
        return Preview(f"{quoted} · {name}" if name else quoted, text if nul else None)

    prefix = name + " " if name else ""
    if len(data) < 8:
        return Preview(f"{prefix}[{data.hex(' ')}…]")
    word = int.from_bytes(data[:8], "little")
    if len(seen) < 2:
        next_value = preview_address(word, target, read_mem, seen=seen + (address,))
        if next_value.text:
            return Preview(f"{prefix}→ {word:#x} {next_value.text}", next_value.string)
    return Preview(f"{prefix}[{word:#x}]")
