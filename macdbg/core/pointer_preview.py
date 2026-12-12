"""Bounded, read-only hints for register, stack and instruction values."""
from __future__ import annotations

import codecs
import json
from typing import NamedTuple, Optional

import lldb


class Preview(NamedTuple):
    text: str = ""
    string: Optional[str] = None  # Only a complete NUL-terminated string is copyable.


def _location(target, address):
    if not target or not target.IsValid():
        return "", False, False
    resolved = target.ResolveLoadAddress(address)
    if not resolved.IsValid():
        return "", False, False
    section = resolved.GetSection()
    code = section.GetSectionType() == lldb.eSectionTypeCode
    wide = section.GetName() == '__ustring'
    symbol = resolved.GetSymbol()
    if not symbol.IsValid() or not symbol.GetName():
        return "", code, wide
    code = code or symbol.GetType() in (lldb.eSymbolTypeCode, lldb.eSymbolTypeTrampoline)
    start = symbol.GetStartAddress().GetLoadAddress(target)
    offset = address - start
    if not 0 <= offset <= 0x100000:
        return "", code, wide
    module = resolved.GetModule().GetFileSpec().GetFilename()
    name = symbol.GetName()
    if module and module != target.GetExecutable().GetFilename():
        name = module + "`" + name
    return (f"{name}+{offset:#x}" if offset else name), code, wide


def _text(data, wide):
    # Outside a typed section require a terminated string longer than one
    # machine word, with four consecutive ASCII code units at the start.
    guessed = (not wide and len(data) >= 12 and data[1:8:2] == bytes(4)
               and all(32 <= b < 127 for b in data[:8:2]))
    if wide or guessed:
        end = next((i for i in range(0, len(data)-1, 2) if data[i:i+2] == b'\0\0'), None)
        if guessed and (end is None or end <= 8):
            return None
        decode = codecs.utf_16_le_decode
    else:
        end = data.find(b'\0')
        end = end if end >= 0 else None
        decode = codecs.utf_8_decode
    complete = end is not None
    try:
        # A preview boundary can split a multibyte character. Defer only the
        # incomplete final code point and never replace invalid interior bytes.
        value = decode(data[:end], "strict", complete)[0]
    except UnicodeDecodeError:
        return None
    minimum = 1 if wide else (4 if complete else 12)
    if len(value) < minimum or not all(c.isprintable() or c in "\r\n\t" for c in value):
        return None
    quoted = json.dumps(value, ensure_ascii=False) + ("" if complete else "…")
    return Preview(quoted, value if complete else None)


def preview_address(address, target, read_mem, *, seen=()):
    """Show at most two pointer hops. Never clear tag bits or run target code."""
    if not 0x10000 <= address < 1 << 56:
        return Preview()
    if address in seen:
        return Preview("(cycle)")
    name, code, wide = _location(target, address)
    if code or read_mem is None or (wide and address % 2):
        return Preview(name)
    data = read_mem(address, 64)
    if not data:
        return Preview(name)

    text = _text(data, wide)
    if text:
        return Preview(f"{text.text} · {name}" if name else text.text, text.string)

    prefix = name + " " if name else ""
    if len(data) < 8:
        return Preview(f"{prefix}[{data.hex(' ')}…]")
    word = int.from_bytes(data[:8], "little")
    if len(seen) < 2:
        next_value = preview_address(word, target, read_mem, seen=seen + (address,))
        if next_value.text:
            return Preview(f"{prefix}→ {word:#x} {next_value.text}", next_value.string)
    return Preview(f"{prefix}[{word:#x}]")
