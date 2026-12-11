"""Bounded Go 1.18+ pclntab lookup for ARM64 runtime hook addresses.

This is deliberately a product-side parser: no external tool or target code is
executed. Layout follows Go's debug/gosym/pclntab.go. Names are accepted only
when their function entry lies in the executable text section.
"""
import struct

import lldb


def go_function_offsets(data, text_size, wanted):
    if len(data) < 72 or data[:4] not in (b'\xf0\xff\xff\xff', b'\xf1\xff\xff\xff'):
        return {}
    if data[4:8] != b'\0\0\4\10':
        return {}
    count, _files, _text, names, _cu, _file, _pc, functions = struct.unpack_from('<8Q', data, 8)
    if not 0 < count <= 250000 or functions + count * 8 + 4 > len(data) or names >= len(data):
        return {}
    found = {}
    for index in range(count):
        entry, offset = struct.unpack_from('<II', data, functions + index * 8)
        record = functions + offset
        if record + 8 > len(data) or entry >= text_size:
            continue
        entry_check, name_offset = struct.unpack_from('<Ii', data, record)
        if entry_check != entry or name_offset < 0:
            continue
        start = names + name_offset
        end = data.find(b'\0', start, min(start + 1024, len(data)))
        if end < 0:
            continue
        name = data[start:end].decode('utf-8', 'replace')
        if name in wanted:
            found[name] = entry
    return found


def go_functions(target, wanted):
    module = target.GetModuleAtIndex(0)
    if not module.IsValid() or not (target.GetTriple() or '').startswith(('arm64', 'aarch64')):
        return {}
    text = module.FindSection('__TEXT').FindSubSection('__text')
    table = module.FindSection('__TEXT').FindSubSection('__gopclntab')
    if not text.IsValid() or not table.IsValid() or not 72 <= table.GetByteSize() <= 64 * 1024 * 1024:
        return {}
    error = lldb.SBError()
    data = table.GetSectionData().ReadRawData(error, 0, table.GetByteSize())
    if error.Fail() or not data:
        return {}
    base = text.GetLoadAddress(target)
    if base == lldb.LLDB_INVALID_ADDRESS:
        return {}
    return {name: base + offset for name, offset in go_function_offsets(data, text.GetByteSize(), wanted).items()}
