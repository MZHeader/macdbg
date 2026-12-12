"""Bounded reads of mapped memory with explicit coverage and partial-read accounting."""
import ctypes
import re
import struct
from functools import lru_cache
import lldb


@lru_cache(maxsize=1)
def _region_query():
    try:
        query = ctypes.CDLL('/usr/lib/libproc.dylib').proc_pidinfo
    except (OSError, AttributeError):
        return None
    query.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    query.restype = ctypes.c_int
    return query


def mapping_kind(pid, start, stop):
    # Darwin sys/proc_info.h, proc_regioninfo: flags, user tag, share mode,
    # address and length. A query can return the next mapping, so check bounds.
    query = _region_query()
    if query is None:
        return 'unknown'
    info = ctypes.create_string_buffer(96)
    if query(pid, 7, start, info, len(info)) != len(info):
        return 'unknown'
    flags, tag, mode, base, size = struct.unpack_from('<12xI16xI24xI16xQQ', info.raw)
    if not base <= start < stop <= base + size:
        return 'unknown'
    if flags & 1 and tag in (32, 35):  # shared and unshared PMAP submaps
        return 'cache'
    if mode == 1:  # copy-on-write, possibly backed by a cache file
        path = ctypes.create_string_buffer(4096)
        n = query(pid, 8, start, path, len(path))
        if n >= 1120:
            lo, length = struct.unpack_from('<QQ', path.raw, 80)
            if lo <= start < stop <= lo + length and b'/dyld_shared_cache_' in path.raw[n-1024:n]:
                return 'cache'
        return 'cow'
    return 'private'


def image_ranges(target, live):
    result = []
    for module in target.module_iter():
        if not live and module.GetFileSpec() == target.GetExecutable():
            continue
        for section in module.section_iter():
            start = section.GetLoadAddress(target)
            if 0 < start < lldb.LLDB_INVALID_ADDRESS and section.GetByteSize():
                result.append((start, start + section.GetByteSize()))
    merged = []
    for start, end in sorted(result):
        if merged and merged[-1][1] >= start:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def chunks(dbg, budget, scope, address=None, size=None, cancelled=None):
    process = dbg.process
    if not process or not process.IsValid() or process.GetState() != lldb.eStateStopped:
        raise ValueError('Pause the process before scanning')
    if scope not in ('all', 'live', 'target') or budget < 0:
        raise ValueError('Invalid memory scope or budget')
    if address is not None and (address < 0 or not size or size < 0 or address + size > 1 << 64):
        raise ValueError('Select a valid address range')
    stats = dbg.last_scan = dict(pid=process.GetProcessID(), stop_id=process.GetStopID(), scope=scope,
                                 bytes_scanned=0, skipped_regions=0, read_errors=0, budget=budget,
                                 reason='complete', ranges=0, partial_reads=0, hits=[])
    if address is not None:
        stats['requested_bytes'] = size
    excluded = image_ranges(dbg.target, scope == 'live') if scope != 'all' else []
    regions = process.GetMemoryRegions()
    cursor = 0
    plan = []
    for index in range(regions.GetSize()):
        if cancelled and cancelled():
            stats['reason'] = 'cancelled'
            raise InterruptedError('memory scan cancelled')
        info = lldb.SBMemoryRegionInfo()
        if not regions.GetMemoryRegionAtIndex(index, info):
            stats['read_errors'] += 1
            continue
        base, end = info.GetRegionBase(), info.GetRegionEnd()
        start, stop = (base, end) if address is None else (max(base,address), min(end,address+size))
        if start >= stop:
            continue
        if not info.IsReadable() or not info.IsMapped():
            stats['skipped_regions'] += 1
            continue
        kind = mapping_kind(process.GetProcessID(), start, stop) if scope != 'all' else 'all'
        if kind == 'cache':
            stats['skipped_regions'] += 1
            continue
        while cursor < len(excluded) and excluded[cursor][1] <= start:
            cursor += 1
        ranges = []
        for i in range(cursor, len(excluded)):
            lo, hi = excluded[i]
            if lo >= stop:
                break
            if start < lo:
                ranges.append((start, lo))
            start = max(start, hi)
        if start < stop:
            ranges.append((start, stop))
        if not ranges:
            stats['skipped_regions'] += 1
        for begin, limit in ranges:
            # Scan private allocations before potentially large file mappings.
            priority = {'private':0, 'unknown':1, 'cow':2, 'all':0}[kind]
            plan.append((priority, begin, limit, base))
    if scope != 'all':
        plan.sort(key=lambda row: (row[0], row[2] - row[1], row[1]))
    for _, begin, limit, base in plan:
        stats['ranges'] += 1
        pos = begin
        while pos < limit:
            if cancelled and cancelled():
                stats['reason'] = 'cancelled'
                raise InterruptedError('memory scan cancelled')
            take = min(1024*1024, limit-pos, budget-stats['bytes_scanned'])
            if take <= 0:
                stats['reason'] = 'budget'
                return
            error = lldb.SBError()
            data = process.ReadMemory(pos, take, error)
            if not data:
                stats['read_errors'] += 1
                break
            if len(data) < take or error.Fail():
                stats['partial_reads'] += 1
            stats['bytes_scanned'] += len(data)
            yield pos, bytes(data), base
            pos += len(data)
    # GetMemoryRegions can omit unmapped holes entirely.
    if (stats['read_errors'] or stats['partial_reads']
            or (address is not None and stats['bytes_scanned'] != size)):
        stats['reason'] = 'partial'


def search(dbg, needle, max_hits, budget, scope, cancelled, address, size):
    if not needle or len(needle) > 1024*1024:
        raise ValueError('Enter a search pattern of 1 byte to 1 MiB')
    hits, carry, prior = [], b'', None
    for pos, data, base in chunks(dbg, budget, scope, address, size, cancelled):
        if prior != pos:
            carry = b''
        buf = carry + data
        index = buf.find(needle)
        while index >= 0:
            hit = pos - len(carry) + index
            hits.append(hit)
            dbg.last_scan['hits'].append({'address': hex(hit), 'region': hex(base)})
            if len(hits) >= max_hits:
                dbg.last_scan['reason'] = 'hit limit'
                return hits, dbg.last_scan['bytes_scanned']
            index = buf.find(needle, index + 1)
        prior = pos + len(data)
        carry = buf[-(len(needle)-1):] if len(needle) > 1 else b''
    return hits, dbg.last_scan['bytes_scanned']


# Accept printable Unicode text, exclude controls and unpaired surrogates.
_UTF8 = re.compile(rb'[\x20-\x7e\x80-\xff]+')
_UTF16 = re.compile(r'[^\x00-\x1f\x7f-\x9f\ud800-\udfff]+')
_ASTRAL = re.compile(r'[\U00010000-\U0010ffff]')
_NONZERO = re.compile(rb'[^\0]')


def image_strings(data, base, minimum, *, wide=False):
    """Read terminated strings in the section's native encoding at byte offsets."""
    codec = 'utf-16-le' if wide else 'utf-8'
    terminator = 2 if wide else 1
    offset = 0
    while offset < len(data):
        # Skip padding in bulk. A code unit may start with a zero byte.
        first = _NONZERO.search(data, offset)
        if not first:
            break
        offset = first.start() & ~1 if wide else first.start()
        end = data.find(b'\0\0' if wide else b'\0', offset)
        while wide and end >= 0 and end % 2:
            end = data.find(b'\0\0', end + 1)
        if end < 0:
            break
        start, offset = offset, end + terminator
        if end - start < minimum * terminator:
            continue
        try:
            text = data[start:end].decode(codec)
        except UnicodeDecodeError:
            continue
        if len(text) >= minimum and all(c.isprintable() or c in '\t\n\r' for c in text):
            encoding = 'utf16' if wide else 'ASCII' if text.isascii() else 'utf8'
            yield base + start, text, encoding


def strings(data, base, minimum=5, encoding='utf8', terminated=False):
    if encoding not in ('utf8', 'utf16', 'both'):
        raise ValueError('Choose utf8, utf16 or both')
    if encoding in ('utf8', 'both'):
        for match in _UTF8.finditer(data):
            if match.end() - match.start() < minimum:
                continue
            if terminated and not data.startswith(b'\0', match.end()):
                continue
            try:
                text = match.group()[:8192].decode('utf-8')
            except UnicodeDecodeError:
                continue
            if len(text) >= minimum and text.isprintable() and any(c.isalpha() for c in text):
                yield {'addr': hex(base+match.start()), 'text': text, 'encoding': 'utf8'}
    if encoding in ('utf16', 'both'):
        # Scan each alignment independently. A bytewise pattern can consume a
        # valid string on the opposite alignment, especially after a NUL.
        for alignment in (0, 1):
            end = len(data) - ((len(data)-alignment) % 2)
            decoded = data[alignment:end].decode('utf-16-le', 'surrogatepass')
            previous = extra = 0
            for match in _UTF16.finditer(decoded):
                if match.end() - match.start() < minimum or not decoded.startswith('\0', match.end()):
                    continue
                text = match.group()[:4096]
                if not text.isprintable() or not any(c.isalpha() for c in text):
                    continue
                # Non-BMP code points consume a second UTF-16 code unit.
                extra += sum(1 for _ in _ASTRAL.finditer(decoded, previous, match.start()))
                previous = match.start()
                address = base + alignment + 2*(previous+extra)
                yield {'addr': hex(address), 'text': text, 'encoding': 'utf16'}


def live_strings(dbg, minimum, budget, cancelled, encoding, address, size):
    if minimum < 1:
        raise ValueError('Minimum string length must be positive')
    if encoding not in ('utf8', 'utf16', 'both'):
        raise ValueError('Choose utf8, utf16 or both')
    found, previous, carry = [], None, b''
    scope = 'live' if address is None else 'all'
    for pos, data, base in chunks(dbg, budget, scope, address, size, cancelled):
        if previous != pos:
            carry = b''
        buf = carry + data
        for item in strings(buf, pos-len(carry), minimum, encoding, terminated=True):
            start = int(item['addr'], 16)
            end = start + len(item['text'].encode('utf-16-le' if item['encoding']=='utf16' else 'utf-8'))
            if end + (2 if item['encoding']=='utf16' else 1) <= pos:
                continue
            found.append((start, item['text']))
            dbg.last_scan['hits'].append({'region':hex(base), 'address':item['addr'], 'encoding':item['encoding']})
            if len(found) >= 4000:
                dbg.last_scan['reason'] = 'hit limit'
                return found
        previous, carry = pos + len(data), buf[-8192:]
    return found
