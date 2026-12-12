"""Bounded reads of mapped memory with explicit coverage and partial-read accounting."""
import ctypes
import re
import struct
import sys
from collections import deque
from functools import lru_cache
from heapq import merge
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


def _windows(source, overlap):
    """Carry contiguous bytes and the regions where they originated."""
    carry, prior, regions = b'', None, deque()
    for pos, data, base in source:
        if prior != pos:
            carry = b''
            regions.clear()
        if not regions or regions[-1][1] != base:
            regions.append((pos, base))
        start = pos - len(carry)
        while len(regions) > 1 and regions[1][0] <= start:
            regions.popleft()
        buf = carry + data
        yield start, buf, pos, regions
        prior, carry = pos + len(data), buf[-overlap:] if overlap else b''


def _region_at(regions, address):
    return next(base for start, base in reversed(regions) if start <= address)


def search(dbg, needle, max_hits, budget, scope, cancelled, address, size):
    if not needle or len(needle) > 1024*1024:
        raise ValueError('Enter a search pattern of 1 byte to 1 MiB')
    hits = []
    source = chunks(dbg, budget, scope, address, size, cancelled)
    for start, buf, _, regions in _windows(source, len(needle)-1):
        index = buf.find(needle)
        while index >= 0:
            hit = start + index
            hits.append(hit)
            dbg.last_scan['hits'].append({'address': hex(hit), 'region': hex(_region_at(regions, hit))})
            if len(hits) >= max_hits:
                dbg.last_scan['reason'] = 'hit limit'
                return hits, dbg.last_scan['bytes_scanned']
            index = buf.find(needle, index + 1)
    return hits, dbg.last_scan['bytes_scanned']


# Invalid bytes become surrogate escapes, so binary data ends a run without
# moving the start address of the next valid string.
_TEXT = re.compile(r'[^\x00-\x1f\x7f-\x9f\ud800-\udfff]+')
_LATIN_RUN = re.compile(r'[\x20-\x7e]{4}')
_NONZERO = re.compile(rb'[^\0]')


def image_string_page(debugger, *, min_len=5, query='', offset=0, limit=None):
    """Page after filtering, reading one extra match to detect a full last page."""
    if not isinstance(query, str) or len(query) > 1024:
        raise ValueError('Use up to 1024 characters for the image string search.')
    if limit is not None and not 1 <= limit <= 4000:
        raise ValueError('Choose 1 to 4000 strings per page.')
    size = limit + 1 if limit is not None else None
    if not 0 <= offset <= sys.maxsize - (size or 0):
        raise ValueError('Invalid image string offset.')
    rows = debugger.extract_strings(min_len=min_len, limit=size, with_encoding=True,
                                    offset=offset, query=query)
    more = limit is not None and len(rows) > limit
    if more:
        rows = rows[:limit]
    return rows, {'offset': offset, 'query': query, 'count': len(rows), 'complete': not more,
                  'previous': max(0, offset - limit) if offset and limit else None,
                  'next': offset + limit if more else None}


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


def _runs(data, base, minimum, encoding, terminated):
    wide = encoding == 'utf16'
    codec, errors = ('utf-16-le', 'surrogatepass') if wide else ('utf-8', 'surrogateescape')
    partial_nul = wide and len(data) % 2 and data[-1] == 0
    if wide and len(data) % 2:
        data = data[:-1]
    decoded = data.decode(codec, errors)
    ascii_only = not wide and decoded.isascii()
    previous, address = 0, base
    for match in _TEXT.finditer(decoded):
        if match.end() - match.start() < minimum:
            continue
        if (terminated and not decoded.startswith('\0', match.end())
                and not (partial_nul and match.end() == len(decoded))):
            continue
        text = match.group()
        if not text.isprintable() or not any(c.isalpha() for c in text):
            continue
        if ascii_only:
            address = base + match.start()
        else:
            # Character indices count neither UTF-8 continuation bytes nor
            # surrogate pairs. Advance in disjoint spans to keep work linear.
            address += len(decoded[previous:match.start()].encode(codec, errors))
            previous = match.start()
        size = len(text) if ascii_only else len(text.encode(codec))
        # Limit the display, not the byte range used for overlap accounting.
        display = text[:4096] if wide else text
        if not wide and size > 8192:
            display = data[address-base:address-base+8192].decode('utf-8', 'ignore')
        if len(display) >= minimum:
            yield address, display, address + size + (2 if wide else 1)


def _wide_runs(data, base, minimum):
    # Scan both alignments. Adjacent terminators can make ordinary wide
    # Latin text look like a second string of unrelated Unicode letters.
    even = _runs(data, base, minimum, 'utf16', True)
    odd = _runs(data[1:], base+1, minimum, 'utf16', True)
    previous = None
    for row in merge(even, odd, key=lambda r: r[2]):
        if previous and row[2] == previous[2]+1 and abs(row[0]-previous[0]) == 1:
            a, b = (_LATIN_RUN.search(r[1]) is not None for r in (previous, row))
            if a != b:
                previous = previous if a else row
                continue
        if previous:
            yield previous
        previous = row
    # A final single zero byte may disambiguate the alignment, but it is
    # never enough to report a terminated string until the next read.
    if previous and previous[2] <= base + len(data):
        yield previous


def strings(data, base, minimum=5, encoding='utf8', terminated=False, *, after=None):
    if encoding not in ('utf8', 'utf16', 'both'):
        raise ValueError('Choose utf8, utf16 or both')
    if encoding in ('utf8', 'both'):
        for address, text, end in _runs(data, base, minimum, 'utf8', terminated):
            if after is None or end > after:
                yield {'addr': hex(address), 'text': text, 'encoding': 'utf8'}
    if encoding in ('utf16', 'both'):
        for address, text, end in _wide_runs(data, base, minimum):
            if after is None or end > after:
                yield {'addr': hex(address), 'text': text, 'encoding': 'utf16'}


def live_strings(dbg, minimum, budget, cancelled, encoding, address, size):
    if minimum < 1:
        raise ValueError('Minimum string length must be positive')
    if encoding not in ('utf8', 'utf16', 'both'):
        raise ValueError('Choose utf8, utf16 or both')
    found = []
    scope = 'live' if address is None else 'all'
    source = chunks(dbg, budget, scope, address, size, cancelled)
    # Room for 4096 non-BMP characters and a split code point/terminator.
    overlap = 4 * 4096 + 8
    for window, buf, pos, regions in _windows(source, overlap):
        for item in strings(buf, window, minimum, encoding, terminated=True, after=pos):
            start = int(item['addr'], 16)
            if pos - window == overlap and start < window + 4:
                # A clipped run has no verifiable start in this window.
                continue
            found.append((start, item['text']))
            base = _region_at(regions, start)
            dbg.last_scan['hits'].append({'region':hex(base), 'address':item['addr'], 'encoding':item['encoding']})
            if len(found) >= 4000:
                dbg.last_scan['reason'] = 'hit limit'
                return found
    return found
