"""Conservative ARM64 operand decoding shared by inspection and recording.

Unknown modes return no access; a guessed address must never become trace evidence.
"""
import re

MASK = (1 << 64) - 1
INDIRECT = {'br', 'blr', 'braa', 'brab', 'braaz', 'brabz', 'blraa', 'blrab', 'blraaz', 'blrabz'}
RETURNS = {'ret', 'retaa', 'retab'}
CONDITIONAL = {'cbz', 'cbnz', 'tbz', 'tbnz'}
DIRECT = CONDITIONAL | {'b', 'bl'}
PAIR_OPS = {'ldp', 'ldpsw', 'ldnp', 'stp', 'stnp'}
ORDERED_OPS = {'ldar', 'ldarb', 'ldarh', 'stlr', 'stlrb', 'stlrh'}
STRUCTURE_OPS = {f'{op}{count}{suffix}'
                 for op, suffix in (('ld', ''), ('ld', 'r'), ('st', ''))
                 for count in range(1, 5)}
MEMORY_OPS = PAIR_OPS | ORDERED_OPS | STRUCTURE_OPS | {
    'ldr', 'ldrb', 'ldrh', 'ldrsb', 'ldrsh', 'ldrsw',
    'ldur', 'ldurb', 'ldurh', 'ldursb', 'ldursh', 'ldursw',
    'str', 'strb', 'strh', 'stur', 'sturb', 'sturh',
}
_STRUCTURE = re.compile(
    r'\{\s*([^}]+?)\s*\}(?:\[(\d+)\])?,\s*\[(x\d+|sp|fp|lr)\]'
    r'(?:,\s*(x\d+|fp|lr|#(?:0x[\da-fA-F]+|\d+)))?')
_VECTOR = re.compile(r'v([12]?\d|3[01])(?:\.((?:1|2|4|8|16)?[bhsd]))?')


def is_direct_branch(mnemonic):
    return mnemonic in DIRECT or mnemonic.startswith('b.')


def branch_kind(mnemonic):
    if mnemonic == 'bl' or (mnemonic in INDIRECT and mnemonic.startswith('bl')):
        return 'call'
    if mnemonic == 'b' or mnemonic in INDIRECT or mnemonic in RETURNS:
        return 'terminal'
    if mnemonic.startswith('b.') or mnemonic in CONDITIONAL:
        return 'conditional'
    return None


def integer(text):
    return int(text.strip().lstrip('#'), 0)


def register_value(registers, name):
    if name in ('xzr', 'wzr'):
        return 0
    narrow = name.startswith('w')
    name = {'fp': 'x29', 'lr': 'x30', 'wsp': 'sp'}.get(name, name)
    key = 'x' + name[1:] if re.fullmatch(r'w\d+', name) else name
    # Live previews read only the operands they need. Traces use a snapshot.
    value = registers(key) if callable(registers) else registers.get(key)
    if value is None:
        return None
    value = int(value, 16) if isinstance(value, str) else value
    return value & (0xffffffff if narrow else MASK)


def _structure_access(op, arrangement, operands, registers):
    """AdvSIMD transfers are contiguous even when lanes are interleaved."""
    match = _STRUCTURE.fullmatch(operands)
    if not match:
        return None
    group, lane, base, post = match.groups()
    vectors = [_VECTOR.fullmatch(v.strip()) for v in group.split(',')]
    count = len(vectors)
    structures = int(op[2])
    replicate = op.endswith('r')
    if not 1 <= count <= 4 or not all(vectors):
        return None
    if (structures != 1 or replicate or lane is not None) and count != structures:
        return None
    # Apple puts the arrangement on the mnemonic. Other LLDB builds may
    # put it on each register. A mixed list is not a valid transfer.
    shape = arrangement or vectors[0][2]
    if not shape or any(v[2] != (None if arrangement else shape) or
                        int(v[1]) != (int(vectors[0][1]) + i) % 32
                        for i, v in enumerate(vectors)):
        return None
    element = {'b': 1, 'h': 2, 's': 4, 'd': 8}.get(shape[-1])
    if not element:
        return None
    if lane is not None:
        if replicate or len(shape) != 1 or int(lane) >= 16 // element:
            return None
        size = count * element
    else:
        if shape not in ('8b', '16b', '4h', '8h', '2s', '4s', '1d', '2d'):
            return None
        if shape == '1d' and structures > 1 and not replicate:
            return None
        size = count * element * (1 if replicate else int(shape[:-1]))
    if post and post.startswith('#') and integer(post) != size:
        return None
    address = register_value(registers, base)
    if address is None:
        return None
    return {'address': hex(address), 'size': size,
            'access': 'read' if op.startswith('ld') else 'write',
            'source': 'decoded operand'}


def memory_access(mnemonic, operands, registers):
    """Return one contiguous access for common scalar, SIMD and pair transfers.

    Exclusive/read-modify-write/SVE operations are not treated as ordinary
    stores: a write may fail, or touch a predicate-dependent range.
    """
    op, _, arrangement = mnemonic.partition('.')
    if op in STRUCTURE_OPS:
        return _structure_access(op, arrangement, operands, registers)
    if mnemonic not in MEMORY_OPS:
        return None
    if mnemonic in ORDERED_OPS and not re.fullmatch(
            r'(?:[xw](?:\d+|zr)|fp|lr),\s*\[(?:x\d+|sp|fp|lr)(?:,\s*#0)?\]', operands):
        return None
    first = operands.split(',')[0].strip()
    if not re.fullmatch(r'(?:[xwqdsbh]\d+|[xw]zr|fp|lr)', first):
        return None
    width = {'x': 8, 'w': 4, 'q': 16, 'd': 8, 's': 4, 'b': 1, 'h': 2, 'f': 8, 'l': 8}[first[0]]
    if mnemonic.endswith('b'): width = 1
    elif mnemonic.endswith('h'): width = 2
    elif mnemonic.endswith('sw'): width = 4
    if mnemonic in PAIR_OPS: width *= 2
    match = re.search(r'\[(x\d+|sp|fp|lr)([^\]]*)\]', operands)
    if not match:
        literal = re.fullmatch(r'\w+,\s*(0x[\da-fA-F]+)', operands)
        if not literal or not mnemonic.startswith('ld'):
            return None
        address = int(literal[1], 16)
    else:
        base = register_value(registers, match[1])
        if base is None: return None
        rest = match[2].strip().lstrip(',').strip()
        offset = 0
        if rest:
            immediate = re.fullmatch(r'#?(-?(?:0x[\da-fA-F]+|\d+))', rest)
            index = re.fullmatch(r'([wx](?:\d+|zr)|fp|lr)(?:,\s*(lsl|uxtw|sxtw|sxtx)(?:\s*#?(\d+))?)?', rest)
            if immediate:
                offset = integer(immediate[1])
            elif index:
                offset = register_value(registers, index[1])
                if offset is None: return None
                if index[2] in ('sxtw', 'sxtx'):
                    bits = 32 if index[2] == 'sxtw' else 64
                    offset &= (1 << bits) - 1
                    if offset & (1 << (bits - 1)): offset -= 1 << bits
                shift = int(index[3] or 0)
                if shift > 4: return None
                offset <<= shift
            else:
                return None
        address = (base + offset) & MASK
    return {'address': hex(address), 'size': width,
            'access': 'read' if mnemonic.startswith('ld') else 'write',
            'source': 'decoded operand'}
