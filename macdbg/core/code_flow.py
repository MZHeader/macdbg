"""Basic-block constant propagation. No guessed values cross a control boundary."""
import re

from .disasm import _adrp_page, _branch_target, _x_register
from .arm64_operands import MASK, MEMORY_OPS, PAIR_OPS, is_direct_branch, memory_access, register_value


def reference_candidates(rows, read_memory=None):
    values = {}
    leaders = set()
    for row in rows:
        mn = row['mn']
        if is_direct_branch(mn):
            target = _branch_target(row['ops'])
            if target is not None: leaders.add(target)
    candidates = []
    previous = None
    for row in rows:
        mn, ops, pc = row['mn'], row['ops'], row['addr']
        if pc in leaders or (previous is not None and pc != previous + 4):
            values.clear()
        previous = pc
        if mn == 'nop':
            continue
        memory_op = mn.partition('.')[0] in MEMORY_OPS
        fields = [f.strip() for f in ops.split(',')]
        destination = fields[0] if fields else ''
        key = _x_register(destination)
        old = dict(values)
        new = None
        target = None
        kind = 'basic-block address calculation'
        if is_direct_branch(mn):
            target = _branch_target(ops); kind = 'decoded direct'
        elif mn == 'adr':
            new = target = _branch_target(ops)
        elif mn == 'adrp':
            new = _adrp_page(pc, ops)
        elif mn in ('mov', 'movz', 'movn', 'movk') and len(fields) >= 2:
            immediate = re.fullmatch(r'#?(-?(?:0x[\da-fA-F]+|\d+))', fields[1])
            shift = re.fullmatch(r'lsl\s*#?(0|16|32|48)', fields[2]) if len(fields) == 3 else None
            if len(fields) == 2 or shift:
                if immediate:
                    number = int(immediate[1], 0); amount = int(shift[1]) if shift else 0
                    if mn == 'movk':
                        current = register_value(old, destination)
                        if current is not None: new = (current & ~(0xffff << amount)) | ((number & 0xffff) << amount)
                    else:
                        new = number << amount
                        if mn == 'movn': new = ~new
                elif mn == 'mov': new = register_value(old, fields[1])
        elif mn in ('add', 'sub') and len(fields) >= 3:
            left = register_value(old, fields[1])
            immediate = re.fullmatch(r'#?(-?(?:0x[\da-fA-F]+|\d+))', fields[2])
            right = int(immediate[1], 0) if immediate else register_value(old, fields[2])
            shift = re.fullmatch(r'lsl\s*#?(\d+)', fields[3]) if len(fields) == 4 else None
            if left is not None and right is not None and (len(fields) == 3 or shift and int(shift[1]) <= 63):
                if shift: right <<= int(shift[1])
                new = left + right if mn == 'add' else left - right
                target = new & (0xffffffff if destination.startswith('w') else MASK)
        elif memory_op:
            access = memory_access(mn, ops, old)
            count = 2 if mn in PAIR_OPS else 1
            destinations = [_x_register(f) for f in fields[:count]]
            if mn.startswith('ld'):
                for name in destinations:
                    values.pop(name, None)
            if access:
                base = int(access['address'], 16)
                width = access['size'] // count
                for i in range(count):
                    candidates.append({**row, 'target': (base + i*width) & MASK,
                                       'kind': 'inferred memory reference'})
                if (read_memory and access['access'] == 'read' and count == 1
                        and width in (4, 8) and key):
                    data = read_memory(base, width)
                    if len(data) == width:
                        new = int.from_bytes(data, 'little', signed=mn.endswith('sw'))
            # Post-indexing updates the base only after the access. Pre-indexing
            # uses the updated address for the access and the subsequent code.
            writeback = re.search(r'\[(\w+)[^\]]*\](!|,\s*#?(-?(?:0x[\da-fA-F]+|\d+)|x\d+|fp|lr))$', ops)
            if writeback:
                base_key = _x_register(writeback[1])
                if base_key in old:
                    values.pop(base_key, None)
                    if access and base_key not in destinations:
                        post = writeback[3]
                        if post is None:
                            values[base_key] = base
                        else:
                            delta = register_value(old, post) if _x_register(post) else int(post, 0)
                            if delta is not None:
                                values[base_key] = (old[base_key] + delta) & MASK
        elif mn in ('br', 'blr'):
            target = register_value(old, destination); kind = 'inferred indirect target from current bytes'
        if target is not None:
            candidates.append({**row, 'target': target & MASK, 'kind': kind})
        # Unknown destination writes invalidate the complete x/w alias. Stores,
        # comparisons and hints do not write their first operand.
        no_write = (mn.startswith(('st', 'b', 'ret', 'cmp', 'cmn', 'tst')) or mn in ('nop', 'prfm', 'dmb', 'dsb', 'isb'))
        if key in values and not no_write: values.pop(key)
        if new is not None and key:
            values[key] = new & (0xffffffff if destination.startswith('w') else MASK)
        if not memory_op and mn not in (
                'adr', 'adrp', 'mov', 'movz', 'movk', 'movn', 'add', 'sub',
                'nop', 'cmp', 'cmn', 'tst', 'prfm', 'dmb', 'dsb', 'isb'):
            values.clear()
    return candidates
