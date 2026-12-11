"""Explicit analyst bindings for verified, otherwise unidentifiable routines."""
import re


REGISTERS = {'x' + str(i) for i in range(29)}


def validate_bindings(debugger, values):
    if not isinstance(values, list) or len(values) > 32:
        raise ValueError('Provide at most 32 session-local bindings')
    checked = []
    for item in values:
        row = dict(item)
        kind = row.get('kind')
        if kind not in ('read', 'write', 'borrow', 'return_override'):
            raise ValueError('Binding kind must be read, write, borrow or return_override')
        name = row.get('name', '')
        if not isinstance(name, str) or not 1 <= len(name) <= 100:
            raise ValueError('Give each binding an analyst-readable name')
        address = int(row['address'], 0) if isinstance(row['address'], str) else int(row['address'])
        if address % 4 or not debugger.target.ResolveLoadAddress(address).GetSection().IsValid():
            raise ValueError('Binding address must be an aligned address in a loaded module')
        expected = bytes.fromhex(row.get('expected_bytes', ''))
        if expected and (not 4 <= len(expected) <= 32 or debugger.read_memory(address, len(expected)) != expected):
            raise ValueError('Binding instruction bytes do not match this process')
        row.update(address=address, process_id=debugger.process.GetUniqueID())
        if kind == 'return_override':
            if not expected:
                raise ValueError('Return overrides require expected_bytes from the verified function entry')
            registers = row.get('registers', {})
            if not registers or any(key not in REGISTERS for key in registers):
                raise ValueError('Specify the exact ARM64 return registers to override')
            row['registers'] = {key: int(value, 0) if isinstance(value, str) else int(value) for key, value in registers.items()}
            if any(not 0 <= value < 1 << 64 for value in row['registers'].values()):
                raise ValueError('Register values must fit 64 bits')
            row['max_hits'] = int(row.get('max_hits', 1))
            if not 1 <= row['max_hits'] <= 100000:
                raise ValueError('Return overrides require a bounded max_hits')
        else:
            for key, default in (('buffer_register', 'x1'), ('length_register', 'x2'), ('result_register', 'x0')):
                row.setdefault(key, default)
                if row[key] not in REGISTERS:
                    raise ValueError('Invalid binding register: ' + key)
            if row.get('success_register') and row['success_register'] not in REGISTERS:
                raise ValueError('Invalid success register')
            row.setdefault('success_value', 0)
            row.setdefault('go', False)
            row.setdefault('result_buffer_register', 'x8')
            if row['result_buffer_register'] not in REGISTERS:
                raise ValueError('Invalid result buffer register')
        # Optional exact string argument guard for shared certificate/pin routines.
        if row.get('host_register'):
            if row['host_register'] not in REGISTERS or not isinstance(row.get('host'), str):
                raise ValueError('A host guard requires a register and exact host')
            if row.get('host_length_register') and row['host_length_register'] not in REGISTERS:
                raise ValueError('Invalid host length register')
        checked.append(row)
    return checked
