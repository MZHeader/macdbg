"""Read-only ARM64 instruction context and bounded code navigation."""
import re
import os

import lldb

from .disasm import DisasmRow, _adrp_page, _branch_target, _evaluate_condition
from .code_flow import reference_candidates
from .arm64_operands import PAIR_OPS, memory_access
from .pointer_preview import preview_address
from .registers import read_unsigned

INDIRECT = {'br', 'blr', 'braa', 'brab', 'braaz', 'brabz', 'blraa', 'blrab', 'blraaz', 'blrabz'}
CONDITIONAL = {'cbz', 'cbnz', 'tbz', 'tbnz'}

# Fixed arguments only. In particular, optional arguments need a concrete ABI
# and signature, and an integer such as a length must not be dereferenced.
CALL_ARGUMENTS = {
    'open': ('path', 'flags'), 'openat': ('dirfd', 'path', 'flags'),
    'read': ('fd', 'buffer', 'length'), 'write': ('fd', 'buffer', 'length'),
    'mprotect': ('address', 'length', 'protection'),
    'ptrace': ('request', 'pid', 'address', 'data'),
    'strcmp': ('left', 'right'), 'memcmp': ('left', 'right', 'length'),
    'memcpy': ('destination', 'source', 'length'),
    'objc_msgSend': ('receiver', 'selector'),
}
INT_ARGUMENTS = {'dirfd', 'fd', 'flags', 'protection', 'request', 'pid', 'data'}


def branch_kind(mnemonic):
    if mnemonic == 'bl' or (mnemonic in INDIRECT and mnemonic.startswith('bl')):
        return 'call'
    if mnemonic == 'b' or mnemonic in INDIRECT or mnemonic.startswith('ret'):
        return 'terminal'
    if mnemonic.startswith('b.') or mnemonic in CONDITIONAL:
        return 'conditional'
    return None


def blocks_for(rows, observed=(), *, inferred=()):
    """Build decoded basic blocks; unresolved indirect edges remain explicit."""
    if not rows:
        return [], []
    addresses = {r['addr'] for r in rows}
    leaders = {rows[0]['addr']}
    indirect = {}
    for src, dst in observed:
        indirect.setdefault(src, {})[dst] = 'observed single step'
    for ref in inferred:
        indirect.setdefault(ref['addr'], {}).setdefault(ref['target'], ref['kind'])
    previous = None
    for row in rows:
        if previous is not None and row['addr'] != previous + 4:
            leaders.add(row['addr'])
        previous = row['addr']
        if branch_kind(row['mn']):
            target = _branch_target(row['ops'])
            if target in addresses:
                leaders.add(target)
            # An observed indirect jump may land in the middle of a block.
            leaders.update(dst for dst in indirect.get(row['addr'], ()) if dst in addresses)
            if row['addr'] + 4 in addresses:
                leaders.add(row['addr'] + 4)
    blocks, current = [], None
    for row in rows:
        if row['addr'] in leaders:
            current = {'addr':row['addr'], 'instructions':[]}
            blocks.append(current)
        current['instructions'].append(row)
    edges = []
    for block in blocks:
        last = block['instructions'][-1]
        kind, target = branch_kind(last['mn']), _branch_target(last['ops'])
        if last['mn'] in ('b', 'bl') or kind == 'conditional':
            edge_kind = {'b':'jump', 'bl':'call'}.get(last['mn'], 'taken')
            edges.append({'from':block['addr'], 'to':target, 'kind':edge_kind,
                          'source':'decoded' if target is not None else 'unresolved'})
        elif last['mn'] in INDIRECT:
            targets = indirect.get(last['addr'], {})
            for dst, source in sorted(targets.items()):
                edges.append({'from':block['addr'], 'to':dst, 'kind':'indirect', 'source':source})
            if not targets:
                edges.append({'from':block['addr'], 'to':None, 'kind':'indirect', 'source':'unresolved'})
        if kind != 'terminal' and last['mn'] not in ('b.al', 'b.nv') and last['addr'] + 4 in addresses:
            edges.append({'from':block['addr'], 'to':last['addr']+4, 'kind':'fallthrough', 'source':'decoded'})
    return blocks, edges


class CodeNavigation:
    def __init__(self, debugger):
        self.dbg = debugger
        self.observed = set()
        self.observed_code = {}
        self._step = None
        self._process_id = None

    def sync(self):
        pid = self.dbg.process.GetUniqueID() if self.dbg.process else None
        if pid != self._process_id:
            self._process_id, self._step = pid, None
            self.observed.clear()
            self.observed_code.clear()

    def instructions(self, address, count):
        target = self.dbg.target
        instructions = target.ReadInstructions(lldb.SBAddress(address,target), min(count,16384))
        return [{'addr':i.GetAddress().GetLoadAddress(target), 'mn':i.GetMnemonic(target) or '',
                 'ops':i.GetOperands(target) or '', 'comment':i.GetComment(target) or ''} for i in instructions]

    def preview(self, address):
        return preview_address(address, self.dbg.target, self.dbg.read_memory).text

    def info(self, address, *, allow_live=True):
        rows = self.instructions(address,1)
        if not rows:
            return {'addr':address, 'lines':['Instruction unavailable'], 'links':[]}
        row, d = rows[0], self.dbg
        frame = d.frame()
        live = bool(allow_live and frame and frame.IsValid() and frame.GetFrameID() == 0
                    and address == frame.GetPC() and d.process.GetState() == lldb.eStateStopped)
        lines, links = [], []
        target = _branch_target(row['ops']) if row['mn'] in ('b','bl') or branch_kind(row['mn']) == 'conditional' else None
        if target is not None:
            links.append({'addr':target,'label':self.preview(target) or hex(target)})
        if row['mn'] in ('adr', 'adrp'):
            computed = (_adrp_page(address, row['ops']) if row['mn'] == 'adrp'
                        else _branch_target(row['ops']))
            if computed is not None:
                label = 'Page address' if row['mn'] == 'adrp' else 'Address'
                links.append({'addr':hex(computed), 'label':f'{label} {computed:#x}', 'pane':'memory'})
                if live:
                    lines.append(f"{row['ops'].split(',')[0]} ← {computed:#x}")
        if not live:
            return {**row, 'live':False, 'has_context':bool(links), 'lines':['Static selection — register-dependent values are shown only at the current PC.'], 'links':links}
        def reg(name):
            return read_unsigned(frame, name)
        if branch_kind(row['mn']) == 'conditional':
            taken = _evaluate_condition(DisasmRow(address,b'',row['mn'],row['ops'],'',True),frame)
            lines.append('Branch: ' + ('taken' if taken else 'not taken') if taken is not None else 'Branch outcome unavailable')
            names = re.findall(r'\b(?:[wx](?:\d+|zr)|fp|lr)\b',row['ops']) or ['cpsr']
            for name in names:
                value = reg(name)
                lines.append(f"{name} = {hex(value) if value is not None else 'unavailable'}")
        if row['mn'].startswith(('ld', 'st')):
            access = memory_access(row['mn'], row['ops'], reg)
            if access:
                effective = int(access['address'], 16)
                width = access['size']
                data = d.read_memory(effective, width)
                phase = ' · before store' if access['access'] == 'write' else ''
                lines.append(f'Effective address: {effective:#x} · {width} byte{"s" if width != 1 else ""}{phase}')
                if not data:
                    lines.append('Memory: unreadable')
                elif len(data) != width:
                    lines.append(f"Memory: {data.hex(' ')} · partial read ({len(data)}/{width} bytes)")
                else:
                    lines.append('Memory: ' + data.hex(' '))
                    pair = row['mn'] in PAIR_OPS
                    size = width // 2 if pair else width
                    destinations = row['ops'].split(',')
                    signed = row['mn'].endswith(('sb','sh','sw'))
                    for offset in range(0, width, size):
                        word = data[offset:offset+size]
                        value = int.from_bytes(word, 'little')
                        label = f'Value {offset // size + 1}' if pair else 'Value'
                        dest = destinations[offset // size].strip()
                        hint = ''
                        if signed and dest not in ('wzr','xzr'):
                            bits = 32 if dest.startswith('w') else 64
                            extended = int.from_bytes(word, 'little', signed=True) & ((1 << bits) - 1)
                            hint = f'→ {dest} = {extended:#x}'
                        elif size == 8 and dest.startswith(('x','fp','lr')):
                            hint = self.preview(value)
                        lines.append(f'{label}: {value:#x} {hint}'.rstrip())
                links.append({'addr':access['address'],'label':'Effective address','pane':'memory'})
            else:
                lines.append('Memory access unavailable for these operands.')
        if row['mn'] in INDIRECT:
            operand = row['ops'].split(',')[0].strip()
            value = reg(operand)
            if value is not None:
                lines.append('Live {} = {:#x} (register value; not an observed edge)'.format(operand,value))
                links.append({'addr':hex(value),'label':'Indirect target register'})
                target = value
        if row['mn'] in ('bl','blr','blraa','blrab','blraaz','blrabz'):
            name = row['comment'] or (self.preview(target) if target else '')
            lines.append('Call: '+(name or 'indirect / unknown signature'))
            # An exact import or symbol, never a substring like Reader::read().
            signature = name.removeprefix('symbol stub for: ').rsplit('`', 1)[-1].removeprefix('_')
            labels = CALL_ARGUMENTS.get(signature)
            if not labels:
                # Register contents alone cannot tell us how many arguments a
                # call takes. Keep the full bank available for inspection.
                registers = []
                for index in range(8):
                    key = 'x' + str(index)
                    value = reg(key)
                    text = f'{key} = unavailable'
                    if value is not None:
                        preview = self.preview(value) if value else ''
                        text = '{} = {:#x} {}'.format(key, value, preview).rstrip()
                    registers.append({'text': text, 'zero': value == 0})
                return {**row, 'live': True, 'lines': lines, 'links': links,
                        'call_registers': registers}
            for index, label in enumerate(labels):
                key = ('w' if label in INT_ARGUMENTS else 'x') + str(index)
                value = reg(key)
                if value is None:
                    lines.append(f'{label} ({key}) = unavailable')
                    continue
                hint = ''
                if label in INT_ARGUMENTS:
                    if label in ('dirfd', 'fd', 'pid') and value >= 1 << 31:
                        hint = f'({value - (1 << 32)})'
                elif value and label != 'length':
                    hint = self.preview(value)
                lines.append(f'{label} ({key}) = {value:#x} {hint}'.rstrip())
                if label == 'flags':
                    access = {os.O_RDONLY:'O_RDONLY',os.O_WRONLY:'O_WRONLY',os.O_RDWR:'O_RDWR'}.get(value & os.O_ACCMODE,'unknown access')
                    names = [access]+[key for key in ('O_CREAT','O_TRUNC','O_APPEND','O_EXCL','O_NONBLOCK') if value & getattr(os,key)]
                    lines.append('Open flags: '+' | '.join(names))
        return {**row,'live':True,'has_context':bool(lines or links),'lines':lines or ['No additional dynamic information for this instruction.'],'links':links}

    def arm_observation(self):
        self.sync()
        frame = self.dbg.frame()
        rows = self.instructions(frame.GetPC(),1) if frame else []
        if rows and rows[0]['mn'] in INDIRECT:
            self._step = (self.dbg.process.GetStopID(),frame.GetThread().GetThreadID(),frame.GetPC(), self.dbg.read_memory(frame.GetPC(),4))
        else:
            self._step = None

    def observe_stop(self):
        self.sync()
        previous, self._step = self._step, None
        if not previous or len(previous[3]) != 4: return
        thread = self.dbg.process.GetSelectedThread()
        if (self.dbg.process.GetStopID() == previous[0]+1 and thread.GetThreadID() == previous[1]
                and thread.GetStopReason() in (lldb.eStopReasonPlanComplete,lldb.eStopReasonTrace)):
            if len(self.observed) < 4096:
                self.observed.add((previous[2],thread.GetFrameAtIndex(0).GetPC()))
                self.observed_code[(previous[2],thread.GetFrameAtIndex(0).GetPC())] = previous[3]

    def graph(self,address,limit=1024,offset=0,*,allow_live=True):
        self.sync()
        target = self.dbg.target
        if not 0 < address < 1 << 64 or address % 4:
            raise ValueError('Choose a 4-byte aligned ARM64 instruction address.')
        resolved = target.ResolveLoadAddress(address)
        item = resolved.GetFunction()
        if not item.IsValid(): item = resolved.GetSymbol()
        start = item.GetStartAddress().GetLoadAddress(target) if item.IsValid() else address
        end = item.GetEndAddress().GetLoadAddress(target) if item.IsValid() else 0
        known = start <= address < end < lldb.LLDB_INVALID_ADDRESS
        limit, offset = int(limit), int(offset)
        if not 16 <= limit <= 16384 or offset < 0 or offset % 4: raise ValueError('Invalid graph range')
        if not known:
            start, end = address, min(1 << 64, address + limit*4)
            section = resolved.GetSection()
            if section.IsValid():
                end = min(end, section.GetLoadAddress(target) + section.GetByteSize())
        if start+offset+4 > end: raise ValueError('Graph offset is outside the function')
        count = min((end-start-offset)//4,limit)
        rows = self.instructions(start+offset,count)
        recorder = getattr(self.dbg, 'instruction_trace', None)
        trace_edges = set()
        visited = {}
        row_addresses = {r['addr'] for r in rows}
        if recorder and not recorder.readonly and recorder._identity() == getattr(recorder, 'identity', None):
            trace_edges = {edge for edge in getattr(recorder, 'edges', set())
                           if edge[0] in row_addresses and len(recorder.edge_code.get(edge, '')) == 8
                           and self.dbg.read_memory(edge[0], 4).hex() == recorder.edge_code[edge]}
            visited = getattr(recorder, 'visited', {})
        observed = {edge for edge in self.observed if edge[0] in row_addresses and self.dbg.read_memory(edge[0],4) == self.observed_code.get(edge)}
        inferred = [r for r in reference_candidates(rows, self.dbg.read_memory)
                    if r['kind'].startswith('inferred indirect')]
        blocks,edges = blocks_for(rows, observed | trace_edges, inferred=inferred)
        pc = self.dbg.pc()
        frame = self.dbg.frame() if allow_live and pc in row_addresses else None
        for block in blocks:
            block['visits'] = sum(visited.get(i['addr'], 0) for i in block['instructions'])
            last = block['instructions'][-1]
            if (last['addr'] == pc and branch_kind(last['mn']) == 'conditional'
                    and frame and frame.GetFrameID() == 0 and frame.GetPC() == pc):
                taken = _evaluate_condition(DisasmRow(last['addr'],b'',last['mn'],last['ops'],'',True),frame)
                for edge in edges:
                    if edge['from']==block['addr'] and taken is not None:
                        edge['active'] = (edge['kind']=='taken') == taken
        return {'name':item.GetName() if item.IsValid() else 'Unknown function', 'start':start,
                'blocks':blocks,'edges':edges,'pc':pc, 'truncated':start+offset+len(rows)*4<end or not known,
                'next':offset+len(rows)*4 if len(rows)==count and start+offset+len(rows)*4+4<=end else None,
                'coverage':'{} decoded instructions. Direct, inferred and observed edges are distinguished; unresolved edges remain explicit. {}'.format(len(rows), 'Unknown function boundary; selected window only.' if not known else '')}

    def module(self,name=None):
        if not self.dbg.target: raise ValueError('Open a target first')
        target = self.dbg.target
        if not name:
            module = target.FindModule(target.GetExecutable())
            if module.IsValid():
                return module
            raise ValueError('The executable module is unavailable')
        matches = [module for module in target.module_iter()
                   if name in (str(module.GetFileSpec()), module.GetFileSpec().GetFilename())]
        if len(matches) == 1:
            return matches[0]
        if matches:
            raise ValueError('Ambiguous module name. Select the full module path.')
        raise ValueError('Module is not loaded')

    def symbols(self,query='',module=None,offset=0):
        mod = self.module(module)
        if offset<0 or offset>mod.GetNumSymbols() or len(query)>1024:
            raise ValueError('Invalid symbol query or offset')
        rows, scanned = [], 0
        end = min(mod.GetNumSymbols(),offset+50000)
        for index in range(offset,end):
            symbol = mod.GetSymbolAtIndex(index); scanned += 1
            name = symbol.GetName() or ''
            address = symbol.GetStartAddress().GetLoadAddress(self.dbg.target)
            if query.casefold() not in name.casefold() or address == lldb.LLDB_INVALID_ADDRESS: continue
            rows.append({'name':name,'addr':address,'module':mod.GetFileSpec().GetFilename(),
                         'kind':{lldb.eSymbolTypeCode:'code',lldb.eSymbolTypeData:'data',
                                 lldb.eSymbolTypeTrampoline:'import stub'}.get(symbol.GetType(),'other')})
            if len(rows) == 500: break
        return {'rows':rows,'next':offset+scanned,'complete':offset+scanned>=mod.GetNumSymbols(),'total':mod.GetNumSymbols()}

    def references(self,address,module=None,offset=0):
        mod = self.module(module)
        section = mod.FindSection('__TEXT').FindSubSection('__text')
        if not section.IsValid(): raise ValueError('Module has no __TEXT,__text section')
        base,size = section.GetLoadAddress(self.dbg.target),section.GetByteSize()
        if base == lldb.LLDB_INVALID_ADDRESS:
            raise ValueError('The selected code section is not loaded')
        if offset < 0 or offset % 4 or offset > size: raise ValueError('Invalid scan offset')
        scan_start = max(0,offset-1024)
        requested = min((size-scan_start)//4,16384)
        rows = self.instructions(base+scan_start,requested) if requested else []
        refs = [r for r in reference_candidates(rows, self.dbg.read_memory)
                if r['target'] == address and r['addr'] >= base+offset]
        next_offset = scan_start+len(rows)*4
        short = len(rows) < requested or 0 < size - next_offset < 4
        return {'rows':refs,'next':next_offset,'complete':next_offset>=size or short,
                'coverage_complete':next_offset>=size,
                'coverage':'Selected module: direct branches and conservative basic-block address propagation, including current pointer contents. Inferences are labeled; constants are discarded at control boundaries. Pages overlap by 256 instructions.' +
                           (' Decode stopped early at {:#x}; remaining bytes were not examined.'.format(base+next_offset) if short else '')}
