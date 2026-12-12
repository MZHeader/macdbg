from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, List, Optional

import lldb

from .arm64_operands import MASK, memory_access
from .pointer_preview import preview_address
from .registers import read_unsigned


@dataclass
class DisasmRow:
    addr: int
    raw: bytes
    mnemonic: str
    operands: str
    comment: str
    is_pc: bool
    user_comment: str = ""
    inline_hint: str = ""
    gutter: str = "    "
    gutter_styles: List = None
    function_head: str = ""
    has_breakpoint: bool = False
    bp_enabled: bool = True


_INT_RE = re.compile(r"#-?(?:0x[0-9a-fA-F]+|\d+)")
_REG_RE = re.compile(r"\b([xw](?:[12]?\d|3[01])|sp|xzr|wzr|lr|fp)\b", re.IGNORECASE)


def _first_reg(operands: str) -> Optional[str]:
    m = _REG_RE.search(operands)
    return m.group(0).lower() if m else None


def _x_register(name: str) -> Optional[str]:
    """Canonical X register clobbered by an ARM64 operand, including aliases."""
    if re.fullmatch(r'[wx](?:[12]?\d|30)', name):
        return 'x' + name[1:]
    return {'fp': 'x29', 'lr': 'x30'}.get(name)


def _addr_base_reg(operands: str) -> Optional[str]:
    """The address-base register of an add/ldr, the second register operand
    that an adrp result flows into, not the destination. None when there is no
    second register."""
    regs = _REG_RE.findall(operands)
    return regs[1].lower() if len(regs) >= 2 else None


def _adrp_page(pc: int, operands: str) -> Optional[int]:
    """LLDB prints either a page delta (x8, 4) or an absolute hex address."""
    match = re.fullmatch(r'\s*(?:x\d+|fp|lr),\s*(#?)(-?(?:0x[\da-f]+|\d+))\s*', operands, re.I)
    if not match:
        return None
    token = match[2].lower()
    value = int(token, 16 if '0x' in token else 10)
    if not match[1] and token.startswith('0x'):
        return value
    return ((pc & ~0xfff) + (value << 12)) & MASK


def _preview_addr(read_mem, target: lldb.SBTarget, addr: int) -> str:
    return preview_address(addr, target, read_mem).text


def _annotate_pairs(rows: List[DisasmRow], read_mem, target: lldb.SBTarget) -> None:
    """Find adrp+add / adrp+ldr pairs and attach a preview of what the
    computed address holds."""
    leaders = {_branch_target(row.operands) for row in rows if row.mnemonic in _BRANCH_MNEMONICS}
    for i, row in enumerate(rows):
        if row.mnemonic.lower() != "adrp":
            continue
        page = _adrp_page(row.addr, row.operands)
        if page is None:
            continue
        reg = _x_register(_first_reg(row.operands) or '')
        if reg is None:
            continue
        for j in range(i + 1, min(i + 6, len(rows))):
            nxt = rows[j]
            mn = nxt.mnemonic.lower()
            if (nxt.addr in leaders or nxt.addr != rows[j-1].addr + 4
                    or mn.startswith(('b', 'ret', 'cb', 'tb', 'svc', 'hlt', 'eret'))):
                break
            base = _x_register(_addr_base_reg(nxt.operands) or '')
            if mn == "add" and base == reg:
                # A register-index shift (e.g. x3, lsl #3) is not an offset.
                fields = [s.strip() for s in nxt.operands.split(',')]
                if len(fields) not in (3, 4) or not _INT_RE.fullmatch(fields[2]):
                    break
                if len(fields) == 4 and fields[3] != 'lsl #12':
                    break
                effective = page + (int(fields[2][1:], 0) << (12 if len(fields) == 4 else 0))
                effective &= 0xffffffff if fields[0].startswith('w') else MASK
                preview = _preview_addr(read_mem, target, effective)
                if preview:
                    nxt.inline_hint = "= {:#x}  {}".format(effective, preview)
                break
            if mn in ("ldr", "ldrb", "ldrh", "ldrsw") and base == reg:
                dest = nxt.operands.split(",", 1)[0].strip()
                if dest[:1].lower() in "dsqvhb" and dest[1:2].isdigit():
                    break
                access = memory_access(mn, nxt.operands, {reg: page})
                if not access:
                    break
                addr = int(access['address'], 16)
                preview = _preview_addr(read_mem, target, addr)
                if preview:
                    nxt.inline_hint = "load @ {:#x}  {}".format(addr, preview)
                break
            # A W-register write clobbers the corresponding X register.
            if any(_x_register(r) == reg for r in _REG_RE.findall(nxt.operands)):
                break


def disasm_around(target: lldb.SBTarget, pc: int, count: int = 512,
                  read_mem: Optional[Callable[[int, int], bytes]] = None,
                  center: Optional[int] = None,
                  frame: Optional["lldb.SBFrame"] = None,
                  bounds: Optional[tuple] = None) -> List[DisasmRow]:
    """Disassemble `count` instructions around `center` (default `pc`). `pc`
    marks the pc row when it falls in range. With `frame`, a conditional branch
    at pc is colored green (taken) or red (not taken)."""
    if not target or not target.IsValid() or count <= 0:
        return []
    anchor = center if center is not None else pc
    if not 0 < anchor < 1 << 64 or anchor % 4:
        return []
    # Count in ARM64 instructions. A window straddling an unmapped page can
    # make ReadInstructions fail entirely, and adjacent sections can be data.
    lo, hi = bounds or (0, 1 << 64)
    section = target.ResolveLoadAddress(anchor).GetSection()
    if section.IsValid():
        base = section.GetLoadAddress(target)
        lo, hi = max(lo, base), min(hi, base + section.GetByteSize())
    else:
        region = lldb.SBMemoryRegionInfo()
        if target.GetProcess().GetMemoryRegionInfo(anchor, region).Success():
            if not region.IsMapped():
                return []
            lo, hi = max(lo, region.GetRegionBase()), min(hi, region.GetRegionEnd())
    lo, hi = (lo + 3) & ~3, hi & ~3
    if not lo <= anchor < hi:
        return []
    count = min(count, (hi - lo) // 4)
    start = max(lo, min(anchor - (count // 2) * 4, hi - count * 4))
    insns = target.ReadInstructions(lldb.SBAddress(start, target), count)
    # A short decode may include preceding instructions but miss the selection.
    if start < anchor and insns.GetSize() <= (anchor - start) // 4:
        insns = target.ReadInstructions(lldb.SBAddress(anchor, target), min(count, (hi - anchor)//4))
    if not insns.GetSize() and count > 1:
        insns = target.ReadInstructions(lldb.SBAddress(anchor, target), 1)
    out: List[DisasmRow] = []
    for i in range(insns.GetSize()):
        insn = insns.GetInstructionAtIndex(i)
        a = insn.GetAddress().GetLoadAddress(target)
        err = lldb.SBError()
        raw = bytes(insn.GetData(target).ReadRawData(err, 0, insn.GetByteSize()) or b"")
        out.append(
            DisasmRow(
                addr=a,
                raw=raw,
                mnemonic=insn.GetMnemonic(target) or "",
                operands=insn.GetOperands(target) or "",
                comment=insn.GetComment(target) or "",
                is_pc=(a == pc),
            )
        )
    if read_mem is not None:
        _annotate_pairs(out, read_mem, target)
    _mark_function_heads(out, target)
    _draw_branch_gutter(out, frame=frame)
    return out


def _mark_function_heads(rows: List[DisasmRow], target: lldb.SBTarget) -> None:
    """Set `function_head` on the first row of each function, using the
    function or symbol name (the synthetic name for stripped code)."""
    prev_name = None
    function_end = 0
    for r in rows:
        if r.addr < function_end:
            continue
        sb = target.ResolveLoadAddress(r.addr)
        if not sb.IsValid():
            continue
        fn = sb.GetFunction()
        name = ""
        start = lldb.LLDB_INVALID_ADDRESS
        if fn.IsValid() and fn.GetName():
            name = fn.GetName()
            start = fn.GetStartAddress().GetLoadAddress(target)
            # Rows are in address order. Resolve one contiguous debug range
            # once per window. Keep looking up disjoint ranges and symbols
            # individually because they may contain other function starts.
            if hasattr(fn, 'GetRanges') and fn.GetRanges().GetSize() == 1:
                end = fn.GetEndAddress().GetLoadAddress(target)
                if start <= r.addr < end < lldb.LLDB_INVALID_ADDRESS:
                    function_end = end
        else:
            sym = sb.GetSymbol()
            if sym.IsValid() and sym.GetName():
                name = sym.GetName()
                start = sym.GetStartAddress().GetLoadAddress(target)
        if not name:
            prev_name = None
            continue
        is_new_function = (name != prev_name)
        prev_name = name
        if is_new_function or r.addr == start:
            r.function_head = name


_BRANCH_MNEMONICS = {
    "b", "bl", "b.eq", "b.ne", "b.cs", "b.hs", "b.cc", "b.lo", "b.mi", "b.pl",
    "b.vs", "b.vc", "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le", "b.al", "b.nv",
    "cbz", "cbnz", "tbz", "tbnz",
}


def _draw_branch_gutter(rows: List[DisasmRow], width: int = 4,
                         frame: Optional["lldb.SBFrame"] = None) -> None:
    """Draw an arrow gutter for branches whose source and target are both in
    view, putting overlapping arrows in separate lanes. With `frame`, colors the
    pc branch green (taken) or red (not taken)."""
    if not rows:
        return
    addr_to_idx = {r.addr: i for i, r in enumerate(rows)}
    branches = []
    for i, r in enumerate(rows):
        mn = r.mnemonic.lower()
        base = mn.split(".")[0]
        if mn not in _BRANCH_MNEMONICS and base != "b" and mn not in ("cbz", "cbnz", "tbz", "tbnz"):
            continue
        if mn == "bl":
            continue
        target = _branch_target(r.operands)
        if target is None:
            continue
        j = addr_to_idx.get(target)
        if j is None:
            continue
        if j == i:
            continue
        top, bot = (i, j) if i < j else (j, i)
        branches.append({"src": i, "dst": j, "top": top, "bot": bot,
                         "cond": mn != "b", "row": r})
    lanes: List[List[dict]] = []
    for br in sorted(branches, key=lambda b: (b["bot"] - b["top"], b["top"])):
        for lane in lanes:
            if all(b["bot"] < br["top"] or b["top"] > br["bot"] for b in lane):
                lane.append(br)
                br["lane"] = lanes.index(lane)
                break
        else:
            lanes.append([br])
            br["lane"] = len(lanes) - 1
    if not branches:
        return
    n_lanes = min(len(lanes), width - 1)
    grid = [[" "] * width for _ in rows]
    styles_per_row: List[List[Optional[str]]] = [[None] * width for _ in rows]
    default_style = "#767676"
    for br in branches:
        lane = br["lane"]
        if lane >= n_lanes:
            continue
        col = width - 2 - lane
        going_down = br["src"] < br["dst"]
        src, dst = br["src"], br["dst"]
        row_style: Optional[str] = None
        if frame is not None and br["row"].is_pc and br["cond"]:
            taken = _evaluate_condition(br["row"], frame)
            if taken is True:
                row_style = "bold #5fd75f"
            elif taken is False:
                row_style = "bold #ff5f5f"
        for k in range(min(src, dst), max(src, dst) + 1):
            if k == src:
                grid[k][col] = "┐" if going_down else "┘"
            elif k == dst:
                grid[k][col] = "└" if going_down else "┌"
            else:
                if grid[k][col] == " ":
                    grid[k][col] = "│"
            if row_style is not None:
                styles_per_row[k][col] = row_style
            if k == dst:
                for c in range(col + 1, width):
                    if grid[k][c] == " ":
                        grid[k][c] = "─"
                        if row_style is not None:
                            styles_per_row[k][c] = row_style
                grid[k][width - 1] = "▶"
                if row_style is not None:
                    styles_per_row[k][width - 1] = row_style
    for i, r in enumerate(rows):
        r.gutter = "".join(grid[i])
        spans = []
        current_style = None
        run_start = 0
        for c, s in enumerate(styles_per_row[i]):
            style = s or default_style
            if current_style is None:
                current_style = style
                run_start = c
            elif style != current_style:
                spans.append((run_start, c, current_style))
                current_style = style
                run_start = c
        if current_style is not None:
            spans.append((run_start, width, current_style))
        r.gutter_styles = spans


def _evaluate_condition(row: DisasmRow, frame: "lldb.SBFrame") -> Optional[bool]:
    """Return True (will be taken), False (will not), or None (unknown)."""
    mn = row.mnemonic.lower()
    ops = row.operands
    if mn in ("cbz", "cbnz"):
        rn = _first_reg(ops)
        if rn is None:
            return None
        val = read_unsigned(frame, rn)
        if val is None:
            return None
        return (val == 0) if mn == "cbz" else (val != 0)
    if mn in ("tbz", "tbnz"):
        rn = _first_reg(ops)
        if rn is None:
            return None
        val = read_unsigned(frame, rn)
        if val is None:
            return None
        imms = _INT_RE.findall(ops)
        if not imms:
            return None
        bit_tok = imms[0][1:]
        try:
            bit = int(bit_tok, 16) if bit_tok.lower().startswith("0x") else int(bit_tok)
        except ValueError:
            return None
        if not 0 <= bit < (32 if rn.startswith('w') else 64):
            return None
        bit_set = ((val >> bit) & 1) == 1
        return (not bit_set) if mn == "tbz" else bit_set
    if not mn.startswith("b."):
        return None
    cond = mn[2:]
    # Both A64 condition codes 1110 and 1111 always hold.
    if cond in ('al', 'nv'):
        return True
    v = read_unsigned(frame, "cpsr")
    if v is None:
        return None
    n = (v >> 31) & 1
    z = (v >> 30) & 1
    c = (v >> 29) & 1
    ov = (v >> 28) & 1
    table = {
        "eq": z == 1,
        "ne": z == 0,
        "cs": c == 1, "hs": c == 1,
        "cc": c == 0, "lo": c == 0,
        "mi": n == 1,
        "pl": n == 0,
        "vs": ov == 1,
        "vc": ov == 0,
        "hi": c == 1 and z == 0,
        "ls": c == 0 or z == 1,
        "ge": n == ov,
        "lt": n != ov,
        "gt": z == 0 and n == ov,
        "le": z == 1 or n != ov,
    }
    return table.get(cond)


def _branch_target(operands: str) -> Optional[int]:
    """Only a decoded final address is a target. TBZ also has a hex bit index."""
    token = operands.rsplit(',', 1)[-1].strip()
    return int(token, 16) if re.fullmatch(r'0x[0-9a-fA-F]+', token) else None


def extract_addr(operands: str) -> Optional[int]:
    best: Optional[int] = None
    for m in re.finditer(r"0x[0-9a-fA-F]+", operands):
        try:
            v = int(m.group(0), 16)
        except ValueError:
            continue
        if v < 0x10000:
            continue
        if best is None or v > best:
            best = v
    return best


def format_bytes(b: bytes, width: int = 8) -> str:
    s = " ".join("{:02x}".format(x) for x in b[:width])
    if len(b) > width:
        s += " …"
    return s
