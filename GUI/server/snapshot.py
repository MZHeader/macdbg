"""Turn core render data (DisasmRow, RegRow, raw bytes) into JSON-serialisable
dicts the web frontend renders. Mirrors what the Tk panes drew."""
from __future__ import annotations

from typing import List

from macdbg.core.address import code_location
from .syntax import mnemonic_class, operand_spans


def _gutter_cols(row) -> List[List[str]]:
    """4 [char, class] pairs for the branch-arrow gutter."""
    gutter = (getattr(row, "gutter", None) or "    ")[:4].ljust(4)
    classes = ["g"] * 4
    for span in (getattr(row, "gutter_styles", None) or []):
        try:
            a, e, style = span
        except (ValueError, TypeError):
            continue
        cls = "g-taken" if "5fd75f" in style else ("g-not" if "ff5f5f" in style else "g")
        for c in range(max(0, a), min(4, e)):
            classes[c] = cls
    return [[gutter[c], classes[c]] for c in range(4)]


def disasm_json(rows) -> List[dict]:
    out = []
    for r in rows:
        out.append({
            "addr": r.addr,
            "gutter": _gutter_cols(r),
            "bp": bool(r.has_breakpoint),
            "bp_on": bool(r.bp_enabled),
            "pc": bool(r.is_pc),
            "bytes": " ".join("{:02x}".format(b) for b in r.raw[:4]),
            "mn": r.mnemonic,
            "mn_cls": mnemonic_class(r.mnemonic),
            "ops": operand_spans(r.operands),
            "hint": r.inline_hint or "",
            "comment": r.comment or "",
            "note": r.user_comment or "",
            "func": r.function_head or "",
        })
    return out


def regs_json(rows) -> List[dict]:
    return [{"name": r.name, "value": r.value, "changed": bool(r.changed),
             "annot": r.annotation or "",
             **({"string": r.string} if r.string is not None else {})} for r in rows]
