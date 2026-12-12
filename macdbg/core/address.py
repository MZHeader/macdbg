"""Resolve navigation addresses without evaluating code in the target."""
import re


class UnknownSymbol(ValueError):
    """A symbolic name that may resolve when another image loads."""


def resolve(debugger, expression, *, frame=None):
    text = str(expression).strip()
    if not text:
        raise ValueError("Enter an address, symbol, or register.")
    offset = 0
    suffix = re.search(r"\s*([+-])\s*(0[xX][0-9a-fA-F]+|\d+)$", text)
    if suffix and suffix.start() > 0:
        offset = int(suffix[2], 16 if suffix[2].lower().startswith('0x') else 10) * (-1 if suffix[1] == "-" else 1)
        text = text[:suffix.start()].strip()
    try:
        address = int(text, 0)
        candidates = [(address, text)]
    except ValueError:
        if frame is None:
            frame = debugger.frame()
        token = text.removeprefix("$").lower()
        if frame and re.fullmatch(r"(?:[wx](?:[12]?\d|30|zr)|w?sp|fp|lr|pc)", token):
            from .registers import read_unsigned
            value = read_unsigned(frame, token)
            if value is None:
                raise ValueError(f"{token} is unavailable in this frame.")
            candidates = [(value, text)]
        elif frame and frame.FindRegister(token).IsValid():
            raise ValueError("Use an integer address register.")
        else:
            target = debugger.target
            if not target or not target.IsValid():
                raise ValueError("No target loaded.")
            module_name, separator, name = text.partition("!")
            if not separator:
                name, module_name = text, ""
            candidates = []
            for contexts in (target.FindFunctions(name), target.FindSymbols(name)):
                for index in range(contexts.GetSize()):
                    context = contexts.GetContextAtIndex(index)
                    spec = context.GetModule().GetFileSpec()
                    module = spec.GetFilename() or ""
                    if module_name and module_name not in (module, str(spec)):
                        continue
                    function = context.GetFunction()
                    symbol = context.GetSymbol()
                    item = function if function.IsValid() else symbol
                    if not item.IsValid():
                        continue
                    address = item.GetStartAddress().GetLoadAddress(target)
                    if address != (1 << 64) - 1:
                        candidates.append((address, "{}!{}".format(module, item.GetName() or name)))
    result = {}
    for address, label in candidates:
        address += offset
        if not 0 <= address < (1 << 64):
            raise ValueError("Address is outside the 64-bit address space.")
        result.setdefault(address, {"addr": hex(address), "label": label})
    if not result:
        if offset or text.startswith('$') or re.match(r'^[+-]?\d', text):
            raise ValueError("Invalid register, address or unresolved offset.")
        raise UnknownSymbol("No match. Use a symbol, $register, or address with an optional +/- offset.")
    return list(result.values())
