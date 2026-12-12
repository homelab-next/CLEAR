"""Write TOML for the one shape a record has; the standard library only reads it.

Top-level values that are text, a whole number, true/false or a list of text; tables of such values; and lists of
tables of such values. Anything else raises TypeError naming the key.
"""

import re

_BARE = re.compile(r"[A-Za-z0-9_-]+")
_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}


def quote(text, key="a text"):
    """One text as a TOML basic string (U+007F escaped); half of a character raises TypeError."""
    return _string(text, key)


def _string(text, key):
    out = []
    for char in text:
        if char in _ESCAPES:
            out.append(_ESCAPES[char])
        elif char < " " or char == "\x7f":
            out.append(f"\\u{ord(char):04X}")
        elif "\ud800" <= char <= "\udfff":
            raise TypeError(f"{key!r} holds half of a character, which TOML cannot hold")
        else:
            out.append(char)
    return f'"{"".join(out)}"'


def _key(key):
    if not isinstance(key, str):
        raise TypeError(f"the key {key!r} is not text")
    return key if _BARE.fullmatch(key) else _string(key, key)


def _value(value, key):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(int(value))
    if isinstance(value, str):
        return _string(value, key)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return f"[{', '.join(_string(item, key) for item in value)}]"
    raise TypeError(f"{key!r} is not text, a whole number, true or false, or a list of text")


def _lines(table):
    return [f"{_key(key)} = {_value(value, key)}" for key, value in table.items()]


def _array_of_tables(value):
    return isinstance(value, list) and bool(value) and all(isinstance(item, dict) for item in value)


def dumps(value):
    """The TOML text of value. Keys keep their order, except that TOML wants every plain value before the first
    table."""
    plain, blocks = {}, []
    for key, item in value.items():
        if isinstance(item, dict):
            blocks.append("\n".join([f"[{_key(key)}]", *_lines(item)]))
        elif _array_of_tables(item):
            blocks += ["\n".join([f"[[{_key(key)}]]", *_lines(table)]) for table in item]
        else:
            plain[key] = item
    head = "\n".join(_lines(plain))
    return "\n\n".join(block for block in [head, *blocks] if block) + "\n"
