"""Who a person is comes from the host: a principal is person:NAME, model:NAME or persona:NAME (a simulated seat).

The library has no sign-in and never asks the machine who is at the keyboard. It applies its own rules to the principal
it is given: a model does not confirm a record or approve a procedure. It does not check that the principal is real:
that is the host's seat system. A bare name, as every record written before this holds, is a kind not stated and is left as
written; it is never taken for a person's.
"""

import re
import unicodedata

KINDS = ("person", "model", "persona")


# letters of other scripts that look like a letter of ours: one person's name is one name, however it is spelled
CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ɡ": "g", "һ": "h", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "ο": "o", "α": "a", "ν": "v", "ι": "i",
    "ρ": "p", "τ": "t", "κ": "k", "χ": "x", "υ": "u", "ε": "e", "ℓ": "l"})
_PREFIX = re.compile(r"[A-Za-z][A-Za-z0-9 _-]{0,24}")


def parse(text):
    """(the kind, the name): the kind is None for a name written bare, "invalid" for a prefix that is no kind. The kind
    is read whatever its case or spacing (Model:x, model :x)."""
    text = str(text).strip()
    kind, colon, name = text.partition(":")
    folded = unicodedata.normalize("NFKC", kind).strip().casefold()
    if colon and folded in KINDS:
        return folded, name.strip()
    if colon and _PREFIX.fullmatch(unicodedata.normalize("NFKC", kind).strip()):
        return "invalid", name.strip()
    return None, text


def name_of(text):
    return parse(text)[1]


def kind_of(text):
    return parse(text)[0]


def sound(text):
    """Whether this is a name, in the sense of 'a person's name': printable, not empty, not long."""
    name = name_of(text)
    return bool(name) and kind_of(text) != "invalid" and len(str(text).strip()) <= 100 \
        and str(text).strip().isprintable()


def identity(text):
    """One name for one person, whatever the spelling: the kind taken off, NFKC, look-alike letters of other scripts
    read as ours, case and punctuation gone. The planner, the linter and the approvals all use this and nothing else."""
    folded = unicodedata.normalize("NFKC", name_of(text)).translate(CONFUSABLE)
    return re.sub(r"[\W_]+", "", folded.casefold())


def mixed_script(text):
    """Whether the letters of a name come from more than one script: a way to write one name that is not ours."""
    scripts = {unicodedata.name(c, "?").split()[0] for c in name_of(text) if c.isalpha()}
    return len(scripts) > 1


def same(one, other):
    """Whether two principals name one person, however each is written: letters and digits, whatever the case."""
    return bool(identity(one)) and identity(one) == identity(other)
