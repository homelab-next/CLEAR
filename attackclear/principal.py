"""Who a person is comes from the host: a principal is person:NAME, model:NAME or persona:NAME (a simulated seat).

The library has no sign-in and never asks the machine who is at the keyboard. It applies its own rules to the principal
it is given: a model does not confirm a record or approve a procedure. It does not check that the principal is real: that
is the host's seat system. A bare name, as every record written before this holds, is a kind not stated and is left as
written; it is never taken for a person's.
"""

import re
import unicodedata

KINDS = ("person", "model", "persona")


def parse(text):
    """(the kind, the name): the kind is None for a name written bare."""
    kind, colon, name = str(text).strip().partition(":")
    return (kind, name.strip()) if colon and kind in KINDS else (None, str(text).strip())


def name_of(text):
    return parse(text)[1]


def kind_of(text):
    return parse(text)[0]


def sound(text):
    """Whether this is a name, in the sense of 'a person's name': printable, not empty, not long."""
    name = name_of(text)
    return bool(name) and len(str(text).strip()) <= 100 and str(text).strip().isprintable()


def same(one, other):
    """Whether two principals name one person, however each is written: letters and digits, whatever the case."""
    def norm(text):
        return re.sub(r"[\W_]+", "", unicodedata.normalize("NFKC", name_of(text)).casefold())

    return bool(norm(one)) and norm(one) == norm(other)
