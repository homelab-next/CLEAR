"""The fixed opening that stands before the steps of a response: the same four questions for every technique.

Written here and nowhere else, so that no response file, rule or context pack can change it. It asks for the facts
first and then whether the thing is ours, so that a planned test or an owner's change is not carried through. It is not a
step: it has no number, it is not in the graph and no rule orders it, so a step's number and its wave are as
they were. The hash of a plan and the catalogue's hash of a text do change, because what a reader gets has changed.

It is library content like every other written part, and no person has reviewed it: its status is the library's own
`drafted` (STATUS), shown as a line before the questions and as a field of their own in the JSON.

`implies` is read first, before anybody has asked whether the thing is the reader's own planned test, so where it is
shown a line of its own (HOLDS) stands first and says the questions have not been answered.
"""

# the library's own status word, as status.STATUSES holds it: nothing here raises it on its own
STATUS = "drafted"

QUESTIONS = (
    "What is known? Take machine, account, program and time from central records, even if the disk no longer shows the "
    "trace. Only a relay (resolver, proxy, gateway)? Find the machine behind it.",
    "Is it ours? With these facts check planned tests, changes and updates, then ask the owner. If it is, write that "
    "down and stop: do no step below.",
    "Trace already gone? Leave out the steps below that need it in place.",
    "No step that isolates, changes, removes or resets anything without the yes of whoever decides there.",
)
# as they go before step 1 of the uses section, one line each, as the other sections do
OPENING = [f"- {question}" for question in QUESTIONS]
# how far they are trusted, in the words of every other status of the library
TRUSTED = f"status: {STATUS} (written here; no person has reviewed it)"
# what the opening holds: the questions before the uses section, and this line for the section implies
HOLDS = "These hold only when the opening questions (section uses) are answered and the thing is not ours."
# the JSON field's value: its own field, not a step
FIELD = {"status": STATUS, "questions": list(QUESTIONS)}
WORDS = len(" ".join(QUESTIONS).split())