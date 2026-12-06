"""The design's example answered: the request for removing the planted task of the example, and a research folder with
three invented captures. All of it is invented."""

import tomllib
from pathlib import Path

import example
from attackclear import answer, procedure, record, request, tomlout
from attackclear.library import Library

FOLDER = Path(__file__).parent / "fixtures" / "research"
TASK = "persistence:scheduled-task/\\exampleupdater@fs-02"
ACTION = "remove-scheduled-task"
KEY = "remove-scheduled-task/exampleos-server/12.4"
CAPTURES = ("vendor.txt", "authority.txt", "forum.txt")
TECHNIQUES = [{"id": "T1053.005", "name": "Scheduled Task"}]


def record_data():
    """The example's record, saying who makes the server's system."""
    data = example.record()
    data["product"] = [{"id": "sw1", "name": "ExampleOS Server", "version": "12.4", "vendor": "examplesoft",
                        "role": "operating-system", "about": ["d2"], "basis": "asserted", "by": "responder-one"}]
    return data


def asked(library=None):
    library = library or Library()
    made = record.Record(record_data())
    return request.build(KEY, library.actions[ACTION], procedure.facts(made, TASK), TECHNIQUES,
                         request.load_rules(library.data_dir))


def provenance():
    return tomllib.loads((FOLDER / "provenance.toml").read_text(encoding="utf-8"))["source"]


def answered(asked_):
    text = (FOLDER / "answer.toml").read_text(encoding="utf-8")
    return tomllib.loads(text.replace("@REQUEST@", asked_["id"]).replace("@SHA256@", asked_["sha256"]))


def folder(root, asked_, answer_=None, captures=None, rows=None):
    """root/<request id>/ as a researcher returns it. captures: {file name: text} in place of the fixture's;
    rows: provenance rows in place of the fixture's."""
    out = Path(root) / asked_["id"]
    out.mkdir(parents=True)
    rows = provenance() if rows is None else rows
    for n, name in enumerate(CAPTURES):
        source = FOLDER / name
        if captures and name in captures:
            source = Path(root) / name
            source.write_text(captures[name], encoding="utf-8")
        row = provenance()[n]
        answer.capture(out, source, row["url"], row["retrieved"], row["retrieved_by"], row["publisher"], row["title"])
    (out / "provenance.toml").write_text(tomlout.dumps({"source": rows}), encoding="utf-8")
    write(out, answered(asked_) if answer_ is None else answer_)
    return out


def write(out, answer_):
    (Path(out) / "answer.toml").write_text(tomlout.dumps(answer_), encoding="utf-8")
