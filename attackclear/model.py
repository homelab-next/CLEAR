"""The vocabularies, the errors and the reading of the ATT&CK skeleton. Every check uses these tuples."""

import difflib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .opening import HOLDS, OPENING

PHASES = ("coordinate", "preserve", "contain", "locate", "eradicate", "restore", "verify", "monitor", "handover")
DOMAINS = ("coordination", "endpoint", "identity", "network", "cloud", "data")
EFFECTS = ("read-only", "changes", "destructive")
REVERSIBLE = ("yes", "partly", "no")
GATES = ("none", "approve", "two-person")
CLASSES = ("coordinate", "confirm-record", "responder-access", "preserve-volatile", "preserve-durable", "contain",
           "attacker-visible", "destroys-volatile", "destroys-disk", "locate", "credential-reset", "clean-path",
           "remove", "rebuild", "restore-point", "restore", "put-back", "reestablish", "return", "lift", "verify", "monitor", "temporary",
           "data-loss", "lockout-check", "handover",
           "preserve-logs", "revoke-sessions", "second-reset",
           # design 7.9: looking a procedure up, a person approving it, and reading a product that is missing
           "research", "procedure-approval", "establish")
# what a product named in a record is to the incident (design 7.2)
PRODUCT_ROLES = ("operating-system", "identity-provider", "directory", "mail", "hypervisor", "backup", "application",
                 "network-device", "malware-family", "other")
# how far a source of a procedure is trusted, strongest first (design 7.6)
TRUST = ("local", "vendor", "authority", "established", "community", "refused")
# the roles of a product that says where accounts live
IDENTITY_ROLES = ("identity-provider", "directory")
ENTITY_KINDS = ("device", "user", "process", "file", "endpoint", "resource", "persistence", "dataset")
FINDING_STATES = ("compromised", "credential-exposed", "malicious", "persistence-present", "config-changed",
                  "data-accessed", "data-exfiltrated", "data-impacted")
FINDING_RELATIONS = ("on", "logged-on", "connected", "executed")
STANDINGS = ("confirmed", "probable", "suspected", "refuted")
BASES = ("cited", "asserted", "inferred")
ANSWERS = ("yes", "no", "unknown")
QUESTIONS = ("active_harm", "identity_plane_compromised", "privileged_credential_exposed",
             "management_plane_compromised", "data_left", "backups_clean")
# the answer that costs least to believe wrongly: the only one besides "unknown" that a model's record may give. Here and
# not only in the rules file, so that no rules file widens what a model may say.
CAUTIOUS = {q: "no" if q == "backups_clean" else "yes" for q in QUESTIONS}
ROLES = ("incident-lead", "system-owner", "identity-admin", "network-admin", "cloud-admin", "forensics", "legal",
         "executive", "public-affairs", "hr", "provider")
SOURCE_KINDS = ("ocsf", "json", "hunt-outcome", "log", "report", "capture", "reference")
# what a step of a procedure can be that a responder must not be talked into (design 7.7)
DANGER = ("wipe", "fetch-and-run", "obscured", "weakens-defence", "grants-access", "boot-or-firmware",
          "outside-subject")
# what has become of the procedure of a key
PROCEDURE_STATES = ("needed", "proposed", "refused", "checked", "approved", "proven", "tested", "stale")
# the shell a command of a procedure is written for
SHELLS = ("posix", "cmd", "powershell", "aws", "az", "gcloud", "other")
STATUSES = ("skeleton", "drafted", "reviewed", "tested", "external")
# what a dataset is: data to restore, or the recovery copies (backups, shadow copies) that restoring comes from
DATASET_KINDS = ("data", "recovery")
PERSISTENCE_KINDS = ("scheduled-task", "service", "autostart", "account", "key-or-token", "mfa-device", "app-consent",
                     "mail-rule", "web-shell", "cloud-role", "implant", "other")
DEVICE_FUNCTIONS = ("workstation", "server", "directory", "management", "network-device")
USER_TYPES = ("person", "admin", "service", "break-glass")
STRATEGIES = ("contain-first", "scope-first")
# the incident types of NIST SP 800-61r3 RS.MA-03.R1, and an insider
CATEGORIES = ("data-breach", "ransomware", "account-takeover", "denial-of-service", "insider", "other")
DECLARED_STATUS = ("declared", "contained", "recovered", "closed")
# the risk factors of RS.MA N2, each with its words from the least to the most worrying; rules/severity.toml scores them
RISK = {"asset_criticality": ("low", "moderate", "high", "critical"),
        "functional_impact": ("none", "low", "moderate", "high"),
        "data_impact": ("none", "low", "moderate", "high"),
        "stage": ("early", "middle", "late"),
        "actor": ("opportunistic", "targeted", "advanced"),
        "recoverability": ("regular", "supplemented", "extended", "not-recoverable")}
PROTECTED_KINDS = ("user", "device", "resource", "endpoint")

SECTIONS = ("summary", "mitigations", "residue", "uses", "implies", "locate", "harden", "assess", "blind", "sources")

EXTERNAL_TACTICS = frozenset({"reconnaissance", "resource-development"})


class UnknownTechnique(LookupError):
    pass


class UnknownAction(LookupError):
    pass


class UnknownSection(ValueError):
    pass


class UnknownPlatform(ValueError):
    pass


class UnknownBinding(ValueError):
    pass


class ModuleRejected(ValueError):
    """A written file that fails its checks: it is not served."""


class RecordRejected(ValueError):
    """An incident record that fails its checks: it is not planned."""


class BadLocator(ValueError):
    pass


class PlanConflict(ValueError):
    """The rules order steps in a circle; the message names the nodes and the rules."""


class PlanRejected(ValueError):
    """A plan that fails lint: it is not returned."""


def load_attack(data_dir):
    """The generated skeletons, keyed by technique ID."""
    found = {}
    for path in sorted(Path(data_dir, "attack").glob("*.json")):
        if not path.name.startswith("_"):
            found[path.stem] = json.loads(path.read_text(encoding="utf-8"))
    return found


def nearest_technique(asked, numbers):
    """The live technique ID most likely meant by another spelling, or None."""
    guess = asked.strip().upper()[:20]
    match = re.fullmatch(r"(T\d{4})\.(\d{1,3})", guess)
    if match:
        guess = f"{match[1]}.{match[2].zfill(3)}"
    if guess in numbers:
        return guess
    close = difflib.get_close_matches(guess, list(numbers), n=1, cutoff=0.5)
    return close[0] if close else None


def is_external(tactics):
    """Whether a technique happens outside the defender's own telemetry."""
    return bool(tactics) and set(tactics) <= EXTERNAL_TACTICS


def same(a, b):
    return a.lower() == b.lower()


class ProcedureRejected(ValueError):
    """A research folder, an answer or an approval that is not taken."""


@dataclass
class Action:
    """One action file, as it says it."""

    id: str
    author: str
    title: str
    phase: str
    domain: str
    target: str
    classes: list
    effect: str
    reversible: str
    approver: str
    do: str
    visible: bool
    platforms: list
    rollback: str = ""
    needs: list = field(default_factory=list)
    breaks: str = ""
    verify: str = ""
    visible_how: str = ""
    sha256: str = ""


@dataclass
class Response:
    """A technique's written response module."""

    author: str = ""
    residue: str = ""
    blind: str = ""
    locate: list = field(default_factory=list)
    external: str = ""
    uses: list = field(default_factory=list)
    implies: list = field(default_factory=list)
    harden: list = field(default_factory=list)
    assess: list = field(default_factory=list)
    triage: list = field(default_factory=list)
    # of the file, every action file it names and MITRE's mitigations of the technique (library.py)
    sha256: str = ""


@dataclass
class Technique:
    id: str
    name: str
    description: str
    tactics: list
    platforms: list
    parent: str | None
    subtechniques: list
    detection: dict
    mitigations: list
    response: Response | None = None
    # why a written response is not served; empty when there is none or it is sound
    rejected: list = field(default_factory=list)
    # its reviews and test runs: {"review": [...], "test": [...]}
    records: dict = field(default_factory=dict)
    # the library the technique came from: actions and the other techniques
    library: object = field(default=None, repr=False)

    @property
    def external(self):
        return is_external(self.tactics)

    def lists(self, platform):
        return any(same(platform, p) for p in self.platforms)

    def resolve_platform(self, platform):
        """The asked platform in lower case; None for none. A name no technique has is refused."""
        if platform is None:
            return None
        known = self.library.platforms
        if platform.lower() not in known:
            raise UnknownPlatform(f"unknown platform {str(platform)[:40]!r}; valid: {', '.join(sorted(known.values()))}")
        return platform.lower()

    def uses_for(self, platform=None):
        if self.response is None:
            return []
        return [u for u in self.response.uses if platform is None or same(u["platform"], platform)]

    def written_for(self, platform):
        """Whether the response says anything to do on this platform: an action, or where to triage to."""
        if self.response is None or not self.lists(platform):
            return False
        return bool(self.uses_for(platform) or self.response.triage)

    def refuse_if_rejected(self):
        if self.rejected:
            more = f" (and {len(self.rejected) - 3} more)" if len(self.rejected) > 3 else ""
            raise ModuleRejected(f"the response of {self.id} is rejected, run clearplan check: "
                                 f"{'; '.join(p[:200] for p in self.rejected[:3])}{more}")

    def section(self, name, platform=None, binding=None):
        """One section. With a binding (library.binding(name)) each use says how it is done there."""
        if name not in SECTIONS:
            raise UnknownSection(f"unknown section {str(name)[:40]!r}; valid: {', '.join(SECTIONS)}")
        platform = self.resolve_platform(platform)
        if name == "summary":
            return self._summary()
        if name == "mitigations":
            return "\n".join(f"{m['id']} {m['name']}: {m['description']}" for m in self.mitigations) \
                or "MITRE lists no mitigation"
        if platform and not self.lists(platform):
            return f"not covered: {self.id} does not list {platform}"
        self.refuse_if_rejected()
        if self.response is None:
            return f"not written: no response module for {self.id}"
        if self.response.external:
            return self.response.external if name == "uses" else "external: see the uses section"
        if platform and not self.written_for(platform):
            return f"not covered: no written response for {platform}"
        text = self._uses(platform, binding) if name == "uses" else getattr(self, f"_{name}")()
        return text or f"not written: the response of {self.id} has no {name}"

    def _named(self, number):
        return f"{number} {self.library.skeletons.get(number, {}).get('name', '')}"

    def _summary(self):
        lines = [f"{self.id} {self.name}", f"tactics: {', '.join(self.tactics)}",
                 f"platforms: {', '.join(self.platforms)}"]
        if self.parent:
            lines.append(f"parent: {self.parent}")
        if self.subtechniques:
            lines.append(f"sub-techniques: {', '.join(self.subtechniques)}")
        return "\n".join([*lines, self.description.split("\n\n")[0]])

    def _uses(self, platform, binding):
        lines = [f"- if {t['if']}: see {self._named(t['then'])}" for t in self.response.triage]
        uses = self.uses_for(platform)
        if uses:
            # the fixed opening stands before step 1, the same for every technique (opening.py)
            lines += OPENING
        for number, use in enumerate(uses, 1):
            lines += [f"{number}. [{use['platform']}] {use['action']} on {use['target']}: "
                      f"{self.library.actions[use['action']].title}",
                      f"   why: {use['why']}", f"   basis: {use['basis']}"]
            if use.get("when"):
                lines.append(f"   when: {', '.join(use['when'])}")
            if binding is not None:
                lines.append(_how(binding, use["action"]))
        return "\n".join(lines)

    def _residue(self):
        return self.response.residue

    def _blind(self):
        return self.response.blind

    def _implies(self):
        """The section, with what the opening holds standing first when there is anything to condition."""
        return "\n".join(implies_lines(self.response))

    def _locate(self):
        return "\n".join(self._named(number) for number in self.response.locate)

    def _harden(self):
        names = {m["id"]: m["name"] for m in self.mitigations}
        return "\n".join(f"- {h['mitigation']} {names[h['mitigation']]}: {h['weakness']}" for h in self.response.harden)

    def _assess(self):
        return "\n".join(f"- {a['claim']}" for a in self.response.assess)

    def _sources(self):
        """What the uses rest on."""
        names = {f"mitigation:{m['id']}": m["name"] for m in self.mitigations}
        notes = {**names, "writer": "the writer's own judgement, no outside source"}
        return "\n".join(f"- {basis}" + (f" {notes[basis]}" if basis in notes else "")
                         for basis in sorted({u["basis"] for u in self.response.uses}))


def implies_lines(response):
    """The lines of the section `implies`, with what the opening holds standing first when there is anything to
    condition (opening.py). A response with no `implies` written gets nothing added: it has no content to condition.
    """
    found = [f"- {i['finding']} of {i['about']} when {i['given']}: {i['why']}" for i in response.implies]
    return ([HOLDS, ""] + found) if found else found


def _how(binding, action):
    entry = binding.get("action", {}).get(action)
    if entry is None:
        return "   how: not available here"
    parts = [entry["how"], f"approver: {entry['approver']}", f"automated: {'yes' if entry['automated'] else 'no'}"]
    if entry.get("window"):
        parts.append(f"window: {entry['window']}")
    return f"   how: {'; '.join(parts)}"
