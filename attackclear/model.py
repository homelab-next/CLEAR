"""The vocabularies, the errors and the reading of the ATT&CK skeleton. Every check uses these tuples."""

import json
from pathlib import Path

PHASES = ("coordinate", "preserve", "contain", "locate", "eradicate", "restore", "verify", "monitor", "handover")
DOMAINS = ("coordination", "endpoint", "identity", "network", "cloud", "data")
EFFECTS = ("read-only", "changes", "destructive")
REVERSIBLE = ("yes", "partly", "no")
GATES = ("none", "approve", "two-person")
CLASSES = ("coordinate", "confirm-record", "responder-access", "preserve-volatile", "preserve-durable", "contain",
           "attacker-visible", "destroys-volatile", "destroys-disk", "locate", "credential-reset", "clean-path",
           "remove", "rebuild", "restore-point", "restore", "return", "lift", "verify", "monitor", "temporary",
           "data-loss", "lockout-check", "handover")
ENTITY_KINDS = ("device", "user", "process", "file", "endpoint", "resource", "persistence", "dataset")
FINDING_STATES = ("compromised", "credential-exposed", "malicious", "persistence-present", "config-changed",
                  "data-accessed", "data-exfiltrated", "data-impacted")
FINDING_RELATIONS = ("on", "logged-on", "connected", "executed")
STANDINGS = ("confirmed", "probable", "suspected", "refuted")
BASES = ("cited", "asserted", "inferred")
ANSWERS = ("yes", "no", "unknown")
QUESTIONS = ("active_harm", "attacker_active", "identity_plane_compromised", "privileged_credential_exposed",
             "management_plane_compromised", "data_left", "regulated_data_involved", "backups_clean",
             "responder_channel_trusted")
ROLES = ("incident-lead", "system-owner", "identity-admin", "network-admin", "cloud-admin", "forensics", "legal",
         "executive")
SOURCE_KINDS = ("ocsf", "json", "hunt-outcome", "log", "report")
STATUSES = ("skeleton", "drafted", "reviewed", "tested", "external")
PERSISTENCE_KINDS = ("scheduled-task", "service", "autostart", "account", "key-or-token", "mfa-device", "app-consent",
                     "mail-rule", "web-shell", "cloud-role", "implant", "other")
DEVICE_FUNCTIONS = ("workstation", "server", "directory", "management", "network-device")
USER_TYPES = ("person", "admin", "service", "break-glass")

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


def is_external(tactics):
    """Whether a technique happens outside the defender's own telemetry."""
    return bool(tactics) and set(tactics) <= EXTERNAL_TACTICS


def same(a, b):
    return a.lower() == b.lower()
