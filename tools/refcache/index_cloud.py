#!/usr/bin/env python3
"""Cloud API models -> a clear-reference/1 index (design 8.2 to 8.4). Offline; reads a folder that fetch.py wrote.

    AWS     botocore/data/<service>/<api version>/service-2.json (and paginators-1.json): `aws <service> <operation>`
            with the options the input shape names
    Azure   specification/<service>/resource-manager/**/*.json (OpenAPI): the operations and their parameters
    GCP     googleapiclient/discovery_cache/documents/<service>.<version>.json: the methods and their parameters

Names and flags are facts and are kept; descriptions are somebody's copyright and are never read into the index. Azure
and GCP models describe the REST API, not the `az` and `gcloud` command trees, so those two are indexed as API
operations (shell "other") and never stand in for the command line tools. Services come from core.toml.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from attackclear import reference  # noqa: E402

BUILT_WITH = "refcache/1"
MAX_FILE = 60_000_000
_SPECIAL = re.compile("[A-Z]{2,}s$")
_FIRST = re.compile("(.)([A-Z][a-z]+)")
_NUMBER = re.compile("([a-z])([0-9]+)")
_END = re.compile("([a-z0-9])([A-Z])")
# the aws command's own options, which no service model holds
AWS_GLOBAL = ("--debug", "--endpoint-url", "--no-verify-ssl", "--no-paginate", "--output", "--query", "--profile",
              "--region", "--version", "--color", "--no-sign-request", "--ca-bundle", "--cli-read-timeout",
              "--cli-connect-timeout", "--cli-binary-format", "--no-cli-pager", "--cli-auto-prompt",
              "--no-cli-auto-prompt")
AWS_VALUELESS = ("--debug", "--no-verify-ssl", "--no-paginate", "--version", "--no-sign-request", "--no-cli-pager",
                 "--cli-auto-prompt", "--no-cli-auto-prompt")
AWS_OPERATION = (("--cli-input-json", True), ("--cli-input-yaml", True), ("--generate-cli-skeleton", True))
AWS_PAGES = ("--starting-token", "--max-items", "--page-size")
AWS_ALIAS = {"s3api": "s3"}      # the command name and the name of the model's folder


def xform(name, sep="-"):
    """botocore's own rule for turning an operation or member name into a command line one."""
    if sep in name:
        return name
    if _SPECIAL.search(name):
        matched = _SPECIAL.search(name).group()
        name = name[:-len(matched)] + sep + matched.lower()
    first = _FIRST.sub(r"\1" + sep + r"\2", name)
    second = _NUMBER.sub(r"\1" + sep + r"\2", first)
    return _END.sub(r"\1" + sep + r"\2", second).lower()


def _json(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE:
        return None
    try:
        return json.loads(path.read_bytes().decode("utf-8"))
    except (ValueError, RecursionError):
        return None


class _Seen:
    """What was read, so that source_sha256 says which files an index was built from."""

    def __init__(self, root):
        self.root, self.parts = Path(root), []

    def json(self, path):
        data = _json(path)
        if data is not None:
            self.parts.append([Path(path).relative_to(self.root).as_posix(),
                               hashlib.sha256(Path(path).read_bytes()).hexdigest()])
        return data

    def digest(self):
        return hashlib.sha256(json.dumps(sorted(self.parts)).encode()).hexdigest()


def _pin(root):
    pin = _json(Path(root) / "_pin.json")
    return {"repository": pin.get("repo"), "commit": pin.get("commit")} if pin else {"repository": None,
                                                                                     "commit": None}


def _leading_word(name):
    word = re.match(r"[A-Za-z][a-z0-9]*|[A-Z]+(?![a-z])", name.rpartition("_")[2])
    return word.group() if word else ""


def effect_of(effects, shell, method, name):
    """(effect, "rule"): by the HTTP method where it says something (GET, HEAD, DELETE), else by the operation's
    leading word, else by the method, else "changes"; the stricter of method and word where both say something."""
    by_method = effects["method"].get((method or "").upper())
    by_word = effects["verb"].get((shell, _leading_word(name).casefold()))
    if by_method and by_method != "changes":
        found = [by_method] + ([by_word] if by_word else [])
    else:
        found = [by_word or by_method or "changes"]
    return max(found, key=reference.EFFECT_ORDER.index), "rule"


def _option(name, takes_value=True, aliases=()):
    return {"name": name, "aliases": list(aliases), "takes_value": takes_value}


def _core(core, platform):
    return sorted({row["name"] for row in core.get("package", []) if row["platform"] == platform})


def _aws(root, core, effects, seen):
    commands = []
    for service in _core(core, "aws"):
        folder_name = AWS_ALIAS.get(service, service)
        versions = sorted(p for p in (root / "botocore" / "data" / folder_name).glob("*/service-2.json"))
        if not versions:
            continue
        path = versions[-1]
        model = seen.json(path)
        if not isinstance(model, dict):
            continue
        pages = seen.json(path.with_name("paginators-1.json")) or {}
        paged = set((pages.get("pagination") or {}) if isinstance(pages, dict) else ())
        ops = []
        shapes = model.get("shapes") if isinstance(model.get("shapes"), dict) else {}
        operations = model.get("operations") if isinstance(model.get("operations"), dict) else {}
        for name, op in sorted(operations.items()):
            shape = ((op.get("input") or {}).get("shape")) if isinstance(op, dict) and isinstance(
                op.get("input") or {}, dict) else None
            found = shapes.get(shape) if isinstance(shape, str) else None
            members = found.get("members") if isinstance(found, dict) else None
            members = members if isinstance(members, dict) else {}
            options = {}
            for member, spec in members.items():
                if not isinstance(spec, dict) or not isinstance(member, str):
                    continue            # a model that is not shaped as one says nothing of this member
                flag = "--" + xform(member)
                spec_shape = spec.get("shape")
                held = shapes.get(spec_shape) if isinstance(spec_shape, str) else None
                kind = held.get("type") if isinstance(held, dict) else None
                if kind == "boolean":
                    options[flag], options["--no-" + xform(member)] = _option(flag, False), \
                        _option("--no-" + xform(member), False)
                else:
                    options[flag] = _option(flag)
            for flag, value in AWS_OPERATION:
                options.setdefault(flag, _option(flag, flag != "--generate-cli-skeleton"))
            if name in paged:
                options.update({flag: _option(flag) for flag in AWS_PAGES})
            effect, by = effect_of(effects, "aws", ((op.get("http") or {}).get("method")) if isinstance(op, dict)
                                   else None, name)
            ops.append({"name": xform(name), "shell": "aws", "aliases": [], "effect": effect, "effect_by": by,
                        "options": [options[k] for k in sorted(options)], "sub": [],
                        "source_at": f"{path.relative_to(root).as_posix()}#{name}"})
        commands.append({"name": service, "shell": "aws", "aliases": [], "effect": "unknown", "effect_by": "unknown",
                         "options": [], "sub": sorted(ops, key=lambda o: o["name"]),
                         "source_at": path.parent.relative_to(root).as_posix()})
    root_entry = {"name": "aws", "shell": "aws", "aliases": [], "effect": "unknown", "effect_by": "unknown",
                  "options": [_option(flag, flag not in AWS_VALUELESS) for flag in sorted(AWS_GLOBAL)],
                  "sub": commands, "source_at": "the options of the aws command itself"}
    return [root_entry] if commands else []


def _walk_openapi(path, root, effects, seen):
    spec = seen.json(path)
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return []
    shared = spec.get("parameters") if isinstance(spec.get("parameters"), dict) else {}
    out = []
    for route, methods in sorted(spec["paths"].items()):
        for method, op in sorted((methods or {}).items() if isinstance(methods, dict) else ()):
            if method.lower() not in ("get", "put", "post", "delete", "patch", "head") or not isinstance(op, dict) \
                    or not isinstance(op.get("operationId"), str):
                continue
            names = set()
            for param in op.get("parameters", []) or []:
                if isinstance(param, dict) and "$ref" in param:
                    ref = str(param["$ref"])
                    param = shared.get(ref.rpartition("/")[2]) if ref.startswith("#/parameters/") else None
                if isinstance(param, dict) and isinstance(param.get("name"), str) and param.get("in") != "body":
                    names.add(param["name"])
            effect, by = effect_of(effects, "other", method, op["operationId"])
            out.append({"name": op["operationId"], "shell": "other", "aliases": [], "effect": effect,
                        "effect_by": by, "options": [_option(n) for n in sorted(names)], "sub": [],
                        "source_at": f"{path.relative_to(root).as_posix()}#{op['operationId']}"})
    return out


def _azure(root, core, effects, seen):
    out = {}
    for service in _core(core, "azure"):
        for path in sorted((root / "specification" / service).glob("**/*.json")):
            if "resource-manager" in path.parts and "examples" not in path.parts:
                for entry in _walk_openapi(path, root, effects, seen):
                    out.setdefault(entry["name"], entry)
    return [out[k] for k in sorted(out)]


def _walk_discovery(resources, root, path, effects, out):
    for _, resource in sorted((resources or {}).items()):
        if not isinstance(resource, dict):
            continue
        for _, method in sorted((resource.get("methods") or {}).items()):
            if isinstance(method, dict) and isinstance(method.get("id"), str):
                effect, by = effect_of(effects, "other", method.get("httpMethod"), method["id"].rpartition(".")[2])
                params = method.get("parameters") if isinstance(method.get("parameters"), dict) else {}
                out.append({"name": method["id"], "shell": "other", "aliases": [], "effect": effect, "effect_by": by,
                            "options": [_option(n) for n in sorted(params)], "sub": [],
                            "source_at": f"{path.relative_to(root).as_posix()}#{method['id']}"})
        _walk_discovery(resource.get("resources"), root, path, effects, out)


def _gcp(root, core, effects, seen):
    out = []
    for service in _core(core, "gcp"):
        for path in sorted((root / "googleapiclient" / "discovery_cache" / "documents").glob(f"{service}.*.json")):
            doc = seen.json(path)
            if isinstance(doc, dict):
                _walk_discovery({"": {"methods": doc.get("methods"), "resources": doc.get("resources")}}, root,
                                path, effects, out)
    return sorted({e["name"]: e for e in out}.values(), key=lambda e: e["name"])


PROVIDERS = {"aws": (_aws, "AWS", "aws"), "azure": (_azure, "Azure API", "azure-api"),
             "gcp": (_gcp, "GCP API", "gcp-api")}


def build(source_dir, provider, version, core=None, effects=None):
    """The index of one provider's models in source_dir. core: the table of core.toml (the shipped one when None);
    effects: reference.effects_from of effects.toml (the shipped one when None). Deterministic."""
    if provider not in PROVIDERS:
        raise ValueError(f"provider is one of {', '.join(PROVIDERS)}")
    core = reference.shipped("core") if core is None else core
    effects = reference.load_effects() if effects is None else effects
    root = Path(source_dir)
    seen = _Seen(root)
    walker, product, platform = PROVIDERS[provider]
    commands = walker(root, core, effects, seen)
    return {"schema": reference.SCHEMA, "platform": platform, "product": product, "version": str(version),
            "source": _pin(root), "source_sha256": seen.digest(), "level": "core", "built_with": BUILT_WITH,
            "commands": commands}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="build a cloud index from fetched models")
    ap.add_argument("--source", required=True)
    ap.add_argument("--provider", required=True, choices=sorted(PROVIDERS))
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", required=True, help="the folder of indexes: <out>/<product>/<version>.json")
    args = ap.parse_args(argv)
    index = build(args.source, args.provider, args.version)
    target = Path(args.out, reference.slug(index["product"]), f"{reference.slug(index['version'])}.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(index, sort_keys=True, indent=1) + "\n", encoding="utf-8")
    print(f"{target}: {len(index['commands'])} top-level entries")


if __name__ == "__main__":
    main()
