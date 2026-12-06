# refcache: building the command reference

`tools/refcache` is outside the package. CLEAR itself contacts nothing and imports nothing from here; a person runs
these scripts, and the package reads only the index files they write (design section 8).

| Script | What it does | Network |
|---|---|---|
| `fetch.py --pins pins.toml --out DIR [--only NAME] [--record]` | downloads each pinned source, checks its SHA-256, writes `DIR/_sources/<name>/` and `DIR/LICENCES.md`; with `--record` it only prints each hash (every pin in the shipped `pins.toml` is still empty) and writes nothing | yes: https, `codeload.github.com` and `raw.githubusercontent.com` only |
| `index_cloud.py --source DIR --provider aws\|azure\|gcp --version V --out DIR` | service models to an index | no |
| `index_powershell.py --source DIR --version V --out DIR` | cmdlet pages to an index | no |
| `index_man.py`, `index_wincmd.py` | manual pages and Windows command pages to an index | no |

The output folder is `reference-cache/` (git-ignored, like `_sources/`; a test fails if an index file is tracked
outside `tests/fixtures/`). Point `--reference` at it.

## What is fetched is hostile data

Archives are checked against their pinned hash before anything is written (`--record` is the one way to learn a hash;
read it, then pin it). Only regular files under the pin's `keep` folders are written; a name with `..`, a leading `/`,
a backslash or a control character is skipped; links, devices and oversized files are skipped; sizes and counts are
bounded; nothing is executed or imported. Descriptions are never copied into an index: names and flags only.

## Sources and licences

Read from each repository's own licence file at the pinned commit, 2026-12-06.

| Source | Licence as found | Used for |
|---|---|---|
| `MicrosoftDocs/PowerShell-Docs` | `LICENSE.md` is CC-BY-4.0; `LICENSE-CODE.md` is the MIT licence for code | cmdlet names, aliases, parameters |
| `MicrosoftDocs/windowsserverdocs` | `LICENSE` is CC-BY-4.0; `LICENSE-CODE` the MIT licence for code | Windows command names and parameters |
| `boto/botocore` | Apache-2.0 | AWS operations and parameters |
| `Azure/azure-rest-api-specs` | MIT | Azure REST operations and parameters |
| `googleapis/google-api-python-client` | Apache-2.0 | GCP API methods and parameters |
| `aws/aws-cli` | Apache-2.0 | not used: its hand-written commands are Python, not data |
| `Azure/azure-cli` | MIT | not used: no generated machine-readable command tree was found |
| `tldr-pages/tldr` | CC-BY-4.0 (scripts MIT) | not used: nothing may show that an option exists |
| manual pages of Linux packages, of macOS | differs per package; mixed | not fetched: `index_man.py` reads a folder the person supplies |

Every licence that is used permits what is done here (facts such as names and flags are extracted, no prose is kept,
and the cache is private and never committed). The indexes keep the repository and commit of their source.

## What an index can and cannot say

- `aws`: `aws <service> <operation>` with the options of the operation's input shape, the global options of the
  `aws` command, `--cli-input-json`, `--generate-cli-skeleton` and, where botocore has a paginator, the three
  pagination options. Commands the aws tool writes by hand (`s3`, `configure`, `s3 cp` and the like) and waiters are
  not in the models, so they are not recognised.
- `azure` and `gcp`: these models describe the REST API, not the `az` and `gcloud` command trees, which no source
  here gives in machine-readable form. They are indexed as API operations (product `Azure API`, `GCP API`, shell
  `other`) for the effect rules and for names; an `az` or `gcloud` command line has no reference and is `unverified`.
- The index file is `<product>/<version>.json`, found by the product and version that an incident record says the
  host runs. A PowerShell index describes a PowerShell version, not a Windows one: file it under the operating system's
  product and version (`--product`) for the systems it ships on; CLEAR does not map one to the other.
