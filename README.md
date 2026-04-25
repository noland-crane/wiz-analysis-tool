# wiz-analysis-tool

A [Claude Code](https://claude.com/claude-code) skill that turns a container image reference and a repo clone into a ranked, LOE-estimated remediation plan for its CVEs — using [Wiz](https://www.wiz.io/) as the vulnerability source.

Given an image like `registry.example.com/myorg/myapp@abc12345`, the skill:

1. Resolves the ref to a Wiz asset and pulls every fixable, runtime-validated CVE (severity MEDIUM+).
2. Walks the repo (Dockerfiles, lockfiles, manifests) to understand how the image is built.
3. Splits findings into base-layer vs app-layer CVEs and proposes remediation options — base image bumps, OS upgrades, lockfile bumps, interpreter migrations, accept-risk, etc. — ranked by level of effort, each with a resolution tally showing how many CVEs it closes.
4. Recommends a combined plan when cheap and expensive options are complementary.

The goal is to collapse the 30–60 minutes an analyst spends triaging a single image into a structured first-pass analysis that a human reviews and acts on.

## Why this exists

Wiz tells you *what* is vulnerable. It does not tell you *how your repo builds the image*, *which of several fix paths is cheapest*, or *which CVEs a given fix actually resolves*. Analysts answer those questions by hand, one image at a time. This skill does the boring parts — the data pull, the base-vs-app split, the per-option tally — and leaves the judgment calls to the human.

## How it works

The skill is split into two parts:

- **`scripts/fetch_resource_vulns.py`** — a Python script that authenticates to the Wiz API, resolves the image ref to a `CONTAINER_IMAGE` asset UUID via `graphSearch`, pulls grouped findings via `GroupedVulnerabilityFindingsTable`, enriches each group with individual CVEs via `VulnerabilityFindings`, and writes a structured JSON file to `./wiz-output/`. It also computes a `summary` block with pre-rolled severity counts, base-vs-app split, and per-component breakdowns so downstream consumers don't re-derive them.

- **`SKILL.md`** — the instructions Claude Code follows when the skill is invoked. It defines a six-step workflow: pull data, summarize, investigate the repo, reason through remediation options, present findings, engage interactively. Includes guardrails (e.g. "don't re-derive counts Python already computed", "verify you're in the right repo before proposing fixes", "count distro-backport patches correctly").

The design choices worth noting:

- **Credentials and venv live in `~/.wiz/`**, not in the repo being analyzed, so the skill works from any working directory.
- **Output lands in the current working directory**, so an analyst running it in a repo clone gets a per-repo audit trail.
- **Queries are scoped to a single Wiz project** via `WIZ_PROJECT_ID`. This is typically how analyst access is partitioned in large Wiz tenants.

## Prerequisites

- **Claude Code** installed ([download](https://claude.com/claude-code)).
- **Python 3.8+** on `PATH`.
- **A Wiz tenant** with API access, and a service account with read permission on vulnerability findings and graph search.
- **A clone of the repo** that builds the image you're analyzing. The skill refuses to propose remediations if it can't find the image in the current directory.

## Install

```bash
# 1. Clone into your Claude skills directory
git clone https://github.com/<you>/wiz-analysis-tool.git ~/.claude/skills/wiz-analysis-tool

# 2. Set up credentials
mkdir -p ~/.wiz
cp ~/.claude/skills/wiz-analysis-tool/.env.example ~/.wiz/.env
chmod 600 ~/.wiz/.env
# then edit ~/.wiz/.env and fill in real values

# 3. Create the shared venv (one-time)
python3 -m venv ~/.wiz/.venv
~/.wiz/.venv/bin/pip install -r ~/.claude/skills/wiz-analysis-tool/requirements.txt
```

## Usage

Inside Claude Code, from a clone of the repo that builds the image:

```
/wiz-analysis-tool registry.example.com/myorg/myapp@abc12345
```

The skill will:

1. Pull CVE data into `./wiz-output/resource_vulns_myapp_abc12345_<timestamp>.json`.
2. Print a per-component severity table.
3. Search the repo for Dockerfiles, manifests, and lockfiles.
4. Present ranked remediation options with resolution tallies.
5. Offer to go deeper on any specific option or CVE.

You can also run the fetch script directly without Claude, if you only want the raw data:

```bash
~/.wiz/.venv/bin/python ~/.claude/skills/wiz-analysis-tool/scripts/fetch_resource_vulns.py \
    registry.example.com/myorg/myapp@abc12345
```

## File layout

```
wiz-analysis-tool/
├── SKILL.md                          # Instructions Claude follows
├── scripts/
│   └── fetch_resource_vulns.py       # Wiz API client + summary computation
├── requirements.txt                  # Python deps (requests, python-dotenv)
├── .env.example                      # Credential template
├── LICENSE                           # MIT
└── README.md                         # This file
```

## Configuration

All four env vars are required. See [`.env.example`](./.env.example) for full context.

| Variable | Purpose |
|----------|---------|
| `WIZ_CLIENT_ID` | OAuth client ID for a Wiz service account |
| `WIZ_CLIENT_SECRET` | OAuth client secret |
| `WIZ_API_URL` | Region-specific GraphQL endpoint (e.g. `https://api.us1.app.wiz.io/graphql`) |
| `WIZ_PROJECT_ID` | UUID of the Wiz project to scope queries to |

## Limitations

- **Tenant-specific query shape.** The GraphQL queries assume the schema of a stock Wiz tenant. If your tenant has custom fields or significantly different RBAC, the queries may need adjustment.
- **Single-project scope.** Queries are hardcoded to a single `WIZ_PROJECT_ID` at a time. Multi-project analysis requires running the skill once per project.
- **Image-ref resolution uses short digests.** The skill matches `@<short-digest>` suffixes against `graphSearch`. If your tenant uses a different ref convention, `resolve_asset()` in the script is where to look.
- **No test suite.** This was built iteratively against a real analyst workflow rather than TDD. Suggestions welcome.

## License

MIT — see [LICENSE](./LICENSE).

## Attribution

Developed during my work as a security analyst as a tool to speed up per-image vulnerability triage. Sanitized and open-sourced to share the approach; the code here contains no employer-specific identifiers, project UUIDs, or image refs.
