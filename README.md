# wiz-analysis-tool

A [Claude Code](https://claude.com/claude-code) skill that turns a container image reference and a repo clone into a ranked, LOE-estimated remediation plan for its CVEs — using [Wiz](https://www.wiz.io/) as the vulnerability data source. 

Given an image like `registry.example.com/myorg/myapp@abc12345`, the skill:

1. Resolves the ref to a Wiz asset and pulls every fixable, runtime-validated CVE (severity MEDIUM+).
2. Analyzes the repo (Dockerfiles, lockfiles, manifests) to understand how the image is built.
3. Splits findings into base-layer vs app-layer CVEs and proposes remediation options — base image bumps, OS upgrades, lockfile bumps, interpreter migrations, accept-risk, etc. Each remediation option is ranked by level of effort, each with a resolution tally showing how many CVEs it closes.

The goal is to collapse the 30–60 minutes an analyst spends triaging a single image into a structured first-pass analysis that a human reviews and acts on. Additionally this tool empowers analysts to do a first pass before "tossing over the fence" to the engineering team. 

## Why Use this skill? 

Wiz tells you *what* is vulnerable. It does not tell you *how your repo builds the image*, *which of several fix paths is cheapest*, or *which CVEs a given fix actually resolves*. Analysts and engineers answer those questions by hand, one image at a time. This skill does the hard and tedious parts  and leaves the judgment calls to the human.

## How it works

The skill is split into two parts:

- **`scripts/fetch_resource_vulns.py`** — a Python script that authenticates to the Wiz API, resolves the image ref to a `CONTAINER_IMAGE` asset UUID via `graphSearch`, pulls grouped findings via `GroupedVulnerabilityFindingsTable`, enriches each group with individual CVEs via `VulnerabilityFindings`, and writes a structured JSON file to `./wiz-output/`. It also computes a `summary` block with pre-rolled severity counts, base-vs-app split, and per-component breakdowns.

- **`SKILL.md`** — the instructions Claude Code follows when the skill is invoked. It defines a six-step workflow: pull data, summarize, investigate the repo, reason through remediation options, present findings, engage interactively. Includes guardrails (e.g. "don't re-derive counts the Python script already computed", "verify you're in the right repo before proposing fixes", "count distro-backport patches correctly").

The design choices worth noting:

- **Credentials and venv live in `~/.wiz/`**, not in the repo being analyzed, so the skill works from any working directory.
- **Output lands in the current working directory**, so an analyst running it in a repo clone gets a per-repo audit trail.

## Prerequisites

- **Claude Code** installed ([download](https://claude.com/claude-code)).
- **Python 3.8+**
- **A Wiz tenant** with API access, and a service account with read permission on vulnerability findings and graph search.
- **A clone of the repo** that builds the image you're analyzing. The skill refuses to propose remediations if it can't find the image in the current directory.

## Install

```bash
# 1. Clone into your Claude skills directory
git clone https://github.com/noland-crane/wiz-analysis-tool.git ~/.claude/skills/wiz-analysis-tool

# 2. Set up credentials
mkdir -p ~/.wiz
cp ~/.claude/skills/wiz-analysis-tool/.env.example ~/.wiz/.env
chmod 600 ~/.wiz/.env
# then edit ~/.wiz/.env and fill in real values

# 3. Create the shared venv (one-time). (optional - claude will create a venv if one does not exist)
python3 -m venv ~/.wiz/.venv
~/.wiz/.venv/bin/pip install -r ~/.claude/skills/wiz-analysis-tool/requirements.txt
```

## Usage

Inside Claude Code, from within a clone of the repo that builds the image:

```
/wiz-analysis-tool registry.example.com/myorg/myapp@abc12345
```

The skill will:

1. Pull CVE data into `./wiz-output/resource_vulns_myapp_abc12345_<timestamp>.json`.
2. Print a per-component severity table.
3. Search the repo for Dockerfiles, manifests, and lockfiles.
4. Present ranked remediation options with resolution tallies.
5. Offer to go deeper on any specific option or CVE.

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
- **Single-project scope.** Queries are hardcoded to a single `WIZ_PROJECT_ID` at a time.
- **Image-ref resolution uses short digests.** The skill matches `@<short-digest>` suffixes against `graphSearch`. If your tenant uses a different ref convention, `resolve_asset()` in the script is where to look.

## License

MIT — see [LICENSE](./LICENSE).

## Attribution

Built collaboratively with Claude Code. The design decisions, workflow structure, domain logic, and Wiz-specific query shapes reflect my work as a security analyst; Claude handled a large share of the Python and prose drafting. I reviewed, tested, and iterated on every part.                                               
