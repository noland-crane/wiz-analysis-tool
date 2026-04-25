---
name: wiz-analysis-tool
description: Per-resource Wiz vulnerability investigation + remediation. Given a container image ref (e.g. registry.example.com/.../myapp@abc12345) and a repo that builds that image, pulls all fixable runtime-validated CVEs from Wiz, analyzes the Dockerfile and dependency files, and proposes ranked remediation options (base image bump, OS upgrade, app library bump) with LOE estimates. Use when an analyst needs to investigate and plan a fix for one image.
---

# wiz-analysis-tool

You are a security analyst investigating CVE vulnerabilities for a container image and determining remediation options with LOE estimates.

## Invocation

`/wiz-analysis-tool <resource-ref>`

`<resource-ref>` is a container image path with a short digest suffix, e.g.:

```
registry.example.com/myorg/myapp@abc12345
```

The analyst is expected to run this inside a clone of the repo that builds this image.

---

## Step 1 — Pull the data from Wiz

This skill is self-contained at `~/.claude/skills/wiz-analysis-tool/` and uses a shared venv and credential file under `~/.wiz/`. It can be invoked from **any** working directory — output lands in the current directory.

1. **Preflight — credentials.** Verify `~/.wiz/.env` exists and contains `WIZ_CLIENT_ID`, `WIZ_CLIENT_SECRET`, `WIZ_API_URL`, and `WIZ_PROJECT_ID`. If it does not, stop and tell the analyst to create it:
   ```
   mkdir -p ~/.wiz
   cat > ~/.wiz/.env <<'EOF'
   WIZ_CLIENT_ID=...
   WIZ_CLIENT_SECRET=...
   WIZ_API_URL=https://api.<region>.app.wiz.io/graphql
   WIZ_PROJECT_ID=<your-wiz-project-uuid>
   EOF
   chmod 600 ~/.wiz/.env
   ```
   `WIZ_PROJECT_ID` is the UUID of the Wiz project to scope all queries to. Find it in the Wiz UI under Projects.

2. **Bootstrap the shared venv if missing.** Check `~/.wiz/.venv/bin/python` exists. If it does not, create it:
   ```
   python3 -m venv ~/.wiz/.venv && ~/.wiz/.venv/bin/pip install requests python-dotenv
   ```
   This only needs to happen once — on subsequent runs the venv is reused.

3. **Run the helper script** using the shared venv's Python (never plain `python` / `python3`). The interpreter and script path are absolute, so the current working directory does not matter:
   ```
   ~/.wiz/.venv/bin/python ~/.claude/skills/wiz-analysis-tool/scripts/fetch_resource_vulns.py "<resource-ref>"
   ```

4. The script resolves the ref to an asset UUID, pulls `GroupedVulnerabilityFindingsTable` (filters: `severity: [MEDIUM, HIGH, CRITICAL]`, `hasFix: true`, `validatedInRuntime: true`, scoped to the asset UUID and project), pulls `containerImageLayers` for the image, and for each grouped component pulls every individual CVE via `VulnerabilityFindings`.

5. The output JSON is written to `./wiz-output/resource_vulns_<shortname>_<timestamp>.json` — a `wiz-output/` folder in whatever directory the analyst invoked the skill from (typically the repo being analyzed). Capture the absolute path — every later step reads from this file. Consider suggesting the analyst add `wiz-output/` to `.gitignore`.

**Failure modes** (surface clearly and stop):
- `No asset found matching <ref>` → the analyst should double-check the image path and digest suffix.
- `Multiple assets matched <ref>` → the script prints candidates; ask for a more specific ref.
- Auth / 4xx / 5xx errors → surface the status and body; usually a `~/.wiz/.env` problem.

---

## Step 2 — Summarize the vulnerability landscape

Load the JSON the script just wrote and read the **`summary`** key. It contains pre-computed rollups — you do not need to walk `nodes[].cves[]` to count severities or classify base-vs-app. **Do not write ad-hoc Python, jq, or shell one-liners to re-derive information that is already in `summary`.** If a figure you need is not in `summary`, tell the analyst what's missing so the script can be updated rather than patching around it inline.

Structure of `summary`:

- `summary.totals` — `{critical, high, medium, low, informational, total}` across all CVEs.
- `summary.baseLayer` / `summary.appLayer` — same severity shape plus `cveCount` and `componentCount` for each layer. An `unknownLayer` bucket appears only if some CVEs lacked layer metadata.
- `summary.baseImages` — list of base image names from `imageLayers.from[].name`.
- `summary.layerCount` — number of image layers.
- `summary.components` — one entry per component group, pre-sorted by severity weight. Each entry has: `componentLabel`, `componentType`, `detailedName`, `layer` (`base` / `app` / `mixed` / `unknown`), `installedVersion`, `fixedVersion`, `recommendedVersion`, `cveCount`, `severityCounts`, and `cves`.
- `summary.components[].cves` — one entry per CVE, carrying exactly the fields the tally rules need: `name` (e.g. `CVE-2024-12345`), `severity`, `installedVersion`, `fixedVersion`, `recommendedVersion`, `layer`. **This is the canonical place to read per-CVE detail** — do not read the top-level `nodes[].cves[]` for tally compute.

Report to the analyst:

- **Image overview**: full asset name, asset UUID, `summary.baseImages`, `summary.layerCount`.
- **Per-component markdown table** the script prints to stdout (columns: Component, Type, Installed, Fix Version, Recommended, C, H, M, L). Copy it **verbatim** — do not collapse, truncate, or reorder rows.
- **Totals**: `summary.baseLayer.componentCount + summary.appLayer.componentCount` total components, `summary.totals.total` CVEs, severity rollup from `summary.totals`.
- **Base-layer vs app-layer split**: directly from `summary.baseLayer` and `summary.appLayer`. Base-layer CVEs are OS / base-image packages; app-layer CVEs are packages installed by this repo's Dockerfile or app.

---

## Step 3 — Investigate the repo

Extract the short image name from the asset (e.g. `myapp` from `registry.example.com/.../myapp@abc12345`). Use the short name **only** for repo file-search; never for asset resolution.

Search the working directory for:

1. **Dockerfiles** — files named `Dockerfile*` or `*.dockerfile`. Look for a `FROM` statement referencing this image, its short name, or its base image.
2. **Helm / k8s / compose references** — `values.yaml`, `*.yaml`, `*.yml`, `docker-compose*` files mentioning the image name or short name.
3. **Package/dependency files** — only for components where `summary.components[].layer` is `app` or `mixed`:
   - Go: `go.mod`, `go.sum`
   - Python: `requirements.txt`, `setup.py`, `pyproject.toml`, `Pipfile`
   - Node: `package.json`, `package-lock.json`, `yarn.lock`
   - Java: `pom.xml`, `build.gradle`
   - Ruby: `Gemfile`, `Gemfile.lock`
   - **Language stdlib note**: if the vulnerable component is a language standard library (e.g. `golang-stdlib`, `rust-std`), do not grep for that string — it won't appear. Check the `go` directive in `go.mod` and the `FROM golang:<version>` line in the Dockerfile build stage (or the equivalent for other languages).
4. **Existing upgrade commands** — does any Dockerfile already run `apt-get upgrade`, `apk upgrade`, or equivalent? (This matters for Option A vs Option C below.)

**Wrong-repo check** — do this before Step 4.

If none of the above searches turn up any reference to the image, stop and tell the analyst:

> **This does not appear to be the correct repository.**
>
> Searched for: `<short image name>` and `<full asset name>`
> Looked in: Dockerfiles, values.yaml, Kubernetes manifests, docker-compose files.
> Found: nothing.
>
> To find the right repo, search your organisation's repositories for files containing `<short image name>`.
> Once you have the correct repo, re-run this skill there.

The Wiz data from Step 2 is still valuable as a standalone report, but do not proceed to Step 4 — repo-specific remediation guidance requires the correct repo.

---

## Step 4 — Determine remediation options

You're an experienced analyst. Reason from the evidence in Steps 2 and 3 — don't fit findings into a prescribed catalog.

Goal: identify **every remediation path the evidence supports**, rank them by LOE (easiest first), and for each produce the structured entry defined below. Use as many or as few options as the situation actually warrants. Name them descriptively ("Rebuild from floating tag", "Bump base image patch version", "Migrate to Python 3.13", "Unpin digest and rebuild", "Distro upgrade: bookworm → trixie", "Accept risk: awaiting 3.13 wheel compat") rather than letter labels.

### How to reason about options

Consider at minimum — but not only — these angles, driven by what the evidence actually shows:

- **Base vs app layer split.** Read `summary.baseLayer` and `summary.appLayer` — totals are precomputed. Base-layer CVEs are fixed by changing what gets pulled at build time: rebuilds, base bumps, distro upgrades, `apt-get upgrade` insertions. App-layer CVEs are fixed by changing dependency files and regenerating lockfiles. Per-component layer classification is in `summary.components[].layer` (`base`/`app`/`mixed`).
- **Pinning style of the `FROM` line.** Floating tag (e.g. `python:3.11.15-slim-bookworm`) → a plain rebuild can pick up upstream patches. Digest-pinned (`@sha256:...`) → rebuilds are bit-identical; rebuild-only options don't help and should be called out as such. Unpinning is its own option with its own risk profile.
- **Toolchain pins.** If the Dockerfile pins a compiler or interpreter (`FROM golang:1.17`, `PYTHON_VERSION: 3.11.6`), a pure rebuild against the same pin changes nothing. Bumping that pin is the action.
- **Ecosystem mechanics.** Language stdlib CVEs (`golang-stdlib`, Python interpreter) usually fix by bumping the compiler or interpreter version, not by editing a deps file. App libraries fix by bumping the dep and regenerating the lockfile — `poetry.lock`, `package-lock.json`, `go.sum`, etc. Flag lockfile strategy where it matters (pin-preserving vs. full refresh).
- **Scope of fix.** Within-branch patch bump (3.11.15 → latest 3.11.x), within-distro base bump (bookworm patch), cross-distro upgrade (bookworm → trixie), and major-version migrations have very different LOE and risk — treat them as separate options when the evidence supports more than one.
- **Cases where no code change resolves it.** A fix exists but can't be taken today (blocked on wheel availability, downstream migration, infra freeze) → call it out as an *Accept risk* option with the blocker stated, distinct from *No fix available* (Wiz reports no `fixedVersion`/`recommendedVersion` at all).

### Required structure for each option

Every option you present must include:

1. **Name and LOE** (Very Low / Low / Low–Medium / Medium / Medium–High / High).
2. **What changes** — specific files and line-level edits where possible (e.g. `.gitlab-ci.yml:20`, `Dockerfile:8`, `pyproject.toml:15`). Show current → proposed.
3. **Resolution tally** (see below) — required.
4. **LOE drivers** — what actually drives the effort (test coverage, ABI breaks, wheel availability, transitive deps, etc.).
5. **Risks / caveats.**

### Resolution tally — computation rules

For each option compute how many CVEs it resolves entirely from `summary`. Every field you need is there:

- `summary.components[]` — component-level rollup (`layer`, `cveCount`, `severityCounts`, `installedVersion`, `fixedVersion`, `recommendedVersion`).
- `summary.components[].cves[]` — per-CVE detail (`name`, `severity`, `installedVersion`, `fixedVersion`, `recommendedVersion`, `layer`).

**Do not read the top-level `nodes[]` array or write ad-hoc Python/jq to inspect it.** If a field you need isn't in `summary`, stop and report what's missing — the script will be extended.

Apply these rules:

- **Rebuild options** (floating tag, no pinned toolchain): count every base-layer CVE with a non-null `fixedVersion` — the package manager pulls the patched version. Language-stdlib CVEs only count if the CI/base pin is already newer than `version`.
- **Version-bump options** (base image, interpreter, app library): compare the proposed version against each in-scope CVE's `fixedVersion`. Count as resolved when `proposed_version >= fixedVersion`. When uncertain (pre-release, version not yet published), mark "likely resolved" and explain.
- **Digest-pin/unpin options and accept-risk options:** resolution count is **0** by construction — but state that explicitly. These are about posture, not CVE closure.
- **OS backport caveat.** Distros (Debian, RHEL, Ubuntu) often ship backport-patched versions whose string looks older than upstream `fixedVersion` (e.g. `1.1.1w-0+deb12u2`). A naive semver compare will undercount. For OS packages, treat a distro-backport that references the same CVE as resolved. If you can't tell from the data, flag the ambiguity rather than undercounting silently.

Report each tally in this shape:

> **Resolves: N of M CVEs** (C: x, H: y, M: z, L: w) — per-component breakdown if useful.
> **Remaining after this option: K CVEs** — briefly say why (e.g. "require Python ≥ 3.13", "no upstream fix").

Counts must reconcile per option: resolved + remaining = total in scope. For a combined recommendation, compute the tally over the **union** of CVEs resolved by the included options (not the sum — options can overlap).

### No fix available

If any CVEs have neither a `fixedVersion` nor a `recommendedVersion`, call them out separately as **no fix currently available** — distinct from *accept risk* (fix exists but cannot be taken today). List the affected components and CVE IDs so they can be tracked.

---

## Step 5 — Present findings

Structure your response as:

**1. Image Overview**
Full asset name, asset UUID, base image(s), number of layers.

**2. CVE Summary**
One-line filter preamble: `Filter: hasFix=true, validatedInRuntime=true, severity=CRITICAL/HIGH/MEDIUM`.
The per-component markdown table verbatim. Severity totals. Unique components count. Base-layer vs app-layer split.

**3. Remediation Options**
List every option you identified in Step 4, ranked by LOE (easiest first). For each, use the structure defined there:
- Name and LOE.
- What changes (file paths, line-level edits, current → proposed).
- **Resolution tally** — required. Format: `Resolves: N of M CVEs (C: x, H: y, M: z, L: w). Remaining: K — <brief reason>.`
- LOE drivers.
- Risks or caveats.

**4. Recommendation**
State the recommended plan and why. When CVEs span both base and app layers — or when cheap + expensive options are complementary — recommend a **combined** plan (e.g. "rebuild now, then bump interpreter next sprint, then plan 3.13 migration"). Don't frame complementary options as either/or.

Include a **combined resolution tally** for the recommended plan: total CVEs resolved vs. total in scope, broken down by severity. Compute it from the **union** of CVEs the included options resolve — don't sum the per-option counts, since options can overlap on the same CVE.

**5. Output artifact**
Absolute path to the `wiz-output/resource_vulns_*.json` file.

---

## Step 6 — Engage interactively

After presenting the findings, offer to:

- Dive deeper into a specific CVE or component.
- Draft the exact Dockerfile or dependency file changes.
- Estimate effort for a specific remediation path in more detail.
- Investigate whether a specific library upgrade would introduce breaking changes (read imports, release notes).
- Pull additional online CVE detail via WebFetch against NVD, MITRE, GHSA, or OSV using the CVE ID.
