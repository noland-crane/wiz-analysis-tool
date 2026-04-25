"""
fetch_resource_vulns.py

Per-resource Wiz vulnerability pull.

Usage:
    python fetch_resource_vulns.py <resource-ref>

<resource-ref> example:
    registry.example.com/myorg/myapp@abc12345

Flow:
    1. OAuth client-credentials -> bearer token.
    2. graphSearch: resolve <resource-ref> -> CONTAINER_IMAGE asset UUID.
    3. GroupedVulnerabilityFindingsTable: fetch grouped findings for that UUID.
    4. VulnerabilityFindings: for each group, fetch all individual CVEs
       (installed version, CVE id, severity, layer metadata, etc.) and
       attach them to the group node.
    5. Write result to <project-root>/output/resource_vulns_<shortname>_<ts>.json.

Reads credentials from .env at the project root (WIZ_CLIENT_ID,
WIZ_CLIENT_SECRET, WIZ_API_URL, WIZ_PROJECT_ID).
"""

import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv


# Credentials live in ~/.wiz/.env so the skill works from any repo.
WIZ_HOME = Path.home() / ".wiz"
load_dotenv(WIZ_HOME / ".env")

# Output is written under the current working directory (the repo being
# analyzed), not next to the skill.
OUTPUT_ROOT = Path.cwd()

WIZ_CLIENT_ID = os.environ["WIZ_CLIENT_ID"]
WIZ_CLIENT_SECRET = os.environ["WIZ_CLIENT_SECRET"]
WIZ_API_URL = os.environ["WIZ_API_URL"]
WIZ_PROJECT_ID = os.environ["WIZ_PROJECT_ID"]

WIZ_AUTH_URL = "https://auth.app.wiz.io/oauth/token"
WIZ_AUDIENCE = "wiz-api"

PAGE_SIZE = 100


# ---------------------------------------------------------------------------
# GraphQL: name lookup via graphSearch
# ---------------------------------------------------------------------------

GRAPH_SEARCH_QUERY = """
query GraphSearch($query: GraphEntityQueryInput, $projectId: String!, $first: Int, $after: String, $quick: Boolean = true) {
  graphSearch(
    query: $query
    projectId: $projectId
    first: $first
    after: $after
    quick: $quick
  ) {
    pageInfo {
      endCursor
      hasNextPage
    }
    nodes {
      entities {
        id
        name
        type
        providerUniqueId
      }
    }
  }
}
"""


# ---------------------------------------------------------------------------
# GraphQL: grouped findings (full fragment set from the user's spec)
# ---------------------------------------------------------------------------

GROUPED_FINDINGS_QUERY = """
query GroupedVulnerabilityFindingsTable($filterBy: VulnerabilityFindingFilters, $groupBy: [VulnerabilityFindingGroupBy!]!, $orderBy: VulnerabilityFindingsGroupedByValuesOrder, $fetchTotalCount: Boolean = true, $first: Int, $after: String, $groupByParameters: VulnerabilityFindingGroupByParameters) {
  vulnerabilityFindingsGroupedByValues(
    filterBy: $filterBy
    groupBy: $groupBy
    orderBy: $orderBy
    first: $first
    after: $after
    groupByParameters: $groupByParameters
  ) {
    nodes {
      ...VulnerabilityFindingsGroupedByValuesFragment
      name
      originFinding {
        id
        name
        origin
        externalId
        policyId
        sourceUrl
        vulnerableAsset {
          ...VulnerableAssetDetails
        }
      }
      originFindingPolicy {
        id
        externalId
        origin
        name
      }
      origin
      sourceMappedCodeFinding {
        id
        name
        vulnerableAsset {
          ...VulnerableAssetDetails
        }
        locationPath
        artifactType {
          ...SBOMArtifactTypeFragment
        }
        detailedName
        severity
        relatedSourceMappedIssueAnalytics {
          ...VulnerabilityFindingRelatedIssueAnalyticsFragment
        }
      }
      sourceMappedCodeRepository {
        id
        name
      }
      sourceMappedCodeResource {
        providerUniqueId
        id
        name
        type
        properties
      }
    }
    totalCount @include(if: $fetchTotalCount)
    pageInfo {
      hasNextPage
      endCursor
    }
  }
}

fragment VulnerabilityFindingsGroupedByValuesFragment on VulnerabilityFindingsGroupedByValues {
  id
  project {
    id
    name
    slug
    isFolder
  }
  baseContainerImage {
    type
    providerUniqueId
    id
    name
  }
  vcsOrganization {
    id
    name
    cloudProvider
  }
  locationPath
  kubernetesCluster {
    id
    name
  }
  containerService {
    type
    providerUniqueId
    id
    name
  }
  kubernetesNamespace {
    type
    providerUniqueId
    id
    name
  }
  computeInstanceGroup {
    id
    name
  }
  applicationService {
    id
    displayName
  }
  environment
  cloudPlatform
  vulnerableAsset {
    ...VulnerableAssetDetails
  }
  vulnerableAssetType
  vulnerableAssetTags {
    key
    value
  }
  cloudAccount {
    id
    externalId
    name
    cloudProvider
  }
  resourceGroup {
    providerUniqueId
    id
    name
    type
    properties
  }
  containerRegistry {
    name
    vertexId
    externalId
  }
  containerRepository {
    vertexId
    externalId
    name
  }
  vcsRepository {
    id
    name
  }
  vcsCodeAuthor {
    providerUniqueId
    id
    name
    type
  }
  detailedName
  fixedVersion
  recommendedVersion
  artifactType {
    ...SBOMArtifactTypeFragment
  }
  detectionMethod
  analytics {
    vulnerableAssetCount
    totalFindingCount
    criticalSeverityFindingCount
    highSeverityFindingCount
    mediumSeverityFindingCount
    lowSeverityFindingCount
    informationalSeverityFindingCount
  }
  virtualMachineImage {
    type
    providerUniqueId
    id
    name
    properties
  }
  operatingSystemDistribution {
    id
    name
    icon
  }
}

fragment VulnerableAssetDetails on VulnerableAsset {
  ... on VulnerableAssetBase {
    id
    type
    name
    cloudPlatform
    externalId
  }
  ... on VulnerableAssetVirtualMachine {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    tags
  }
  ... on VulnerableAssetServerless {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    tags
  }
  ... on VulnerableAssetContainerImage {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    tags
    registry {
      vertexId
      name
    }
    repository {
      vertexId
      name
    }
    executionControllers {
      ...VulnerableAssetExecutionControllerDetails
    }
    graphEntity {
      ...VulnerabilityContainerImageGraphEntityExecutionContext
    }
    tagReferences
    imageTags
  }
  ... on VulnerableAssetContainer {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    tags
    executionControllers {
      ...VulnerableAssetExecutionControllerDetails
    }
  }
  ... on VulnerableAssetRepositoryBranch {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    repositoryId
    repositoryName
    tags
  }
  ... on VulnerableAssetIde {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    tags
  }
  ... on VulnerableAssetEndpoint {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    tags
  }
  ... on VulnerableAssetPaaSResource {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    tags
  }
  ... on VulnerableAssetVirtualMachineImage {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    tags
  }
  ... on VulnerableAssetNetworkAddress {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    tags
    address
    addressType
  }
  ... on VulnerableAssetCommon {
    subscriptionId
    subscriptionName
    subscriptionExternalId
    tags
  }
}

fragment VulnerableAssetExecutionControllerDetails on VulnerableAssetExecutionController {
  id
  entityType
  externalId
  providerUniqueId
  name
  subscriptionExternalId
  subscriptionId
  subscriptionName
  ancestors {
    id
    name
    entityType
    externalId
    providerUniqueId
  }
}

fragment VulnerabilityContainerImageGraphEntityExecutionContext on GraphEntity {
  id
  providerUniqueId
  type
  containerImageExecutionContextAnalyticsV3 {
    totalResourceCount
    nativeType {
      nativeType
      count
    }
  }
}

fragment SBOMArtifactTypeFragment on SBOMArtifactType {
  group
  codeLibraryLanguage
  osPackageManager
  hostedTechnology {
    id
    name
    icon
  }
  plugin
  custom
  ciComponent
}

fragment VulnerabilityFindingRelatedIssueAnalyticsFragment on VulnerabilityFindingRelatedIssueAnalytics {
  issueCount
  informationalSeverityCount
  lowSeverityCount
  mediumSeverityCount
  highSeverityCount
  criticalSeverityCount
}
"""


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

def get_access_token() -> str:
    print("Authenticating with WIZ...")
    resp = requests.post(
        WIZ_AUTH_URL,
        data={
            "grant_type": "client_credentials",
            "client_id": WIZ_CLIENT_ID,
            "client_secret": WIZ_CLIENT_SECRET,
            "audience": WIZ_AUDIENCE,
        },
        timeout=30,
    )
    if not resp.ok:
        print(f"ERROR: Auth failed ({resp.status_code}): {resp.text}", file=sys.stderr)
        sys.exit(1)
    token = resp.json().get("access_token")
    if not token:
        print("ERROR: No access_token in auth response.", file=sys.stderr)
        print(resp.text, file=sys.stderr)
        sys.exit(1)
    print("Authentication successful.")
    return token


def graphql(headers: dict, query: str, variables: dict) -> dict:
    resp = requests.post(
        WIZ_API_URL,
        headers=headers,
        json={"query": query, "variables": variables},
        timeout=60,
    )
    if not resp.ok:
        print(f"HTTP {resp.status_code}: {resp.text[:1000]}", file=sys.stderr)
        resp.raise_for_status()
    body = resp.json()
    if "errors" in body:
        print("GraphQL errors:", file=sys.stderr)
        print(json.dumps(body["errors"], indent=2), file=sys.stderr)
        sys.exit(1)
    return body["data"]


# ---------------------------------------------------------------------------
# Asset lookup
# ---------------------------------------------------------------------------

def resolve_asset(headers: dict, resource_ref: str) -> dict:
    """
    Given a container image ref like
      registry.example.com/.../myapp@abc12345
    find the matching CONTAINER_IMAGE entity and return its id + name.

    Errors out on zero or multiple matches.
    """
    print(f"Resolving asset: {resource_ref}")

    variables = {
        "projectId": WIZ_PROJECT_ID,
        "first": 20,
        "quick": True,
        "query": {
            "type": ["CONTAINER_IMAGE"],
            "where": {
                "name": {"EQUALS": [resource_ref]},
            },
        },
    }

    data = graphql(headers, GRAPH_SEARCH_QUERY, variables)
    nodes = data["graphSearch"]["nodes"]

    matches = []
    for node in nodes:
        for ent in node.get("entities", []):
            if ent.get("type") == "CONTAINER_IMAGE" and ent.get("name") == resource_ref:
                matches.append(ent)

    if not matches:
        print(
            f"ERROR: No CONTAINER_IMAGE asset found matching '{resource_ref}'.",
            file=sys.stderr,
        )
        print(
            "Check the image path and short digest suffix (e.g. @abcd1234).",
            file=sys.stderr,
        )
        sys.exit(1)

    # Dedupe by id in case graphSearch returns the same entity multiple times
    by_id = {m["id"]: m for m in matches}
    if len(by_id) > 1:
        print(
            f"ERROR: Multiple assets matched '{resource_ref}':",
            file=sys.stderr,
        )
        for ent in by_id.values():
            print(f"  - {ent['id']} | {ent['name']}", file=sys.stderr)
        print("Pass a more specific ref.", file=sys.stderr)
        sys.exit(1)

    asset = next(iter(by_id.values()))
    print(f"  -> id: {asset['id']}")
    print(f"  -> name: {asset['name']}")
    return asset


# ---------------------------------------------------------------------------
# Grouped findings
# ---------------------------------------------------------------------------

def fetch_grouped_findings(headers: dict, asset_id: str) -> tuple[list, dict]:
    filter_by = {
        "severity": ["MEDIUM", "HIGH", "CRITICAL"],
        "hasFix": True,
        "projectIdV2": {"equals": [WIZ_PROJECT_ID]},
        "assetIdV2": {"equals": [asset_id]},
        "validatedInRuntime": True,
    }

    all_nodes = []
    cursor = None
    page = 0

    while True:
        page += 1
        variables = {
            "fetchTotalCount": False,
            "groupBy": ["VULNERABLE_ASSET", "DETAILED_NAME"],
            "filterBy": filter_by,
            "first": PAGE_SIZE,
        }
        if cursor:
            variables["after"] = cursor

        print(f"Fetching grouped findings page {page} (so far: {len(all_nodes)})...")
        data = graphql(headers, GROUPED_FINDINGS_QUERY, variables)
        block = data["vulnerabilityFindingsGroupedByValues"]
        all_nodes.extend(block.get("nodes", []))

        page_info = block.get("pageInfo") or {}
        if page_info.get("hasNextPage"):
            cursor = page_info["endCursor"]
        else:
            break

    return all_nodes, filter_by


# ---------------------------------------------------------------------------
# CVE drill-down
# ---------------------------------------------------------------------------

LAYERS_QUERY = """
query containerImageLayers($id: ID!) {
  containerImageLayers(id: $id) {
    from {
      name
      layers {
        id
        command
      }
    }
    layers {
      id
      command
    }
  }
}
"""


def fetch_image_layers(headers: dict, asset_id: str) -> dict | None:
    """One-shot call returning the Dockerfile layer list + base image info."""
    print("Fetching container image layers...")
    data = graphql(headers, LAYERS_QUERY, {"id": asset_id})
    layers = data.get("containerImageLayers")
    if not layers:
        print("  (no layer data returned)")
        return None
    base_names = [b.get("name") for b in (layers.get("from") or []) if b.get("name")]
    layer_count = len(layers.get("layers") or [])
    base_label = ", ".join(base_names) if base_names else "unknown"
    print(f"  -> {layer_count} layers, base image: {base_label}")
    return layers


CVE_QUERY = """
query VulnerabilityFindingsTable($filterBy: VulnerabilityFindingFilters, $first: Int, $after: String) {
  vulnerabilityFindings(
    filterBy: $filterBy
    first: $first
    after: $after
  ) {
    nodes {
      id
      name
      detailedName
      severity
      status
      version
      fixedVersion
      recommendedVersion
      firstDetectedAt
      lastDetectedAt
      layerMetadata {
        id
        details
        isBaseLayer
        layerHash
      }
      vulnerableAsset {
        ... on VulnerableAssetBase {
          id
          type
          name
        }
      }
    }
    pageInfo {
      hasNextPage
      endCursor
    }
  }
}
"""


def fetch_cves_for_group(headers: dict, asset_id: str, component_name: str) -> list:
    filter_by = {
        "severity": ["MEDIUM", "HIGH", "CRITICAL"],
        "hasFix": True,
        "projectIdV2": {"equals": [WIZ_PROJECT_ID]},
        "assetIdV2": {"equals": [asset_id]},
        "detailedNameV2": {"equals": [component_name]},
        "validatedInRuntime": True,
    }

    all_cves: list = []
    cursor = None

    while True:
        variables = {"filterBy": filter_by, "first": PAGE_SIZE}
        if cursor:
            variables["after"] = cursor

        data = graphql(headers, CVE_QUERY, variables)
        block = data["vulnerabilityFindings"]
        all_cves.extend(block.get("nodes", []))

        page_info = block.get("pageInfo") or {}
        if page_info.get("hasNextPage"):
            cursor = page_info["endCursor"]
        else:
            break

    return all_cves


def attach_cves(headers: dict, asset_id: str, nodes: list) -> None:
    """Mutate each grouped node by adding a 'cves' list and 'installedVersion'."""
    total = len(nodes)
    for i, node in enumerate(nodes, 1):
        component = node.get("detailedName")
        if not component:
            node["cves"] = []
            node["installedVersion"] = None
            node["layerMetadata"] = None
            continue
        print(f"  [{i}/{total}] CVEs for {component}...")
        cves = fetch_cves_for_group(headers, asset_id, component)
        node["cves"] = cves
        first = cves[0] if cves else {}
        node["installedVersion"] = first.get("version")
        # All CVEs in a (asset, component) group share the same introducing
        # layer, so promote the first CVE's layerMetadata to the group level
        # for convenience. Per-CVE layerMetadata is still preserved in `cves`.
        node["layerMetadata"] = first.get("layerMetadata")
        print(f"      -> {len(cves)} CVEs (installed: {node['installedVersion']})")


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def short_name(resource_ref: str) -> str:
    # Prefer the image basename after the last `/`, plus the digest suffix.
    # e.g. "registry.example.com/.../myapp@abc12345"
    #  --> "myapp_abc12345"
    tail = resource_ref.rsplit("/", 1)[-1]
    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "_", tail.replace("@", "_"))
    return sanitized or "resource"


def _empty_sev_counts() -> dict:
    return {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0, "total": 0}


def _bump_sev(counts: dict, severity: str) -> None:
    key = (severity or "").lower()
    if key in counts:
        counts[key] += 1
    counts["total"] += 1


def _layer_for_cve(cve: dict) -> str:
    """
    Classify a CVE as 'base' or 'app' based on its layer metadata.
    Falls back to 'unknown' when the layer flag is missing.
    """
    lm = cve.get("layerMetadata") or {}
    flag = lm.get("isBaseLayer")
    if flag is True:
        return "base"
    if flag is False:
        return "app"
    return "unknown"


def enrich_nodes(nodes: list) -> None:
    """
    Mutate each group node in-place, adding normalized, stable fields that the
    skill's downstream reasoning can rely on without guessing at JSON shape:

      componentLabel    — stable display name (hostedTechnology.name or detailedName)
      componentType     — human label (e.g. "DPKG OS Package", "PYTHON Library")
      layer             — "base" | "app" | "mixed" | "unknown"
      cveCount          — number of CVEs in this group
      severityCounts    — {critical,high,medium,low,informational,total}

    Per-CVE data is untouched.
    """
    for node in nodes:
        node["componentLabel"] = component_label(node)
        node["componentType"] = component_type(node)

        cves = node.get("cves") or []
        node["cveCount"] = len(cves)

        sev = _empty_sev_counts()
        layers_seen: set[str] = set()
        for cve in cves:
            _bump_sev(sev, cve.get("severity"))
            layers_seen.add(_layer_for_cve(cve))
        node["severityCounts"] = sev

        layers_seen.discard("unknown")
        if len(layers_seen) == 1:
            node["layer"] = next(iter(layers_seen))
        elif len(layers_seen) > 1:
            node["layer"] = "mixed"
        else:
            node["layer"] = "unknown"


def build_summary(nodes: list, image_layers: dict | None) -> dict:
    """
    Pre-computed rollups so the skill's consumer does not need to walk
    `nodes[].cves[]` just to answer "how many CVEs, by layer, by severity".

    Structure:

      summary:
        totals: { per-severity counts across all CVEs }
        baseLayer:   { per-severity counts, plus cveCount + componentCount }
        appLayer:    { per-severity counts, plus cveCount + componentCount }
        unknownLayer: same shape (only populated if layer info missing)
        components: [
          { componentLabel, componentType, detailedName, layer, installedVersion,
            fixedVersion, recommendedVersion, cveCount, severityCounts,
            cveIds: [CVE-...] }
        ]
        baseImages: [names from imageLayers.from[].name]
        layerCount: int
    """
    totals = _empty_sev_counts()
    base = {**_empty_sev_counts(), "cveCount": 0, "componentCount": 0}
    app = {**_empty_sev_counts(), "cveCount": 0, "componentCount": 0}
    unknown = {**_empty_sev_counts(), "cveCount": 0, "componentCount": 0}

    bucket_for = {"base": base, "app": app, "mixed": base, "unknown": unknown}

    components = []
    for node in nodes:
        layer = node.get("layer", "unknown")
        cves = node.get("cves") or []

        # Per-CVE summary carrying exactly the fields the skill's tally rules
        # need — no need to drop into nodes[].cves[] for tally compute.
        cve_summaries = []
        for cve in cves:
            cve_layer = _layer_for_cve(cve)
            _bump_sev(totals, cve.get("severity"))
            sev_bucket = bucket_for.get(cve_layer, unknown)
            _bump_sev(sev_bucket, cve.get("severity"))
            sev_bucket["cveCount"] += 1

            cve_summaries.append({
                "name": cve.get("name"),
                "severity": cve.get("severity"),
                "installedVersion": cve.get("version"),
                "fixedVersion": cve.get("fixedVersion"),
                "recommendedVersion": cve.get("recommendedVersion"),
                "layer": cve_layer,
            })

        # componentCount accounting: a "mixed" component is counted under base
        # (that's the conservative place — a mixed group has at least one base
        # CVE, so any base-layer remediation touches it).
        comp_bucket = {"base": base, "app": app, "mixed": base, "unknown": unknown}.get(layer, unknown)
        comp_bucket["componentCount"] += 1

        components.append({
            "componentLabel": node.get("componentLabel"),
            "componentType": node.get("componentType"),
            "detailedName": node.get("detailedName"),
            "layer": layer,
            "installedVersion": node.get("installedVersion"),
            "fixedVersion": node.get("fixedVersion"),
            "recommendedVersion": node.get("recommendedVersion"),
            "cveCount": node.get("cveCount", 0),
            "severityCounts": node.get("severityCounts") or _empty_sev_counts(),
            "cves": cve_summaries,
        })

    # Sort components by severity weight (critical first), then by cveCount desc.
    def _weight(c: dict) -> tuple:
        s = c.get("severityCounts") or {}
        return (
            -(s.get("critical") or 0),
            -(s.get("high") or 0),
            -(s.get("medium") or 0),
            -(c.get("cveCount") or 0),
            c.get("componentLabel") or "",
        )

    components.sort(key=_weight)

    base_images = []
    layer_count = 0
    if image_layers:
        base_images = [
            b.get("name") for b in (image_layers.get("from") or []) if b.get("name")
        ]
        layer_count = len(image_layers.get("layers") or [])

    summary = {
        "totals": totals,
        "baseLayer": base,
        "appLayer": app,
        "baseImages": base_images,
        "layerCount": layer_count,
        "components": components,
    }

    # Only surface the unknown bucket if anything actually fell into it.
    if unknown["total"] > 0 or unknown["componentCount"] > 0:
        summary["unknownLayer"] = unknown

    return summary


def write_output(
    resource_ref: str,
    asset: dict,
    nodes: list,
    filter_by: dict,
    image_layers: dict | None,
) -> Path:
    output_dir = OUTPUT_ROOT / "wiz-output"
    output_dir.mkdir(exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"resource_vulns_{short_name(resource_ref)}_{timestamp}.json"
    output_path = output_dir / filename

    enrich_nodes(nodes)
    summary = build_summary(nodes, image_layers)

    payload = {
        "query_args": {
            "resource_ref": resource_ref,
            "resolved_asset_id": asset["id"],
            "resolved_asset_name": asset["name"],
        },
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "filter_by": filter_by,
        "imageLayers": image_layers,
        "summary": summary,
        "nodes": nodes,
    }

    output_path.write_text(json.dumps(payload, indent=2))
    return output_path


def component_type(node: dict) -> str:
    """Render a human label like 'DPKG OS Package' or 'Hosted Technology'."""
    art = node.get("artifactType") or {}
    if art.get("osPackageManager"):
        return f"{art['osPackageManager']} OS Package"
    if art.get("hostedTechnology"):
        return "Hosted Technology"
    if art.get("codeLibraryLanguage"):
        return f"{art['codeLibraryLanguage']} Library"
    group = art.get("group")
    if group:
        return group.replace("_", " ").title()
    return "—"


def component_label(node: dict) -> str:
    """First line of the component cell. Prefer hostedTechnology.name for HT rows."""
    art = node.get("artifactType") or {}
    ht = art.get("hostedTechnology") or {}
    if ht.get("name"):
        return ht["name"]
    return node.get("detailedName") or "?"


def render_table(nodes: list) -> str:
    sort_key = lambda n: (
        -(n.get("analytics", {}).get("criticalSeverityFindingCount") or 0),
        -(n.get("analytics", {}).get("highSeverityFindingCount") or 0),
        -(n.get("analytics", {}).get("mediumSeverityFindingCount") or 0),
        component_label(n),
    )
    rows = []
    for n in sorted(nodes, key=sort_key):
        a = n.get("analytics") or {}
        crit = a.get("criticalSeverityFindingCount") or 0
        high = a.get("highSeverityFindingCount") or 0
        med = a.get("mediumSeverityFindingCount") or 0
        low = a.get("lowSeverityFindingCount") or 0
        rows.append([
            component_label(n),
            component_type(n),
            n.get("installedVersion") or "—",
            n.get("fixedVersion") or "—",
            n.get("recommendedVersion") or "—",
            str(crit),
            str(high),
            str(med),
            str(low),
        ])

    headers = ["Component", "Type", "Installed", "Fix Version", "Recommended", "C", "H", "M", "L"]
    widths = [len(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], len(cell))

    def fmt_row(cells):
        return "| " + " | ".join(c.ljust(widths[i]) for i, c in enumerate(cells)) + " |"

    sep = "|" + "|".join("-" * (w + 2) for w in widths) + "|"
    out = [fmt_row(headers), sep]
    out.extend(fmt_row(r) for r in rows)
    return "\n".join(out)


def summarize(nodes: list) -> dict:
    totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0, "total": 0}
    for n in nodes:
        a = n.get("analytics") or {}
        totals["critical"] += a.get("criticalSeverityFindingCount", 0) or 0
        totals["high"] += a.get("highSeverityFindingCount", 0) or 0
        totals["medium"] += a.get("mediumSeverityFindingCount", 0) or 0
        totals["low"] += a.get("lowSeverityFindingCount", 0) or 0
        totals["informational"] += a.get("informationalSeverityFindingCount", 0) or 0
        totals["total"] += a.get("totalFindingCount", 0) or 0
    return totals


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    if len(sys.argv) != 2:
        print("Usage: fetch_resource_vulns.py <resource-ref>", file=sys.stderr)
        sys.exit(2)

    resource_ref = sys.argv[1].strip()
    if not resource_ref:
        print("ERROR: empty resource-ref.", file=sys.stderr)
        sys.exit(2)

    token = get_access_token()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    asset = resolve_asset(headers, resource_ref)
    image_layers = fetch_image_layers(headers, asset["id"])
    nodes, filter_by = fetch_grouped_findings(headers, asset["id"])
    print(f"\nDrilling down CVEs for {len(nodes)} component group(s)...")
    attach_cves(headers, asset["id"], nodes)
    output_path = write_output(resource_ref, asset, nodes, filter_by, image_layers)
    totals = summarize(nodes)
    total_cves = sum(len(n.get("cves") or []) for n in nodes)

    print()
    print(f"Components with fixable vulns: {len(nodes)}  |  Individual CVEs: {total_cves}")
    print(
        "Severity totals — "
        f"critical: {totals['critical']}, "
        f"high: {totals['high']}, "
        f"medium: {totals['medium']}, "
        f"low: {totals['low']}, "
        f"total: {totals['total']}"
    )
    print()
    print(render_table(nodes))
    print()
    print(f"Output: {output_path}")


if __name__ == "__main__":
    main()
