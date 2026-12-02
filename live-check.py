#!/usr/bin/env python3
"""
Submariner Live Check
Read-only live-cluster health checks for one or two Submariner clusters.

The tool reads Submariner status directly from a live Kubernetes API with
kubectl/subctl (per-command timeouts, no offline tarball required), summarizes
the result as a traffic light (GREEN / ORANGE / RED), and - when not GREEN -
suggests likely root causes, remediation commands, and references into
docs/analysis/.

The analysis core is plain stdlib functions, so it can be exercised
independently of the CLI.
"""

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

__version__ = "0.1.0"

PROG = "live-check.py"
DEFAULT_NAMESPACE = "submariner-operator"
DEFAULT_TIMEOUT = 30.0

GREEN = "GREEN"
ORANGE = "ORANGE"
RED = "RED"
CONNECTION_STATUSES = frozenset({"connected", "connecting", "degraded", "error"})
SEVERITY_RANK = {GREEN: 0, ORANGE: 1, RED: 2}

# Knowledge-base references. Every pointer must exist in the repository; a unit
# test enforces that so the tool never sends users to a dead document.
DOCS = {
    "datapath": "docs/analysis/datapath-architecture.md",
    "tunnel": "docs/analysis/tunnel-analysis.md",
    "asymmetric": "docs/analysis/asymmetric-tunnel-analysis.md",
    "firewall": "docs/analysis/firewall-analysis.md",
    "mtu": "docs/analysis/mtu-analysis.md",
    "gateway_ha": "docs/analysis/gateway-ha-analysis.md",
    "routeagent": "docs/analysis/routeagent-analysis.md",
    "ovn": "docs/analysis/ovn-offline-verification.md",
    "nftables": "docs/analysis/nftables-analysis.md",
    "deployment": "docs/analysis/deployment-detection.md",
    "report": "docs/analysis/report-format.md",
    "special": "docs/analysis/special-cases.md",
    "live": "README.md",
}

PREREQUISITES_URL = "https://submariner.io/operations/deployment/prerequisites/"

DEFAULT_DOCS = [
    DOCS["tunnel"],
    DOCS["firewall"],
    DOCS["routeagent"],
    DOCS["datapath"],
    DOCS["report"],
]

STATUS_HELP = {
    GREEN: "healthy",
    ORANGE: "degraded or incomplete verification",
    RED: "broken / failing",
}


class Colors:
    """ANSI color codes for terminal output."""

    GREEN = "\033[92m"
    ORANGE = "\033[93m"
    RED = "\033[91m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    END = "\033[0m"


def _utcnow():
    # timezone.utc keeps compatibility below Python 3.11 (datetime.UTC).
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: UP017


def _get(obj, *keys, default=None):
    """Safely walk nested dict/list structures."""
    cur = obj
    for key in keys:
        if (isinstance(cur, dict) and key in cur) or (
            isinstance(cur, list) and isinstance(key, int) and -len(cur) <= key < len(cur)
        ):
            cur = cur[key]
        else:
            return default
    return cur


def _truncate(text, limit=400):
    text = "" if text is None else str(text).strip()
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _unique(items):
    seen = set()
    out = []
    for item in items:
        if not item:
            continue
        try:
            key = item
            hash(key)
        except TypeError:
            # Be defensive: callers occasionally pass structured evidence. Never
            # let a degraded-cluster report crash because an item is unhashable.
            key = json.dumps(item, sort_keys=True, default=str)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def _worst(statuses):
    statuses = [s for s in statuses if s]
    if not statuses:
        return GREEN
    return max(statuses, key=lambda s: SEVERITY_RANK.get(s, 0))


def _resource_data(resource):
    """Return the parsed Kubernetes object held by a collected resource."""
    if not isinstance(resource, dict):
        return None
    if "data" in resource:
        return resource.get("data")
    # Allow state files that embed a raw Kubernetes List directly.
    if "items" in resource or "kind" in resource:
        return resource
    return None


def _resource_items(resource):
    data = _resource_data(resource)
    if isinstance(data, dict):
        items = data.get("items")
        if isinstance(items, list):
            return items
    return []


def _resource_supported(resource):
    if not isinstance(resource, dict):
        return False
    return resource.get("supported", True) is not False


def _make_check(check_id, title, status, scope, reason, code=None, evidence=None, docs=None, remediation=None, informational=False):
    return {
        "id": check_id,
        "code": code or check_id,
        "title": title,
        "severity": status,
        "scope": scope,
        "reason": reason,
        "evidence": [e for e in (evidence or []) if e],
        "docs": _unique(docs or []),
        "remediation": remediation or [],
        "informational": bool(informational),
    }


def _remediation(label, commands, kind="fix", note=None):
    return {
        "label": label,
        "kind": kind,
        "commands": [c for c in commands if c],
        "note": note,
    }


def _kubectl_prefix(cluster):
    cmd = ["kubectl"]
    if cluster.get("kubeconfig"):
        cmd += ["--kubeconfig", cluster["kubeconfig"]]
    if cluster.get("context"):
        cmd += ["--context", cluster["context"]]
    return cmd


def _subctl_prefix(cluster):
    cmd = ["subctl"]
    if cluster.get("kubeconfig"):
        cmd += ["--kubeconfig", cluster["kubeconfig"]]
    if cluster.get("context"):
        cmd += ["--context", cluster["context"]]
    return cmd


def _cmd(argv):
    return " ".join(shlex.quote(str(part)) for part in argv)


class ToolRunner:
    """Run a command with a timeout, never raising for ordinary failures."""

    def __init__(self, timeout=DEFAULT_TIMEOUT, verbose=False, env=None):
        self.timeout = timeout
        self.verbose = verbose
        self.env = dict(os.environ if env is None else env)

    def which(self, tool):
        return shutil.which(tool)

    def run(self, argv, timeout=None):
        timeout = self.timeout if timeout is None else timeout
        executable = argv[0] if argv else ""
        started = time.monotonic()
        result = {
            "command": _cmd(argv),
            "available": False,
            "ok": False,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": None,
            "duration_ms": None,
        }
        if not executable or not self.which(executable):
            result["error"] = f"{executable or 'command'} not found on PATH"
            result["duration_ms"] = 0
            if self.verbose:
                print(f"[skip] {result['command']}: {result['error']}", file=sys.stderr)
            return result

        result["available"] = True
        if self.verbose:
            print(f"[run] {result['command']}", file=sys.stderr)
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=self.env,
            )
            result["returncode"] = proc.returncode
            result["stdout"] = proc.stdout or ""
            result["stderr"] = proc.stderr or ""
            result["ok"] = proc.returncode == 0
            if not result["ok"]:
                result["error"] = _truncate(result["stderr"] or result["stdout"])
        except subprocess.TimeoutExpired as exc:
            result["error"] = f"timed out after {timeout:g}s"
            result["stdout"] = exc.stdout or ""
            result["stderr"] = exc.stderr or ""
        except (FileNotFoundError, PermissionError, OSError) as exc:
            result["error"] = str(exc)
        result["duration_ms"] = int((time.monotonic() - started) * 1000)
        if self.verbose:
            state = "ok" if result["ok"] else f"failed: {result['error']}"
            print(f"[done] {result['command']} ({result['duration_ms']}ms): {state}", file=sys.stderr)
        return result


# ---------------------------------------------------------------------------
# subctl output parsing
# ---------------------------------------------------------------------------


def parse_subctl_show_all(text):
    """Parse the stable parts of `subctl show all` output into a dict.

    The parser is intentionally tolerant: subctl output evolves between
    releases, and missing sections must never break diagnostics.
    """
    parsed = {
        "connections": [],
        "gateways": [],
        "network_plugin": None,
        "versions": [],
        "broker_found": None,
    }
    if not text:
        return parsed

    lines = text.splitlines()
    for index, line in enumerate(lines):
        stripped = line.strip()
        upper = stripped.upper()

        if upper.startswith("GATEWAY") and "CLUSTER" in upper and "STATUS" in upper:
            for row in lines[index + 1 :]:
                if not row.strip():
                    break
                tokens = row.split()
                if len(tokens) < 6:
                    continue
                # Columns after CABLE DRIVER are variable: SUBNETS may be empty
                # and the trailing RTT may be blank while a connection is still
                # establishing. Locate the status token instead of relying on
                # fixed trailing positions.
                status_index = next(
                    (i for i, token in enumerate(tokens[5:], start=5) if token.lower() in CONNECTION_STATUSES),
                    None,
                )
                if status_index is None:
                    continue
                parsed["connections"].append(
                    {
                        "gateway": tokens[0],
                        "cluster": tokens[1],
                        "remote_ip": tokens[2],
                        "nat": tokens[3],
                        "cable_driver": tokens[4],
                        "subnets": " ".join(tokens[5:status_index]),
                        "status": tokens[status_index],
                        "rtt": tokens[status_index + 1] if status_index + 1 < len(tokens) else "",
                    }
                )

        if upper.startswith("NODE") and "HA STATUS" in upper:
            for row in lines[index + 1 :]:
                if not row.strip():
                    break
                tokens = row.split()
                if len(tokens) < 2:
                    continue
                parsed["gateways"].append(
                    {
                        "node": tokens[0],
                        "ha_status": tokens[1],
                        "summary": " ".join(tokens[2:]),
                    }
                )

        if upper.startswith("COMPONENT") and "REPOSITORY" in upper:
            for row in lines[index + 1 :]:
                if not row.strip():
                    break
                tokens = row.split()
                if len(tokens) < 4:
                    continue
                parsed["versions"].append(
                    {
                        "component": tokens[0],
                        "repository": tokens[1],
                        "configured": tokens[2],
                        "running": tokens[3],
                        "arch": tokens[4] if len(tokens) > 4 else "",
                    }
                )

        match = re.search(r"Network plugin:\s*(\S+)", stripped)
        if match:
            parsed["network_plugin"] = match.group(1)

    if "No brokers found" in text:
        parsed["broker_found"] = False
    elif "COMPONENTS" in text and "NAMESPACE" in text:
        parsed["broker_found"] = True

    return parsed


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------


def _parse_json_stdout(result):
    if not result.get("ok") or not result.get("stdout"):
        return None
    try:
        return json.loads(result["stdout"])
    except (ValueError, TypeError):
        return None


def _looks_unreachable(text):
    text = (text or "").lower()
    markers = (
        "connection refused",
        "unable to connect to the server",
        "no such host",
        "i/o timeout",
        "context deadline exceeded",
        "tls handshake timeout",
        "network is unreachable",
        "certificate",
    )
    return any(marker in text for marker in markers)


def _looks_like_config_error(text):
    """True when kubectl failed locally before contacting the API server.

    These errors (missing kubeconfig, unknown context, no current context) are
    access/configuration problems. They must not be treated as "the API is
    reachable", or the tool reports a misleading "Submariner not installed".
    """
    text = (text or "").lower()
    markers = (
        "no such file or directory",
        "error in configuration",
        "context was not found",
        "current-context is not set",
        "no configuration has been provided",
        "error loading config file",
        "invalid configuration",
        "unable to read client-cert",
        "unable to read client-key",
        "unable to read certificate-authority",
        "error: stat ",
    )
    return any(marker in text for marker in markers)


def _api_reachable(namespace_result, namespace):
    """Decide whether a kubectl error means the API is reachable but lacks the namespace."""
    if not namespace_result.get("available"):
        return False, namespace_result.get("error") or "kubectl unavailable"
    if namespace_result.get("ok"):
        return True, None
    text = (namespace_result.get("stderr") or namespace_result.get("error") or "").lower()
    if "forbidden" in text:
        return True, None
    if _looks_like_config_error(text):
        # Local kubeconfig/context problem: the API server was never contacted.
        return False, _truncate(namespace_result.get("stderr") or namespace_result.get("error"))
    if "not found" in text and "namespace" in text:
        return True, None
    if "timed out" in text:
        # Our own per-command timeout (or a hung API server): reachability is
        # unknown, so do not claim the API is reachable.
        return False, _truncate(namespace_result.get("stderr") or namespace_result.get("error"))
    if any(marker in text for marker in ("permission denied", "exec format error")):
        # kubectl could not be launched locally; the API was never contacted.
        return False, _truncate(namespace_result.get("stderr") or namespace_result.get("error"))
    if _looks_unreachable(text):
        return False, _truncate(namespace_result.get("stderr") or namespace_result.get("error"))
    # Unknown kubectl error: assume API is reachable, so downstream checks can
    # report a precise problem instead of a misleading "unreachable" verdict.
    return True, None


def collect_cluster(runner, spec, namespace=DEFAULT_NAMESPACE):
    """Collect read-only live state for one cluster.

    `spec` is a dict with keys: label, kubeconfig (optional), context (optional).
    The function never runs a mutating command.
    """
    timeout = runner.timeout
    cluster = {
        "label": spec.get("label") or spec.get("context") or "cluster",
        "kubeconfig": spec.get("kubeconfig"),
        "context": spec.get("context"),
        "namespace": namespace,
        "reachable": False,
        "namespace_exists": False,
        "access_error_kind": None,
        "deployment_type": "unknown",
        "errors": [],
        "commands": [],
        "resources": {},
    }

    if not runner.which("kubectl"):
        cluster["errors"].append("kubectl is not available on PATH; live checks skipped")
        return cluster

    base = _kubectl_prefix(cluster) + ["--request-timeout", f"{timeout:g}s"]

    def run_and_store(key, argv, supported_when_missing=False):
        result = runner.run(argv, timeout=timeout)
        parsed = _parse_json_stdout(result)
        text = (result.get("stderr") or result.get("error") or "").lower()
        resource = {
            "ok": bool(result.get("ok")),
            "returncode": result.get("returncode"),
            "error": None if result.get("ok") else _truncate(result.get("stderr") or result.get("error")),
            "data": parsed,
            "supported": True,
        }
        if not result.get("ok"):
            unsupported_markers = (
                "doesn't have a resource type",
                "could not find the requested resource",
                "the server could not find the requested resource",
            )
            if supported_when_missing and any(marker in text for marker in unsupported_markers):
                resource["supported"] = False
            else:
                cluster["errors"].append(f"{_cmd(argv)}: {resource['error']}")
        cluster["commands"].append(
            {
                "command": result.get("command"),
                "ok": bool(result.get("ok")),
                "returncode": result.get("returncode"),
                "error": None if result.get("ok") else _truncate(result.get("stderr") or result.get("error"), 200),
                "duration_ms": result.get("duration_ms"),
            }
        )
        cluster["resources"][key] = resource
        return result

    ns_result = run_and_store(
        "namespace",
        base + ["get", "namespace", namespace, "-o", "json"],
        supported_when_missing=True,
    )
    reachable, reach_error = _api_reachable(ns_result, namespace)
    cluster["reachable"] = reachable
    cluster["namespace_exists"] = bool(ns_result.get("ok"))
    if not reachable:
        ns_text = ns_result.get("stderr") or ns_result.get("error") or ""
        cluster["access_error_kind"] = "kubeconfig" if _looks_like_config_error(ns_text) else "network"
        cluster["errors"].append(f"cluster API does not appear reachable: {reach_error}")
        return cluster

    for key, resource_args in (
        ("gateways", ["get", "gateways.submariner.io", "-n", namespace, "-o", "json"]),
        ("routeagents", ["get", "routeagents.submariner.io", "-n", namespace, "-o", "json"]),
        ("endpoints", ["get", "endpoints.submariner.io", "-n", namespace, "-o", "json"]),
        ("pods", ["get", "pods", "-n", namespace, "-o", "json"]),
        ("submariners", ["get", "submariners.submariner.io", "-n", namespace, "-o", "json"]),
        (
            "acm_submarinerconfigs",
            ["get", "submarinerconfigs.submarineraddon.open-cluster-management.io", "-A", "-o", "json"],
        ),
        ("acm_managedclusteraddons", ["get", "managedclusteraddons", "-A", "-o", "json"]),
    ):
        run_and_store(key, base + resource_args, supported_when_missing=True)

    subctl_available = bool(runner.which("subctl"))
    if spec.get("skip_subctl") or not subctl_available:
        cluster["subctl_show_all"] = {
            "ok": False,
            "available": subctl_available,
            "skipped": bool(spec.get("skip_subctl")),
            "error": None if subctl_available else "subctl not found on PATH",
            "parsed": {},
        }
    else:
        # subctl accepts the global flags after the subcommand, matching the
        # invocation style used by collect-full-diagnostics.sh.
        argv = ["subctl", "show", "all"]
        if cluster.get("kubeconfig"):
            argv += ["--kubeconfig", cluster["kubeconfig"]]
        if cluster.get("context"):
            argv += ["--context", cluster["context"]]
        result = runner.run(argv, timeout=timeout)
        cluster["commands"].append(
            {
                "command": result.get("command"),
                "ok": bool(result.get("ok")),
                "returncode": result.get("returncode"),
                "error": None if result.get("ok") else _truncate(result.get("stderr") or result.get("error"), 200),
                "duration_ms": result.get("duration_ms"),
            }
        )
        cluster["subctl_show_all"] = {
            "ok": bool(result.get("ok")),
            "available": True,
            "error": None if result.get("ok") else _truncate(result.get("stderr") or result.get("error")),
            "parsed": parse_subctl_show_all(result.get("stdout") or ""),
            "raw": result.get("stdout") or "",
        }
        if not result.get("ok"):
            cluster["errors"].append(f"{result.get('command')}: {_truncate(result.get('stderr') or result.get('error'), 200)}")

    return cluster


def collect(cluster_specs, namespace=DEFAULT_NAMESPACE, timeout=DEFAULT_TIMEOUT, verbose=False, runner=None):
    """Collect live state from up to two clusters. Read-only."""
    runner = runner or ToolRunner(timeout=timeout, verbose=verbose)
    collected = {
        "schema_version": 1,
        "generated_at": _utcnow(),
        "namespace": namespace,
        "tooling": {
            "kubectl": {"available": bool(runner.which("kubectl")), "path": runner.which("kubectl")},
            "subctl": {"available": bool(runner.which("subctl")), "path": runner.which("subctl")},
        },
        "clusters": [],
    }
    for index, spec in enumerate(cluster_specs, start=1):
        spec = dict(spec)
        spec.setdefault("label", f"cluster{index}")
        collected["clusters"].append(collect_cluster(runner, spec, namespace=namespace))
    return collected


# ---------------------------------------------------------------------------
# Analysis: per-cluster summaries
# ---------------------------------------------------------------------------


def _gateway_nodes(gateway_items, pod_items):
    nodes = set()
    for gateway in gateway_items:
        name = _get(gateway, "metadata", "name")
        if name:
            nodes.add(name)
        hostname = _get(gateway, "status", "localEndpoint", "hostname")
        if hostname:
            nodes.add(hostname)
    for pod in pod_items:
        labels = _get(pod, "metadata", "labels", default={}) or {}
        app = labels.get("app", "")
        if "gateway" in app:
            node = _get(pod, "spec", "nodeName")
            if node:
                nodes.add(node)
    return nodes


def _extract_connections(gateway_items):
    connections = []
    gateways = []
    for gateway in gateway_items:
        name = _get(gateway, "metadata", "name") or "gateway"
        status = _get(gateway, "status", default={}) or {}
        gateways.append(
            {
                "name": name,
                "ha_status": status.get("haStatus") or "unknown",
                "status_failure": status.get("statusFailure") or "",
                "version": status.get("version") or "",
            }
        )
        for conn in status.get("connections") or []:
            endpoint = conn.get("endpoint") or {}
            private_ip = endpoint.get("private_ip")
            public_ip = endpoint.get("public_ip")
            using_ip = conn.get("usingIP")
            if using_ip and private_ip and using_ip == private_ip:
                transport = "ESP (IP protocol 50)"
            elif using_ip and public_ip and using_ip == public_ip:
                transport = "UDP 4500 (NAT-T)"
            else:
                transport = "unknown"
            connections.append(
                {
                    "gateway": name,
                    "remote_cluster": endpoint.get("cluster_id") or "unknown",
                    "remote_hostname": endpoint.get("hostname") or "",
                    "remote_private_ip": private_ip or "",
                    "remote_public_ip": public_ip or "",
                    "using_ip": using_ip or "",
                    "cable_driver": endpoint.get("backend") or "unknown",
                    "transport": transport,
                    "status": (conn.get("status") or "unknown").lower(),
                    "status_message": conn.get("statusMessage") or "",
                    "latency": _get(conn, "latencyRTT", "average") or "",
                }
            )
    return gateways, connections


def _extract_routeagents(routeagent_items, gateway_nodes):
    agents = []
    for agent in routeagent_items:
        name = _get(agent, "metadata", "name") or "routeagent"
        remote_statuses = _get(agent, "status", "remoteEndpoints", default=[]) or []
        statuses = [(entry.get("status") or "unknown").lower() for entry in remote_statuses]
        messages = [entry.get("statusMessage") or "" for entry in remote_statuses]
        on_gateway = name in gateway_nodes
        if not statuses:
            aggregate = "none" if on_gateway else "unknown"
        elif all(status == "connected" for status in statuses):
            aggregate = "connected"
        else:
            non_connected = [status for status in statuses if status != "connected"]
            aggregate = non_connected[0]
        agents.append(
            {
                "name": name,
                "is_gateway_node": on_gateway,
                "status": aggregate,
                "statuses": statuses,
                "messages": [m for m in messages if m],
            }
        )
    return agents


def _pod_readiness(pod):
    statuses = _get(pod, "status", "containerStatuses", default=[]) or []
    waiting = []
    if statuses:
        ready = all(bool(cs.get("ready")) for cs in statuses)
        for cs in statuses:
            reason = _get(cs, "state", "waiting", "reason")
            if reason:
                waiting.append(reason)
    else:
        ready = (_get(pod, "status", "phase") == "Running")
    return ready, waiting


def _pod_component(pod):
    labels = _get(pod, "metadata", "labels", default={}) or {}
    name = _get(pod, "metadata", "name") or ""
    blob = " ".join([str(labels.get("app", "")), str(labels.get("component", "")), name]).lower()
    if "globalnet" in blob:
        return "globalnet"
    if "routeagent" in blob or "route-agent" in blob:
        return "routeagent"
    if "metrics" in blob:
        return "metrics-proxy"
    if "submariner-gateway" in blob:
        return "gateway"
    if "submariner-operator" in blob or blob.strip() == "operator":
        return "operator"
    return "other"


def _extract_pods(pod_items, namespace):
    pods = []
    for pod in pod_items:
        if _get(pod, "metadata", "namespace") not in (None, namespace):
            continue
        ready, waiting = _pod_readiness(pod)
        conditions = _get(pod, "status", "conditions", default=[]) or []
        ready_condition = next((c.get("status") for c in conditions if c.get("type") == "Ready"), None)
        pods.append(
            {
                "name": _get(pod, "metadata", "name") or "pod",
                "component": _pod_component(pod),
                "phase": _get(pod, "status", "phase") or "Unknown",
                "node": _get(pod, "spec", "nodeName") or "",
                "ready": ready,
                "ready_condition": ready_condition,
                "waiting_reasons": waiting,
                "host_network": bool(_get(pod, "spec", "hostNetwork", default=False)),
            }
        )
    return pods


def _detect_deployment_type(cluster, installed):
    resources = cluster.get("resources", {}) or {}
    acm_keys = {"acm_submarinerconfigs", "acm_managedclusteraddons"}
    if _resource_items(resources.get("acm_submarinerconfigs")):
        return "ACM-managed"
    # An unrelated OCM add-on (policy, observability, ...) must not imply that
    # ACM manages this Submariner deployment; only the submariner add-on does.
    addons = resources.get("acm_managedclusteraddons")
    if _resource_supported(addons):
        for item in _resource_items(addons):
            if "submariner" in (_get(item, "metadata", "name") or "").lower():
                return "ACM-managed"
    if installed:
        # A Forbidden/Unauthorized ACM read means the deployment type could not
        # be verified; do not assert "Standalone" in that case.
        if acm_keys.intersection(_denied_resources(cluster)):
            return "unknown"
        return "Standalone"
    return "unknown"


def _denied_resources(cluster):
    """Resource keys whose reads failed with Forbidden/Unauthorized."""
    denied = set()
    for key, resource in (cluster.get("resources") or {}).items():
        if not isinstance(resource, dict) or resource.get("ok") is not False:
            continue
        text = str(resource.get("error") or "").lower()
        if "forbidden" in text or "unauthorized" in text:
            denied.add(key)
    return sorted(denied)


def summarize_cluster(cluster):
    """Build a normalized, JSON-friendly summary from one collected cluster."""
    resources = cluster.get("resources", {}) or {}
    gateway_items = _resource_items(resources.get("gateways"))
    routeagent_items = _resource_items(resources.get("routeagents"))
    endpoint_items = _resource_items(resources.get("endpoints"))
    pod_items = _resource_items(resources.get("pods"))
    submariner_items = _resource_items(resources.get("submariners"))

    gateway_nodes = _gateway_nodes(gateway_items, pod_items)
    gateways, connections = _extract_connections(gateway_items)
    routeagents = _extract_routeagents(routeagent_items, gateway_nodes)
    pods = _extract_pods(pod_items, cluster.get("namespace") or DEFAULT_NAMESPACE)

    local_endpoint_ids = []
    for endpoint in endpoint_items:
        cluster_id = _get(endpoint, "spec", "cluster_id")
        if cluster_id:
            local_endpoint_ids.append(cluster_id)

    installed = bool(gateway_items or routeagent_items or submariner_items)
    cluster_id = ""
    for gateway in gateway_items:
        candidate = _get(gateway, "status", "localEndpoint", "cluster_id")
        if candidate:
            cluster_id = candidate
            break
    if not cluster_id:
        for item in submariner_items:
            candidate = _get(item, "spec", "clusterID")
            if candidate:
                cluster_id = candidate
                break
    if not cluster_id:
        cluster_id = cluster.get("context") or cluster.get("label") or "unknown"

    subctl = cluster.get("subctl_show_all") or {}
    parsed = subctl.get("parsed") or {}
    cni = parsed.get("network_plugin") or "unknown"
    cable_driver = ""
    for connection in connections:
        if connection.get("cable_driver") and connection["cable_driver"] != "unknown":
            cable_driver = connection["cable_driver"]
            break
    if not cable_driver and submariner_items:
        cable_driver = _get(submariner_items[0], "spec", "cableDriver") or ""
    if not cable_driver:
        cable_driver = "unknown"

    return {
        "label": cluster.get("label"),
        "context": cluster.get("context"),
        "kubeconfig": cluster.get("kubeconfig"),
        "namespace": cluster.get("namespace"),
        "reachable": bool(cluster.get("reachable")),
        "installed": installed,
        "namespace_exists": bool(cluster.get("namespace_exists")),
        "access_error_kind": cluster.get("access_error_kind"),
        "denied_resources": _denied_resources(cluster),
        "cluster_id": cluster_id,
        "deployment_type": _detect_deployment_type(cluster, installed),
        "cni": cni,
        "cable_driver": cable_driver,
        "gateway_count": len(gateway_items),
        "gateway_nodes": sorted(gateway_nodes),
        "gateways": gateways,
        "connections": connections,
        "routeagents": routeagents,
        "pods": pods,
        "endpoints": {
            "total": len(endpoint_items),
            "cluster_ids": sorted(set(local_endpoint_ids)),
            "local_present": cluster_id in local_endpoint_ids,
            "remote_ids": sorted({cid for cid in local_endpoint_ids if cid != cluster_id}),
        },
        "subctl": {
            "available": subctl.get("available"),
            "ok": bool(subctl.get("ok")),
            "skipped": bool(subctl.get("skipped")),
            "error": subctl.get("error"),
            "connections": parsed.get("connections") or [],
            "gateways": parsed.get("gateways") or [],
            "broker_found": parsed.get("broker_found"),
        },
        "globalnet": any(pod.get("component") == "globalnet" for pod in pods),
        "errors": cluster.get("errors") or [],
    }


# ---------------------------------------------------------------------------
# Analysis: checks
# ---------------------------------------------------------------------------


CORE_READ_RESOURCE_KEYS = frozenset(
    {"namespace", "gateways", "routeagents", "endpoints", "pods", "submariners"}
)


def _access_denied(summary):
    """True when reads were refused and the absence of CRs is not trustworthy.

    A Forbidden/Unauthorized error means the cluster answered, but RBAC hid the
    resources. In that case an empty list must not be reported as
    "Submariner is not installed". Only denials on core Submariner reads count:
    a denied optional ACM lookup must not mask a genuine "not installed" result.
    """
    denied = summary.get("denied_resources")
    if denied:
        # Denials matter even when some reads succeeded: a readable Gateway CR
        # with denied pod/RouteAgent reads would otherwise look like missing
        # components.
        return bool(CORE_READ_RESOURCE_KEYS.intersection(denied))
    if summary.get("installed"):
        return False
    text = " ".join(str(error) for error in (summary.get("errors") or [])).lower()
    return "forbidden" in text or "unauthorized" in text


def _tunnel_status_severity(status):
    status = (status or "").lower()
    if status == "connected":
        return GREEN
    if status in ("connecting", "degraded"):
        return ORANGE
    return RED


def _routeagent_problem_agents(summary):
    return [ra for ra in summary["routeagents"] if not ra.get("is_gateway_node") and ra.get("status") != "connected"]


def _routeagent_aggregate(summary):
    non_gateway = [ra for ra in summary["routeagents"] if not ra.get("is_gateway_node")]
    if not non_gateway:
        return "none"
    statuses = [ra.get("status") for ra in non_gateway]
    if all(status == "connected" for status in statuses):
        return "connected"
    if any(status == "error" for status in statuses):
        return "error"
    if any(status in ("connecting", "degraded") for status in statuses):
        return "degraded"
    return statuses[0] if statuses else "unknown"


def _cluster_tunnel_checks(summary, other_summaries):
    """Checks that depend only on this cluster's collected state."""
    checks = []
    label = summary["label"]
    kubectl = _kubectl_prefix({"kubeconfig": summary.get("kubeconfig"), "context": summary.get("context")})
    subctl = _subctl_prefix({"kubeconfig": summary.get("kubeconfig"), "context": summary.get("context")})
    docs_cni = [DOCS["routeagent"], DOCS["datapath"]]
    if summary.get("cni") == "OVNKubernetes":
        docs_cni.append(DOCS["ovn"])

    # Gateway CR / HA.
    if not summary["gateways"]:
        severity = RED
        checks.append(
            _make_check(
                "gateway_ha",
                "Gateway CR present and elected",
                severity,
                label,
                "No Gateway CR was found, so tunnel state cannot be determined from this cluster. Submariner may not be installed or the gateway component may not have started.",
                code="gateway_missing",
                evidence=[f"namespace: {summary.get('namespace')}"] + summary["errors"],
                docs=[DOCS["deployment"], DOCS["gateway_ha"], DOCS["special"]],
                remediation=[
                    _remediation(
                        "Inspect Submariner installation and gateway pods",
                        [
                            _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "pods", "-o", "wide"]),
                            _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "gateways.submariner.io", "-o", "yaml"]),
                            _cmd(subctl + ["show", "all"]),
                        ],
                    )
                ],
            )
        )
    else:
        active = [g for g in summary["gateways"] if g.get("ha_status") == "active"]
        if len(active) == 1:
            checks.append(
                _make_check(
                    "gateway_ha",
                    "Gateway HA status",
                    GREEN,
                    label,
                    f"One gateway is active ({active[0]['name']}), which is the expected HA state.",
                    code="gateway_ha_ok",
                    evidence=[f"gateway={active[0]['name']} haStatus=active"],
                )
            )
        elif len(active) > 1:
            checks.append(
                _make_check(
                    "gateway_ha",
                    "Gateway HA status",
                    RED,
                    label,
                    "More than one gateway reports haStatus=active. Multiple active gateways can cause conflicting tunnel state.",
                    code="gateway_ha_multiple_active",
                    evidence=[f"active gateways: {', '.join(g['name'] for g in active)}"],
                    docs=[DOCS["gateway_ha"], DOCS["special"]],
                    remediation=[
                        _remediation(
                            "Inspect gateway leader election and pods",
                            [
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "pods", "-l", "app=submariner-gateway", "-o", "wide"]),
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "logs", "-l", "app=submariner-gateway", "--tail=200"]),
                            ],
                        )
                    ],
                )
            )
        else:
            checks.append(
                _make_check(
                    "gateway_ha",
                    "Gateway HA status",
                    ORANGE,
                    label,
                    "A Gateway CR exists but no gateway reports haStatus=active. Gateway election may be in progress or stuck.",
                    code="gateway_ha_no_active",
                    evidence=[f"gateway={g['name']} haStatus={g.get('ha_status')}" for g in summary["gateways"]],
                    docs=[DOCS["gateway_ha"]],
                    remediation=[
                        _remediation(
                            "Inspect gateway pod readiness and leader election",
                            [
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "pods", "-l", "app=submariner-gateway", "-o", "wide"]),
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "logs", "-l", "app=submariner-gateway", "--tail=200"]),
                            ],
                        )
                    ],
                )
            )

    # Tunnel connections.
    connections = summary["connections"]
    if not summary["installed"]:
        checks.append(
            _make_check(
                "gateway_tunnel",
                "Inter-cluster tunnel",
                RED,
                label,
                "Submariner does not appear to be installed on this cluster, so no tunnel connections were found.",
                code="tunnel_missing",
                evidence=summary["errors"],
                docs=[DOCS["deployment"], DOCS["tunnel"]],
                informational=True,
            )
        )
    elif not connections:
        has_remote = bool(summary["endpoints"]["remote_ids"])
        if has_remote or len(other_summaries) > 0:
            checks.append(
                _make_check(
                    "gateway_tunnel",
                    "Inter-cluster tunnel",
                    RED,
                    label,
                    "Remote endpoint(s) are known but the gateway reports no tunnel connections. The tunnel appears not to be established.",
                    code="tunnel_missing",
                    evidence=[f"remote endpoint ids: {', '.join(summary['endpoints']['remote_ids']) or 'none listed'}"],
                    docs=[DOCS["tunnel"], DOCS["firewall"], DOCS["datapath"]],
                    remediation=[
                        _remediation(
                            "Check tunnel status and firewall prerequisites",
                            [
                                _cmd(subctl + ["show", "connections"]),
                                _cmd(subctl + ["diagnose", "firewall", "inter-cluster"]),
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "gateways.submariner.io", "-o", "yaml"]),
                            ],
                        )
                    ],
                )
            )
        else:
            checks.append(
                _make_check(
                    "gateway_tunnel",
                    "Inter-cluster tunnel",
                    ORANGE,
                    label,
                    "No remote endpoints or tunnel connections were observed. Inter-cluster connectivity cannot be assessed from this cluster alone.",
                    code="tunnel_none",
                    evidence=["gateway has zero connections"],
                    docs=[DOCS["tunnel"], DOCS["deployment"]],
                    informational=True,
                )
            )
    else:
        severities = [_tunnel_status_severity(conn.get("status")) for conn in connections]
        severity = _worst(severities)
        # zip() lengths are equal by construction; strict= would require Python 3.10+.
        failing = [conn for conn, sev in zip(connections, severities) if sev != GREEN]  # noqa: B905
        evidence = []
        for conn in connections:
            line = (
                f"{conn['remote_cluster']} via {conn.get('remote_hostname') or conn.get('remote_private_ip') or '?'}: "
                f"status={conn['status']} cable_driver={conn.get('cable_driver')} transport={conn.get('transport')}"
            )
            if conn.get("status_message"):
                line += f" message={_truncate(conn['status_message'], 160)}"
            if conn.get("latency"):
                line += f" rtt={conn['latency']}"
            evidence.append(line)
        if severity == GREEN:
            checks.append(
                _make_check(
                    "gateway_tunnel",
                    "Inter-cluster tunnel",
                    GREEN,
                    label,
                    f"All {len(connections)} gateway connection(s) report connected.",
                    code="tunnel_ok",
                    evidence=evidence,
                )
            )
        else:
            reason = "The gateway reports a failed tunnel connection to " + ", ".join(
                sorted({c["remote_cluster"] for c in failing})
            ) + ". This most likely indicates an inter-cluster datapath problem."
            if severity == ORANGE:
                reason = "At least one gateway connection is not yet connected (connecting/degraded). The tunnel may be converging or partially broken."
            checks.append(
                _make_check(
                    "gateway_tunnel",
                    "Inter-cluster tunnel",
                    severity,
                    label,
                    reason,
                    code="tunnel_error" if severity == RED else "tunnel_partial",
                    evidence=evidence,
                    docs=[DOCS["tunnel"], DOCS["firewall"], DOCS["datapath"], DOCS["nftables"]]
                    + ([DOCS["asymmetric"]] if any(c["status"] == "connected" for c in connections) and failing else []),
                    remediation=[
                        _remediation(
                            "Verify Submariner prerequisites between gateway nodes",
                            [
                                "# Allow ESP (IP protocol 50) OR UDP 4500 between gateway nodes, in both directions.",
                                f"# Official prerequisites: {PREREQUISITES_URL}",
                            ],
                            kind="fix",
                            note="Infrastructure is treated as a black box: verify security groups, firewalls, and ACLs rather than modifying kernel rules.",
                        ),
                        _remediation(
                            "Corroborate with read-only subctl checks",
                            [
                                _cmd(subctl + ["show", "connections"]),
                                _cmd(subctl + ["diagnose", "firewall", "inter-cluster"]),
                            ],
                            kind="verification",
                        ),
                        _remediation(
                            "Inspect gateway logs for control-plane errors",
                            [
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "logs", "-l", "app=submariner-gateway", "--tail=200"]),
                            ],
                            kind="investigation",
                        ),
                        _remediation(
                            "Workaround only if ESP is blocked and UDP is allowed",
                            [
                                "# NAT-T (UDP 4500) can traverse firewalls that block ESP, at the cost of UDP encapsulation overhead.",
                            ],
                            kind="workaround",
                            note="This is a workaround, not a root-cause fix; it does not help if UDP 4500 is also blocked.",
                        ),
                    ],
                )
            )

    # RouteAgents.
    if not summary["routeagents"]:
        checks.append(
            _make_check(
                "routeagent_health",
                "RouteAgent health",
                RED if summary["installed"] else ORANGE,
                label,
                "No RouteAgent CRs were found. Local node-to-gateway routing cannot be verified.",
                code="routeagent_missing",
                evidence=summary["errors"],
                docs=[DOCS["routeagent"], DOCS["datapath"]],
                remediation=[
                    _remediation(
                        "Inspect RouteAgent pods and CRs",
                        [
                            _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "pods", "-l", "app=submariner-routeagent", "-o", "wide"]),
                            _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "routeagents.submariner.io", "-o", "yaml"]),
                        ],
                    )
                ],
            )
        )
    else:
        non_gateway = [ra for ra in summary["routeagents"] if not ra.get("is_gateway_node")]
        problems = _routeagent_problem_agents(summary)
        evidence = []
        for ra in summary["routeagents"]:
            note = ""
            if ra.get("is_gateway_node") and ra.get("status") == "none":
                note = " (expected on gateway nodes: health check is not performed)"
            elif ra.get("messages"):
                note = f" message={_truncate(ra['messages'][0], 160)}"
            evidence.append(f"{ra['name']}: status={ra.get('status')}{note}")

        if not non_gateway:
            checks.append(
                _make_check(
                    "routeagent_health",
                    "RouteAgent health",
                    GREEN,
                    label,
                    "All RouteAgents are on gateway nodes; gateway-node status 'none' is expected and is not an error.",
                    code="routeagent_ok",
                    evidence=evidence,
                )
            )
        elif not problems:
            checks.append(
                _make_check(
                    "routeagent_health",
                    "RouteAgent health",
                    GREEN,
                    label,
                    f"All {len(non_gateway)} non-gateway RouteAgent(s) report connected. Gateway-node status 'none' is expected.",
                    code="routeagent_ok",
                    evidence=evidence,
                )
            )
        else:
            hard_failures = [ra for ra in problems if _tunnel_status_severity(ra.get("status")) == RED]
            all_bad = len(problems) == len(non_gateway)
            severity = RED if (all_bad and hard_failures) else ORANGE
            bad_names = ", ".join(ra["name"] for ra in problems)
            if severity == ORANGE and not hard_failures:
                reason = (
                    f"{len(problems)} of {len(non_gateway)} non-gateway RouteAgent(s) report a transient status "
                    f"({bad_names}: connecting/degraded). This may still be converging after a join, restart, or "
                    "network change, so it is not yet evidence of a local-routing failure."
                )
            else:
                reason = (
                    f"{len(problems)} of {len(non_gateway)} non-gateway RouteAgent(s) report a non-connected status "
                    f"({bad_names}). This points at local node-to-gateway routing (Segment 1), not necessarily the "
                    "inter-cluster tunnel."
                )
            checks.append(
                _make_check(
                    "routeagent_health",
                    "RouteAgent health",
                    severity,
                    label,
                    reason,
                    code="routeagent_error",
                    evidence=evidence + [m for ra in problems for m in ra.get("messages", [])],
                    docs=docs_cni,
                    remediation=[
                        _remediation(
                            "Inspect RouteAgent logs and local routing",
                            [
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "logs", "-l", "app=submariner-routeagent", "--tail=200"]),
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "routeagents.submariner.io", "-o", "yaml"]),
                                _cmd(kubectl + ["get", "nodes", "-o", "wide"]),
                            ],
                        ),
                        _remediation(
                            "Verify gateway health independently",
                            [_cmd(subctl + ["show", "gateways"]), _cmd(subctl + ["show", "connections"])],
                            kind="verification",
                        ),
                    ],
                )
            )

    # Endpoint CRs.
    endpoint_info = summary["endpoints"]
    expected_remote = set(endpoint_info["remote_ids"])
    for other in other_summaries:
        other_id = other.get("cluster_id")
        if other_id and other_id != summary.get("cluster_id"):
            expected_remote.add(other_id)
    missing_remote = sorted(expected_remote - set(endpoint_info["cluster_ids"]))
    if not summary["installed"]:
        checks.append(
            _make_check(
                "remote_endpoints",
                "Endpoint discovery",
                ORANGE,
                label,
                "Submariner does not appear to be installed; endpoint discovery was skipped.",
                code="endpoints_missing",
                informational=True,
                evidence=summary["errors"],
                docs=[DOCS["deployment"], DOCS["special"]],
            )
        )
    elif endpoint_info["total"] == 0:
        checks.append(
            _make_check(
                "remote_endpoints",
                "Endpoint discovery",
                ORANGE,
                label,
                "No Submariner Endpoint CRs were found. The local endpoint may not have been created or broker synchronization may be incomplete.",
                code="endpoints_missing",
                evidence=[f"namespace: {summary.get('namespace')}"],
                docs=[DOCS["special"], DOCS["deployment"]],
                remediation=[
                    _remediation(
                        "Inspect endpoints and operator logs",
                        [
                            _cmd(subctl + ["show", "endpoints"]),
                            _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "endpoints.submariner.io", "-o", "yaml"]),
                            _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "logs", "-l", "app=submariner-operator", "--tail=200"]),
                        ],
                    )
                ],
            )
        )
    elif not endpoint_info["local_present"] or missing_remote:
        details = []
        if not endpoint_info["local_present"]:
            details.append(f"local endpoint for cluster_id {summary.get('cluster_id')} not listed")
        if missing_remote:
            details.append(f"missing remote endpoint(s): {', '.join(missing_remote)}")
        checks.append(
            _make_check(
                "remote_endpoints",
                "Endpoint discovery",
                ORANGE,
                label,
                "Endpoint discovery appears incomplete: " + "; ".join(details) + ".",
                code="endpoints_incomplete",
                evidence=[f"endpoint cluster ids: {', '.join(endpoint_info['cluster_ids'])}"],
                docs=[DOCS["special"], DOCS["tunnel"]],
                remediation=[
                    _remediation(
                        "Inspect endpoint state and broker connectivity",
                        [
                            _cmd(subctl + ["show", "endpoints"]),
                            _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "endpoints.submariner.io", "-o", "yaml"]),
                        ],
                    )
                ],
            )
        )
    else:
        checks.append(
            _make_check(
                "remote_endpoints",
                "Endpoint discovery",
                GREEN,
                label,
                f"Local and remote endpoint CRs are present ({len(endpoint_info['cluster_ids'])} cluster id(s)).",
                code="endpoints_ok",
                evidence=[f"endpoint cluster ids: {', '.join(endpoint_info['cluster_ids'])}"],
            )
        )

    # Pods.
    pods = summary["pods"]
    if not pods:
        checks.append(
            _make_check(
                "component_pods",
                "Submariner component pods",
                RED if summary["installed"] else ORANGE,
                label,
                "No Submariner component pods were observed in the Submariner namespace.",
                code="pods_missing",
                informational=not summary["installed"],
                evidence=summary["errors"],
                docs=[DOCS["gateway_ha"], DOCS["routeagent"]],
                remediation=[
                    _remediation(
                        "Inspect Submariner pods",
                        [_cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "pods", "-o", "wide"])],
                    )
                ],
            )
        )
    else:
        not_ready = [p for p in pods if not p.get("ready") and p.get("phase") not in ("Succeeded",)]
        core_components = ("gateway", "routeagent")
        core_not_ready = [p for p in not_ready if p.get("component") in core_components]
        other_not_ready = [p for p in not_ready if p.get("component") not in core_components]
        evidence = [
            f"{p['name']} ({p['component']}): phase={p['phase']} ready={p['ready']} node={p.get('node') or '?'}"
            + (f" waiting={','.join(p['waiting_reasons'])}" if p.get("waiting_reasons") else "")
            for p in pods
        ]
        if core_not_ready:
            names = ", ".join(_unique(p["name"] for p in core_not_ready))
            checks.append(
                _make_check(
                    "component_pods",
                    "Submariner component pods",
                    RED,
                    label,
                    f"Core Submariner pod(s) are not ready ({names}). Datapath components cannot be considered healthy.",
                    code="pods_not_ready",
                    evidence=evidence,
                    docs=[DOCS["gateway_ha"], DOCS["routeagent"], DOCS["special"]],
                    remediation=[
                        _remediation(
                            "Inspect pod state and events",
                            [
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "pods", "-o", "wide"]),
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "events", "--sort-by=.lastTimestamp"]),
                            ],
                            kind="investigation",
                        ),
                        _remediation(
                            "Describe a not-ready pod (replace POD with a name above)",
                            [
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "describe", "pod", "<POD>"]),
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "logs", "<POD>", "--tail=200"]),
                            ],
                            kind="investigation",
                        ),
                    ],
                )
            )
        elif other_not_ready:
            names = ", ".join(p["name"] for p in other_not_ready)
            checks.append(
                _make_check(
                    "component_pods",
                    "Submariner component pods",
                    ORANGE,
                    label,
                    f"Non-core Submariner pod(s) are not ready ({names}). Core datapath pods appear ready, but auxiliary functionality may be degraded.",
                    code="pods_not_ready",
                    evidence=evidence,
                    docs=[DOCS["gateway_ha"]],
                    remediation=[
                        _remediation(
                            "Inspect the not-ready pod",
                            [
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "describe", "pod", "<POD>"]),
                                _cmd(kubectl + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "logs", "<POD>", "--tail=200"]),
                            ],
                            kind="investigation",
                        )
                    ],
                )
            )
        else:
            checks.append(
                _make_check(
                    "component_pods",
                    "Submariner component pods",
                    GREEN,
                    label,
                    f"All {len(pods)} observed Submariner pod(s) are Running and ready.",
                    code="pods_ok",
                    evidence=evidence,
                )
            )

    # Cable driver / transport (informational).
    if summary["cable_driver"] and summary["cable_driver"] != "unknown":
        transports = sorted({c.get("transport", "unknown") for c in connections if c.get("transport")})
        checks.append(
            _make_check(
                "cable_driver",
                "Cable driver and transport",
                GREEN,
                label,
                f"Cable driver appears to be {summary['cable_driver']}"
                + (f"; observed tunnel transport: {', '.join(transports)}" if transports else "")
                + ".",
                code="cable_driver_ok",
                evidence=[
                    f"{c['remote_cluster']}: cable_driver={c.get('cable_driver')} usingIP={c.get('using_ip')} "
                    f"private_ip={c.get('remote_private_ip')} public_ip={c.get('remote_public_ip')}"
                    for c in connections
                ],
                informational=True,
            )
        )
    else:
        checks.append(
            _make_check(
                "cable_driver",
                "Cable driver and transport",
                ORANGE,
                label,
                "The cable driver could not be determined from the available data.",
                code="cable_driver_unknown",
                informational=True,
                docs=[DOCS["tunnel"]],
            )
        )

    # subctl corroboration (informational unless it contradicts the CR state).
    subctl_info = summary["subctl"]
    if subctl_info.get("skipped"):
        checks.append(
            _make_check(
                "subctl_corroboration",
                "subctl corroboration",
                GREEN,
                label,
                "subctl was skipped by request (--skip-subctl); CR-based checks were used instead.",
                code="subctl_skipped",
                informational=True,
            )
        )
    elif not subctl_info.get("available"):
        # Covered once by the global optional-tooling check; do not duplicate
        # the same finding for every cluster.
        pass
    elif not subctl_info.get("ok"):
        checks.append(
            _make_check(
                "subctl_corroboration",
                "subctl corroboration",
                ORANGE,
                label,
                "subctl show all did not complete; CR-based checks are still authoritative. The failure may be a tool/version issue rather than a Submariner fault.",
                code="subctl_failed",
                informational=True,
                evidence=[_truncate(subctl_info.get("error"))],
            )
        )
    else:
        subctl_connections = subctl_info.get("connections") or []
        mismatches = []
        cr_by_cluster = {c.get("remote_cluster"): c.get("status") for c in connections}
        for row in subctl_connections:
            remote = row.get("cluster")
            cr_status = cr_by_cluster.get(remote)
            if cr_status and row.get("status") and row.get("status").lower() != cr_status:
                mismatches.append(f"{remote}: subctl={row.get('status')} CR={cr_status}")
        if connections and not subctl_connections:
            checks.append(
                _make_check(
                    "subctl_corroboration",
                    "subctl corroboration",
                    ORANGE,
                    label,
                    "subctl show all completed but no connections could be parsed, so it cannot corroborate the Gateway CR status. This may be a subctl output-format or parser regression rather than a Submariner fault.",
                    code="subctl_unparsed",
                    informational=True,
                    evidence=[f"Gateway CR connections: {len(connections)}; parsed subctl connections: 0"],
                )
            )
        elif mismatches:
            checks.append(
                _make_check(
                    "subctl_corroboration",
                    "subctl corroboration",
                    ORANGE,
                    label,
                    "subctl output does not agree with the Gateway CR connection status. Trust the Gateway CR, but investigate the discrepancy.",
                    code="subctl_mismatch",
                    evidence=mismatches,
                    docs=[DOCS["tunnel"], DOCS["special"]],
                )
            )
        else:
            checks.append(
                _make_check(
                    "subctl_corroboration",
                    "subctl corroboration",
                    GREEN,
                    label,
                    "subctl show all corroborates the Gateway CR connection status.",
                    code="subctl_ok",
                    evidence=[
                        f"{row.get('cluster')}: {row.get('status')} ({row.get('cable_driver')}, {row.get('rtt')})"
                        for row in subctl_connections
                    ],
                    informational=True,
                )
            )

    return checks


def _analyze_global(clusters, summaries):
    """Cross-cluster and segmentation checks."""
    checks = []

    cluster_count = len(clusters)
    if cluster_count == 1:
        checks.append(
            _make_check(
                "coverage",
                "Verification coverage",
                ORANGE,
                "global",
                "Single-cluster mode: only one cluster was inspected. Tunnel status reflects this cluster's own health check; the remote cluster's view and end-to-end service connectivity were not directly verified.",
                code="coverage_single_cluster",
                informational=True,
                docs=[DOCS["tunnel"], DOCS["live"]],
            )
        )
    elif cluster_count == 2:
        checks.append(
            _make_check(
                "coverage",
                "Verification coverage",
                GREEN,
                "global",
                "Two-cluster mode: 2 clusters inspected; mutual tunnel status was correlated.",
                code="coverage_two_clusters",
                informational=True,
            )
        )
    else:
        checks.append(
            _make_check(
                "coverage",
                "Verification coverage",
                ORANGE,
                "global",
                f"Unexpected cluster count: {cluster_count} cluster(s) were inspected. This tool correlates one or two clusters; results for this state document may be incomplete.",
                code="coverage_unexpected_cluster_count",
                informational=True,
                docs=[DOCS["live"]],
            )
        )

    # Mutual tunnel status. Only meaningful when Submariner is actually
    # installed on both sides; otherwise the install/access checks speak first.
    if len(summaries) == 2 and all(summary.get("installed") for summary in summaries):
        first, second = summaries
        def status_between(src, dst):
            for conn in src.get("connections") or []:
                if conn.get("remote_cluster") == dst.get("cluster_id"):
                    return conn.get("status")
            return None

        forward = status_between(first, second)
        reverse = status_between(second, first)
        evidence = [
            f"{first['label']} ({first.get('cluster_id')}) -> {second.get('cluster_id')}: {forward or 'no connection'}",
            f"{second['label']} ({second.get('cluster_id')}) -> {first.get('cluster_id')}: {reverse or 'no connection'}",
        ]
        if forward == "connected" and reverse == "connected":
            checks.append(
                _make_check(
                    "mutual_tunnel",
                    "Mutual tunnel status",
                    GREEN,
                    "global",
                    "Both clusters report a connected tunnel to each other.",
                    code="mutual_connected",
                    evidence=evidence,
                )
            )
        elif forward is None or reverse is None:
            checks.append(
                _make_check(
                    "mutual_tunnel",
                    "Mutual tunnel status",
                    RED,
                    "global",
                    "One or both clusters do not report a connection to the other provided cluster. The join/broker state or tunnel may be incomplete.",
                    code="mutual_missing",
                    evidence=evidence,
                    docs=[DOCS["tunnel"], DOCS["deployment"], DOCS["special"]],
                    remediation=[
                        _remediation(
                            "Inspect endpoints and connections on both clusters",
                            [
                                _cmd(_subctl_prefix(first) + ["show", "connections"]),
                                _cmd(_subctl_prefix(second) + ["show", "connections"]),
                                _cmd(_subctl_prefix(first) + ["show", "endpoints"]),
                                _cmd(_subctl_prefix(second) + ["show", "endpoints"]),
                            ],
                            kind="verification",
                        )
                    ],
                )
            )
        elif (forward == "connected") != (reverse == "connected"):
            checks.append(
                _make_check(
                    "mutual_tunnel",
                    "Mutual tunnel status",
                    ORANGE,
                    "global",
                    "The tunnel status is asymmetric: one cluster reports connected while the other does not. This could indicate return-path filtering, routing/SNAT, or one-way infrastructure blocking rather than a simple two-way firewall block.",
                    code="mutual_asymmetric",
                    evidence=evidence,
                    docs=[DOCS["asymmetric"], DOCS["tunnel"], DOCS["firewall"]],
                    remediation=[
                        _remediation(
                            "Check the degraded cluster's return path before blaming a two-way firewall block",
                            [
                                _cmd(_subctl_prefix(first) + ["show", "connections"]),
                                _cmd(_subctl_prefix(second) + ["show", "connections"]),
                                _cmd(_subctl_prefix(first) + ["diagnose", "firewall", "inter-cluster"]),
                            ],
                            kind="verification",
                        )
                    ],
                )
            )
        elif any(_tunnel_status_severity(status) == RED for status in (forward, reverse)):
            checks.append(
                _make_check(
                    "mutual_tunnel",
                    "Mutual tunnel status",
                    RED,
                    "global",
                    "Both clusters report that the tunnel to the other cluster is not connected. This most likely indicates an inter-cluster datapath or control-plane failure.",
                    code="mutual_down",
                    evidence=evidence,
                    docs=[DOCS["tunnel"], DOCS["firewall"], DOCS["datapath"], DOCS["nftables"]],
                    remediation=[
                        _remediation(
                            "Verify ESP/UDP 4500 reachability between gateway nodes in both directions",
                            [f"# Official prerequisites: {PREREQUISITES_URL}"],
                            kind="fix",
                            note="Verify security groups, firewalls, and ACLs. Treat infrastructure as a black box.",
                        ),
                        _remediation(
                            "Corroborate with read-only subctl checks",
                            [
                                _cmd(_subctl_prefix(first) + ["diagnose", "firewall", "inter-cluster"]),
                                _cmd(_subctl_prefix(second) + ["diagnose", "firewall", "inter-cluster"]),
                            ],
                            kind="verification",
                        ),
                    ],
                )
            )
        else:
            # Both sides report connecting/degraded (not error/absent). This is
            # the transient state the per-cluster checks already call ORANGE;
            # calling it RED here would contradict the documented semantics.
            checks.append(
                _make_check(
                    "mutual_tunnel",
                    "Mutual tunnel status",
                    ORANGE,
                    "global",
                    "Both clusters report a transient or partial tunnel state (connecting or degraded). This may still be converging after a join, restart, or network change, so it is not yet evidence of a two-way datapath failure.",
                    code="mutual_degraded",
                    evidence=evidence,
                    docs=[DOCS["tunnel"], DOCS["datapath"]],
                    remediation=[
                        _remediation(
                            "Wait briefly and re-check both sides before treating this as a failure",
                            [
                                _cmd(_subctl_prefix(first) + ["show", "connections"]),
                                _cmd(_subctl_prefix(second) + ["show", "connections"]),
                            ],
                            kind="verification",
                        )
                    ],
                )
            )

    # Datapath segmentation per CLAUDE.md decision matrix.
    for summary in summaries:
        if not summary.get("installed"):
            continue
        if not summary.get("connections") and not summary["endpoints"].get("remote_ids"):
            # No inter-cluster target is known, so segment classification would
            # be speculative. Coverage checks already report the limitation.
            continue
        gateway_ok = bool(summary.get("connections")) and all(
            conn.get("status") == "connected" for conn in summary.get("connections", [])
        )
        routeagent_status = _routeagent_aggregate(summary)
        has_routeagents = bool(summary.get("routeagents"))
        has_non_gateway_agents = any(
            not agent.get("is_gateway_node") for agent in summary.get("routeagents") or []
        )
        if not has_routeagents:
            routeagent_bad = True
        elif not has_non_gateway_agents:
            # Gateway-only clusters (single node, or gateway pods on every node)
            # legitimately have no non-gateway RouteAgent. Status 'none' there is
            # expected, not a Segment 1 failure.
            routeagent_bad = False
        else:
            routeagent_bad = routeagent_status in ("error", "unknown", "none")
        label = summary["label"]
        if gateway_ok and routeagent_bad:
            checks.append(
                _make_check(
                    "segment_1_local_routing",
                    "Datapath segment classification",
                    ORANGE,
                    label,
                    "Gateway tunnel is connected but non-gateway RouteAgent health checks are failing. This points to Segment 1 (local node -> local gateway routing), so the inter-cluster tunnel is probably not the primary fault.",
                    code="segment_1_local_routing",
                    docs=[DOCS["routeagent"], DOCS["datapath"]]
                    + ([DOCS["ovn"]] if summary.get("cni") == "OVNKubernetes" else []),
                    remediation=[
                        _remediation(
                            "Investigate local routing and CNI state",
                            [
                                _cmd(_kubectl_prefix(summary) + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "logs", "-l", "app=submariner-routeagent", "--tail=200"]),
                                _cmd(_kubectl_prefix(summary) + ["-n", summary.get("namespace") or DEFAULT_NAMESPACE, "get", "routeagents.submariner.io", "-o", "yaml"]),
                            ],
                        )
                    ],
                )
            )
        elif not gateway_ok and routeagent_bad:
            checks.append(
                _make_check(
                    "segment_2_intercluster",
                    "Datapath segment classification",
                    RED,
                    label,
                    "Both the gateway connection and non-gateway RouteAgent health checks are failing. This points to Segment 2 (inter-cluster tunnel) as the first area to investigate.",
                    code="segment_2_intercluster",
                    docs=[DOCS["tunnel"], DOCS["firewall"], DOCS["datapath"]],
                )
            )
        elif not gateway_ok and not routeagent_bad:
            checks.append(
                _make_check(
                    "segment_2_intercluster",
                    "Datapath segment classification",
                    ORANGE,
                    label,
                    "The gateway health check reports a problem while non-gateway RouteAgents are connected. This is an unusual pattern; investigate why the gateway health check fails even though the full path appears to work.",
                    code="segment_2_unusual",
                    docs=[DOCS["special"], DOCS["tunnel"]],
                )
            )

    # Cable driver consistency.
    if len(summaries) == 2:
        drivers = [s.get("cable_driver") for s in summaries if s.get("cable_driver") not in (None, "", "unknown")]
        if len(set(drivers)) > 1:
            checks.append(
                _make_check(
                    "cable_driver_consistency",
                    "Cable driver consistency",
                    ORANGE,
                    "global",
                    f"Clusters report different cable drivers ({', '.join(sorted(set(drivers)))}). Both sides of a tunnel normally use the same cable driver.",
                    code="cable_driver_mismatch",
                    evidence=[f"{s['label']}: {s.get('cable_driver')}" for s in summaries],
                    docs=[DOCS["tunnel"]],
                    remediation=[
                        _remediation(
                            "Align the cable driver configuration on both clusters",
                            [
                                "# Standalone: update the Submariner CR cableDriver on the affected cluster.",
                                "# ACM-managed: update the SubmarinerConfig CR on the ACM hub and let the addon reconcile it.",
                            ],
                            kind="fix",
                        )
                    ],
                )
            )
        else:
            checks.append(
                _make_check(
                    "cable_driver_consistency",
                    "Cable driver consistency",
                    GREEN,
                    "global",
                    "Both clusters use the same cable driver." if drivers else "Cable driver comparison skipped (unknown on one or both clusters).",
                    code="cable_driver_consistent",
                    informational=True,
                    evidence=[f"{s['label']}: {s.get('cable_driver')}" for s in summaries],
                )
            )

    return checks


def _tooling_checks(collected):
    tooling = collected.get("tooling") or {}
    kubectl = tooling.get("kubectl") or {}
    subctl = tooling.get("subctl") or {}
    checks = []
    if not kubectl.get("available"):
        checks.append(
            _make_check(
                "tooling_kubectl",
                "Required tooling: kubectl",
                RED,
                "global",
                "kubectl was not found on PATH. Live diagnostics cannot read cluster state without it.",
                code="kubectl_missing",
                remediation=[
                    _remediation(
                        "Install kubectl and retry",
                        ["# https://kubernetes.io/docs/tasks/tools/"],
                    )
                ],
            )
        )
    else:
        checks.append(
            _make_check(
                "tooling_kubectl",
                "Required tooling: kubectl",
                GREEN,
                "global",
                f"kubectl is available ({kubectl.get('path') or 'on PATH'}).",
                code="kubectl_ok",
                informational=True,
            )
        )
    if not subctl.get("available"):
        checks.append(
            _make_check(
                "tooling_subctl",
                "Optional tooling: subctl",
                GREEN,
                "global",
                "subctl was not found on PATH. CR-based checks still run; install subctl for extended verification.",
                code="subctl_missing_optional",
                informational=True,
            )
        )
    else:
        checks.append(
            _make_check(
                "tooling_subctl",
                "Optional tooling: subctl",
                GREEN,
                "global",
                f"subctl is available ({subctl.get('path') or 'on PATH'}).",
                code="subctl_tool_available",
                informational=True,
            )
        )
    return checks


def _api_checks(summary):
    label = summary["label"]
    kubectl = _kubectl_prefix({"kubeconfig": summary.get("kubeconfig"), "context": summary.get("context")})
    if not summary.get("reachable"):
        errors = summary.get("errors", []) or []
        kubectl_missing = any("kubectl is not available" in str(error) for error in errors)
        if kubectl_missing:
            return [
                _make_check(
                    "api_reachable",
                    "Cluster API access",
                    ORANGE,
                    label,
                    "Skipped because kubectl is not available on PATH.",
                    code="api_skipped_no_kubectl",
                    informational=True,
                    evidence=[_truncate(e, 300) for e in errors],
                )
            ]
        if summary.get("access_error_kind") == "kubeconfig":
            config_prefix = ["kubectl"]
            if summary.get("kubeconfig"):
                config_prefix += ["--kubeconfig", summary["kubeconfig"]]
            return [
                _make_check(
                    "api_reachable",
                    "Cluster API access",
                    RED,
                    label,
                    "kubectl could not load the supplied kubeconfig/context, so the API server was never contacted. This appears to be a local kubeconfig configuration problem (missing file, unknown context, or unset current-context), not evidence that Submariner is absent.",
                    code="kubeconfig_error",
                    evidence=[_truncate(e, 300) for e in errors],
                    docs=[DOCS["live"]],
                    remediation=[
                        _remediation(
                            "Verify the kubeconfig path and context",
                            [
                                _cmd(config_prefix + ["config", "get-contexts"]),
                                _cmd(config_prefix + ["config", "current-context"]),
                                _cmd(config_prefix + ["config", "view"]),
                            ],
                        )
                    ],
                )
            ]
        return [
            _make_check(
                "api_reachable",
                "Cluster API access",
                RED,
                label,
                "The cluster API does not appear reachable with the supplied kubeconfig/context. No health conclusion can be drawn for this cluster.",
                code="api_unreachable",
                evidence=[_truncate(e, 300) for e in errors],
                docs=[DOCS["live"]],
                remediation=[
                    _remediation(
                        "Verify kubeconfig and context",
                        [
                            _cmd(kubectl + ["version", "--output=json"]),
                            _cmd(kubectl + ["get", "nodes"]),
                        ],
                    )
                ],
            )
        ]
    return [
        _make_check(
            "api_reachable",
            "Cluster API access",
            GREEN,
            label,
            "Cluster API is reachable with the supplied kubeconfig/context.",
            code="api_ok",
            evidence=[f"context={summary.get('context') or '(current-context)'}"],
        )
    ]


def _install_check(summary):
    label = summary["label"]
    namespace = summary.get("namespace") or DEFAULT_NAMESPACE
    kubectl = _kubectl_prefix({"kubeconfig": summary.get("kubeconfig"), "context": summary.get("context")})
    if summary.get("installed"):
        return [
            _make_check(
                "submariner_installed",
                "Submariner installed",
                GREEN,
                label,
                f"Submariner resources were found in namespace {namespace}.",
                code="submariner_installed",
                evidence=[f"gateway CRs: {summary.get('gateway_count')}"] + summary.get("errors", []),
            )
        ]
    if _access_denied(summary):
        denied = summary.get("denied_resources") or []
        denied_text = f" Denied resources: {', '.join(denied)}." if denied else ""
        return [
            _make_check(
                "submariner_installed",
                "Submariner installed",
                RED,
                label,
                "Submariner resource reads were denied (Forbidden/Unauthorized). The tool cannot tell whether Submariner is installed; this appears to be an RBAC or kubeconfig permissions problem, not evidence that Submariner is absent." + denied_text,
                code="rbac_denied",
                evidence=summary.get("errors", []),
                docs=[DOCS["live"], DOCS["deployment"]],
                remediation=[
                    _remediation(
                        "Verify read-only RBAC for the supplied kubeconfig/context",
                        [
                            _cmd(kubectl + ["auth", "can-i", "get", "gateways.submariner.io", "-n", namespace]),
                            _cmd(kubectl + ["auth", "can-i", "get", "pods", "-n", namespace]),
                            _cmd(kubectl + ["-n", namespace, "get", "submariners.submariner.io", "-o", "yaml"]),
                        ],
                    )
                ],
            )
        ]
    if not summary.get("namespace_exists"):
        return [
            _make_check(
                "submariner_installed",
                "Submariner installed",
                RED,
                label,
                f"Namespace {namespace} was not found on this cluster, so Submariner resources could not be inspected. This appears to be a wrong --namespace value or a cluster where Submariner is not deployed; it is not yet evidence that Submariner is absent from some other namespace.",
                code="namespace_missing",
                evidence=summary.get("errors", []),
                docs=[DOCS["live"], DOCS["deployment"]],
                remediation=[
                    _remediation(
                        "Verify the Submariner namespace",
                        [
                            _cmd(kubectl + ["get", "namespaces"]),
                            _cmd(kubectl + ["get", "namespace", namespace, "-o", "yaml"]),
                        ],
                    )
                ],
            )
        ]
    return [
        _make_check(
            "submariner_installed",
            "Submariner installed",
            RED,
            label,
            f"Submariner does not appear to be installed in namespace {namespace}: no Gateway, RouteAgent, or Submariner CRs were found.",
            code="submariner_not_installed",
            evidence=summary.get("errors", []),
            docs=[DOCS["deployment"], DOCS["special"]],
            remediation=[
                _remediation(
                    "Verify the namespace and Submariner CRDs",
                    [
                        _cmd(kubectl + ["get", "namespaces"]),
                        _cmd(kubectl + ["get", "crds", "-o", "name"]),
                        _cmd(kubectl + ["-n", namespace, "get", "submariners.submariner.io", "-o", "yaml"]),
                    ],
                )
            ],
        )
    ]


# ---------------------------------------------------------------------------
# Root-cause synthesis
# ---------------------------------------------------------------------------


def _checks_matching(checks, *, ids=None, codes=None, include_informational=False):
    ids = set(ids or [])
    codes = set(codes or [])
    out = []
    for check in checks:
        if not include_informational and check.get("informational"):
            continue
        if ids and check.get("id") not in ids:
            continue
        if codes and check.get("code") not in codes:
            continue
        if check.get("severity") == GREEN:
            continue
        out.append(check)
    return out


def _evidence_from(checks):
    evidence = []
    for check in checks:
        evidence.extend(check.get("evidence") or [])
    return _unique(evidence)


def _docs_from(checks):
    docs = []
    for check in checks:
        docs.extend(check.get("docs") or [])
    return _unique(docs)


def build_root_causes(checks, summaries):
    """Turn failing checks into cautious, actionable hypotheses with doc pointers."""
    causes = []

    tooling = _checks_matching(checks, codes={"kubectl_missing"})
    if tooling:
        causes.append(
            {
                "id": "kubectl_missing",
                "title": "Required tool kubectl is not available",
                "confidence": "HIGH",
                "reasoning": "Live diagnostics cannot read cluster state without kubectl. This is a local tooling problem, not a Submariner fault.",
                "evidence": _evidence_from(tooling),
                "docs": _docs_from(tooling) or [DOCS["live"]],
                "remediation": [item for check in tooling for item in check.get("remediation", [])],
                "further_investigation": [
                    "Install kubectl, confirm it is on PATH, and re-run the tool.",
                    "Use --state-file to analyze a previously captured state document if live access is unavailable.",
                ],
            }
        )

    api = [] if tooling else _checks_matching(checks, codes={"api_unreachable"})
    if api:
        causes.append(
            {
                "id": "api_unreachable",
                "title": "Cluster API access appears unavailable",
                "confidence": "HIGH",
                "reasoning": "The diagnostic tool could not reach at least one cluster API. This appears to be an access/kubeconfig/network problem rather than a Submariner datapath fault.",
                "evidence": _evidence_from(api),
                "docs": _docs_from(api),
                "remediation": [item for check in api for item in check.get("remediation", [])],
                "further_investigation": [
                    "Confirm the kubeconfig/context is correct and the API server is reachable from this host.",
                    "Re-run with --verbose to see the exact failing kubectl commands.",
                ],
            }
        )

    config = [] if tooling else _checks_matching(checks, codes={"kubeconfig_error"})
    if config:
        causes.append(
            {
                "id": "kubeconfig_error",
                "title": "Kubeconfig or context appears to be invalid",
                "confidence": "HIGH",
                "reasoning": "kubectl failed locally before contacting the cluster (for example a missing kubeconfig file, unknown context, or unset current-context). This is a local access/configuration problem, not a Submariner datapath fault or evidence that Submariner is absent.",
                "evidence": _evidence_from(config),
                "docs": _docs_from(config) or [DOCS["live"]],
                "remediation": [item for check in config for item in check.get("remediation", [])],
                "further_investigation": [
                    "Confirm the kubeconfig path exists and the context name is present in it.",
                    "Confirm kubectl config current-context returns the intended context.",
                ],
            }
        )

    access = _checks_matching(checks, codes={"rbac_denied"})
    if access:
        causes.append(
            {
                "id": "rbac_denied",
                "title": "Cluster access appears to be denied (RBAC/permissions)",
                "confidence": "HIGH",
                "reasoning": "Kubernetes returned Forbidden/Unauthorized for Submariner resource reads. The tool cannot determine whether Submariner is installed, so this appears to be an access or kubeconfig-permissions problem rather than a Submariner datapath fault.",
                "evidence": _evidence_from(access),
                "docs": _docs_from(access),
                "remediation": [item for check in access for item in check.get("remediation", [])],
                "further_investigation": [
                    "Confirm the kubeconfig/context belongs to a user or service account with read-only access to the Submariner namespace.",
                    "Re-run with --verbose to see the exact kubectl commands that were denied.",
                ],
            }
        )

    namespace_missing = _checks_matching(checks, codes={"namespace_missing"})
    if namespace_missing:
        causes.append(
            {
                "id": "namespace_missing",
                "title": "The Submariner namespace does not appear to exist",
                "confidence": "HIGH",
                "reasoning": "The cluster API answered, but the requested Submariner namespace was not found. This most likely means the --namespace value does not match the deployment (for example the operator is installed in another namespace), or Submariner is not deployed on this cluster.",
                "evidence": _evidence_from(namespace_missing),
                "docs": _docs_from(namespace_missing),
                "remediation": [item for check in namespace_missing for item in check.get("remediation", [])],
                "further_investigation": [
                    "List namespaces to find where Submariner components are running.",
                    "Re-run the tool with the correct --namespace value.",
                ],
            }
        )

    install = _checks_matching(checks, codes={"submariner_not_installed", "gateway_missing"})
    if install:
        causes.append(
            {
                "id": "submariner_not_installed",
                "title": "Submariner does not appear to be installed or the gateway is missing",
                "confidence": "HIGH" if any(c.get("code") == "submariner_not_installed" for c in install) else "MEDIUM",
                "reasoning": "No usable Gateway CR was found on the affected cluster. The cluster may be unjoined, the namespace may be wrong, or the gateway component may not have started.",
                "evidence": _evidence_from(install),
                "docs": _docs_from(install),
                "remediation": [item for check in install for item in check.get("remediation", [])],
                "further_investigation": [
                    "Confirm the deployment is ACM-managed or standalone before changing configuration (see docs/analysis/deployment-detection.md).",
                    "Check the Submariner operator logs and CRD availability.",
                ],
            }
        )

    tunnel_checks = _checks_matching(checks, codes={"tunnel_error", "tunnel_partial", "tunnel_missing"})
    # Do not duplicate the install cause when the only tunnel problem is "not installed".
    tunnel_checks = [c for c in tunnel_checks if not (c.get("code") == "tunnel_missing" and install)]
    mutual = _checks_matching(checks, codes={"mutual_down", "mutual_missing", "mutual_degraded"})
    if tunnel_checks or mutual:
        combined = tunnel_checks + mutual
        docs = _docs_from(combined)
        if any(s.get("globalnet") for s in summaries):
            docs = _unique(docs + [DOCS["nftables"]])
        causes.append(
            {
                "id": "intercluster_tunnel",
                "title": "The inter-cluster tunnel appears to be down or partially broken",
                "confidence": "MEDIUM" if any(c.get("severity") == RED for c in combined) else "LOW",
                "reasoning": "The Gateway CR health check reports that the tunnel to the remote cluster is not connected. This appears to be an inter-cluster datapath issue; the most common cause is infrastructure blocking ESP (IP protocol 50) or UDP 4500 between gateway nodes, but a control-plane or configuration problem is also possible.",
                "evidence": _evidence_from(combined),
                "docs": docs,
                "remediation": [item for check in combined for item in check.get("remediation", [])],
                "further_investigation": [
                    "Verify that ESP (protocol 50) or UDP 4500 is allowed in both directions between gateway node IPs and that NAT devices preserve the tunnel protocol.",
                    "Collect gateway tcpdump/IPsec counters for packet-flow correlation (see docs/analysis/firewall-analysis.md) or run collect-full-diagnostics.sh.",
                    "If Submariner configuration looks correct but connectivity stays broken, contact the Submariner community with a diagnostic tarball rather than a vendor-specific deep-dive.",
                ],
            }
        )

    asymmetric = _checks_matching(checks, codes={"mutual_asymmetric"})
    if asymmetric:
        causes.append(
            {
                "id": "asymmetric_tunnel",
                "title": "Tunnel status appears asymmetric between clusters",
                "confidence": "MEDIUM",
                "reasoning": "One cluster reports connected while the other does not. This could indicate return-path filtering, routing or SNAT behavior, or one-way infrastructure blocking. It should be investigated before concluding that a two-way firewall block exists.",
                "evidence": _evidence_from(asymmetric),
                "docs": _docs_from(asymmetric) or [DOCS["asymmetric"]],
                "remediation": [item for check in asymmetric for item in check.get("remediation", [])],
                "further_investigation": [
                    "Check whether the failing direction correlates with SNAT/OVN-K local gateway mode on the degraded cluster.",
                    "Compare RouteAgent status patterns on the degraded cluster for mixed connected/error workers.",
                ],
            }
        )

    seg1 = _checks_matching(checks, codes={"segment_1_local_routing"})
    if seg1:
        causes.append(
            {
                "id": "segment_1_local_routing",
                "title": "Local routing (Segment 1) appears to be affected",
                "confidence": "MEDIUM",
                "reasoning": "The gateway tunnel is connected but non-gateway RouteAgent health checks are failing. This points to the local node-to-gateway path, so the inter-cluster tunnel is probably not the primary fault.",
                "evidence": _evidence_from(seg1),
                "docs": _docs_from(seg1),
                "remediation": [item for check in seg1 for item in check.get("remediation", [])],
                "further_investigation": [
                    "Verify CNI/OVN-K routing and Submariner OVN configuration on the affected nodes.",
                    "If configuration looks correct, this may be a platform/CNI issue; consider contacting the Submariner community.",
                ],
            }
        )

    seg2 = _checks_matching(checks, codes={"segment_2_intercluster", "segment_2_unusual"})
    if seg2 and not tunnel_checks and not mutual:
        causes.append(
            {
                "id": "segment_2_intercluster",
                "title": "Inter-cluster segment (Segment 2) appears suspect",
                "confidence": "MEDIUM",
                "reasoning": "Gateway health checks are failing together with local health checks, which points at the inter-cluster segment first.",
                "evidence": _evidence_from(seg2),
                "docs": _docs_from(seg2),
                "remediation": [item for check in seg2 for item in check.get("remediation", [])],
                "further_investigation": ["See docs/analysis/tunnel-analysis.md and firewall-analysis.md."],
            }
        )

    routeagent = _checks_matching(checks, codes={"routeagent_error", "routeagent_missing"})
    if routeagent and not seg1:
        causes.append(
            {
                "id": "routeagent_health",
                "title": "RouteAgent health appears degraded",
                "confidence": "MEDIUM",
                "reasoning": "Non-gateway RouteAgent health checks are failing or RouteAgent CRs are missing. Local routing or the RouteAgent component may be affected.",
                "evidence": _evidence_from(routeagent),
                "docs": _docs_from(routeagent),
                "remediation": [item for check in routeagent for item in check.get("remediation", [])],
                "further_investigation": ["Inspect RouteAgent logs and node routing on the affected nodes."],
            }
        )

    pods = _checks_matching(checks, codes={"pods_not_ready", "pods_missing"})
    if pods:
        causes.append(
            {
                "id": "component_pods",
                "title": "One or more Submariner component pods appear unhealthy",
                "confidence": "HIGH",
                "reasoning": "Submariner datapath components must be Running and ready. At least one core or auxiliary pod is not ready, which can directly explain degraded connectivity.",
                "evidence": _evidence_from(pods),
                "docs": _docs_from(pods),
                "remediation": [item for check in pods for item in check.get("remediation", [])],
                "further_investigation": ["Inspect pod events and logs before restarting anything; preserve logs for analysis."],
            }
        )

    endpoints = _checks_matching(checks, codes={"endpoints_missing", "endpoints_incomplete"})
    if endpoints:
        causes.append(
            {
                "id": "endpoint_discovery",
                "title": "Endpoint discovery or broker synchronization appears incomplete",
                "confidence": "LOW",
                "reasoning": "The expected Endpoint CRs were not all present. This may indicate incomplete broker synchronization or a local endpoint that was not created, rather than a datapath fault.",
                "evidence": _evidence_from(endpoints),
                "docs": _docs_from(endpoints),
                "remediation": [item for check in endpoints for item in check.get("remediation", [])],
                "further_investigation": ["Check broker connectivity and the Submariner operator logs on both clusters."],
            }
        )

    ha = _checks_matching(checks, codes={"gateway_ha_multiple_active", "gateway_ha_no_active"})
    if ha:
        causes.append(
            {
                "id": "gateway_ha",
                "title": "Gateway high-availability state appears abnormal",
                "confidence": "MEDIUM",
                "reasoning": "Exactly one gateway should normally be active. Multiple active gateways or no active gateway can produce inconsistent tunnel state.",
                "evidence": _evidence_from(ha),
                "docs": _docs_from(ha),
                "remediation": [item for check in ha for item in check.get("remediation", [])],
                "further_investigation": ["Inspect gateway pod readiness and leader-election logs."],
            }
        )

    driver = _checks_matching(checks, codes={"cable_driver_mismatch"})
    if driver:
        causes.append(
            {
                "id": "cable_driver_mismatch",
                "title": "Cable driver configuration appears inconsistent",
                "confidence": "MEDIUM",
                "reasoning": "Both clusters should normally use the same cable driver. A mismatch can prevent a tunnel from forming.",
                "evidence": _evidence_from(driver),
                "docs": _docs_from(driver),
                "remediation": [item for check in driver for item in check.get("remediation", [])],
                "further_investigation": ["Confirm the intended cable driver in the Submariner CR (standalone) or SubmarinerConfig (ACM)."],
            }
        )

    return causes


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


def build_report(collected, source="live"):
    clusters = collected.get("clusters") or []
    summaries = [summarize_cluster(cluster) for cluster in clusters]

    checks = []
    checks.extend(_tooling_checks(collected))
    for summary in summaries:
        summary_for_checks = dict(summary)
        summary_for_checks["namespace"] = summary.get("namespace") or collected.get("namespace") or DEFAULT_NAMESPACE
        other_summaries = [s for s in summaries if s is not summary]
        checks.extend(_api_checks(summary_for_checks))
        if summary.get("reachable"):
            checks.extend(_install_check(summary_for_checks))
            if _access_denied(summary_for_checks):
                # Resource reads were refused; running the normal tunnel/pod
                # checks would misreport empty lists as "not installed".
                continue
            if not summary_for_checks.get("namespace_exists") and not summary_for_checks.get("installed"):
                # The namespace check already explains the problem; do not add
                # a duplicate "gateway missing / not installed" tunnel verdict.
                continue
            checks.extend(_cluster_tunnel_checks(summary_for_checks, other_summaries))
        else:
            checks.append(
                _make_check(
                    "submariner_installed",
                    "Submariner installed",
                    ORANGE,
                    summary["label"],
                    "Skipped because the cluster API was not reachable.",
                    code="submariner_install_skipped",
                    informational=True,
                )
            )
    checks.extend(_analyze_global(clusters, summaries))

    counted = [c for c in checks if not c.get("informational")]
    overall = _worst([c.get("severity") for c in counted])
    counts = {GREEN: 0, ORANGE: 0, RED: 0}
    for check in counted:
        counts[check.get("severity", GREEN)] = counts.get(check.get("severity", GREEN), 0) + 1

    if overall == GREEN:
        overall_reason = "All non-informational live checks are GREEN."
    else:
        red = counts.get(RED, 0)
        orange = counts.get(ORANGE, 0)
        overall_reason = f"{red} RED and {orange} ORANGE non-informational check(s) require attention."

    root_causes = build_root_causes(checks, summaries)
    docs = _unique([doc for cause in root_causes for doc in cause.get("docs", [])])
    if not docs:
        docs = _unique([doc for check in checks for doc in check.get("docs", [])])
    if not docs:
        docs = list(DEFAULT_DOCS)
    docs = _unique(docs + [DOCS["live"]])

    clusters_out = []
    for summary in summaries:
        clusters_out.append(
            {
                "label": summary.get("label"),
                "context": summary.get("context"),
                "cluster_id": summary.get("cluster_id"),
                "reachable": summary.get("reachable"),
                "installed": summary.get("installed"),
                "deployment_type": summary.get("deployment_type"),
                "cni": summary.get("cni"),
                "cable_driver": summary.get("cable_driver"),
                "gateway_nodes": summary.get("gateway_nodes"),
                "gateways": summary.get("gateways"),
                "connections": summary.get("connections"),
                "routeagents": summary.get("routeagents"),
                "pods": summary.get("pods"),
                "endpoints": summary.get("endpoints"),
                "subctl": summary.get("subctl"),
                "errors": summary.get("errors"),
            }
        )

    # Provide concrete, copy-pasteable next steps (max 5) from remediation.
    next_steps = []
    for cause in root_causes:
        for item in cause.get("remediation", []):
            for command in item.get("commands", []):
                if command and not command.startswith("#"):
                    next_steps.append(command)
    next_steps = _unique(next_steps)[:5]

    return {
        "schema_version": 1,
        "tool": {"name": "submariner-live-check", "version": __version__},
        "generated_at": collected.get("generated_at") or _utcnow(),
        "source": source,
        "mode": (
            "single-cluster"
            if len(clusters) == 1
            else "two-cluster"
            if len(clusters) == 2
            else "no-cluster"
            if not clusters
            else f"{len(clusters)}-cluster"
        ),
        "namespace": collected.get("namespace") or DEFAULT_NAMESPACE,
        "overall": overall,
        "overall_reason": overall_reason,
        "status_help": STATUS_HELP,
        "check_counts": counts,
        "clusters": clusters_out,
        "checks": checks,
        "root_causes": root_causes,
        "docs": docs,
        "next_steps": next_steps,
        "collection_errors": _unique([error for cluster in clusters for error in (cluster.get("errors") or [])]),
    }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _colorize(status, text, use_color):
    if not use_color:
        return text
    code = {GREEN: Colors.GREEN, ORANGE: Colors.ORANGE, RED: Colors.RED}.get(status, "")
    return f"{code}{text}{Colors.END}" if code else text


def _check_line(check, use_color):
    scope = check.get("scope") or "global"
    informational = " (info)" if check.get("informational") else ""
    badge = "[{:^6}]".format(check["severity"])
    return f"  {_colorize(check['severity'], badge, use_color)} [{scope}] {check['title']}{informational}: {check['reason']}"


def render_human(report, use_color=False):
    lines = []
    rule = "=" * 72
    lines.append(rule)
    lines.append("SUBMARINER LIVE DIAGNOSTICS")
    lines.append(rule)
    lines.append(f"Generated : {report['generated_at']}")
    lines.append(f"Mode      : {report['mode']}")
    lines.append(f"Namespace : {report['namespace']}")
    lines.append(f"Overall   : {_colorize(report['overall'], report['overall'], use_color)} - {STATUS_HELP.get(report['overall'], '')}")
    lines.append(f"Reason    : {report['overall_reason']}")
    lines.append("")
    lines.append("CLUSTER SUMMARY")
    for cluster in report.get("clusters") or []:
        conn = cluster.get("connections") or []
        connected = sum(1 for c in conn if c.get("status") == "connected")
        routeagents = cluster.get("routeagents") or []
        non_gateway_agents = [ra for ra in routeagents if not ra.get("is_gateway_node")]
        ra_connected = sum(1 for ra in non_gateway_agents if ra.get("status") == "connected")
        gateway_none = sum(1 for ra in routeagents if ra.get("is_gateway_node") and ra.get("status") == "none")
        lines.append(
            f"  {cluster.get('label')} (id: {cluster.get('cluster_id')}): "
            f"deployment={cluster.get('deployment_type')} cni={cluster.get('cni')} "
            f"cable_driver={cluster.get('cable_driver')} "
            f"gateway={', '.join(cluster.get('gateway_nodes') or []) or 'none'} "
            f"connections={connected}/{len(conn)} connected "
            f"routeagents={ra_connected}/{len(non_gateway_agents)} non-gateway connected"
            + (f" ({gateway_none} gateway-node 'none' expected)" if gateway_none else "")
        )
        if not cluster.get("reachable"):
            lines.append(f"    !! API not reachable: {_truncate('; '.join(cluster.get('errors') or []), 240)}")
    lines.append("")

    lines.append("CHECKS")
    for check in report.get("checks") or []:
        lines.append(_check_line(check, use_color))
    lines.append("")

    lines.append("ISSUE SUMMARY")
    if report["overall"] == GREEN:
        lines.append("  No issue was detected by the available live checks. Overall status is GREEN.")
    else:
        for cause in report.get("root_causes") or []:
            lines.append(f"  - {cause['title']} (confidence: {cause['confidence']})")
        if not report.get("root_causes"):
            lines.append("  Checks are not all GREEN, but no specific root-cause hypothesis was generated. Review the checks above.")
    lines.append("")

    lines.append("ROOT CAUSE ANALYSIS")
    if not report.get("root_causes"):
        lines.append("  Not applicable - no failing checks were identified.")
    else:
        for index, cause in enumerate(report["root_causes"], start=1):
            lines.append(f"  {index}. {cause['title']} (confidence: {cause['confidence']})")
            lines.append(f"     Reasoning: {cause['reasoning']}")
            if cause.get("evidence"):
                lines.append("     Evidence:")
                for item in cause["evidence"][:12]:
                    lines.append(f"       - {item}")
            if cause.get("docs"):
                lines.append("     Docs:")
                for doc in cause["docs"]:
                    lines.append(f"       - {doc}")
    lines.append("")

    lines.append("REMEDIATION STEPS")
    if not report.get("root_causes"):
        lines.append("  None required.")
    else:
        for cause in report["root_causes"]:
            lines.append(f"  For: {cause['title']}")
            for item in cause.get("remediation", []):
                kind = item.get("kind") or "fix"
                lines.append(f"    - [{kind}] {item['label']}")
                if item.get("note"):
                    lines.append(f"      Note: {item['note']}")
                for command in item.get("commands", []):
                    if command.startswith("#"):
                        lines.append(f"      {command}")
                    else:
                        lines.append(f"      $ {command}")
    lines.append("")

    lines.append("FURTHER INVESTIGATION")
    if not report.get("root_causes"):
        lines.append("  No further action indicated. Re-run this tool if connectivity changes or after maintenance.")
    else:
        seen = []
        for cause in report["root_causes"]:
            for item in cause.get("further_investigation", []):
                if item not in seen:
                    seen.append(item)
                    lines.append(f"  - {item}")
        lines.append("  - If Submariner configuration appears correct but the problem persists, contact the Submariner community with a diagnostic tarball from collect-full-diagnostics.sh.")
    lines.append("")
    if report.get("docs"):
        lines.append("KNOWLEDGE BASE")
        for doc in report["docs"]:
            lines.append(f"  - {doc}")
        lines.append("")
    lines.append(
        f"Exit status: {_exit_code(report['overall'])} ({report['overall']}) "
        "(see README.md for semantics)"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def load_state_file(path):
    with open(path, encoding="utf-8") as handle:
        state = json.load(handle)
    if not isinstance(state, dict) or "clusters" not in state:
        raise ValueError("state file is not a live-check state document")
    if "overall" in state or "checks" in state:
        raise ValueError(
            "that looks like a --json report, not a state document; use the --dump-state output"
        )
    clusters = state.get("clusters")
    # A truncated or hand-edited document with zero (or too many) clusters must
    # never be reported as a healthy GREEN verdict.
    if not isinstance(clusters, list) or not 1 <= len(clusters) <= 2:
        raise ValueError("state file must contain one or two clusters")
    if not all(isinstance(cluster, dict) for cluster in clusters):
        raise ValueError("state file clusters must be JSON objects")
    if not all(isinstance(cluster.get("resources"), dict) for cluster in clusters):
        raise ValueError(
            "state file clusters must contain collected resources; use the --dump-state output"
        )
    state.setdefault("tooling", {"kubectl": {"available": True}, "subctl": {"available": True}})
    state.setdefault("namespace", DEFAULT_NAMESPACE)
    return state


def _resolve_cluster_specs(args):
    specs = []
    # Only pass --kubeconfig when the user supplied it explicitly. Otherwise
    # let kubectl/subctl apply their normal KUBECONFIG resolution: KUBECONFIG
    # may be a colon-separated list, which is invalid as one --kubeconfig path.
    kubeconfig = args.kubeconfig
    specs.append(
        {
            "label": "cluster1",
            "kubeconfig": kubeconfig,
            "context": args.context,
            "skip_subctl": args.skip_subctl,
        }
    )
    if args.kubeconfig2 or args.context2:
        specs.append(
            {
                "label": "cluster2",
                "kubeconfig": args.kubeconfig2 or kubeconfig,
                "context": args.context2,
                "skip_subctl": args.skip_subctl,
            }
        )
    return specs


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Read-only live Submariner health diagnostics with a GREEN/ORANGE/RED verdict.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  # Two clusters (separate kubeconfig files)
  %(prog)s --kubeconfig /path/k1 --context cluster1 \\
           --kubeconfig2 /path/k2 --context2 cluster2

  # One cluster, using the current KUBECONFIG context
  %(prog)s

  # Machine-readable output for automation
  %(prog)s --kubeconfig /path/k1 --context cluster1 --json

Exit status: 0 = GREEN, 1 = ORANGE, 2 = RED, 3 = state/tool error.
(Argument/usage errors follow argparse and also exit 2.)

Read-only: this tool never changes cluster state. Remediation commands are
printed for the operator to review and run. Docs: {DOCS['live']}
        """,
    )
    parser.add_argument(
        "--kubeconfig",
        help="Kubeconfig for cluster 1 (default: kubectl's standard resolution: $KUBECONFIG, including colon-separated lists, or ~/.kube/config)",
    )
    parser.add_argument("--context", help="Context for cluster 1 (default: current-context)")
    parser.add_argument("--kubeconfig2", help="Kubeconfig for the optional second cluster")
    parser.add_argument("--context2", help="Context for the optional second cluster")
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE, help=f"Submariner namespace (default: {DEFAULT_NAMESPACE})")
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Per-command timeout in seconds (default: {DEFAULT_TIMEOUT:g})",
    )
    parser.add_argument("--skip-subctl", action="store_true", help="Do not run subctl (CR-based checks only)")
    parser.add_argument("--state-file", help="Analyze a previously captured state JSON instead of live clusters")
    parser.add_argument("--dump-state", help="Write the collected live state to this JSON file (for troubleshooting)")
    parser.add_argument("--json", action="store_true", help="Emit the report as JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors in human output")
    parser.add_argument("--verbose", action="store_true", help="Log commands and timings to stderr")
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    return parser


def _exit_code(overall):
    return {GREEN: 0, ORANGE: 1, RED: 2}.get(overall, 3)


def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be greater than zero")

    try:
        if args.state_file:
            collected = load_state_file(args.state_file)
            source = "state-file"
        else:
            specs = _resolve_cluster_specs(args)
            collected = collect(
                specs,
                namespace=args.namespace,
                timeout=args.timeout,
                verbose=args.verbose,
            )
            source = "live"
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"{PROG}: error: {exc}", file=sys.stderr)
        return 3

    if args.dump_state:
        try:
            with open(args.dump_state, "w", encoding="utf-8") as handle:
                json.dump(collected, handle, indent=2)
                handle.write("\n")
        except OSError as exc:
            print(f"{PROG}: warning: could not write --dump-state file: {exc}", file=sys.stderr)

    report = build_report(collected, source=source)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(render_human(report, use_color=use_color))

    return _exit_code(report["overall"])


if __name__ == "__main__":
    sys.exit(main())
