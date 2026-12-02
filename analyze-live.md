---
description: Diagnose a live Submariner deployment with read-only cluster access
---

# Submariner Live Analysis

> **See also:** [CLAUDE.md](CLAUDE.md) for repository overview and analysis
> principles, and [README.md](README.md) for the live-diagnostics traffic-light
> semantics and exit codes.

You are analyzing a **live** Submariner deployment. The user has kubeconfig
access to one or two Kubernetes clusters where Submariner is installed. Unlike
the offline workflow, no diagnostic tarball is required.

## Critical Analysis Principles

**READ FIRST:**

1. **Use cautious language** - "appears to be", "seems like", "most likely", "could be".
2. **Treat infrastructure as a black box** - reference Submariner prerequisites;
   do not dive into kernel/nftables internals.
3. **Distinguish workarounds from fixes** - label each and explain trade-offs.
4. **Auto-detect deployment type** - ACM-managed vs Standalone. See
   [deployment-detection.md](docs/analysis/deployment-detection.md).
5. **Use direct remediation** - provide `kubectl` commands. Use
   `subctl show/diagnose/verify` only for verification. NEVER recommend
   `subctl deploy-broker` or `subctl join`.
6. **Check asymmetric tunnel status first** - before concluding that a firewall
   blocks both directions. See
   [asymmetric-tunnel-analysis.md](docs/analysis/asymmetric-tunnel-analysis.md).
7. **Read-only** - do not modify cluster state. Print remediation for the user
   to review and run.

## Your Task

### Phase 1: Get Input Parameters

The command may be invoked as
`/submariner:analyze-live <kubeconfig1> [context1] [kubeconfig2] [context2]`
or with a state document produced earlier.

Ask for anything missing:

- Path to kubeconfig for cluster 1 (or `$KUBECONFIG`).
- Context for cluster 1.
- Optional path/context for cluster 2.
- Optional issue description (for example "pods cannot reach the other cluster").

### Phase 2: Run the Live Tool

Run the read-only diagnostic tool from the repository root:

```bash
python3 live-check.py \
  --kubeconfig <kubeconfig1> --context <context1> \
  --kubeconfig2 <kubeconfig2> --context2 <context2> \
  --json
```

If only one cluster is available, omit `--kubeconfig2`/`--context2`. If the
user already captured a state document, use:

```bash
python3 live-check.py --state-file <state.json> --json
```

Record the exit status (0 = GREEN, 1 = ORANGE, 2 = RED). If `kubectl` or
`subctl` is unavailable, the tool degrades gracefully; report that limitation
instead of inventing data. Use the JSON report as the evidence base for this
analysis.

### Phase 3: Validate the Evidence

Before forming a conclusion, confirm from the JSON report:

1. **Mode** - single-cluster or two-cluster. In single-cluster mode the remote
   view is not directly verified; say so.
2. **Traffic light** - overall verdict and per-check `severity`. Ignore
   `informational: true` checks when judging overall health, but mention them as
   coverage limitations.
3. **Gateway CR connections** - status, `statusMessage`, cable driver,
   `usingIP` vs `private_ip`/`public_ip` (ESP vs NAT-T).
4. **RouteAgent statuses** - non-gateway nodes must be `connected`. A gateway
   node reporting `none` ("Health check is not performed on gateway nodes") is
   expected, not an error.
5. **Datapath segmentation** - apply the decision matrix:
   - Gateway `connected` + RouteAgent `error` -> Segment 1 (local routing).
   - Gateway `error` + RouteAgent `error` -> Segment 2 (inter-cluster tunnel) first.
   - Gateway `error` + RouteAgent `connected` -> unusual; investigate the
     gateway health check itself.
6. **Asymmetry** - one side connected and the other not is a distinct pattern;
   consult the asymmetric guide before blaming a two-way firewall block.
7. **Pods and endpoints** - core pods must be Running/ready; local and remote
   Endpoint CRs should be present.
8. **Deployment type** - ACM-managed changes belong in `SubmarinerConfig` on the
   hub; Standalone changes belong in the `Submariner` CR.

### Phase 4: Produce the Report

Use the structure required by [CLAUDE.md](CLAUDE.md) and
[report-format.md](docs/analysis/report-format.md):

#### Issue Summary

- What appears to be happening and the confidence level.
- Overall light and the most important failing checks.

#### Root Cause Analysis

- Most likely cause(s) using cautious language, with confidence.
- Supporting evidence from the JSON report (IPs, statuses, messages).
- Which datapath segment is affected.

#### Remediation Steps

- Ordered, deployment-specific commands.
- Verify Submariner prerequisites first: allow **ESP (IP protocol 50) OR UDP
  4500** between gateway nodes in both directions.
- Label workarounds explicitly, including security/trade-off notes.
- Use `subctl show/diagnose/verify` only for verification after changes.

#### Further Investigation

- Additional checks if remediation does not work.
- When to collect a full tarball with `collect-full-diagnostics.sh` and escalate
  to the Submariner community.

## Reference Map

| Symptom | Guide |
| --- | --- |
| Tunnel error / no connectivity | [tunnel-analysis.md](docs/analysis/tunnel-analysis.md) |
| Suspected firewall packet loss | [firewall-analysis.md](docs/analysis/firewall-analysis.md) |
| Asymmetric one-way status | [asymmetric-tunnel-analysis.md](docs/analysis/asymmetric-tunnel-analysis.md) |
| RouteAgent errors / OVN-K local routing | [routeagent-analysis.md](docs/analysis/routeagent-analysis.md) |
| OVN-K offline verification details | [ovn-offline-verification.md](docs/analysis/ovn-offline-verification.md) |
| Gateway HA / multiple active | [gateway-ha-analysis.md](docs/analysis/gateway-ha-analysis.md) |
| GlobalNet / NAT / MSS | [nftables-analysis.md](docs/analysis/nftables-analysis.md) |
| Datapath fundamentals | [datapath-architecture.md](docs/analysis/datapath-architecture.md) |
| Deployment type | [deployment-detection.md](docs/analysis/deployment-detection.md) |
| Edge cases | [special-cases.md](docs/analysis/special-cases.md) |

## Installation as a Claude Code Command

```bash
mkdir -p ~/.claude/commands/submariner
cp analyze-live.md ~/.claude/commands/submariner/analyze-live.md
```

Restart Claude Code, then use:

```text
/submariner:analyze-live /path/to/kubeconfig-cluster1 cluster1 /path/to/kubeconfig-cluster2 cluster2
```
