# submariner-diagnostics

Contains tools and scripts for collecting data and diagnosing issues in Submariner deployments

Collect diagnostics once from live clusters, then analyze **offline** anytime -
no cluster access needed for analysis.

## Features

- **Smart Automated Collection**: Intelligently gathers diagnostic data from both
  clusters
- **Basic Analysis** (Python): Fast pattern-matching for common issues - no AI
  required
- **Advanced Analysis** (Claude Code): Deep AI-powered root cause analysis
- **Live Check** (`live-check.py`): Quick read-only health check with a
  GREEN/ORANGE/RED traffic light, root-cause hints, and document pointers -
  no tarball required

## Quick Live Check (traffic light)

If you have live kubeconfig access, `live-check.py` reads current Submariner
status directly from one or two clusters and summarizes it as a traffic light.
It is read-only: it only runs `kubectl get` and `subctl show all`, and prints
remediation commands for you to review instead of changing cluster state.

```bash
# Two clusters
./live-check.py \
  --kubeconfig /path/to/kubeconfig-cluster1 --context cluster1 \
  --kubeconfig2 /path/to/kubeconfig-cluster2 --context2 cluster2

# One cluster (uses the supplied kubeconfig/context)
./live-check.py --kubeconfig /path/to/kubeconfig --context cluster1

# Machine-readable output for CI
./live-check.py --kubeconfig /path/to/kubeconfig --context cluster1 --json

# Capture live state once, analyze later
./live-check.py --kubeconfig /path/to/kubeconfig --context cluster1 \
  --dump-state /tmp/live-state.json
./live-check.py --state-file /tmp/live-state.json
```

If `--kubeconfig` is omitted, kubectl's standard resolution is used: the
`KUBECONFIG` environment variable (including colon-separated lists of
kubeconfigs) or `~/.kube/config`, with the current context unless `--context` is
given.

**Traffic light:** GREEN = healthy; ORANGE = a non-informational degraded
condition or partial failure; RED = broken. Coverage limitations such as
single-cluster mode or a missing optional `subctl` are informational and do not
by themselves change the light, so a healthy single cluster can still be GREEN.
Exit status is 0/1/2 respectively, which makes the tool easy to gate in
automation.

When not GREEN, the tool reports likely root causes using cautious language,
maps the failure to a datapath segment (local routing vs inter-cluster tunnel),
and points to the relevant guides in `docs/analysis/`. Use
[analyze-live.md](analyze-live.md) for the AI-assisted workflow.

A RouteAgent status of `none` on the gateway node is expected ("health check is
not performed on gateway nodes") and is not an error. In single-cluster mode the
remote view and end-to-end service connectivity are not directly verified; this
is reported as an informational coverage note.

**Requirements:** `kubectl` (required), `subctl` (optional; enables extended
corroboration), and access to the Submariner namespace.

## Getting Started

### Installation

#### 1. Clone the repository

```bash
git clone https://github.com/submariner-io/submariner-diagnostics.git
cd submariner-diagnostics
```

#### 2. Verify prerequisites

```bash
# Required for collection
kubectl version --client
subctl version

# Required for basic analysis (optional)
python3 --version
pip install pyyaml
```

#### Prerequisites

- `kubectl` - [Installation Guide](https://kubernetes.io/docs/tasks/tools/)
- `subctl` - [Installation Guide](https://github.com/submariner-io/subctl)
- `python3` - Optional, needed for:
  - Basic analysis (`analyze-basic.py`)
  - Sanitization (`--sanitize` flag)
- `pyyaml` - Only needed for basic analysis (install with `pip install pyyaml`)
- Access to both Submariner clusters with valid kubeconfig files

## Quick Start

### 1. Collect Diagnostics

```bash
./collect-full-diagnostics.sh [--sanitize] <cluster1-context> <cluster1-kubeconfig> <cluster2-context> <cluster2-kubeconfig> [issue-description]
```

#### Options

- `--sanitize`: Sanitize IP addresses and domain names in collected diagnostics (optional)

#### Parameters

- `cluster1-context`: Context name for cluster 1 (from kubeconfig)
- `cluster1-kubeconfig`: Path to kubeconfig file for cluster 1
- `cluster2-context`: Context name for cluster 2 (from kubeconfig)
- `cluster2-kubeconfig`: Path to kubeconfig file for cluster 2
- `issue-description`: Optional description of the issue

#### Examples

```bash
# Separate kubeconfig files
./collect-full-diagnostics.sh \
  prod-east /path/to/kubeconfig-east \
  prod-west /path/to/kubeconfig-west \
  "tunnel not connected"

# Single kubeconfig with multiple contexts
./collect-full-diagnostics.sh \
  context-cluster1 /path/to/merged-kubeconfig \
  context-cluster2 /path/to/merged-kubeconfig \
  "connectivity issues"

# With sanitization (for sharing diagnostics externally)
./collect-full-diagnostics.sh --sanitize \
  context-cluster1 /path/to/merged-kubeconfig \
  context-cluster2 /path/to/merged-kubeconfig \
  "connectivity issues"

# Without issue description (defaults to "undefined")
./collect-full-diagnostics.sh \
  prod-east /path/to/kubeconfig-east \
  prod-west /path/to/kubeconfig-west
```

**Output:** `submariner-diagnostics-TIMESTAMP.tar.gz`

#### Sanitization

When `--sanitize` is used:

- **IP addresses** are replaced with context-aware placeholders:
  - `PUBLIC-IP-N` for public IPs
  - `PRIVATE-IP-N` for RFC1918 private IPs
  - `POD-IP-N` for pod CIDRs
  - `SVC-IP-N` for service CIDRs
- **Domain names** are replaced with `DOMAIN-N` placeholders
- Mapping files (`ip-mappings.txt`, `domain-mappings.txt`) are included for reference
- Diagnostic value is preserved (traffic flow remains understandable)
- No changes to analyzer needed (works with both sanitized and non-sanitized data)

### 2. Analyze (Basic - No AI)

#### Quick Analysis

**Option 1: No Clone Required (Easiest)**

Analyze diagnostics with a single command - no need to clone the repository:

**Prerequisites:** `python3` with `pyyaml` installed (`pip install pyyaml`)

```bash
# Interactive - prompts for file path
curl -sL https://raw.githubusercontent.com/submariner-io/submariner-diagnostics/devel/bin/analyze-remote.sh | bash

# Or provide file path directly (non-interactive)
curl -sL https://raw.githubusercontent.com/submariner-io/submariner-diagnostics/devel/bin/analyze-remote.sh | bash -s ~/path/to/diagnostics.tar.gz
```

**What it does:**
1. Downloads the analyzer script (no repo clone)
2. Prompts you for the diagnostics file path
3. Runs analysis and shows clean Slack-friendly output
4. Cleans up temporary files automatically

**Option 2: After Cloning**

For fast analysis with clean output suitable for Slack:

```bash
# Auto-detects latest file in ~/Downloads/
./bin/quick-analyze.sh

# Or specify file
./bin/quick-analyze.sh ~/Downloads/submariner-diagnostics-TIMESTAMP.tar.gz
```

Both options:
- Auto-detect the latest diagnostics file (no need to type long filenames)
- Output clean, condensed format perfect for copying to Slack
- No ANSI colors (clean paste)
- Show top 5 issues and top 3 recommendations

#### Full Analysis

For detailed terminal output with colors:

```bash
./analyze-basic.py submariner-diagnostics-TIMESTAMP.tar.gz

# Or for Slack-friendly output (clean, condensed, no colors)
./analyze-basic.py submariner-diagnostics-TIMESTAMP.tar.gz --format slack
```

**Output formats:**
- `--format terminal` (default): Colored, verbose output for terminal viewing
- `--format slack`: Clean, condensed output for copy-paste to Slack/chat

#### What it detects

- Version compatibility issues (subctl vs Submariner)
- **Submariner software bugs with automatic GitHub search**
  - Detects known bugs (e.g., libreswan version incompatibility)
  - Searches GitHub for existing fixes or workarounds
  - Shows PR merge dates and issue status
  - Prevents duplicate bug reports
- Tunnel connectivity status
- ESP/UDP protocol blocking
- Firewall blocking (inter-cluster and intra-cluster)
- MTU/fragmentation issues
- Pod health issues
- Packet flow patterns (from tcpdump)
- RouteAgent connectivity with gateway correlation
  - Distinguishes intra-cluster vs inter-cluster issues
  - Detects control plane connectivity patterns
  - Identifies root cause segment (local routing vs inter-cluster)
- Network topology analysis (when RouteAgent errors detected)
  - Detects potential non-flat networking scenarios
  - Analyzes node subnet distribution
- Common misconfigurations

**No setup required** - just Python 3 with PyYAML:

```bash
pip install pyyaml
```

### 3. Analyze (Advanced - AI-Powered)

For deeper analysis with Claude AI:

#### Installation

```bash
# Install the Claude Code skill (creates /submariner:analyze-offline command)
mkdir -p ~/.claude/commands/submariner
cp analyze-offline.md ~/.claude/commands/submariner/analyze-offline.md
```

**Restart Claude Code**, then verify the command is available:

```text
/submariner:analyze-offline
```

**Note:** The command will appear as `/submariner:analyze-offline` in Claude Code.

**How it works:** The skill uses modular analysis guides from `docs/analysis/` in this repository. These are
automatically accessible when the skill runs - no need to copy them separately.

#### Usage

```text
/submariner:analyze-offline submariner-diagnostics-TIMESTAMP.tar.gz

# Or with specific issue description
/submariner:analyze-offline submariner-diagnostics-TIMESTAMP.tar.gz "tunnel not connected"
```

#### Prerequisites

- [Claude Code](https://claude.com/claude-code) installed
- Claude subscription

#### What it detects (in addition to basic analysis)

- **MTU/fragmentation issues** (classic pattern: small packets pass, large
  packets fail)
- **Submariner software bugs with GitHub search**
  - Automatically searches for known issues and fixes
  - Provides upgrade recommendations when fix is available
  - Links to relevant PRs and issues
- Infrastructure-level blocking patterns from tcpdump analysis
- All issues detected by basic analysis

#### What it provides

- Deep root cause analysis with context
- Probabilistic reasoning ("most likely", "appears to be")
- Step-by-step solutions with deployment-specific commands (ACM vs Standalone)
- Official documentation references
- Further investigation steps if initial solution fails
- Guidance on contacting Submariner experts for software bugs

## What Gets Collected

### Always Collected

- `collection.log` - Complete collection output including any errors
- `subctl gather` - Comprehensive cluster data including:
  - Submariner CRs (Gateway, Endpoints, RouteAgents)
  - Pod logs and status
  - IPsec status and traffic counters
  - Network configuration (routes, iptables, XFRM policies)
- `subctl show` - Connection status overview
- `subctl show versions` - Component version information
- `subctl diagnose` - Health check results
- Gateway and RouteAgent status
- ACM resources (if present)
- Version compatibility check (in manifest.txt)

### Conditional Collection

#### When Tunnels NOT Connected

**tcpdump packet captures** from gateway nodes (80-second capture)

- Automatically captured if either tunnel shows `status != connected`
- Helps diagnose infrastructure-level blocking (ESP/UDP)
- Includes text analysis summaries for offline review
- **Benefit**: Identifies *where* packets are being dropped

**Firewall inter-cluster diagnostics** (`subctl diagnose firewall
inter-cluster`)

- Runs when: Tunnel not connected + UDP encapsulation (VxLAN or IPSec NAT-T)
- Skipped when: Using ESP (protocol 50) - test only checks UDP ports
- **Benefit**: Verifies if UDP ports are open between gateway nodes
- **Cross-referenced with**: tcpdump data (UDP traffic) + IPsec counters
  (ipsec-trafficstatus.log)

#### When Tunnels Connected

#### subctl verify connectivity tests

- Default packet size tests
- Small packet size tests (MTU detection)
- Service discovery tests (if enabled)
- **Benefit**: Validates end-to-end connectivity

#### When CNI is NOT OVN-Kubernetes

**Firewall intra-cluster diagnostics** (`subctl diagnose firewall
intra-cluster`)

- Runs per cluster when CNI is not OVNK (checked independently)
- Runs regardless of tunnel status
- **Benefit**: Verifies VXLAN traffic allowed on vx-submariner interface
- **Expected failures**: RouteAgent issues + verify test failures from
  non-gateway pods

## Repository Structure

The analysis logic is organized into modular, focused guides:

- **`CLAUDE.md`** - Repository overview and analysis principles
- **`analyze-offline.md`** - Claude Code skill entry point (install this)
- **`analyze-live.md`** - Claude Code skill entry point for live cluster access
- **`live-check.py`** - Read-only live health check (traffic light, JSON)
- **`docs/analysis/`** - Modular analysis guides:
  - `datapath-architecture.md` - **Submariner datapath fundamentals** (non-OVN vs OVN)
  - `tunnel-analysis.md` - Tunnel connectivity and IPsec datapath
  - `asymmetric-tunnel-analysis.md` - Asymmetric tunnel investigation
  - `firewall-analysis.md` - Network/firewall blocking (tcpdump)
  - `mtu-analysis.md` - MTU and fragmentation issues
  - `gateway-ha-analysis.md` - Gateway HA status checks
  - `routeagent-analysis.md` - RouteAgent and OVN-specific checks
  - `deployment-detection.md` - ACM vs Standalone detection
  - `report-format.md` - Analysis report templates
  - `special-cases.md` - Edge cases and special scenarios

This modular structure makes the codebase easier to maintain while keeping the user experience simple (`/submariner:analyze-offline`).

## Requirements

### Collection Script

- `bash`
- `kubectl`
- `subctl` - [Installation Guide](https://github.com/submariner-io/subctl)
- Access to both Submariner clusters

**Note:** Packet captures are performed inside the cluster using containers - no
local `tcpdump` installation required.

### Basic Analysis

- `python3` (3.6+)
- `pyyaml` - Install: `pip install pyyaml`

### Advanced Analysis

- [Claude Code](https://claude.com/claude-code)
- Claude subscription

### Live Check

- `kubectl` - required
- `subctl` - optional, recommended for extended verification
- `python3` (3.7+) - stdlib only, no third-party packages
- Kubeconfig access to one or two Submariner clusters

## Disconnected/Airgap Environments

For airgap environments, ensure the following container image is mirrored to your internal registry:

- **`quay.io/submariner/nettest:devel`** - Used by several components in the collection script
  (firewall diagnostics, tcpdump collection, connectivity verification)

### Using Custom nettest Image

To use a custom or mirrored nettest image, set the `IMAGE_OVERRIDE` environment variable before running the collection script:

```bash
export IMAGE_OVERRIDE="--image-override submariner-nettest=your-registry.com/nettest:your-tag"

./collect-full-diagnostics.sh \
  prod-east /path/to/kubeconfig-east \
  prod-west /path/to/kubeconfig-west \
  "tunnel not connected"
```

This overrides the default image for all subctl commands that use the nettest image:

- `subctl diagnose all`
- `subctl diagnose firewall inter-cluster`
- `subctl diagnose firewall intra-cluster`
- `subctl verify`

**Note:** The image override applies to all nettest-using commands in a single collection run.

## Self-Learning Diagnostic System

**Help improve submariner-diagnostics by documenting the issues you investigate!**

This repository includes an AI-powered self-learning system that automatically enhances both Python and Claude analyzers
based on your investigations.

**Every investigation you document becomes automated detection for the entire community.**

When you investigate a Submariner issue and find the root cause, spend 10 minutes documenting it through our AI-guided
workflow. The system will automatically generate detection code, tests, and documentation - turning your one-time
investigation into permanent value for everyone.

You review the generated code, create a pull request, and maintainers review before merging. It's an easy way to
contribute meaningful improvements to the project!

### When to Use This

Use the self-learning workflow whenever you:
- Manually investigated an issue and found the root cause
- Fixed a customer issue that wasn't automatically detected
- Discovered a new failure pattern or misconfiguration
- Want to help others avoid the same debugging effort

### How It Works

1. **Investigate** an issue using existing tools (manually or with analyzers)
2. **Document** your findings through an AI-guided interview
3. **Auto-generate** detection code and documentation
4. **Review** the generated code and tests
5. **Create PR** for community review and contribution

### Prerequisites

1. **Claude Code** - The workflows use Claude Code's workflow feature
2. **Repository cloned** - Clone submariner-diagnostics repository
3. **Navigate to repo** - Workflows are automatically available when in the repo directory

```bash
# Clone the repository
git clone https://github.com/submariner-io/submariner-diagnostics.git
cd submariner-diagnostics

# Workflows in .claude/workflows/ are now automatically available!
# No installation or copying needed - just use them
```

### Quick Start

After investigating an issue and determining the root cause:

```bash
# Step 1: AI-guided interview to create case file
/workflow learn-from-investigation

# AI will ask you questions about:
# - What diagnostic file you analyzed
# - What the user reported
# - What root cause you found
# - Key indicators that led you to the conclusion
# - How to fix it
# - How to distinguish from similar issues

# Output: cases/case-XXX.yaml

# Step 2: Review the generated case file
cat cases/case-XXX.yaml
vim cases/case-XXX.yaml  # Edit if needed

# Step 3: Auto-generate analyzer enhancements
/workflow review-and-enhance-case cases/case-XXX.yaml

# AI automatically:
# ✓ Generates Python detection code
# ✓ Updates Claude documentation
# ✓ Creates test cases
# ✓ Runs lint checks
# ✓ Runs pytest
# ✓ Tests on original diagnostic
# ✓ Checks for regressions
# ✓ Creates git branch
# ✓ Prepares PR description
#
# Output: Branch ready to push!

# Step 4: Review generated changes
git diff main..enhance/case-XXX
# Review all generated files:
# - analyze-basic.py (detection code)
# - docs/analysis/*.md (Claude documentation)
# - tests/ (test cases and diagnostics)

# Step 5: Push and create PR (for manual review)
git push origin enhance/case-XXX
gh pr create --fill
# Or use GitHub web UI

# Your PR will be reviewed by maintainers before merging
```

### What Gets Generated

From one documented investigation, the system automatically creates:

- **Python detection function** - Added to `analyze-basic.py`
- **Claude documentation** - Updated analysis guides in `docs/analysis/`
- **Test cases** - pytest tests and test diagnostic files
- **PR description** - Complete with verification summary

### Benefits

- **Knowledge preservation** - Every investigation becomes automated detection
- **Consistent documentation** - Structured case files
- **Growing test coverage** - Each case includes tests
- **Self-improving** - Analyzers get smarter over time

### Prerequisites

```bash
# Install development dependencies
pip install pytest flake8 pylint black isort pyyaml
npm install -g markdownlint-cli
```

### Documentation

- [Learn From Investigation Workflow](.claude/workflows/learn-from-investigation.md)
- [Review and Enhance Workflow](.claude/workflows/review-and-enhance-case.md)
- [Case File Format](docs/workflows/case-file-format.md)
- [Example Case](docs/workflows/examples/case-001-aws-missing-gateway-sg.yaml)

### Validation

Validate a case file before enhancement:

```bash
./bin/validate-case.sh cases/case-XXX.yaml
```

Or using Make:

```bash
make -f Makefile.local validate-case CASE=cases/case-XXX.yaml
```

## Contributing

Contributions welcome! Please submit issues or PRs to:
<https://github.com/submariner-io/submariner-diagnostics>

### Development Tasks

Local development tasks are available in `Makefile.local`:

```bash
make -f Makefile.local help        # Show all available tasks
make -f Makefile.local lint        # Run all lint checks
make -f Makefile.local test        # Run pytest
make -f Makefile.local verify      # Run all checks
```

## Support

- **Collection/Analysis Issues**: [GitHub
  Issues](https://github.com/submariner-io/submariner-diagnostics/issues)
- **Submariner Bugs**: [Submariner
  GitHub](https://github.com/submariner-io/submariner/issues)
- **Community Help**: [Submariner
  Slack](https://kubernetes.slack.com/archives/C010RJV694M)

## License

Apache 2.0
