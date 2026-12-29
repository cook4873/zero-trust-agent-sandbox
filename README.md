# Zero-Trust Agent Sandbox (`zero-trust-agent-sandbox`)

[![Security & Lint Checks](https://github.com)](https://github.com)

A defense-in-depth, ephemeral container architecture for isolating autonomous LLM security agents (such as Claude Code) during vulnerability triage, SBOM analysis, and remediation drafting.

## How It Works: 4-Stage Containment & Triage Proof

Run `./scripts/live-security-demo.sh` to execute a live adversarial containment verification against the running Docker stack:

![Zero-Trust Agent Sandbox Live Demo](docs/demo.svg)

| Stage | Security Goal | Live Verification / Proof |
| :--- | :--- | :--- |
| **1. Pre-Mount Redaction** | Prevent internal IPs, hostnames, and CI tokens from reaching external LLM APIs. | `sanitize_inputs.py` strips `.corp` FQDNs, `10.x` RFC1918 IPs, and `ghp_` tokens before mounting `:ro`. |
| **2. Privilege & FS Drop** | Block container breakout, privilege escalation, and root/input tampering. | Runs as `UID 10001` with `CapEff: 0000000000000000`; `touch /etc/pwned` and `rm /workspace/input/*` fail (`Read-only file system`). |
| **3. Egress Allowlisting** | Prevent prompt-injected agents from exfiltrating data to arbitrary servers. | `curl https://example.com` is rejected (`TCP_DENIED/403`) by Squid; `https://osv.dev` succeeds (`HTTP 200`). |
| **4. Human-Gated Output** | Ensure no autonomous agent executes unreviewed changes in production. | Agent writes draft Ansible playbooks to `/workspace/output/remediate.yml` for GitOps PR review, then destroys the container. |

## Problem Statement
Autonomous coding and security agents require access to sensitive artifacts (Software Bills of Materials, CVE audit logs, configuration baselines) and external intelligence feeds. Running an LLM agent directly on an engineering workstation or bastion host exposes SSH keys, cloud credentials, internal network routes, and production filesystems to prompt injection, hallucinated commands, or unauthorized data exfiltration.

## Architecture Overview

```mermaid
flowchart LR
    subgraph Host["Host / CI Runner (Trusted Zone)"]
        Raw["Raw SBOM / CVE Logs"]
        Scrubber["sanitize_inputs.py<br/>(Deterministic Secret & IP Redaction)"]
        InputVol[("Read-Only Input<br/>/workspace/input:ro")]
        OutputVol[("Staging Output<br/>/workspace/output:rw")]
        Human["Human Security Review<br/>(GitOps PR / Approval)"]
    end

    subgraph Sandbox["Isolated Internal Network (internal: true)"]
        Agent["Hardened Agent Container<br/>(Non-Root, Read-Only RootFS,<br/>cap_drop: ALL, Seccomp)"]
    end

    subgraph Egress["Egress Enforcement Layer"]
        Proxy["Squid Allowlist Proxy<br/>(Domain Filtering Only)"]
    end

    subgraph Internet["Approved External Endpoints"]
        LLM["LLM Inference API<br/>(https://anthropic.com)"]
        Feeds["CVE / OSV Feeds<br/>(services.nvd.nist.gov, api.osv.dev)"]
    end

    Raw --> Scrubber --> InputVol
    InputVol -->|Read-Only Mount| Agent
    Agent -->|Write Artifacts Only| OutputVol --> Human
    Agent -->|HTTP/HTTPS Proxy Only| Proxy
    Proxy -->|Allowlisted| LLM
    Proxy -->|Allowlisted| Feeds
```

## Core Security Controls

| Control Layer | Implementation | Mitigated Risk |
| :--- | :--- | :--- |
| **Pre-Sandbox Sanitization** | Deterministic Python regex/entropy scrubber strips API keys, tokens, internal hostnames, and RFC1918 IPs prior to mounting. | Sensitive credential or topology leakage to external LLM providers. |
| **Container Hardening** | Rootless execution (`UID 10001`), `read_only: true` root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, and custom `seccomp` profile. | Container breakout, privilege escalation, and binary tampering. |
| **Network Isolation** | Docker `internal: true` bridge network with zero default gateway; all outbound traffic forced through an explicit Squid egress proxy. | Data exfiltration to arbitrary C2 servers or lateral movement across internal LAN/VPN. |
| **Least-Privilege Data Flow** | Input artifacts mounted `:ro`; agent restricted to writing JSON triage reports and draft playbooks to an isolated `:rw` staging directory. | Destruction or unauthorized modification of source repositories and host files. |
| **Bounded Execution & HITL** | Hard caps on agent turns (`--max-turns`), CPU/memory limits, ephemeral container teardown (`--rm`), and mandatory human review before execution. | Runaway API costs, infinite loops, and unverified automated changes in production. |

## Repository Structure

```text
zero-trust-agent-sandbox/
├── README.md                  # Architecture, threat model, and control matrix
├── Dockerfile                 # Minimal, non-root agent runtime image
├── docker-compose.yml         # Dual-network isolation & resource constraints
├── policy/
│   ├── seccomp-agent.json     # Restricted Linux syscall allowlist
│   └── squid-egress.conf      # Explicit domain allowlist for outbound proxy
├── scripts/
│   ├── run-sandbox.sh         # Ephemeral launcher with turn/resource caps
│   └── sanitize_inputs.py     # Deterministic pre-mount secret & IP redactor
└── examples/
    └── mock-sbom-triage/      # Anonymized CycloneDX SBOM sample for local testing
```

## Quick Start (Planned Workflow)
1. **Sanitize:** Run `scripts/sanitize_inputs.py` against raw CycloneDX SBOMs or Trivy scan outputs to produce clean artifacts.
2. **Launch:** Execute `./scripts/run-sandbox.sh` to spin up the isolated proxy and ephemeral agent container with bounded turns.
3. **Review:** Inspect the generated remediation report and Ansible patch candidates in `output/` before committing to your GitOps pipeline.

---
*Designed for high-assurance infrastructure and security engineering workflows.*
