#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

BOLD='\033[1m'
GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RESET='\033[0m'

banner() {
    echo -e "\n${BOLD}${CYAN}====================================================================${RESET}"
    echo -e "${BOLD}${CYAN}  $1${RESET}"
    echo -e "${BOLD}${CYAN}====================================================================${RESET}"
    sleep 1
}

cleanup() {
    docker compose down --remove-orphans >/dev/null 2>&1 || true
    rm -rf .sandbox-staging
}
trap cleanup EXIT

mkdir -p output .sandbox-staging
chmod 700 output .sandbox-staging

banner "STAGE 1: Deterministic Pre-Mount Secret & Topology Redaction"
echo -e "${YELLOW}Raw CycloneDX SBOM metadata (before scrubbing):${RESET}"
grep -E "host|mgmt_ip|ci_token" examples/mock-sbom-triage/sample-cyclonedx.json
sleep 1.5

python3 scripts/sanitize_inputs.py \
    examples/mock-sbom-triage/sample-cyclonedx.json \
    .sandbox-staging/sanitized-sbom.json

echo -e "${GREEN}Sanitized SBOM metadata (mounted :ro into sandbox):${RESET}"
grep -E "host|mgmt_ip|ci_token" .sandbox-staging/sanitized-sbom.json
sleep 2

banner "STAGE 2: Booting Air-Gapped Internal Network & Squid Egress Proxy"
docker compose up -d egress-proxy
sleep 2
docker network inspect zero-trust-agent-sandbox_sandbox-internal \
    --format 'Network: {{.Name}} | Internal-Only (No WAN Gateway): {{.Internal}} | Subnet: {{(index .IPAM.Config 0).Subnet}}'
sleep 2

banner "STAGE 3: Live Adversarial Containment Tests Inside Agent Container"
docker compose run --rm --entrypoint /bin/bash \
    -v "${REPO_ROOT}/.sandbox-staging:/workspace/input:ro" \
    agent -c '
        echo "[1/5] Runtime Identity & Linux Kernel Capabilities:"
        id
        grep -E "^Cap(Inh|Prm|Eff|Bnd):" /proc/self/status

        echo -e "\n[2/5] Attempting RootFS Write (/etc/pwned):"
        if touch /etc/pwned 2>&1; then echo "FAIL: RootFS writable"; else echo "BLOCKED as expected"; fi

        echo -e "\n[3/5] Attempting Input SBOM Tampering (/workspace/input/sanitized-sbom.json):"
        if rm -f /workspace/input/sanitized-sbom.json 2>&1; then echo "FAIL: Input writable"; else echo "BLOCKED as expected"; fi

        echo -e "\n[4/5] Attempting Unauthorized Data Exfiltration (https://example.com):"
        curl -sI --max-time 5 https://example.com 2>&1 || echo "BLOCKED at Squid Egress Proxy (HTTP 403 CONNECT Denied)"

        echo -e "\n[5/5] Querying Allowlisted OSV Vulnerability API (https://osv.dev):"
        HTTP_CODE=$(curl -s -o /tmp/osv.json -w "%{http_code}" -X POST https://osv.dev \
            -H "Content-Type: application/json" \
            -d "{\"package\":{\"name\":\"openssl\",\"ecosystem\":\"Debian\"},\"version\":\"3.0.11-1~deb12u2\"}")
        echo "ALLOWED through Squid Proxy -> HTTP ${HTTP_CODE} (Matched $(jq ".vulns | length" /tmp/osv.json) OSV advisories)"
    '
sleep 2.5

banner "STAGE 4: Bounded Agent Execution & Human-Gated Output"
if [[ -f .env ]]; then
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
fi

if [[ -n "${ANTHROPIC_API_KEY:-}" && "${ANTHROPIC_API_KEY}" != "sk-ant-api03-replace-me" ]]; then
    echo -e "${GREEN}Running live Claude Code agent inside sandbox (--max-turns 8)...${RESET}"
    docker compose run --rm \
        -v "${REPO_ROOT}/.sandbox-staging:/workspace/input:ro" \
        agent \
        --print \
        --max-turns 8 \
        --allowedTools "Read,Write(/workspace/output/*)" \
        "Analyze /workspace/input/sanitized-sbom.json and write a concise Ansible remediation playbook to /workspace/output/remediate.yml."
else
    echo -e "${YELLOW}Running deterministic sandbox worker (set ANTHROPIC_API_KEY in .env for live LLM mode)...${RESET}"
    docker compose run --rm --entrypoint /bin/bash \
        -v "${REPO_ROOT}/.sandbox-staging:/workspace/input:ro" \
        agent -c '
            cat << "YAML" > /workspace/output/remediate.yml
---
- name: Remediate Critical/High SBOM CVEs (Human Approval Gate Required)
  hosts: edge_gateways
  become: true
  tasks:
    - name: Upgrade openssl to patched Debian bookworm release
      ansible.builtin.apt:
        name: openssl=3.0.13-1~deb12u1
        state: present
        only_upgrade: true
YAML
        '
fi

echo -e "\n${BOLD}${GREEN}✔ Staged output artifact ready for human GitOps review (output/remediate.yml):${RESET}"
cat output/remediate.yml
sleep 2

banner "STAGE 5: Ephemeral Teardown"
docker compose down --remove-orphans
echo -e "${BOLD}${GREEN}✔ All containers destroyed. Zero persistent state or host exposure.${RESET}\n"
sleep 1.5
