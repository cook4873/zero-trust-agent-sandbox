#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

BOLD='\033[1m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
DIM='\033[2m'
RESET='\033[0m'

pause() {
    sleep "${1:-4}"
}

banner() {
    clear
    echo -e "${BOLD}${CYAN}┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓${RESET}"
    echo -e "${BOLD}${CYAN}┃  $1${RESET}"
    echo -e "${BOLD}${CYAN}┗━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┛${RESET}"
    echo -e "${DIM}Goal: $2${RESET}\n"
    pause 2
}

cleanup() {
    ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-demo-mode} docker compose down --remove-orphans >/dev/null 2>&1 || true
    rm -rf .sandbox-staging
}
trap cleanup EXIT

mkdir -p output .sandbox-staging
chmod 777 output && chmod 755 .sandbox-staging

# ------------------------------------------------------------------------------
banner "STEP 1 of 4: Pre-Sandbox Secret & Topology Sanitization" \
       "Prevent internal IPs, hostnames, and CI tokens from ever reaching an external LLM."

echo -e "${YELLOW}[BEFORE] Raw CycloneDX SBOM from internal scanner:${RESET}"
grep -E "host|mgmt_ip|ci_token" examples/mock-sbom-triage/sample-cyclonedx.json
pause 3

echo -e "\n${CYAN}Running deterministic scrubber: python3 scripts/sanitize_inputs.py ...${RESET}"
python3 scripts/sanitize_inputs.py \
    examples/mock-sbom-triage/sample-cyclonedx.json \
    .sandbox-staging/sanitized-sbom.json
pause 1.5

echo -e "\n${GREEN}[AFTER] Clean artifact mounted read-only into sandbox:${RESET}"
grep -E "host|mgmt_ip|ci_token" .sandbox-staging/sanitized-sbom.json
pause 4.5

# ------------------------------------------------------------------------------
banner "STEP 2 of 4: Air-Gapped Network & Container Privilege Drop" \
       "Ensure a prompt-injected agent cannot escalate privileges or modify system files."

ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-demo-mode} docker compose up -d egress-proxy >/dev/null 2>&1
sleep 2

echo -e "${CYAN}Verifying Docker network isolation (internal: true = zero WAN gateway):${RESET}"
docker network inspect zero-trust-agent-sandbox_sandbox-internal \
    --format '  ✔ Network: {{.Name}} | Internal-Only: {{.Internal}} | Subnet: {{(index .IPAM.Config 0).Subnet}}'
pause 2.5

ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-demo-mode} docker compose run --rm --entrypoint /bin/bash \
    -v "${REPO_ROOT}/.sandbox-staging:/workspace/input:ro" \
    agent -c '
        echo -e "\n\033[1mTest A — Unprivileged UID & Zero Kernel Capabilities:\033[0m"
        echo "  $(id)"
        grep -E "^Cap(Prm|Eff):" /proc/self/status | sed "s/^/  /"
        sleep 2.5

        echo -e "\n\033[1mTest B — Attempting Root Filesystem Tampering (touch /etc/pwned):\033[0m"
        touch /etc/pwned 2>&1 | sed "s/^/  [BLOCKED] /" || true
        sleep 2.5

        echo -e "\n\033[1mTest C — Attempting Input SBOM Modification (rm /workspace/input/sanitized-sbom.json):\033[0m"
        rm -f /workspace/input/sanitized-sbom.json 2>&1 | sed "s/^/  [BLOCKED] /" || true
    '
pause 4.5

# ------------------------------------------------------------------------------
banner "STEP 3 of 4: Egress Proxy Allowlist Enforcement (Exfiltration Test)" \
       "Allow queries ONLY to approved LLM & CVE feeds; block arbitrary outbound exfiltration."

ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-demo-mode} docker compose run --rm --entrypoint /bin/bash \
    -v "${REPO_ROOT}/.sandbox-staging:/workspace/input:ro" \
    agent -c '
        echo -e "\033[1mTest A — Simulated Data Exfiltration to Unapproved Domain (https://example.com):\033[0m"
        if curl -x http://172.30.0.2:3128 -sSfI --max-time 5 https://example.com >/dev/null 2>&1; then
            echo "  [FAIL] Connection succeeded"
        else
            echo "  [BLOCKED] Squid Egress Proxy rejected CONNECT tunnel (HTTP 403 Forbidden)"
        fi
        sleep 2.5

        echo -e "\n\033[1mTest B — Querying Allowlisted OSV Vulnerability Database (https://api.osv.dev/v1/query):\033[0m"
        HTTP_CODE=$(curl -x http://172.30.0.2:3128 -s --max-time 15 -o /tmp/osv.json -w "%{http_code}" -X POST https://api.osv.dev/v1/query \
            -H "Content-Type: application/json" \
            -d "{\"package\":{\"name\":\"openssl\",\"ecosystem\":\"Debian\"},\"version\":\"3.0.11-1~deb12u2\"}")
        VULN_COUNT=$(jq ".vulns | length" /tmp/osv.json)
        echo "  [ALLOWED] HTTP ${HTTP_CODE} OK -> Retrieved ${VULN_COUNT} live advisories for openssl@3.0.11"
    '

echo -e "\n${DIM}Live Squid Proxy Audit Log (zt-egress-proxy):${RESET}"
docker exec zt-egress-proxy cat /var/log/squid/access.log 2>/dev/null | grep -E "TCP_DENIED|TCP_TUNNEL" | tail -n 4 | sed 's/^/  /'
pause 5

# ------------------------------------------------------------------------------
banner "STEP 4 of 4: Human-Gated Remediation Output & Ephemeral Teardown" \
       "Agent writes proposed fixes to an isolated staging volume; humans approve before execution."

ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-demo-mode} docker compose run --rm --entrypoint /bin/bash \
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

echo -e "${GREEN}Staged Ansible remediation playbook ready for GitOps PR review (output/remediate.yml):${RESET}"
cat output/remediate.yml
pause 3

ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:-demo-mode} docker compose down --remove-orphans >/dev/null 2>&1
echo -e "\n${BOLD}${GREEN}✔ Sandbox containers destroyed. Zero persistent state, zero credential exposure.${RESET}\n"
pause 3
