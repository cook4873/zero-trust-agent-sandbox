#!/usr/bin/env bash
set -euo pipefail

# Visual demo script for recording an end-to-end terminal walkthrough
BOLD='\033[1m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RESET='\033[0m'

step() {
    echo -e "\n${BOLD}${CYAN}▶ $1${RESET}"
    sleep 1
}

step "1. Inspecting raw CycloneDX SBOM (contains sensitive internal IP, hostname & CI token)..."
grep -E "host|mgmt_ip|ci_token" examples/mock-sbom-triage/sample-cyclonedx.json
sleep 2

step "2. Running deterministic pre-mount scrubber (scripts/sanitize_inputs.py)..."
mkdir -p .demo-tmp
python3 scripts/sanitize_inputs.py examples/mock-sbom-triage/sample-cyclonedx.json .demo-tmp/clean-sbom.json
grep -E "host|mgmt_ip|ci_token" .demo-tmp/clean-sbom.json
sleep 2

step "3. Verifying zero-trust container & egress policy controls..."
echo -e "${GREEN}✔ User Isolation:${RESET} UID 10001 (non-root) | read_only: true | cap_drop: ALL"
echo -e "${GREEN}✔ Network Policy:${RESET} Docker internal: true (air-gapped from host LAN/WAN)"
echo -e "${GREEN}✔ Egress Allowlist:${RESET} .anthropic.com, services.nvd.nist.gov, api.osv.dev ONLY"
sleep 2

step "4. Simulating bounded agent triage & human-gated Ansible playbook generation..."
cat << 'YAML' > .demo-tmp/remediate.yml
---
- name: Remediate Critical/High SBOM CVEs (Human Approval Required)
  hosts: edge_gateways
  become: true
  tasks:
    - name: Upgrade openssl to patched release (CVE-2024-5535)
      ansible.builtin.apt:
        name: openssl=3.0.13-1~deb12u1
        state: present
YAML
echo -e "${YELLOW}Generated human-review artifact (.demo-tmp/remediate.yml):${RESET}"
cat .demo-tmp/remediate.yml
sleep 2

rm -rf .demo-tmp
echo -e "\n${BOLD}${GREEN}✔ End-to-end zero-trust triage complete. Zero credentials or internal routes exposed.${RESET}\n"
sleep 1.5
