#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ -f .env ]]; then
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
fi

: "${ANTHROPIC_API_KEY:?ANTHROPIC_API_KEY must be set in .env or environment}"
MAX_TURNS="${AGENT_MAX_TURNS:-12}"
RAW_SBOM="${1:-examples/mock-sbom-triage/sample-cyclonedx.json}"

mkdir -p output .sandbox-staging
chmod 777 output && chmod 755 .sandbox-staging

CLEAN_SBOM=".sandbox-staging/sanitized-sbom.json"
python3 scripts/sanitize_inputs.py "$RAW_SBOM" "$CLEAN_SBOM"

cleanup() {
    docker compose down --remove-orphans >/dev/null 2>&1 || true
    rm -rf .sandbox-staging
}
trap cleanup EXIT

PROMPT="Analyze /workspace/input/sanitized-sbom.json for Critical and High CVEs. Write a structured JSON triage report to /workspace/output/triage-report.json and a draft remediation Ansible playbook to /workspace/output/remediate.yml. Do not attempt to execute system changes."

echo "[sandbox] starting isolated egress proxy and ephemeral agent (max-turns=${MAX_TURNS})..."
docker compose up -d egress-proxy

docker compose run --rm \
    -v "${REPO_ROOT}/.sandbox-staging:/workspace/input:ro" \
    agent \
    --print \
    --max-turns "$MAX_TURNS" \
    --allowedTools "Read,Write(/workspace/output/*)" \
    "$PROMPT"

echo "[sandbox] completed. Review artifacts in ${REPO_ROOT}/output/ before applying."
