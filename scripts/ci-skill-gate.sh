#!/usr/bin/env bash
# agentwall CI / pre-commit security gate for AI skills, prompts, and MCP configs.
set -euo pipefail

STRICT=0
POLICY_FILE=""
SCAN_PATHS=()
CHECK_CMDS=()

usage() {
  cat <<'EOF'
Usage: scripts/ci-skill-gate.sh [--strict] [--path <target>]... [--policy <file>] [--check-cmd "<cmd>"]...
  --strict              Fail on REVIEW (MEDIUM) scan findings and ASK command verdicts
  --path <target>       Path to scan (repeatable; defaults to .claude, skills, .mcp.json if present)
  --policy <file>       Custom agentwall.json policy file to validate and enforce
  --check-cmd "<cmd>"   Dry-run a shell command through `agentwall check` (repeatable)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --strict) STRICT=1; shift ;;
    --path) SCAN_PATHS+=("${2:?--path requires a value}"); shift 2 ;;
    --policy) POLICY_FILE="${2:?--policy requires a file}"; shift 2 ;;
    --check-cmd) CHECK_CMDS+=("${2:?--check-cmd requires a command}"); shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) SCAN_PATHS+=("$1"); shift ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORK_DIR="$(pwd)"
TMP_STAGE=""
trap '[[ -n "${TMP_STAGE}" && -d "${TMP_STAGE}" ]] && rm -rf "${TMP_STAGE}" || true' EXIT

if [[ -f "${REPO_ROOT}/bin/agentwall.js" ]] && command -v node >/dev/null 2>&1; then
  AW_CMD=(node "${REPO_ROOT}/bin/agentwall.js")
elif command -v agentwall >/dev/null 2>&1; then
  AW_CMD=(agentwall)
else
  AW_CMD=(npx --yes agentwall-cli)
fi

if [[ -n "${POLICY_FILE}" ]]; then
  [[ -f "${POLICY_FILE}" ]] || { echo "ERROR: policy file not found: ${POLICY_FILE}" >&2; exit 2; }
  node -e "JSON.parse(require('fs').readFileSync(process.argv[1], 'utf8'));" "${POLICY_FILE}"
  TMP_STAGE="$(mktemp -d)"
  cp "${POLICY_FILE}" "${TMP_STAGE}/agentwall.json"
  WORK_DIR="${TMP_STAGE}"
fi

if [[ ${#SCAN_PATHS[@]} -eq 0 ]]; then
  for c in ".claude" "skills" ".mcp.json"; do [[ -e "${c}" ]] && SCAN_PATHS+=("${c}"); done
fi

RESOLVED_PATHS=()
for p in "${SCAN_PATHS[@]}"; do
  [[ -e "${p}" ]] || { echo "ERROR: scan path does not exist: ${p}" >&2; exit 2; }
  RESOLVED_PATHS+=("$(cd "$(dirname "${p}")" && pwd)/$(basename "${p}")")
done

GATE_FAILED=0
SCAN_VERDICT="SKIPPED"
if [[ ${#RESOLVED_PATHS[@]} -gt 0 ]]; then
  set +e
  SCAN_OUT="$(cd "${WORK_DIR}" && NO_COLOR=1 "${AW_CMD[@]}" scan "${RESOLVED_PATHS[@]}" 2>&1)"
  SCAN_RC=$?
  set -e
  printf '%s\n' "${SCAN_OUT}"
  if grep -q "^DANGEROUS" <<<"${SCAN_OUT}" || [[ ${SCAN_RC} -ne 0 ]]; then
    SCAN_VERDICT="DANGEROUS"; GATE_FAILED=1
  elif grep -q "^REVIEW" <<<"${SCAN_OUT}"; then
    SCAN_VERDICT="REVIEW"; [[ ${STRICT} -eq 1 ]] && GATE_FAILED=1
  else
    SCAN_VERDICT="CLEAN"
  fi
fi

CMD_FAILURES=0
for cmd_str in "${CHECK_CMDS[@]}"; do
  set +e
  CHK_OUT="$(cd "${WORK_DIR}" && NO_COLOR=1 "${AW_CMD[@]}" check "${cmd_str}" 2>&1)"
  CHK_RC=$?
  set -e
  printf 'check "%s" -> %s\n' "${cmd_str}" "${CHK_OUT}"
  if [[ ${CHK_RC} -ne 0 ]] || { [[ ${STRICT} -eq 1 ]] && grep -q "^ASK" <<<"${CHK_OUT}"; }; then
    CMD_FAILURES=$((CMD_FAILURES + 1)); GATE_FAILED=1
  fi
done

printf '\n=== agentwall CI Gate Summary ===\n'
printf 'Targets: %s | Policy: %s | Strict: %s | Verdict: %s | Cmd Failures: %d\n' \
  "${RESOLVED_PATHS[*]:-(none)}" "${POLICY_FILE:-(repo/default)}" "${STRICT}" "${SCAN_VERDICT}" "${CMD_FAILURES}"
exit "${GATE_FAILED}"
