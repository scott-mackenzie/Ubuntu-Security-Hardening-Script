#!/bin/bash
# Master verification test runner for Athena Sovereign Baseline (Ubuntu 26.04 LTS)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

suites=(
    "test_repo_hygiene.sh"
    "test_cli_flags.sh"
    "test_sovereign_baseline.sh"
)

failed=0
for suite in "${suites[@]}"; do
    echo "============================================================"
    echo "Running ${suite}..."
    echo "============================================================"
    if bash "${SCRIPT_DIR}/${suite}"; then
        echo "[SUITE PASS] ${suite}"
    else
        echo "[SUITE FAIL] ${suite}" >&2
        failed=$((failed + 1))
    fi
done

echo "============================================================"
echo "Running test_sovereign_contract.py..."
echo "============================================================"
if SOVEREIGN_SKIP_NESTED_BASH=1 python3 -m unittest "${SCRIPT_DIR}/test_sovereign_contract.py" -v; then
    echo "[SUITE PASS] test_sovereign_contract.py"
else
    echo "[SUITE FAIL] test_sovereign_contract.py" >&2
    failed=$((failed + 1))
fi

echo "============================================================"
if (( failed > 0 )); then
    echo "RESULT: ${failed} test suite(s) FAILED" >&2
    exit 1
fi
echo "RESULT: ALL $(( ${#suites[@]} + 1 )) TEST SUITES PASSED"
