#!/bin/bash
# Verify repository hygiene (.DS_Store removal, .gitignore entries, syntax & permissions)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PASS=0
FAIL=0

assert_ok() {
    local desc=$1
    shift
    if "$@"; then
        echo "  PASS: ${desc}"
        PASS=$((PASS + 1))
    else
        echo "  FAIL: ${desc}" >&2
        FAIL=$((FAIL + 1))
    fi
}

assert_ok ".DS_Store does not exist at repo root" test ! -e "${REPO_ROOT}/.DS_Store"
assert_ok "No .DS_Store files anywhere in working tree" bash -c "[[ -z \"\$(find '${REPO_ROOT}' -name '.DS_Store' -not -path '*/.git/*')\" ]]"
assert_ok ".DS_Store is not tracked in git index" bash -c "! git -C '${REPO_ROOT}' ls-files --error-unmatch .DS_Store >/dev/null 2>&1"
assert_ok ".gitignore ignores .DS_Store" grep -qx '\.DS_Store' "${REPO_ROOT}/.gitignore"
assert_ok ".gitignore ignores *.bak" grep -qx '\*\.bak' "${REPO_ROOT}/.gitignore"
assert_ok ".gitignore ignores build-evidence/" grep -qx 'build-evidence/' "${REPO_ROOT}/.gitignore"
assert_ok "ubuntu-hardening-26-04.sh is executable" test -x "${REPO_ROOT}/ubuntu-hardening-26-04.sh"
assert_ok "bin/athena-harden is executable" test -x "${REPO_ROOT}/bin/athena-harden"
assert_ok "ubuntu-hardening-26-04.sh passes bash -n" bash -n "${REPO_ROOT}/ubuntu-hardening-26-04.sh"
assert_ok "bin/athena-harden passes bash -n" bash -n "${REPO_ROOT}/bin/athena-harden"

echo "Summary: PASS=${PASS} FAIL=${FAIL}"
(( FAIL == 0 ))
