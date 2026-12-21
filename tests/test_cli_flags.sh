#!/bin/bash
# Verify strict non-interactive CLI flag parsing, validation, and --check-only zero disk writes
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${REPO_ROOT}/ubuntu-hardening-26-04.sh"
CLI="${REPO_ROOT}/bin/athena-harden"

PASS=0
FAIL=0

TMPDIR_BASE="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_BASE"' EXIT

assert_exit_code() {
    local desc=$1
    local expected_rc=$2
    shift 2
    local actual_rc=0
    "$@" >/dev/null 2>&1 || actual_rc=$?
    if [[ "$actual_rc" -eq "$expected_rc" ]]; then
        echo "  PASS: ${desc} (rc=${actual_rc})"
        PASS=$((PASS + 1))
    else
        echo "  FAIL: ${desc} (expected rc=${expected_rc}, got rc=${actual_rc})" >&2
        FAIL=$((FAIL + 1))
    fi
}

# Help & version
assert_exit_code "ubuntu-hardening-26-04.sh --help exits 0" 0 bash "$TARGET" --help
assert_exit_code "ubuntu-hardening-26-04.sh --version exits 0" 0 bash "$TARGET" --version
assert_exit_code "bin/athena-harden --help exits 0" 0 "$CLI" --help
assert_exit_code "bin/athena-harden --version exits 0" 0 "$CLI" --version

# Strict validation rejections (exit code 2)
assert_exit_code "Reject unknown flag --bogus" 2 bash "$TARGET" --bogus
assert_exit_code "Reject invalid --role" 2 bash "$TARGET" --sovereign-mode --role invalidrole --check-only
assert_exit_code "Reject missing --role value" 2 bash "$TARGET" --role
assert_exit_code "Reject invalid --enclave-cidr (bad octet)" 2 bash "$TARGET" --enclave-cidr 999.70.83.0/24 --check-only
assert_exit_code "Reject invalid --enclave-cidr (bad prefix)" 2 bash "$TARGET" --enclave-cidr 100.70.83.0/33 --check-only
assert_exit_code "Reject invalid --enclave-cidr (missing prefix)" 2 bash "$TARGET" --enclave-cidr 100.70.83.0 --check-only
assert_exit_code "Reject invalid --clam-time (25:00:00)" 2 bash "$TARGET" --clam-time 25:00:00 --check-only
assert_exit_code "Reject invalid --clam-time (missing seconds)" 2 bash "$TARGET" --clam-time 03:00 --check-only
assert_exit_code "Reject invalid --aide-time (12:60:00)" 2 bash "$TARGET" --aide-time 12:60:00 --check-only
assert_exit_code "Reject invalid --aide-exclude (relative path)" 2 bash "$TARGET" --aide-exclude var/tmp --check-only
assert_exit_code "Reject invalid --aide-exclude (shell metachar)" 2 bash "$TARGET" --aide-exclude '/srv/a;/tmp/b' --check-only
assert_exit_code "Reject invalid --aide-exclude (empty)" 2 bash "$TARGET" --aide-exclude '' --check-only
assert_exit_code "bin/athena-harden rejects unknown flag" 2 "$CLI" --not-a-real-flag

# All 9 valid roles accepted in --check-only
DRY_ROOT="${TMPDIR_BASE}/dry-root"
mkdir -p "$DRY_ROOT"

for role in standard mail nextcloud buildmaster silo grc mfa web iac; do
    assert_exit_code "Accept --role ${role} in --check-only" 0 \
        env HARDENING_ROOT_DIR="$DRY_ROOT" "$CLI" \
        --role "$role" \
        --enclave-cidr 100.70.83.0/24 \
        --clam-time 02:30:00 \
        --aide-time 04:15:00 \
        --aide-exclude /srv/data,/var/lib/app \
        --skip-apt-upgrade \
        --migration-protected \
        --check-only
done

# Verify --check-only performed ZERO disk writes inside DRY_ROOT
remaining_entries="$(find "$DRY_ROOT" -mindepth 1 | wc -l | tr -d ' ')"
if [[ "$remaining_entries" -eq 0 ]]; then
    echo "  PASS: --check-only performed zero disk writes across all 9 roles (entries=0)"
    PASS=$((PASS + 1))
else
    echo "  FAIL: --check-only wrote ${remaining_entries} unexpected path(s) in ${DRY_ROOT}:" >&2
    find "$DRY_ROOT" -mindepth 1 >&2
    FAIL=$((FAIL + 1))
fi

# Also test --flag=value syntax and default --enclave-cidr / --skip-apt-upgrade reporting
check_out="$(HARDENING_ROOT_DIR="$DRY_ROOT" "$CLI" --role=web --clam-time=01:45:00 --aide-time=05:15:00 --check-only)"
if grep -q 'enclave_cidr        = 100.70.83.0/24' <<< "$check_out" && \
   grep -q 'skip_apt_upgrade    = true' <<< "$check_out" && \
   grep -q 'sovereign_mode      = true' <<< "$check_out" && \
   grep -q 'forwarding_mode     = preserve (container/SASE role)' <<< "$check_out"; then
    echo "  PASS: Default sovereign values (--enclave-cidr 100.70.83.0/24, --skip-apt-upgrade=true, forwarding=preserve) verified"
    PASS=$((PASS + 1))
else
    echo "  FAIL: Unexpected --check-only output:" >&2
    echo "$check_out" >&2
    FAIL=$((FAIL + 1))
fi

echo "Summary: PASS=${PASS} FAIL=${FAIL}"
(( FAIL == 0 ))
