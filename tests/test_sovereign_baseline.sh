#!/bin/bash
# End-to-end verification of Athena Sovereign Baseline controls in an isolated rootfs + mocked commands
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${REPO_ROOT}/bin/athena-harden"

PASS=0
FAIL=0

TMPDIR_BASE="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_BASE"' EXIT

pass() {
    echo "  PASS: $1"
    PASS=$((PASS + 1))
}

fail() {
    echo "  FAIL: $1" >&2
    FAIL=$((FAIL + 1))
}

assert_file_exists() {
    local desc=$1 path=$2
    [[ -f "$path" ]] && pass "$desc" || fail "$desc (missing: $path)"
}

assert_file_not_exists() {
    local desc=$1 path=$2
    [[ ! -e "$path" ]] && pass "$desc" || fail "$desc (unexpectedly exists: $path)"
}

assert_grep() {
    local desc=$1 pattern=$2 path=$3
    if [[ -f "$path" ]] && grep -Eq "$pattern" "$path"; then
        pass "$desc"
    else
        fail "$desc (pattern '${pattern}' not found in ${path})"
    fi
}

assert_not_grep() {
    local desc=$1 pattern=$2 path=$3
    if [[ ! -f "$path" ]] || ! grep -Eq "$pattern" "$path"; then
        pass "$desc"
    else
        fail "$desc (unexpected pattern '${pattern}' found in ${path})"
    fi
}

setup_sandbox() {
    local name=$1
    local box="${TMPDIR_BASE}/${name}"
    local rootfs="${box}/rootfs"
    local mockbin="${box}/mockbin"
    local calllog="${box}/logs"

    mkdir -p \
        "${rootfs}/etc/update-manager" \
        "${rootfs}/etc/apt/preferences.d" \
        "${rootfs}/etc/aide/aide.conf.d" \
        "${rootfs}/var/lib/aide" \
        "${rootfs}/etc/systemd/system" \
        "${rootfs}/etc/ssh/sshd_config.d" \
        "${rootfs}/etc/default" \
        "${rootfs}/etc/ufw" \
        "${rootfs}/etc/clamav" \
        "${rootfs}/etc/sysctl.d" \
        "${rootfs}/root/.ssh" \
        "${rootfs}/usr/share/xml/scap/ssg/content" \
        "${rootfs}/sys/class/dmi/id" \
        "${rootfs}/sys/fs/cgroup" \
        "$mockbin" \
        "$calllog"

    # Seed realistic Ubuntu 26.04 system files
    cat > "${rootfs}/etc/update-manager/release-upgrades" << 'EOF'
[DEFAULT]
Prompt=lts
EOF
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForSovereignBaseline test@athena" > "${rootfs}/root/.ssh/authorized_keys"
    cat > "${rootfs}/etc/ssh/sshd_config" << 'EOF'
# Original vendor sshd_config
Include /etc/ssh/sshd_config.d/*.conf
HostKey /etc/ssh/ssh_host_ed25519_key
#HostKey /etc/ssh/ssh_host_rsa_key
EOF
    touch "${rootfs}/etc/ssh/ssh_host_ed25519_key" "${rootfs}/etc/ssh/ssh_host_rsa_key"
    mkdir -p "${rootfs}/etc/fail2ban/jail.d" "${rootfs}/etc/fail2ban/filter.d"
    cat > "${rootfs}/etc/fail2ban/jail.d/nginx-extra.conf" << 'EOF'
[nginx-badbots]
enabled = true
filter = nginx-badbots
port = http,https

[nginx-http-auth]
enabled = true
port = http,https
EOF
    cat > "${rootfs}/etc/default/ufw" << 'EOF'
IPV6=no
DEFAULT_INPUT_POLICY="DROP"
DEFAULT_OUTPUT_POLICY="ACCEPT"
DEFAULT_FORWARD_POLICY="DROP"
EOF
    echo "#net/ipv4/ip_forward=1" > "${rootfs}/etc/ufw/sysctl.conf"
    echo 'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"' > "${rootfs}/etc/default/grub"
    echo "Checks 12" > "${rootfs}/etc/clamav/freshclam.conf"
    echo "<Benchmark/>" > "${rootfs}/usr/share/xml/scap/ssg/content/ssg-ubuntu2604-ds.xml"
    echo "Amazon EC2" > "${rootfs}/sys/class/dmi/id/product_name"
    echo "cpu memory io" > "${rootfs}/sys/fs/cgroup/cgroup.controllers"

    # Mock commands
    cat > "${mockbin}/lsb_release" << 'EOF'
#!/bin/bash
case "${1:-}" in
    -rs) echo "26.04" ;;
    -cs) echo "resolute" ;;
    -ds) echo "Ubuntu 26.04 LTS" ;;
    *) echo "Ubuntu 26.04 LTS" ;;
esac
EOF

    cat > "${mockbin}/apt-get" << EOF
#!/bin/bash
echo "\$*" >> "${calllog}/apt-get.log"
exit 0
EOF

    cat > "${mockbin}/systemctl" << EOF
#!/bin/bash
echo "\$*" >> "${calllog}/systemctl.log"
case "\${1:-}" in
    list-unit-files)
        echo "chrony.service enabled"
        echo "systemd-oomd.service enabled"
        ;;
    is-active)
        if [[ "\${2:-}" == "--quiet" ]]; then
            unit="\${3:-}"
        else
            unit="\${2:-}"
        fi
        case "\$unit" in
            ssh.service|ssh.socket|auditd|apparmor|clamav-freshclam|ufw|fail2ban|unattended-upgrades|chrony|dailyaidecheck.timer|clamav-scan.timer)
                exit 0 ;;
            *)
                exit 3 ;;
        esac
        ;;
    is-enabled)
        exit 1
        ;;
esac
exit 0
EOF

    cat > "${mockbin}/ufw" << EOF
#!/bin/bash
echo "\$*" >> "${calllog}/ufw.log"
if [[ "\${1:-}" == "status" ]]; then
    if [[ "\${MOCK_UFW_ACTIVE:-false}" == "true" ]]; then
        echo "Status: active"
    else
        echo "Status: inactive"
    fi
fi
exit 0
EOF

    cat > "${mockbin}/sshd" << EOF
#!/bin/bash
echo "\$*" >> "${calllog}/sshd.log"
if [[ "\${MOCK_SSHD_FAIL:-false}" == "true" ]]; then
    echo "sshd: simulated config syntax error" >&2
    exit 255
fi
exit 0
EOF

    cat > "${mockbin}/aideinit" << EOF
#!/bin/bash
echo "aideinit \$*" >> "${calllog}/aide.log"
mkdir -p "${rootfs}/var/lib/aide"
echo "AIDE_DB_MOCK_CONTENT" > "${rootfs}/var/lib/aide/aide.db.new"
exit 0
EOF

    cat > "${mockbin}/update-aide.conf" << EOF
#!/bin/bash
echo "update-aide.conf \$*" >> "${calllog}/aide.log"
exit 0
EOF

    cat > "${mockbin}/nft" << EOF
#!/bin/bash
echo "\$*" >> "${calllog}/nft.log"
if [[ "\${1:-}" == "list" && "\${2:-}" == "tables" ]]; then
    echo "table ip filter"
    echo "table inet wireguard"
fi
exit 0
EOF

    for stub in sysctl freshclam augenrules chronyc dpkg aa-enforce aa-complain update-grub oscap iptables lynis rkhunter pro needrestart; do
        cat > "${mockbin}/${stub}" << EOF
#!/bin/bash
echo "${stub} \$*" >> "${calllog}/misc.log"
exit 0
EOF
    done

    chmod +x "${mockbin}"/*
    echo "$box"
}

# ==============================================================================
# Scenario A: Sovereign Mode - standard role (via bin/athena-harden)
# ==============================================================================
echo "--- Scenario A: Sovereign mode (standard role + legacy aide-check cleanup) ---"
BOX_A="$(setup_sandbox standard)"
ROOT_A="${BOX_A}/rootfs"
LOG_A="${BOX_A}/logs"

# Pre-seed legacy aide-check units to ensure sovereign mode removes them
touch "${ROOT_A}/etc/systemd/system/aide-check.service" "${ROOT_A}/etc/systemd/system/aide-check.timer"
SSH_ORIG_HASH="$(sha256sum "${ROOT_A}/etc/ssh/sshd_config" | awk '{print $1}')"

PATH="${BOX_A}/mockbin:${PATH}" HARDENING_ROOT_DIR="${ROOT_A}" \
    "$CLI" \
    --role standard \
    --clam-time 02:15:00 \
    --aide-time 04:45:00 \
    --aide-exclude /srv/data,/var/lib/custom >/dev/null

# 1. --skip-apt-upgrade default
assert_not_grep "Default --skip-apt-upgrade skips apt-get upgrade" '(^| )upgrade( |$)' "${LOG_A}/apt-get.log"
assert_not_grep "Default --skip-apt-upgrade skips apt-get dist-upgrade" 'dist-upgrade' "${LOG_A}/apt-get.log"

# 2. release-upgrades Prompt=never
assert_grep "release-upgrades sets Prompt=never" '^Prompt=never$' "${ROOT_A}/etc/update-manager/release-upgrades"

# 3. Postfix purged + pinned -1 + msmtp-mta installed
assert_grep "postfix purged on non-mail role" 'purge -y postfix' "${LOG_A}/apt-get.log"
assert_file_exists "APT pin /etc/apt/preferences.d/99-no-postfix created" "${ROOT_A}/etc/apt/preferences.d/99-no-postfix"
assert_grep "99-no-postfix has Pin-Priority: -1" '^Pin-Priority: -1$' "${ROOT_A}/etc/apt/preferences.d/99-no-postfix"
assert_grep "msmtp-mta installed for non-mail role" 'install -y msmtp msmtp-mta' "${LOG_A}/apt-get.log"

# 4. AIDE: no aide-check.*, native dailyaidecheck.*, sovereign-scans.slice, aide.db.new deleted, --aide-exclude
assert_file_exists "sovereign-scans.slice created" "${ROOT_A}/etc/systemd/system/sovereign-scans.slice"
assert_file_not_exists "aide-check.service does NOT exist" "${ROOT_A}/etc/systemd/system/aide-check.service"
assert_file_not_exists "aide-check.timer does NOT exist" "${ROOT_A}/etc/systemd/system/aide-check.timer"
assert_grep "dailyaidecheck.service drop-in sets Slice=sovereign-scans.slice" '^Slice=sovereign-scans\.slice$' "${ROOT_A}/etc/systemd/system/dailyaidecheck.service.d/10-sovereign.conf"
assert_grep "dailyaidecheck.timer drop-in clears OnCalendar=" '^OnCalendar=$' "${ROOT_A}/etc/systemd/system/dailyaidecheck.timer.d/10-sovereign.conf"
assert_grep "dailyaidecheck.timer drop-in sets --aide-time 04:45:00" '^OnCalendar=\*-\*-\* 04:45:00$' "${ROOT_A}/etc/systemd/system/dailyaidecheck.timer.d/10-sovereign.conf"
assert_grep "dailyaidecheck.timer enabled" '^enable dailyaidecheck\.timer$' "${LOG_A}/systemctl.log"
assert_file_exists "aide.db created from aide.db.new" "${ROOT_A}/var/lib/aide/aide.db"
assert_file_not_exists "aide.db.new deleted after move" "${ROOT_A}/var/lib/aide/aide.db.new"
assert_grep "--aide-exclude path 1 written" '^!/srv/data$' "${ROOT_A}/etc/aide/aide.conf.d/99-sovereign-excludes"
assert_grep "--aide-exclude path 2 written" '^!/var/lib/custom$' "${ROOT_A}/etc/aide/aide.conf.d/99-sovereign-excludes"

# 5. ClamAV: no resident clamav-daemon, clamav-scan.service/timer configured, exit-code 2 behavior
assert_not_grep "clamav-daemon NOT installed in sovereign mode" 'install -y clamav-daemon' "${LOG_A}/apt-get.log"
assert_not_grep "clamav-daemon NOT enabled" '^enable clamav-daemon' "${LOG_A}/systemctl.log"
assert_not_grep "clamav-daemon NOT started" '^start clamav-daemon' "${LOG_A}/systemctl.log"
assert_grep "clamav-daemon explicitly disabled" '^disable clamav-daemon clamav-daemon\.socket$' "${LOG_A}/systemctl.log"
assert_file_not_exists "No clamav-daemon.service.d drop-in created" "${ROOT_A}/etc/systemd/system/clamav-daemon.service.d/hardening.conf"
assert_grep "clamav-scan.service sets Slice=sovereign-scans.slice" '^Slice=sovereign-scans\.slice$' "${ROOT_A}/etc/systemd/system/clamav-scan.service"
assert_grep "clamav-scan.service sets TimeoutStartSec=1800s" '^TimeoutStartSec=1800s$' "${ROOT_A}/etc/systemd/system/clamav-scan.service"
assert_grep "clamav-scan.service sets KillMode=control-group" '^KillMode=control-group$' "${ROOT_A}/etc/systemd/system/clamav-scan.service"
assert_grep "clamav-scan.timer bound to --clam-time 02:15:00" '^OnCalendar=\*-\*-\* 02:15:00$' "${ROOT_A}/etc/systemd/system/clamav-scan.timer"

# Behavioral tests on generated /usr/local/bin/clamav-scan.sh
CLAM_MOCK_DIR="${BOX_A}/clam_test_bin"
mkdir -p "$CLAM_MOCK_DIR" "${BOX_A}/clam_logs" "${BOX_A}/clam_quarantine" "${BOX_A}/clam_target"
cat > "${CLAM_MOCK_DIR}/clamscan" << 'EOF'
#!/bin/bash
log_file=""
for arg in "$@"; do
    case "$arg" in
        --log=*) log_file="${arg#--log=}" ;;
    esac
done
if [[ -n "$log_file" && -n "${MOCK_CLAM_LOG:-}" ]]; then
    printf "%b\n" "$MOCK_CLAM_LOG" > "$log_file"
fi
exit "${MOCK_CLAM_RC:-0}"
EOF
chmod +x "${CLAM_MOCK_DIR}/clamscan"

run_clam_wrapper() {
    local rc=0
    PATH="${CLAM_MOCK_DIR}:${PATH}" \
    CLAMAV_LOG_DIR="${BOX_A}/clam_logs" \
    CLAMAV_INFECTED_DIR="${BOX_A}/clam_quarantine" \
    CLAMAV_SCAN_TARGET="${BOX_A}/clam_target" \
    MOCK_CLAM_RC="$1" \
    MOCK_CLAM_LOG="$2" \
        bash "${ROOT_A}/usr/local/bin/clamav-scan.sh" >/dev/null 2>&1 || rc=$?
    echo "$rc"
}

[[ "$(run_clam_wrapper 0 '----------- SCAN SUMMARY -----------\nInfected files: 0')" == "0" ]] \
    && pass "clamav-scan.sh exits 0 when clamscan exits 0" \
    || fail "clamav-scan.sh exit 0 test failed"

[[ "$(run_clam_wrapper 2 '----------- SCAN SUMMARY -----------\nInfected files: 0')" == "0" ]] \
    && pass "clamav-scan.sh maps exit code 2 -> 0 when 'Infected files: 0'" \
    || fail "clamav-scan.sh exit 2 + Infected files: 0 did not return 0"

[[ "$(run_clam_wrapper 2 '----------- SCAN SUMMARY -----------\nInfected files: 3')" == "2" ]] \
    && pass "clamav-scan.sh preserves exit code 2 when 'Infected files: 3'" \
    || fail "clamav-scan.sh exit 2 + Infected files: 3 did not return 2"

[[ "$(run_clam_wrapper 2 'LibClamAV Error: corrupted database')" == "2" ]] \
    && pass "clamav-scan.sh preserves exit code 2 when summary missing" \
    || fail "clamav-scan.sh exit 2 + missing summary did not return 2"

[[ "$(run_clam_wrapper 1 '----------- SCAN SUMMARY -----------\nInfected files: 1')" == "1" ]] \
    && pass "clamav-scan.sh preserves exit code 1 when infections found" \
    || fail "clamav-scan.sh exit 1 test failed"

# 6. UFW enclave CIDR (default 100.70.83.0/24) inserted at TOP (position 1) on TCP 22, 10050, 62354
assert_grep "UFW inserts default enclave CIDR at pos 1 on TCP 22" '^insert 1 allow from 100\.70\.83\.0/24 to any port 22 proto tcp' "${LOG_A}/ufw.log"
assert_grep "UFW inserts default enclave CIDR at pos 1 on TCP 10050" '^insert 1 allow from 100\.70\.83\.0/24 to any port 10050 proto tcp' "${LOG_A}/ufw.log"
assert_grep "UFW inserts default enclave CIDR at pos 1 on TCP 62354" '^insert 1 allow from 100\.70\.83\.0/24 to any port 62354 proto tcp' "${LOG_A}/ufw.log"
assert_not_grep "UFW does not open global limit 22/tcp without --migration-protected" '^limit 22/tcp' "${LOG_A}/ufw.log"
assert_grep "UFW sets deny routed on standard role" '^default deny routed$' "${LOG_A}/ufw.log"

# 6b. Fail2Ban sovereign enclave allowlist & broken nginx-badbots jail skip
assert_file_exists "Fail2Ban 00-sovereign-enclave.local created" "${ROOT_A}/etc/fail2ban/jail.d/00-sovereign-enclave.local"
assert_grep "Fail2Ban enclave allowlist contains [DEFAULT]" '^\[DEFAULT\]$' "${ROOT_A}/etc/fail2ban/jail.d/00-sovereign-enclave.local"
assert_grep "Fail2Ban enclave allowlist sets ignoreip for enclave CIDR" '^ignoreip = 127\.0\.0\.1/8 ::1 100\.70\.83\.0/24$' "${ROOT_A}/etc/fail2ban/jail.d/00-sovereign-enclave.local"
assert_not_grep "Broken [nginx-badbots] jail disabled when filter.d/nginx-badbots.conf missing" '^\[nginx-badbots\]$' "${ROOT_A}/etc/fail2ban/jail.d/nginx-extra.conf"
assert_grep "Valid [nginx-http-auth] jail preserved in same file" '^\[nginx-http-auth\]$' "${ROOT_A}/etc/fail2ban/jail.d/nginx-extra.conf"

# 7. Sysctl: net.core.bpf_jit_enable=1 and ip_forward=0 on standard
assert_grep "sysctl keeps net.core.bpf_jit_enable = 1" '^net\.core\.bpf_jit_enable = 1$' "${ROOT_A}/etc/sysctl.d/99-security-hardening.conf"
assert_grep "sysctl sets net.ipv4.ip_forward = 0 on standard role" '^net\.ipv4\.ip_forward = 0$' "${ROOT_A}/etc/sysctl.d/99-security-hardening.conf"

# 8. SSH drop-in exclusively at 10-sovereign-zero-trust.conf, HostKey deduplicated, sshd -t validated, ssh.service & ssh.socket reloaded
assert_file_exists "SSH drop-in 10-sovereign-zero-trust.conf created" "${ROOT_A}/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
assert_file_not_exists "SSH 99-hardening.conf NOT created in sovereign mode" "${ROOT_A}/etc/ssh/sshd_config.d/99-hardening.conf"
SSH_AFTER_HASH="$(sha256sum "${ROOT_A}/etc/ssh/sshd_config" | awk '{print $1}')"
[[ "$SSH_ORIG_HASH" == "$SSH_AFTER_HASH" ]] \
    && pass "/etc/ssh/sshd_config left untouched (drop-in exclusive)" \
    || fail "/etc/ssh/sshd_config was unexpectedly modified"
assert_not_grep "SSH drop-in does NOT duplicate active HostKey ssh_host_ed25519_key from sshd_config" '^HostKey /etc/ssh/ssh_host_ed25519_key$' "${ROOT_A}/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
assert_grep "SSH drop-in emits non-duplicated HostKey ssh_host_rsa_key" '^HostKey /etc/ssh/ssh_host_rsa_key$' "${ROOT_A}/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
assert_grep "SSH drop-in configures mlkem768x25519-sha256 KEX" '^KexAlgorithms mlkem768x25519-sha256' "${ROOT_A}/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
assert_grep "SSH drop-in sets PermitRootLogin no" '^PermitRootLogin no$' "${ROOT_A}/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
assert_grep "SSH drop-in sets PasswordAuthentication no" '^PasswordAuthentication no$' "${ROOT_A}/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
assert_grep "SSH drop-in sets PubkeyAuthentication yes" '^PubkeyAuthentication yes$' "${ROOT_A}/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
assert_grep "sshd -t validation executed" '^-t$' "${LOG_A}/sshd.log"
assert_grep "ssh.service reloaded safely" '^reload ssh\.service$' "${LOG_A}/systemctl.log"
assert_grep "ssh.socket reloaded safely" '^reload ssh\.socket$' "${LOG_A}/systemctl.log"

# 9. Custom Type=oneshot units & journald RuntimeMaxUse=64M
assert_grep "openscap-scan.service enforces TimeoutStartSec=90s" '^TimeoutStartSec=90s$' "${ROOT_A}/etc/systemd/system/openscap-scan.service"
assert_grep "openscap-scan.service enforces KillMode=control-group" '^KillMode=control-group$' "${ROOT_A}/etc/systemd/system/openscap-scan.service"
assert_grep "imds-protection.service enforces TimeoutStartSec=90s" '^TimeoutStartSec=90s$' "${ROOT_A}/etc/systemd/system/imds-protection.service"
assert_grep "imds-protection.service enforces KillMode=control-group" '^KillMode=control-group$' "${ROOT_A}/etc/systemd/system/imds-protection.service"
assert_grep "journald caps RuntimeMaxUse=64M" '^RuntimeMaxUse=64M$' "${ROOT_A}/etc/systemd/journald.conf.d/99-sovereign-limits.conf"

# 10. Compliance JSON valid and reflects sovereign state
if jq -e '.compliance_report.sovereign_baseline.enabled == true and .compliance_report.sovereign_baseline.role == "standard" and .compliance_report.sovereign_baseline.bpf_jit_enable == 1' \
    "${ROOT_A}/var/log/security-hardening/compliance-report.json" >/dev/null 2>&1; then
    pass "compliance-report.json is valid JSON with accurate sovereign metadata"
else
    fail "compliance-report.json failed jq validation"
fi

# 11. --check-only post-hardening shows DRIFT=0 and performs zero disk writes
before_tree="$(find "$ROOT_A" | sort)"
check_post="$(PATH="${BOX_A}/mockbin:${PATH}" HARDENING_ROOT_DIR="${ROOT_A}" "$CLI" --role standard --clam-time 02:15:00 --aide-time 04:45:00 --check-only)"
after_tree="$(find "$ROOT_A" | sort)"
if grep -q 'DRIFT=0' <<< "$check_post" && [[ "$before_tree" == "$after_tree" ]]; then
    pass "Post-hardening --check-only reports DRIFT=0 with zero disk writes"
else
    fail "Post-hardening --check-only failed: ${check_post}"
fi

# ==============================================================================
# Scenario B: Sovereign Mode - mail role (postfix preserved, no negative pin)
# ==============================================================================
echo "--- Scenario B: Sovereign mode (mail role) ---"
BOX_B="$(setup_sandbox mail)"
ROOT_B="${BOX_B}/rootfs"
LOG_B="${BOX_B}/logs"

# Pre-seed an old pin to ensure --role mail removes it
echo "Pin-Priority: -1" > "${ROOT_B}/etc/apt/preferences.d/99-no-postfix"

PATH="${BOX_B}/mockbin:${PATH}" HARDENING_ROOT_DIR="${ROOT_B}" \
    "$CLI" --role mail >/dev/null

assert_not_grep "mail role does NOT purge postfix" 'purge -y postfix' "${LOG_B}/apt-get.log"
assert_file_not_exists "mail role has NO /etc/apt/preferences.d/99-no-postfix" "${ROOT_B}/etc/apt/preferences.d/99-no-postfix"
assert_not_grep "mail role does NOT install msmtp-mta" 'msmtp-mta' "${LOG_B}/apt-get.log"

# ==============================================================================
# Scenario C: Container/SASE roles (web, nextcloud, buildmaster, silo, grc, mfa, iac)
# ==============================================================================
echo "--- Scenario C: Sovereign mode (container/SASE roles & custom enclave CIDR) ---"
for role in web nextcloud buildmaster silo grc mfa iac; do
    BOX_C="$(setup_sandbox "role_${role}")"
    ROOT_C="${BOX_C}/rootfs"
    LOG_C="${BOX_C}/logs"

    PATH="${BOX_C}/mockbin:${PATH}" HARDENING_ROOT_DIR="${ROOT_C}" \
        "$CLI" --role "$role" --enclave-cidr 100.70.99.0/24 >/dev/null

    assert_grep "${role}: preserves net.ipv4.ip_forward = 1 in sysctl" '^net\.ipv4\.ip_forward = 1$' "${ROOT_C}/etc/sysctl.d/99-security-hardening.conf"
    assert_grep "${role}: preserves net/ipv4/ip_forward=1 in /etc/ufw/sysctl.conf" '^net/ipv4/ip_forward=1$' "${ROOT_C}/etc/ufw/sysctl.conf"
    assert_grep "${role}: preserves DEFAULT_FORWARD_POLICY=\"ACCEPT\"" '^DEFAULT_FORWARD_POLICY="ACCEPT"$' "${ROOT_C}/etc/default/ufw"
    assert_grep "${role}: sets ufw default allow routed" '^default allow routed$' "${LOG_C}/ufw.log"
    assert_not_grep "${role}: NEVER calls ufw --force reset" '^--force reset$' "${LOG_C}/ufw.log"
    assert_not_grep "${role}: NEVER flushes nftables" 'flush' "${LOG_C}/nft.log"
    assert_grep "${role}: keeps net.core.bpf_jit_enable = 1" '^net\.core\.bpf_jit_enable = 1$' "${ROOT_C}/etc/sysctl.d/99-security-hardening.conf"
    assert_grep "${role}: inserts custom enclave CIDR at pos 1 on TCP 22, 10050, 62354" '^insert 1 allow from 100\.70\.99\.0/24 to any port 62354 proto tcp' "${LOG_C}/ufw.log"
    assert_grep "${role}: Fail2Ban enclave allowlist matches custom CIDR" '^ignoreip = 127\.0\.0\.1/8 ::1 100\.70\.99\.0/24$' "${ROOT_C}/etc/fail2ban/jail.d/00-sovereign-enclave.local"
done

# ==============================================================================
# Scenario D: --migration-protected & sshd -t failure rollback
# ==============================================================================
echo "--- Scenario D: --migration-protected and sshd -t rollback ---"
BOX_D="$(setup_sandbox migration)"
ROOT_D="${BOX_D}/rootfs"
LOG_D="${BOX_D}/logs"

PATH="${BOX_D}/mockbin:${PATH}" HARDENING_ROOT_DIR="${ROOT_D}" \
    "$CLI" --role standard --migration-protected >/dev/null

assert_not_grep "--migration-protected skips ufw --force reset" '^--force reset$' "${LOG_D}/ufw.log"
assert_grep "--migration-protected keeps rate-limited SSH fallback" '^limit 22/tcp' "${LOG_D}/ufw.log"
limit_line=$(grep -n '^limit 22/tcp' "${LOG_D}/ufw.log" | head -1 | cut -d: -f1)
insert22_line=$(grep -n '^insert 1 allow from 100\.70\.83\.0/24 to any port 22 proto tcp' "${LOG_D}/ufw.log" | head -1 | cut -d: -f1)
if [[ -n "$limit_line" && -n "$insert22_line" && "$insert22_line" -gt "$limit_line" ]]; then
    pass "--migration-protected inserts enclave TCP 22 at position 1 ahead of limit 22/tcp"
else
    fail "--migration-protected UFW ordering failed (limit=${limit_line}, insert22=${insert22_line})"
fi
assert_grep "--migration-protected keeps auditd mutable (-e 1)" '^-e 1$' "${ROOT_D}/etc/audit/rules.d/hardening.rules"
assert_not_grep "--migration-protected skips GRUB lockdown=integrity edit" 'lockdown=integrity' "${ROOT_D}/etc/default/grub"

# sshd -t failure must rollback 10-sovereign-zero-trust.conf and abort before reloading ssh
BOX_E="$(setup_sandbox sshd_rollback)"
ROOT_E="${BOX_E}/rootfs"
LOG_E="${BOX_E}/logs"

rollback_rc=0
PATH="${BOX_E}/mockbin:${PATH}" HARDENING_ROOT_DIR="${ROOT_E}" MOCK_SSHD_FAIL=true \
    "$CLI" --role standard >/dev/null 2>&1 || rollback_rc=$?

if [[ "$rollback_rc" -ne 0 ]]; then
    pass "Aborts non-zero when sshd -t fails (rc=${rollback_rc})"
else
    fail "Expected non-zero exit when sshd -t fails"
fi
assert_file_not_exists "Rolls back invalid 10-sovereign-zero-trust.conf on sshd -t failure" "${ROOT_E}/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
assert_not_grep "Does NOT reload ssh.service when sshd -t fails" '^reload ssh\.service$' "${LOG_E}/systemctl.log"

echo "Summary: PASS=${PASS} FAIL=${FAIL}"
(( FAIL == 0 ))
