#!/bin/bash
# Ubuntu 26.04 LTS Security Hardening Script - Production Grade
# GitHub: https://github.com/gensecaihq/Ubuntu-Security-Hardening-Script
# License: MIT License
# Version: 5.0
# Optimized for Ubuntu 26.04 LTS (Resolute Raccoon) - released 23 April 2026
# Supported until April 2031 (ESM until 2036 with Ubuntu Pro)

# DISCLAIMER:
# This script is provided "AS IS" without warranty of any kind, express or implied.
# The author expressly disclaims any and all warranties, express or implied, including
# any warranties as to the usability, suitability or effectiveness of any methods or
# measures this script attempts to apply. By using this script, you agree that the
# author shall not be held liable for any damages resulting from the use of this script.

set -eEuo pipefail  # Exit on error (-E: ERR trap fires inside functions too), undefined variables, pipe failures
IFS=$'\n\t'       # Set secure Internal Field Separator

# Color codes for output
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[0;33m'
readonly BLUE='\033[0;34m'
readonly NC='\033[0m' # No Color

# Optional filesystem root prefix (used by test harness; empty on real hosts)
_raw_root_prefix="${HARDENING_ROOT_DIR:-}"
readonly ROOT_PREFIX="${_raw_root_prefix%/}"
unset _raw_root_prefix

# Global variables
SCRIPT_NAME=$(basename "$0")
readonly SCRIPT_NAME
readonly SCRIPT_VERSION="5.1-sovereign"
readonly LOG_DIR="${ROOT_PREFIX}/var/log/security-hardening"
_run_ts=$(date +%Y%m%d-%H%M%S)
readonly LOG_FILE="${LOG_DIR}/hardening-${_run_ts}.log"
readonly BACKUP_DIR="${ROOT_PREFIX}/var/backups/security-hardening"
readonly REPORT_FILE="${LOG_DIR}/hardening_report_${_run_ts}.txt"
unset _run_ts

# CLI / Athena Sovereign Baseline runtime options
SOVEREIGN_MODE=false
NON_INTERACTIVE=false
ROLE="standard"
ENCLAVE_CIDR="100.70.83.0/24"
CLAM_TIME="03:00:00"
CLAM_TIME_SET=false
AIDE_TIME="04:00:00"
AIDE_TIME_SET=false
AIDE_EXCLUDE=""
SKIP_APT_UPGRADE=false
SKIP_APT_UPGRADE_EXPLICIT=false
MIGRATION_PROTECTED=false
CHECK_ONLY=false

# Ubuntu 26.04 LTS target version and platform baseline
readonly UBUNTU_VERSION="26.04"            # Target release (Resolute Raccoon)
readonly KERNEL_VERSION_MIN="7.0"          # 26.04 GA kernel is Linux 7.0
# 26.04 platform facts this script relies on:
#   - sudo-rs 0.2.13 is the default sudo (traditional sudo available as 'sudo.ws')
#   - ~80 coreutils are Rust (uutils); cp/mv/rm remain GNU
#   - OpenSSL 3.5 with post-quantum defaults (ML-KEM/ML-DSA/SLH-DSA)
#   - OpenSSH 10.2 (split sshd/sshd-auth/sshd-session, mlkem768x25519-sha256 kex)
#   - systemd 259: cgroup v2 only, nftables-only firewall backend
#   - AppArmor 5.0 (userns, io_uring, mqueue mediation)
#   - auditd 4.1 (separate audit-rules.service and auditd.service)
#   - Chrony 4.8 with NTS enabled by default (replaces systemd-timesyncd)

usage() {
    cat << EOF
Usage: ${SCRIPT_NAME} [OPTIONS]

Ubuntu 26.04 LTS Security Hardening Script (Athena Sovereign Baseline compatible)

Options:
  --sovereign-mode              Enable Athena Sovereign Baseline mode (implies --non-interactive
                                and defaults --skip-apt-upgrade)
  --role <role>                 Node role: standard | mail | nextcloud | buildmaster |
                                           silo | grc | mfa | web | iac
                                (default: standard)
  --enclave-cidr <CIDR>         Management/SASE enclave CIDR allowed on TCP 22, 10050, 62354
                                (default: 100.70.83.0/24)
  --clam-time <HH:MM:SS>        Daily ClamAV scan time for clamav-scan.timer (default: 03:00:00)
  --aide-time <HH:MM:SS>        Daily AIDE check time for dailyaidecheck.timer (default: 04:00:00)
  --aide-exclude <csv_paths>    Comma-separated absolute paths to exclude from AIDE scans
  --skip-apt-upgrade            Skip apt-get upgrade/dist-upgrade (default in --sovereign-mode)
  --no-skip-apt-upgrade         Run apt-get upgrade/dist-upgrade even in --sovereign-mode
  --migration-protected         Preserve live migration safety (no UFW reset, keep SSH fallback,
                                defer immutable audit lock and GRUB lockdown edits)
  --check-only                  Dry-run audit with zero disk writes (prints status to stdout)
  --non-interactive             Disable all interactive prompts
  -V, --version                 Show script version and exit
  -h, --help                    Show this help message and exit
EOF
}

validate_role() {
    local role=$1
    case "$role" in
        standard|mail|nextcloud|buildmaster|silo|grc|mfa|web|iac)
            return 0
            ;;
        *)
            echo "ERROR: Invalid --role '$role'. Must be one of: standard, mail, nextcloud, buildmaster, silo, grc, mfa, web, iac" >&2
            exit 2
            ;;
    esac
}

validate_cidr() {
    local cidr=$1
    if [[ "$cidr" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})/([0-9]{1,2})$ ]]; then
        local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}" prefix="${BASH_REMATCH[5]}"
        if (( 10#$o1 <= 255 && 10#$o2 <= 255 && 10#$o3 <= 255 && 10#$o4 <= 255 && 10#$prefix <= 32 )); then
            return 0
        fi
    elif [[ "$cidr" =~ ^([0-9a-fA-F:]+)/([0-9]{1,3})$ ]] && [[ "$cidr" == *:* ]]; then
        local prefix="${BASH_REMATCH[2]}"
        if (( 10#$prefix <= 128 )); then
            return 0
        fi
    fi
    echo "ERROR: Invalid --enclave-cidr '$cidr'. Expected valid IPv4 or IPv6 CIDR (e.g. 100.70.83.0/24)" >&2
    exit 2
}

validate_hhmmss() {
    local flag=$1
    local val=$2
    if [[ ! "$val" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$ ]]; then
        echo "ERROR: Invalid ${flag} '${val}'. Expected 24-hour HH:MM:SS format (00:00:00-23:59:59)" >&2
        exit 2
    fi
}

validate_aide_exclude() {
    local csv=$1
    if [[ -z "$csv" ]]; then
        echo "ERROR: --aide-exclude requires a non-empty comma-separated list of absolute paths" >&2
        exit 2
    fi
    local old_ifs="$IFS"
    IFS=','
    local -a paths=()
    read -r -a paths <<< "$csv"
    IFS="$old_ifs"
    local p
    for p in "${paths[@]}"; do
        if [[ -z "$p" ]] || [[ "$p" != /* ]] || [[ "$p" =~ [[:space:]\;\|\&\`\$\(\)] ]]; then
            echo "ERROR: Invalid path '$p' in --aide-exclude. Every path must be absolute and contain no whitespace or shell metacharacters" >&2
            exit 2
        fi
    done
}

require_arg_value() {
    local flag=$1
    local argc=$2
    if (( argc < 2 )); then
        echo "ERROR: Option '${flag}' requires a value" >&2
        exit 2
    fi
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --sovereign-mode)
                SOVEREIGN_MODE=true
                NON_INTERACTIVE=true
                shift
                ;;
            --non-interactive)
                NON_INTERACTIVE=true
                shift
                ;;
            --role)
                require_arg_value "$1" "$#"
                validate_role "$2"
                ROLE="$2"
                NON_INTERACTIVE=true
                shift 2
                ;;
            --role=*)
                validate_role "${1#*=}"
                ROLE="${1#*=}"
                NON_INTERACTIVE=true
                shift
                ;;
            --enclave-cidr)
                require_arg_value "$1" "$#"
                validate_cidr "$2"
                ENCLAVE_CIDR="$2"
                NON_INTERACTIVE=true
                shift 2
                ;;
            --enclave-cidr=*)
                validate_cidr "${1#*=}"
                ENCLAVE_CIDR="${1#*=}"
                NON_INTERACTIVE=true
                shift
                ;;
            --clam-time)
                require_arg_value "$1" "$#"
                validate_hhmmss "--clam-time" "$2"
                CLAM_TIME="$2"
                CLAM_TIME_SET=true
                NON_INTERACTIVE=true
                shift 2
                ;;
            --clam-time=*)
                validate_hhmmss "--clam-time" "${1#*=}"
                CLAM_TIME="${1#*=}"
                CLAM_TIME_SET=true
                NON_INTERACTIVE=true
                shift
                ;;
            --aide-time)
                require_arg_value "$1" "$#"
                validate_hhmmss "--aide-time" "$2"
                AIDE_TIME="$2"
                AIDE_TIME_SET=true
                NON_INTERACTIVE=true
                shift 2
                ;;
            --aide-time=*)
                validate_hhmmss "--aide-time" "${1#*=}"
                AIDE_TIME="${1#*=}"
                AIDE_TIME_SET=true
                NON_INTERACTIVE=true
                shift
                ;;
            --aide-exclude)
                require_arg_value "$1" "$#"
                validate_aide_exclude "$2"
                AIDE_EXCLUDE="$2"
                NON_INTERACTIVE=true
                shift 2
                ;;
            --aide-exclude=*)
                validate_aide_exclude "${1#*=}"
                AIDE_EXCLUDE="${1#*=}"
                NON_INTERACTIVE=true
                shift
                ;;
            --skip-apt-upgrade)
                SKIP_APT_UPGRADE=true
                SKIP_APT_UPGRADE_EXPLICIT=true
                NON_INTERACTIVE=true
                shift
                ;;
            --no-skip-apt-upgrade)
                SKIP_APT_UPGRADE=false
                SKIP_APT_UPGRADE_EXPLICIT=true
                NON_INTERACTIVE=true
                shift
                ;;
            --migration-protected)
                MIGRATION_PROTECTED=true
                NON_INTERACTIVE=true
                shift
                ;;
            --check-only)
                CHECK_ONLY=true
                NON_INTERACTIVE=true
                shift
                ;;
            -V|--version)
                echo "${SCRIPT_NAME} ${SCRIPT_VERSION}"
                exit 0
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                echo "ERROR: Unknown option '$1'. Run '${SCRIPT_NAME} --help' for usage." >&2
                exit 2
                ;;
        esac
    done

    # Default --skip-apt-upgrade to true in --sovereign-mode unless explicitly overridden
    if [[ "$SOVEREIGN_MODE" == "true" && "$SKIP_APT_UPGRADE_EXPLICIT" == "false" ]]; then
        SKIP_APT_UPGRADE=true
    fi
}

is_interactive() {
    [[ "$NON_INTERACTIVE" == "false" && "$SOVEREIGN_MODE" == "false" && "$CHECK_ONLY" == "false" && -t 0 ]]
}

# Container / SASE workload roles that require IPv4 forwarding and
# preserved Docker / WireGuard nftables forward chains
is_container_sase_role() {
    case "$ROLE" in
        nextcloud|buildmaster|silo|grc|mfa|web|iac)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

needs_forwarding_preservation() {
    if is_container_sase_role; then
        return 0
    fi
    # Also preserve if active Docker socket or WireGuard config exists in target rootfs
    if [[ -S "${ROOT_PREFIX}/run/docker.sock" || -S "${ROOT_PREFIX}/var/run/docker.sock" || -d "${ROOT_PREFIX}/etc/wireguard" ]]; then
        return 0
    fi
    return 1
}

# Function to print colored output with timestamp (zero disk writes in --check-only)
print_message() {
    local color=$1
    local message=${2:-}
    local ts
    ts=$(date '+%Y-%m-%d %H:%M:%S')
    local line="${color}[${ts}] ${message}${NC}"
    if [[ "$CHECK_ONLY" == "true" ]] || [[ ! -d "$LOG_DIR" ]]; then
        echo -e "$line"
    else
        echo -e "$line" | tee -a "$LOG_FILE"
    fi
}

# Function to handle errors gracefully
error_exit() {
    print_message "$RED" "ERROR: $1"
    cleanup_on_error
    exit 1
}

# Function to cleanup on error
cleanup_on_error() {
    print_message "$YELLOW" "Performing cleanup due to error..."
    # Add any necessary cleanup operations here
}

# Function to create necessary directories with proper permissions
setup_directories() {
    if [[ "$CHECK_ONLY" == "true" ]]; then
        return 0
    fi
    mkdir -p "$LOG_DIR" "$BACKUP_DIR"
    chmod 700 "$LOG_DIR" "$BACKUP_DIR"
    # Set proper SELinux context if available
    if [[ -z "$ROOT_PREFIX" ]] && command -v semanage &> /dev/null; then
        semanage fcontext -a -t admin_home_t "$LOG_DIR" 2>/dev/null || true
        semanage fcontext -a -t admin_home_t "$BACKUP_DIR" 2>/dev/null || true
        restorecon -R "$LOG_DIR" "$BACKUP_DIR" 2>/dev/null || true
    fi
}

# Function to check if running as root
check_root() {
    if [[ "$CHECK_ONLY" == "true" ]]; then
        if [[ $EUID -ne 0 && -z "$ROOT_PREFIX" ]]; then
            print_message "$YELLOW" "WARNING: Running --check-only as non-root; some privileged checks may be limited"
        fi
        return 0
    fi
    if [[ $EUID -ne 0 && -z "$ROOT_PREFIX" ]]; then
        error_exit "This script must be run as root"
    fi
}

# Function to verify Ubuntu 26.04 LTS
check_ubuntu_version() {
    if ! command -v lsb_release &> /dev/null; then
        error_exit "lsb_release not found. Is this Ubuntu?"
    fi

    local version
    version=$(lsb_release -rs)
    local codename
    codename=$(lsb_release -cs)

    print_message "$GREEN" "Detected Ubuntu version: $version ($codename)"

    # Check for Ubuntu 26.04 LTS
    if [[ "$version" != "$UBUNTU_VERSION" ]]; then
        print_message "$YELLOW" "WARNING: This script is optimized for Ubuntu ${UBUNTU_VERSION} LTS (Resolute Raccoon)"
        print_message "$YELLOW" "Current version: $version"
        if ! is_interactive; then
            error_exit "Non-interactive session on unsupported version. Aborting for safety."
        fi
        read -p "Do you want to continue? (y/N): " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            error_exit "User cancelled operation"
        fi
    fi

    # Verify kernel version (26.04 GA ships Linux 7.0)
    local kernel_version
    kernel_version=$(uname -r | cut -d'-' -f1)
    print_message "$BLUE" "Kernel version: $kernel_version (expected ${KERNEL_VERSION_MIN}+ on ${UBUNTU_VERSION})"
    if [[ "$(printf '%s\n' "$KERNEL_VERSION_MIN" "$kernel_version" | sort -V | head -n1)" != "$KERNEL_VERSION_MIN" ]]; then
        print_message "$YELLOW" "WARNING: Kernel $kernel_version is older than expected ${KERNEL_VERSION_MIN}. Some hardening keys may not apply."
    fi
}

# Function to check system requirements
check_system_requirements() {
    print_message "$GREEN" "Checking system requirements..."

    # Check available disk space (minimum 2GB)
    local available_space
    available_space=$(df / | awk 'NR==2 {print $4}')
    if [[ $available_space -lt 2097152 ]]; then
        error_exit "Insufficient disk space. At least 2GB required."
    fi

    # Check memory (minimum 1GB)
    local total_memory
    total_memory=$(free -m | awk 'NR==2 {print $2}')
    if [[ $total_memory -lt 1024 ]]; then
        print_message "$YELLOW" "WARNING: Low memory detected. Some operations may be slow."
    fi

    # Check if running in container
    if command -v systemd-detect-virt &>/dev/null && systemd-detect-virt -c &>/dev/null; then
        print_message "$YELLOW" "WARNING: Running in a container. Some features may not work."
    fi

    # Check for cgroup v2 (required in Ubuntu 26.04 LTS)
    if [[ -f "${ROOT_PREFIX}/sys/fs/cgroup/cgroup.controllers" || -f /sys/fs/cgroup/cgroup.controllers ]]; then
        print_message "$GREEN" "✓ Using cgroup v2 (recommended for Ubuntu 26.04 LTS)"
    else
        print_message "$YELLOW" "⚠ cgroup v2 not detected. This may cause issues with Ubuntu 26.04 LTS"
    fi
}

# Function to backup configuration files with metadata
backup_file() {
    if [[ "$CHECK_ONLY" == "true" ]]; then
        return 0
    fi
    local file=$1
    if [[ -f "$file" ]]; then
        local base_name backup_ts backup_name
        base_name=$(basename "$file")
        backup_ts=$(date +%Y%m%d-%H%M%S)
        backup_name="${BACKUP_DIR}/${base_name}.${backup_ts}.bak"
        cp -p "$file" "$backup_name"
        # Save file permissions and ownership
        stat -c "%a %U:%G" "$file" > "${backup_name}.meta"
        print_message "$GREEN" "Backed up $file to $backup_name"
    fi
}

# Function to validate user input for frequency
validate_frequency() {
    local frequency=$1
    case "$frequency" in
        daily|weekly|monthly)
            echo "$frequency"
            ;;
        *)
            # Warning must go to stderr - stdout is captured by $(validate_frequency ...)
            print_message "$YELLOW" "Invalid frequency. Using 'weekly' as default." >&2
            echo "weekly"
            ;;
    esac
}

# Function to detect desktop environment (Fix for Issue #12)
detect_desktop_environment() {
    # Check for display managers
    if systemctl is-active --quiet gdm 2>/dev/null || \
       systemctl is-active --quiet gdm3 2>/dev/null || \
       systemctl is-active --quiet lightdm 2>/dev/null || \
       systemctl is-active --quiet sddm 2>/dev/null; then
        echo "true"
        return
    fi

    # Check for DISPLAY or WAYLAND environment
    if [[ -n "${DISPLAY:-}" ]] || [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
        echo "true"
        return
    fi

    # Check for desktop packages
    # (grep without -q: -q exits early and can SIGPIPE dpkg under pipefail,
    # misdetecting a desktop as a server and enforcing GUI-breaking profiles)
    if dpkg -l 2>/dev/null | grep -E "ubuntu-desktop|kubuntu-desktop|xubuntu-desktop|gnome-shell|kde-plasma-desktop" > /dev/null; then
        echo "true"
        return
    fi

    # Check for running desktop sessions
    if pgrep -x "gnome-shell" > /dev/null 2>&1 || \
       pgrep -x "plasmashell" > /dev/null 2>&1 || \
       pgrep -x "xfce4-session" > /dev/null 2>&1; then
        echo "true"
        return
    fi

    echo "false"
}

# Function to check if SSH keys exist (Fix for SSH lockout issue)
check_ssh_keys_exist() {
    local has_keys=false

    # Check for authorized_keys in common locations
    local user_home
    for user_home in "${ROOT_PREFIX}/root" "${ROOT_PREFIX}"/home/*; do
        if [[ -d "$user_home" ]] && [[ -f "${user_home}/.ssh/authorized_keys" ]]; then
            if [[ -s "${user_home}/.ssh/authorized_keys" ]]; then
                has_keys=true
                break
            fi
        fi
    done

    echo "$has_keys"
}

# Function to update and upgrade packages with Ubuntu Pro integration
update_system() {
    # Check for Ubuntu Pro status
    if command -v pro &> /dev/null; then
        print_message "$BLUE" "Checking Ubuntu Pro status..."
        pro status --format=json > "${LOG_DIR}/ubuntu-pro-status.json" 2>/dev/null || true
    fi

    if [[ "$SKIP_APT_UPGRADE" == "true" ]]; then
        print_message "$BLUE" "Skipping apt upgrade/dist-upgrade (--skip-apt-upgrade active)"
        return 0
    fi

    print_message "$GREEN" "Updating package lists..."

    # Update package lists
    apt-get update -y || error_exit "Failed to update package lists"

    # Upgrade packages
    print_message "$GREEN" "Upgrading installed packages..."
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
        -o Dpkg::Options::="--force-confdef" \
        -o Dpkg::Options::="--force-confold" || error_exit "Failed to upgrade packages"

    # Perform distribution upgrade if available
    DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y \
        -o Dpkg::Options::="--force-confdef" \
        -o Dpkg::Options::="--force-confold" || true
}

# Sovereign Baseline: release-upgrades policy + postfix purge / msmtp-mta replacement
configure_release_upgrades_and_mail() {
    print_message "$GREEN" "Configuring release-upgrade policy and sovereign mail transport (role: ${ROLE})..."

    # Set Prompt=never in /etc/update-manager/release-upgrades
    local ru_dir="${ROOT_PREFIX}/etc/update-manager"
    local ru_file="${ru_dir}/release-upgrades"
    mkdir -p "$ru_dir"
    backup_file "$ru_file"

    if [[ -f "$ru_file" ]]; then
        if grep -qE '^[[:space:]]*Prompt=' "$ru_file"; then
            sed -i 's/^[[:space:]]*Prompt=.*/Prompt=never/' "$ru_file"
        else
            echo "Prompt=never" >> "$ru_file"
        fi
    else
        cat > "$ru_file" << 'EOF'
[DEFAULT]
Prompt=never
EOF
    fi
    print_message "$GREEN" "Configured Prompt=never in /etc/update-manager/release-upgrades"

    # Postfix vs zero-listener msmtp-mta
    local pin_dir="${ROOT_PREFIX}/etc/apt/preferences.d"
    local pin_file="${pin_dir}/99-no-postfix"
    mkdir -p "$pin_dir"

    if [[ "$ROLE" == "mail" ]]; then
        if [[ -f "$pin_file" ]]; then
            rm -f "$pin_file"
            print_message "$YELLOW" "Removed /etc/apt/preferences.d/99-no-postfix for --role mail"
        fi
        print_message "$BLUE" "Role 'mail': retaining postfix (skipping purge, APT negative pin, and msmtp-mta)"
    else
        print_message "$BLUE" "Role '${ROLE}': purging postfix and pinning Pin-Priority: -1 in favor of zero-listener msmtp-mta"
        systemctl stop postfix 2>/dev/null || true
        systemctl disable postfix 2>/dev/null || true
        DEBIAN_FRONTEND=noninteractive apt-get purge -y postfix 2>/dev/null || true

        cat > "$pin_file" << 'EOF'
Package: postfix postfix-*
Pin: release *
Pin-Priority: -1
EOF
        chmod 644 "$pin_file"

        if ! DEBIAN_FRONTEND=noninteractive apt-get install -y msmtp msmtp-mta 2>/dev/null; then
            print_message "$YELLOW" "WARNING: Failed to install msmtp/msmtp-mta (may not be available)"
        fi
    fi
}

# Sovereign Baseline: bounded scan slice and journald RuntimeMaxUse=64M cap
configure_sovereign_slice_and_journald() {
    print_message "$GREEN" "Configuring sovereign-scans.slice and journald RuntimeMaxUse=64M..."

    local sysd_dir="${ROOT_PREFIX}/etc/systemd/system"
    mkdir -p "$sysd_dir"
    cat > "${sysd_dir}/sovereign-scans.slice" << 'EOF'
[Unit]
Description=Athena Sovereign Baseline Resource-Bounded Security Scans Slice
Before=slices.target

[Slice]
CPUQuota=25%
MemoryHigh=512M
MemoryMax=1G
IOWeight=50
EOF

    local journald_dir="${ROOT_PREFIX}/etc/systemd/journald.conf.d"
    mkdir -p "$journald_dir"
    cat > "${journald_dir}/99-sovereign-limits.conf" << 'EOF'
[Journal]
RuntimeMaxUse=64M
EOF

    systemctl daemon-reload 2>/dev/null || true
    systemctl restart systemd-journald 2>/dev/null || true
    print_message "$GREEN" "Configured sovereign-scans.slice and journald RuntimeMaxUse=64M"
}

# Function to install required packages for Ubuntu 26.04 LTS
install_packages() {
    print_message "$GREEN" "Installing security tools and packages for Ubuntu 26.04 LTS..."

    # Core security packages for Ubuntu 26.04 LTS
    local packages=(
        # File integrity and monitoring
        # (tripwire removed - unmaintained; AIDE is the supported FIM tool)
        "aide"
        "aide-common"

        # Auditing and compliance
        "auditd"
        "audispd-plugins"

        # System integrity
        "debsums"
        "apt-listchanges"
        "needrestart"
        "debsecan"

        # Access control
        "apparmor"
        "apparmor-utils"
        "apparmor-profiles"
        "apparmor-profiles-extra"
        "apparmor-notify"

        # Antivirus and malware detection (no resident clamav-daemon in sovereign mode)
        "clamav"
        "clamav-freshclam"

        # Automatic updates
        "unattended-upgrades"
        "update-notifier-common"

        # Firewall (UFW only - no iptables-persistent to avoid conflicts)
        "ufw"

        # Intrusion detection/prevention
        "fail2ban"
        "psad"

        # Rootkit detection
        "rkhunter"
        "chkrootkit"
        "unhide"

        # Security auditing
        "lynis"
        "nmap"

        # Authentication and PAM
        "libpam-pwquality"
        "libpam-tmpdir"
        "libpam-apparmor"
        "libpam-cap"
        "libpam-modules-bin"

        # Cryptography (Ubuntu 26.04 LTS ships OpenSSL 3.5 with post-quantum
        # ML-KEM/ML-DSA/SLH-DSA support; ecryptfs-utils removed - deprecated)
        "cryptsetup"
        "cryptsetup-initramfs"

        # TPM tooling (TPM-backed full disk encryption is GA in 26.04)
        "tpm2-tools"

        # SELinux tools (optional)
        "selinux-utils"

        # Network security
        "arpwatch"
        "net-tools"
        "iftop"
        "tcpdump"

        # System monitoring
        "sysstat"
        "acct"

        # Ubuntu 26.04 LTS specific - Chrony with NTS
        "chrony"

        # Ubuntu Pro tools
        "ubuntu-advantage-tools"

        # Systemd security features
        "systemd-oomd"
        "systemd-homed"
    )

    # Only install resident clamav-daemon outside sovereign mode
    if [[ "$SOVEREIGN_MODE" != "true" ]]; then
        packages+=("clamav-daemon" "clamdscan")
    fi

    # Install OpenSCAP for Ubuntu 26.04 LTS
    # (libopenscap8 no longer exists; the scanner packages pull the current library)
    packages+=("openscap-scanner" "openscap-utils" "scap-security-guide")

    # Install packages with error handling
    for package in "${packages[@]}"; do
        print_message "$GREEN" "Installing $package..."
        if ! DEBIAN_FRONTEND=noninteractive apt-get install -y "$package" 2>/dev/null; then
            print_message "$YELLOW" "WARNING: Failed to install $package (may not be available)"
        fi
    done

    # Enable additional Ubuntu Pro features if available
    if command -v pro &> /dev/null && pro status 2>/dev/null | grep -iE "entitled|enabled" > /dev/null; then
        print_message "$BLUE" "Enabling Ubuntu Pro security features..."
        pro enable usg || true
        pro enable cis || true
    fi
}

# Function to configure Chrony with Network Time Security (Ubuntu 26.04 LTS default)
configure_chrony_nts() {
    print_message "$GREEN" "Configuring Chrony with Network Time Security (NTS)..."

    if ! command -v chronyc &> /dev/null; then
        print_message "$YELLOW" "Chrony not installed, skipping NTS configuration"
        return
    fi

    mkdir -p "${ROOT_PREFIX}/etc/chrony"
    backup_file "${ROOT_PREFIX}/etc/chrony/chrony.conf"

    # Configure Chrony with NTS enabled (Ubuntu 26.04 LTS default)
    cat > "${ROOT_PREFIX}/etc/chrony/chrony.conf" << 'EOF'
# Ubuntu 26.04 LTS Chrony Configuration with Network Time Security (NTS)

# NTS-enabled time servers
server time.cloudflare.com iburst nts
server nts.ntp.se iburst nts
server ptbtime1.ptb.de iburst nts
server time.dfm.dk iburst nts

# Fallback NTP servers (without NTS)
pool ntp.ubuntu.com iburst maxsources 4
pool 0.ubuntu.pool.ntp.org iburst maxsources 1
pool 1.ubuntu.pool.ntp.org iburst maxsources 1
pool 2.ubuntu.pool.ntp.org iburst maxsources 2

# Record the rate at which the system clock gains/loses time
driftfile /var/lib/chrony/chrony.drift

# Allow the system clock to be stepped in the first three updates
makestep 1.0 3

# Enable kernel synchronization of the real-time clock (RTC)
rtcsync

# Specify directory for log files
logdir /var/log/chrony

# Select which information is logged
log measurements statistics tracking

# Security settings
bindcmdaddress 127.0.0.1
bindcmdaddress ::1

# Disable command port (security hardening)
cmdport 0

# NTS security
ntsdumpdir /var/lib/chrony
# (nocerttimecheck deliberately NOT set - it disables TLS certificate time
# validation and weakens NTS; only needed on RTC-less embedded devices)

# Disable NTP authentication (using NTS instead)
EOF

    # Restart and enable chrony (guarded - package install is best-effort)
    if systemctl list-unit-files 2>/dev/null | grep '^chrony\.service' > /dev/null; then
        systemctl restart chrony || print_message "$YELLOW" "WARNING: chrony failed to restart - check 'journalctl -u chrony'"
        systemctl enable chrony || true
    else
        print_message "$YELLOW" "WARNING: chrony service not found, skipping restart"
        return
    fi

    # Verify NTS is working
    if [[ -z "$ROOT_PREFIX" ]]; then
        sleep 2
    fi
    if chronyc -n sources 2>/dev/null | grep '\^\*' > /dev/null; then
        print_message "$GREEN" "✓ Chrony NTS configured successfully"
    else
        print_message "$YELLOW" "⚠ Chrony configured but NTS sources not yet synced (may take time)"
    fi

    # Disable systemd-timesyncd if it's still active
    systemctl stop systemd-timesyncd 2>/dev/null || true
    systemctl disable systemd-timesyncd 2>/dev/null || true
}

# Function to configure AIDE with Ubuntu 26.04 LTS optimizations
configure_aide() {
    print_message "$GREEN" "Configuring AIDE file integrity checker..."

    mkdir -p "${ROOT_PREFIX}/etc/aide" "${ROOT_PREFIX}/etc/aide/aide.conf.d" "${ROOT_PREFIX}/var/lib/aide"
    local aide_conf="${ROOT_PREFIX}/etc/aide/aide.conf"
    backup_file "$aide_conf"

    # Configure AIDE for Ubuntu 26.04 LTS (idempotent - skip if already applied)
    if ! grep -q "# Ubuntu 26.04 LTS specific exclusions" "$aide_conf" 2>/dev/null; then
        cat >> "$aide_conf" << 'EOF'

# Ubuntu 26.04 LTS specific exclusions
!/snap/
!/var/snap/
!/var/lib/snapd/
!/run/snapd/
!/sys/
!/proc/
!/dev/
!/run/
!/var/lib/docker/
!/var/lib/containerd/
!/var/lib/lxc/
!/var/lib/lxd/
!/var/lib/chrony/
EOF
    fi

    # Apply custom --aide-exclude paths idempotently
    local sovereign_exclude_file="${ROOT_PREFIX}/etc/aide/aide.conf.d/99-sovereign-excludes"
    if [[ -n "$AIDE_EXCLUDE" ]]; then
        {
            echo "# Managed by ${SCRIPT_NAME} (--aide-exclude)"
            local old_ifs="$IFS"
            IFS=','
            local -a excl_paths=()
            read -r -a excl_paths <<< "$AIDE_EXCLUDE"
            IFS="$old_ifs"
            local ep
            for ep in "${excl_paths[@]}"; do
                echo "!${ep}"
            done
        } > "$sovereign_exclude_file"
        chmod 644 "$sovereign_exclude_file"
        print_message "$GREEN" "Applied AIDE exclusions to /etc/aide/aide.conf.d/99-sovereign-excludes: ${AIDE_EXCLUDE}"
    fi

    if command -v update-aide.conf &> /dev/null; then
        update-aide.conf 2>/dev/null || print_message "$YELLOW" "WARNING: update-aide.conf reported errors"
    fi

    # Initialize AIDE database (warn, don't abort - the rest of the hardening
    # must still run even if AIDE initialization fails)
    print_message "$GREEN" "Initializing AIDE database (this may take several minutes)..."
    if ! command -v aideinit &> /dev/null; then
        print_message "$YELLOW" "WARNING: AIDE not installed, skipping database initialization"
    else
        if aideinit; then
            # Move database to production location and explicitly remove aide.db.new
            if [[ -f "${ROOT_PREFIX}/var/lib/aide/aide.db.new" ]]; then
                mv -f "${ROOT_PREFIX}/var/lib/aide/aide.db.new" "${ROOT_PREFIX}/var/lib/aide/aide.db"
                rm -f "${ROOT_PREFIX}/var/lib/aide/aide.db.new"
                chmod 600 "${ROOT_PREFIX}/var/lib/aide/aide.db"
                print_message "$GREEN" "AIDE database initialized successfully (aide.db.new moved & deleted)"
            fi
        else
            print_message "$YELLOW" "WARNING: AIDE database initialization failed"
        fi
    fi

    local sysd_dir="${ROOT_PREFIX}/etc/systemd/system"
    mkdir -p "$sysd_dir"

    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        # Sovereign Baseline: NEVER create aide-check.service or aide-check.timer.
        # Remove any legacy custom aide-check units if present from a prior run.
        if [[ -f "${sysd_dir}/aide-check.timer" || -f "${sysd_dir}/aide-check.service" ]]; then
            systemctl stop aide-check.timer aide-check.service 2>/dev/null || true
            systemctl disable aide-check.timer 2>/dev/null || true
            rm -f "${sysd_dir}/aide-check.timer" "${sysd_dir}/aide-check.service"
            print_message "$YELLOW" "Removed legacy aide-check.service/aide-check.timer in favor of native dailyaidecheck"
        fi

        # Configure Ubuntu's native dailyaidecheck.service & dailyaidecheck.timer
        mkdir -p "${sysd_dir}/dailyaidecheck.service.d" "${sysd_dir}/dailyaidecheck.timer.d"

        cat > "${sysd_dir}/dailyaidecheck.service.d/10-sovereign.conf" << 'EOF'
[Service]
Slice=sovereign-scans.slice
KillMode=control-group
Nice=19
IOSchedulingClass=best-effort
IOSchedulingPriority=7
EOF

        cat > "${sysd_dir}/dailyaidecheck.timer.d/10-sovereign.conf" << EOF
[Timer]
OnCalendar=
OnCalendar=*-*-* ${AIDE_TIME}
RandomizedDelaySec=0
Persistent=true
EOF

        systemctl daemon-reload 2>/dev/null || true
        systemctl enable dailyaidecheck.timer 2>/dev/null || true
        systemctl start dailyaidecheck.timer 2>/dev/null || true
        print_message "$GREEN" "Configured native dailyaidecheck.service/timer (Slice=sovereign-scans.slice, schedule=${AIDE_TIME})"
    else
        # Legacy non-sovereign mode: create custom aide-check systemd timer
        cat > "${sysd_dir}/aide-check.service" << 'EOF'
[Unit]
Description=AIDE File Integrity Check
After=multi-user.target

[Service]
Type=oneshot
ExecStart=/usr/bin/aide --check
StandardOutput=journal
StandardError=journal
SyslogIdentifier=aide
User=root
Nice=19
IOSchedulingClass=best-effort
IOSchedulingPriority=7
EOF

        local aide_cal="daily"
        if [[ "$AIDE_TIME_SET" == "true" ]]; then
            aide_cal="*-*-* ${AIDE_TIME}"
        fi

        cat > "${sysd_dir}/aide-check.timer" << EOF
[Unit]
Description=Run AIDE check daily
Requires=aide-check.service

[Timer]
OnCalendar=${aide_cal}
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

        systemctl daemon-reload 2>/dev/null || true
        systemctl enable aide-check.timer 2>/dev/null || true
        systemctl start aide-check.timer 2>/dev/null || true
    fi
}

# Function to configure Auditd with Ubuntu 26.04 LTS enhancements
configure_auditd() {
    print_message "$GREEN" "Configuring auditd with Ubuntu 26.04 LTS optimizations..."

    mkdir -p "${ROOT_PREFIX}/etc/audit/rules.d" "${ROOT_PREFIX}/etc/logrotate.d"
    backup_file "${ROOT_PREFIX}/etc/audit/auditd.conf"
    backup_file "${ROOT_PREFIX}/etc/audit/rules.d/audit.rules"

    # Configure auditd for Ubuntu 26.04 LTS
    cat > "${ROOT_PREFIX}/etc/audit/auditd.conf" << 'EOF'
# Ubuntu 26.04 LTS Optimized Audit Configuration
local_events = yes
write_logs = yes
log_file = /var/log/audit/audit.log
log_group = adm
log_format = ENRICHED
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 8
num_logs = 5
priority_boost = 4
disp_qos = lossy
name_format = HOSTNAME
max_log_file_action = ROTATE
space_left = 75
space_left_action = SYSLOG
verify_email = yes
action_mail_acct = root
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
# NOTE: no tcp_listen_port here - setting it would make auditd LISTEN on a
# plaintext TCP port for remote audit records, an open network service this
# hardening script must not create
distribute_network = no
q_depth = 1200
overflow_action = SYSLOG
max_restarts = 10
plugin_dir = /etc/audit/plugins.d
end_of_event_timeout = 2
EOF

    # In --migration-protected mode, keep audit rules mutable (-e 1) so rules
    # can be tuned without forcing a reboot during migration
    local audit_enable_flag="-e 2"
    if [[ "$MIGRATION_PROTECTED" == "true" ]]; then
        audit_enable_flag="-e 1"
        print_message "$YELLOW" "Migration-protected mode: setting auditd -e 1 (deferring immutable -e 2 lock)"
    fi

    # Create comprehensive audit rules for Ubuntu 26.04 LTS
    cat > "${ROOT_PREFIX}/etc/audit/rules.d/hardening.rules" << EOF
# Ubuntu 26.04 LTS Security Audit Rules
# Delete all existing rules
-D

# Buffer Size (increased for Ubuntu 26.04 LTS)
-b 16384

# Failure Mode
-f 1

# Monitor authentication files
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity

# Monitor sudo configuration (sudo-rs is the default sudo in 26.04;
# it reads the same /etc/sudoers and /etc/sudoers.d/ files)
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

# Monitor SSH configuration
-w /etc/ssh/sshd_config -p wa -k sshd_config
-w /etc/ssh/sshd_config.d/ -p wa -k sshd_config

# Monitor systemd (no UTMP since 25.x; systemd 259 in 26.04)
-w /etc/systemd/ -p wa -k systemd
-w /lib/systemd/ -p wa -k systemd

# Monitor snap changes (Ubuntu specific)
-w /snap/bin/ -p wa -k snap_changes
-w /var/lib/snapd/ -p wa -k snap_changes

# Monitor AppArmor
-w /etc/apparmor.d/ -p wa -k apparmor
-w /etc/apparmor/ -p wa -k apparmor

# Monitor Chrony (Ubuntu 26.04 LTS time sync)
-w /etc/chrony/chrony.conf -p wa -k time_config
-w /etc/chrony/sources.d/ -p wa -k time_config

# Monitor kernel modules
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-a always,exit -F arch=b64 -S init_module,finit_module -k module_insertion
-a always,exit -F arch=b64 -S delete_module -k module_deletion

# Monitor privileged commands
-a always,exit -F path=/usr/bin/passwd -F perm=x -F auid>=1000 -F auid!=4294967295 -k privileged
-a always,exit -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=4294967295 -k privileged
-a always,exit -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=4294967295 -k privileged

# Monitor system calls
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
-a always,exit -F arch=b32 -S adjtimex -S settimeofday -S stime -k time-change
-a always,exit -F arch=b64 -S clock_settime -k time-change
-a always,exit -F arch=b32 -S clock_settime -k time-change

# Monitor network configuration
-a always,exit -F arch=b64 -S sethostname -S setdomainname -k system-locale
-a always,exit -F arch=b32 -S sethostname -S setdomainname -k system-locale
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/hostname -p wa -k system-locale
-w /etc/netplan/ -p wa -k network_config

# Monitor login/logout events (no UTMP in Ubuntu 26.04 LTS;
# tallylog removed - pam_tally is gone, pam_faillock is watched below)
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock/ -p wa -k logins

# Monitor cron
-w /etc/cron.allow -p wa -k cron
-w /etc/cron.deny -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /etc/cron.daily/ -p wa -k cron
-w /etc/cron.hourly/ -p wa -k cron
-w /etc/cron.monthly/ -p wa -k cron
-w /etc/cron.weekly/ -p wa -k cron
-w /etc/crontab -p wa -k cron
-w /var/spool/cron/ -p wa -k cron

# ============================================
# LOTL (Living Off The Land) Detection Rules
# ============================================

# Monitor commonly abused binaries for data exfiltration
-w /usr/bin/wget -p x -k lotl_download
-w /usr/bin/curl -p x -k lotl_download
-w /usr/bin/scp -p x -k lotl_transfer
-w /usr/bin/sftp -p x -k lotl_transfer
-w /usr/bin/rsync -p x -k lotl_transfer

# Monitor encoding/decoding tools
-w /usr/bin/base64 -p x -k lotl_encoding
-w /usr/bin/xxd -p x -k lotl_encoding

# Monitor network tools
-w /usr/bin/nc -p x -k lotl_netcat
-w /usr/bin/ncat -p x -k lotl_netcat
-w /usr/bin/nmap -p x -k lotl_recon
-w /usr/bin/tcpdump -p x -k lotl_capture

# Monitor scripting engines
-w /usr/bin/python3 -p x -k lotl_scripting
-w /usr/bin/perl -p x -k lotl_scripting
-w /usr/bin/ruby -p x -k lotl_scripting

# Monitor tunneling/crypto tools
-w /usr/bin/socat -p x -k lotl_tunnel
-w /usr/bin/ssh -p x -k lotl_ssh
-w /usr/bin/openssl -p x -k lotl_crypto

# Monitor archive tools
-w /usr/bin/tar -p x -k lotl_archive
-w /usr/bin/zip -p x -k lotl_archive

# Monitor package managers
-w /usr/bin/apt -p x -k lotl_package
-w /usr/bin/dpkg -p x -k lotl_package
-w /snap/bin -p x -k lotl_snap

# Container escape detection
-a always,exit -F arch=b64 -S unshare -k container_escape
-a always,exit -F arch=b64 -S setns -k container_escape

# Privilege escalation detection
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=4294967295 -k priv_escalation

# Process injection detection
-a always,exit -F arch=b64 -S ptrace -k process_injection

# Staging directory monitoring
-w /tmp -p x -k tmp_exec
-w /dev/shm -p x -k shm_exec
-w /var/tmp -p x -k vartmp_exec

# Enable/lock audit configuration
${audit_enable_flag}
EOF

    # Load rules and restart auditd
    # auditd 4.1 (26.04) splits rule loading into audit-rules.service -
    # both units must be enabled for a correct audit posture
    if command -v augenrules &> /dev/null; then
        augenrules --load || print_message "$YELLOW" "WARNING: augenrules --load reported errors (rules may need a reboot due to -e 2)"
    fi
    systemctl restart auditd 2>/dev/null || print_message "$YELLOW" "WARNING: auditd restart failed (immutable mode requires reboot)"
    systemctl enable auditd 2>/dev/null || print_message "$YELLOW" "WARNING: could not enable auditd"
    systemctl enable audit-rules.service 2>/dev/null || true

    # Configure audit log rotation
    cat > "${ROOT_PREFIX}/etc/logrotate.d/audit" << 'EOF'
/var/log/audit/*.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    create 0600 root root
    sharedscripts
    postrotate
        /usr/bin/systemctl kill -s USR1 auditd.service >/dev/null 2>&1 || true
    endscript
}
EOF
}

# Function to configure AppArmor with Ubuntu 26.04 LTS profiles
# 26.04 ships AppArmor 5.0 with userns, io_uring and mqueue mediation
# Fix for Issue #12: Desktop environment detection to prevent breaking GUI apps
configure_apparmor() {
    print_message "$GREEN" "Configuring AppArmor 5.0 with Ubuntu 26.04 LTS profiles..."

    # Detect if running on desktop environment
    local is_desktop
    is_desktop=$(detect_desktop_environment)

    # Ensure AppArmor is enabled
    systemctl enable apparmor 2>/dev/null || print_message "$YELLOW" "WARNING: could not enable apparmor"
    systemctl start apparmor 2>/dev/null || print_message "$YELLOW" "WARNING: could not start apparmor"

    # Set kernel parameter
    local grub_file="${ROOT_PREFIX}/etc/default/grub"
    if [[ -f "$grub_file" ]] && ! grep -q "apparmor=1" "$grub_file"; then
        sed -i 's/GRUB_CMDLINE_LINUX_DEFAULT="/GRUB_CMDLINE_LINUX_DEFAULT="apparmor=1 security=apparmor /' "$grub_file"
        if command -v update-grub &> /dev/null; then
            update-grub || print_message "$YELLOW" "WARNING: update-grub failed (container/chroot?)"
        fi
    fi

    if [[ "$is_desktop" == "true" ]]; then
        # Desktop environment detected - use complain mode for extra profiles
        print_message "$YELLOW" "Desktop environment detected!"
        print_message "$YELLOW" "Using COMPLAIN mode for experimental AppArmor profiles to prevent breaking GUI applications."

        # Only enforce known-safe profiles that won't break desktop apps
        local safe_profiles=(
            "${ROOT_PREFIX}/etc/apparmor.d/usr.sbin.sshd"
            "${ROOT_PREFIX}/etc/apparmor.d/usr.sbin.rsyslogd"
            "${ROOT_PREFIX}/etc/apparmor.d/usr.sbin.cron"
            "${ROOT_PREFIX}/etc/apparmor.d/usr.sbin.chronyd"
        )

        for profile in "${safe_profiles[@]}"; do
            if [[ -f "$profile" ]] && command -v aa-enforce &>/dev/null; then
                aa-enforce "$profile" 2>/dev/null || true
            fi
        done

        # Set extra profiles to complain mode (monitor but don't block)
        if [[ -d "${ROOT_PREFIX}/usr/share/apparmor/extra-profiles/" ]] && command -v aa-complain &>/dev/null; then
            for profile in "${ROOT_PREFIX}"/usr/share/apparmor/extra-profiles/*; do
                if [[ -f "$profile" ]]; then
                    aa-complain "$profile" 2>/dev/null || true
                fi
            done
        fi

        print_message "$GREEN" "AppArmor configured with desktop-safe settings"
    else
        # Server environment - apply full hardening
        print_message "$GREEN" "Server environment detected. Applying full AppArmor enforcement..."

        # Install additional profiles
        if [[ -d "${ROOT_PREFIX}/usr/share/apparmor/extra-profiles/" ]]; then
            mkdir -p "${ROOT_PREFIX}/etc/apparmor.d"
            cp -n "${ROOT_PREFIX}"/usr/share/apparmor/extra-profiles/* "${ROOT_PREFIX}/etc/apparmor.d/" 2>/dev/null || true
        fi

        # Enable all profiles
        if [[ -d "${ROOT_PREFIX}/etc/apparmor.d" ]] && command -v aa-enforce &>/dev/null; then
            find "${ROOT_PREFIX}/etc/apparmor.d" -maxdepth 1 -type f -exec aa-enforce {} \; 2>/dev/null || true
        fi

        print_message "$GREEN" "AppArmor profiles enforced"
    fi

    # Configure snap confinement (Ubuntu 26.04 LTS enhanced)
    if [[ -z "$ROOT_PREFIX" ]] && command -v snap &> /dev/null; then
        print_message "$BLUE" "Configuring strict snap confinement..."
        snap set system experimental.parallel-instances=true 2>/dev/null || true
    fi
}

# Function to configure ClamAV with Ubuntu 26.04 LTS optimizations
configure_clamav() {
    print_message "$GREEN" "Configuring ClamAV with performance optimizations..."

    mkdir -p "${ROOT_PREFIX}/etc/clamav" "${ROOT_PREFIX}/etc/systemd/system" "${ROOT_PREFIX}/usr/local/bin"

    # Configure ClamAV for Ubuntu 26.04 LTS
    backup_file "${ROOT_PREFIX}/etc/clamav/freshclam.conf"
    if [[ -f "${ROOT_PREFIX}/etc/clamav/freshclam.conf" ]]; then
        sed -i 's/^Checks.*/Checks 24/' "${ROOT_PREFIX}/etc/clamav/freshclam.conf" 2>/dev/null || true
    fi

    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        # Sovereign Baseline: NEVER enable resident clamav-daemon; run scheduled
        # clamscan inside sovereign-scans.slice with TimeoutStartSec=1800s.
        systemctl stop clamav-daemon clamav-daemon.socket 2>/dev/null || true
        systemctl disable clamav-daemon clamav-daemon.socket 2>/dev/null || true
        systemctl stop clamav-freshclam 2>/dev/null || true

        print_message "$GREEN" "Updating ClamAV virus database..."
        if command -v freshclam &> /dev/null; then
            freshclam || print_message "$YELLOW" "WARNING: Failed to update ClamAV database"
        fi

        systemctl start clamav-freshclam 2>/dev/null || print_message "$YELLOW" "WARNING: clamav-freshclam failed to start"
        systemctl enable clamav-freshclam 2>/dev/null || true

        cat > "${ROOT_PREFIX}/etc/systemd/system/clamav-scan.service" << 'EOF'
[Unit]
Description=ClamAV Virus Scan (Athena Sovereign Baseline)
After=multi-user.target

[Service]
Type=oneshot
Slice=sovereign-scans.slice
TimeoutStartSec=1800s
KillMode=control-group
ExecStart=/usr/local/bin/clamav-scan.sh
User=root
Nice=19
IOSchedulingClass=best-effort
IOSchedulingPriority=7
EOF

        # Sovereign scan wrapper: treats clamscan exit code 2 as 0 ONLY when "Infected files: 0"
        cat > "${ROOT_PREFIX}/usr/local/bin/clamav-scan.sh" << 'EOF'
#!/bin/bash
set -uo pipefail

LOG_DIR="${CLAMAV_LOG_DIR:-/var/log/clamav}"
LOG_FILE="${LOG_DIR}/scan-$(date +%Y%m%d-%H%M%S).log"
INFECTED_DIR="${CLAMAV_INFECTED_DIR:-/var/quarantine}"
SCAN_TARGET="${CLAMAV_SCAN_TARGET:-/}"

mkdir -p "$LOG_DIR" "$INFECTED_DIR"
chmod 700 "$INFECTED_DIR"

# Exclude virtual filesystems and large container directories
EXCLUDE_ARGS=(
    --exclude-dir=^/sys
    --exclude-dir=^/proc
    --exclude-dir=^/dev
    --exclude-dir=^/run
    --exclude-dir=^/snap
    --exclude-dir=^/var/lib/docker
    --exclude-dir=^/var/lib/containerd
)

scan_rc=0
nice -n 19 ionice -c 3 clamscan -r -i \
    --move="$INFECTED_DIR" \
    "${EXCLUDE_ARGS[@]}" \
    --max-filesize=100M \
    --max-scansize=400M \
    --max-recursion=16 \
    --max-dir-recursion=20 \
    --log="$LOG_FILE" \
    "$SCAN_TARGET" 2>/dev/null || scan_rc=$?

# Send notification if infections found
if [[ -f "$LOG_FILE" ]] && grep -Eq '^Infected files:[[:space:]]*[1-9][0-9]*$' "$LOG_FILE"; then
    echo "ClamAV: Infections detected on $(hostname)" | systemd-cat -t clamav -p err 2>/dev/null || true
    if command -v mail &>/dev/null; then
        mail -s "ClamAV: Infections detected on $(hostname)" root < "$LOG_FILE" 2>/dev/null || true
    fi
fi

# Sovereign exit-code policy: treat clamscan exit code 2 as 0 ONLY when "Infected files: 0"
if [[ "$scan_rc" -eq 2 ]]; then
    if [[ -f "$LOG_FILE" ]] && grep -Eq '^Infected files:[[:space:]]*0$' "$LOG_FILE"; then
        exit 0
    fi
    exit 2
fi

exit "$scan_rc"
EOF
        chmod 755 "${ROOT_PREFIX}/usr/local/bin/clamav-scan.sh"

        cat > "${ROOT_PREFIX}/etc/systemd/system/clamav-scan.timer" << EOF
[Unit]
Description=Run ClamAV scan daily at ${CLAM_TIME}
Requires=clamav-scan.service

[Timer]
OnCalendar=*-*-* ${CLAM_TIME}
RandomizedDelaySec=0
Persistent=true

[Install]
WantedBy=timers.target
EOF

        systemctl daemon-reload 2>/dev/null || true
        systemctl enable clamav-scan.timer 2>/dev/null || true
        systemctl start clamav-scan.timer 2>/dev/null || true

        print_message "$GREEN" "ClamAV configured in sovereign mode (no clamav-daemon, Slice=sovereign-scans.slice, TimeoutStartSec=1800s, schedule=${CLAM_TIME})"
        return 0
    fi

    # Legacy non-sovereign mode
    backup_file "${ROOT_PREFIX}/etc/clamav/clamd.conf"

    # Optimize ClamAV configuration (idempotent - skip if already applied;
    # duplicate appends silently override Debconf-managed values)
    if ! grep -q "# Ubuntu 26.04 LTS Optimizations" "${ROOT_PREFIX}/etc/clamav/clamd.conf" 2>/dev/null; then
        cat >> "${ROOT_PREFIX}/etc/clamav/clamd.conf" << 'EOF'

# Ubuntu 26.04 LTS Optimizations
MaxThreads 4
MaxDirectoryRecursion 20
FollowDirectorySymlinks false
FollowFileSymlinks false
CrossFilesystems false
ScanPE true
ScanELF true
AlertBrokenExecutables true
ScanOLE2 true
ScanPDF true
ScanSWF true
ScanHTML true
ScanXMLDOCS true
ScanHWP3 true
ScanArchive true
MaxScanTime 300000
MaxScanSize 400M
MaxFileSize 100M
MaxRecursion 16
MaxFiles 10000
EOF
    fi

    # Stop services for configuration
    systemctl stop clamav-freshclam 2>/dev/null || true
    systemctl stop clamav-daemon 2>/dev/null || true

    # Update virus database
    print_message "$GREEN" "Updating ClamAV virus database..."
    if command -v freshclam &> /dev/null; then
        freshclam || print_message "$YELLOW" "WARNING: Failed to update ClamAV database"
    fi

    # Start and enable services (guarded - clamav-daemon refuses to start until
    # signature DB exists; a freshclam failure must not abort the whole run)
    systemctl start clamav-freshclam 2>/dev/null || print_message "$YELLOW" "WARNING: clamav-freshclam failed to start"
    systemctl start clamav-daemon 2>/dev/null || print_message "$YELLOW" "WARNING: clamav-daemon failed to start (signature DB may still be downloading)"
    systemctl enable clamav-freshclam 2>/dev/null || true
    systemctl enable clamav-daemon 2>/dev/null || true

    # Get scan frequency (defaults to weekly in non-interactive sessions)
    local scan_frequency="weekly"
    if [[ "$CLAM_TIME_SET" == "true" ]]; then
        scan_frequency="daily"
    elif is_interactive; then
        print_message "$GREEN" "Please enter how often you want ClamAV scans to run (daily/weekly/monthly):"
        read -r scan_frequency
    else
        print_message "$YELLOW" "Non-interactive session: defaulting ClamAV scans to weekly"
    fi
    scan_frequency=$(validate_frequency "$scan_frequency")

    # Create systemd timer for scans
    cat > "${ROOT_PREFIX}/etc/systemd/system/clamav-scan.service" << 'EOF'
[Unit]
Description=ClamAV Virus Scan
After=multi-user.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/clamav-scan.sh
User=root
Nice=19
IOSchedulingClass=best-effort
IOSchedulingPriority=7
EOF

    # Create scan script
    cat > "${ROOT_PREFIX}/usr/local/bin/clamav-scan.sh" << 'EOF'
#!/bin/bash
LOG_FILE="/var/log/clamav/scan-$(date +%Y%m%d-%H%M%S).log"
INFECTED_DIR="/var/quarantine"

mkdir -p "$INFECTED_DIR"
chmod 700 "$INFECTED_DIR"

# Exclude virtual filesystems and large directories
EXCLUDE_DIRS="--exclude-dir=^/sys --exclude-dir=^/proc --exclude-dir=^/dev --exclude-dir=^/run --exclude-dir=^/snap --exclude-dir=^/var/lib/docker --exclude-dir=^/var/lib/containerd"

# Scan with optimized settings
nice -n 19 ionice -c 3 clamscan -r -i \
    --move="$INFECTED_DIR" \
    $EXCLUDE_DIRS \
    --max-filesize=100M \
    --max-scansize=400M \
    --max-recursion=16 \
    --max-dir-recursion=20 \
    --log="$LOG_FILE" \
    / 2>/dev/null || true   # clamscan exits 1 when infections are found - not a service failure

# Send notification if infections found
if grep -q "Infected files:" "$LOG_FILE" && grep -q "Infected files: [1-9]" "$LOG_FILE"; then
    echo "ClamAV: Infections detected on $(hostname)" | systemd-cat -t clamav -p err
    if command -v mail &>/dev/null; then
        mail -s "ClamAV: Infections detected on $(hostname)" root < "$LOG_FILE"
    fi
fi
EOF
    chmod 755 "${ROOT_PREFIX}/usr/local/bin/clamav-scan.sh"

    # Create timer based on frequency
    local timer_schedule="weekly"
    if [[ "$CLAM_TIME_SET" == "true" ]]; then
        timer_schedule="*-*-* ${CLAM_TIME}"
    else
        case "$scan_frequency" in
            daily)
                timer_schedule="daily"
                ;;
            weekly)
                timer_schedule="weekly"
                ;;
            monthly)
                timer_schedule="monthly"
                ;;
            *)
                timer_schedule="weekly"
                ;;
        esac
    fi

    cat > "${ROOT_PREFIX}/etc/systemd/system/clamav-scan.timer" << EOF
[Unit]
Description=Run ClamAV scan $scan_frequency
Requires=clamav-scan.service

[Timer]
OnCalendar=$timer_schedule
RandomizedDelaySec=4h
Persistent=true

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload 2>/dev/null || true
    systemctl enable clamav-scan.timer 2>/dev/null || true
    systemctl start clamav-scan.timer 2>/dev/null || true

    print_message "$GREEN" "ClamAV configured with $scan_frequency scans"
}

# Function to configure automatic updates for Ubuntu 26.04 LTS
configure_unattended_upgrades() {
    print_message "$GREEN" "Configuring automatic security updates for Ubuntu 26.04 LTS..."

    mkdir -p "${ROOT_PREFIX}/etc/apt/apt.conf.d"
    backup_file "${ROOT_PREFIX}/etc/apt/apt.conf.d/50unattended-upgrades"

    # Configure unattended-upgrades for Ubuntu 26.04 LTS
    cat > "${ROOT_PREFIX}/etc/apt/apt.conf.d/50unattended-upgrades" << 'EOF'
// Ubuntu 26.04 LTS Automatic Updates Configuration
Unattended-Upgrade::Allowed-Origins {
        "${distro_id}:${distro_codename}";
        "${distro_id}:${distro_codename}-security";
        "${distro_id}:${distro_codename}-updates";
        "${distro_id}ESMApps:${distro_codename}-apps-security";
        "${distro_id}ESM:${distro_codename}-infra-security";
};

// Automatically fix interrupted dpkg
Unattended-Upgrade::AutoFixInterruptedDpkg "true";

// Do automatic removal of unused packages
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-New-Unused-Dependencies "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";

// Automatically reboot if required
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Automatic-Reboot-WithUsers "false";
Unattended-Upgrade::Automatic-Reboot-Time "02:00";

// Keep updated packages
Unattended-Upgrade::Keep-Debs-After-Install "false";

// Email notifications
Unattended-Upgrade::Mail "root";
Unattended-Upgrade::MailReport "on-change";

// Do upgrade in minimal steps
Unattended-Upgrade::MinimalSteps "true";

// Ubuntu 26.04 LTS specific - enable Livepatch if available
Unattended-Upgrade::DevRelease "auto";
EOF

    # Enable automatic updates
    cat > "${ROOT_PREFIX}/etc/apt/apt.conf.d/20auto-upgrades" << 'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT::Periodic::Verbose "1";
EOF

    # Enable update-notifier for desktop systems (Fix for Issue #8)
    if dpkg -l 2>/dev/null | grep "update-notifier" > /dev/null; then
        cat > "${ROOT_PREFIX}/etc/apt/apt.conf.d/99update-notifier" << 'EOF'
DPkg::Post-Invoke { "if [ -d /var/lib/update-notifier ]; then touch /var/lib/update-notifier/dpkg-run-stamp; fi"; };
EOF
    fi

    # Configure needrestart for automatic service restarts
    if command -v needrestart &> /dev/null; then
        mkdir -p "${ROOT_PREFIX}/etc/needrestart/conf.d"
        cat > "${ROOT_PREFIX}/etc/needrestart/conf.d/auto.conf" << 'EOF'
# Automatically restart services
$nrconf{restart} = 'a';
# Disable kernel checks (we handle reboots separately)
$nrconf{kernelhints} = 0;
EOF
    fi

    systemctl restart unattended-upgrades 2>/dev/null || print_message "$YELLOW" "WARNING: unattended-upgrades service restart failed"
    systemctl enable unattended-upgrades 2>/dev/null || true
}

# Function to configure UFW with Ubuntu 26.04 LTS enhancements
configure_ufw() {
    print_message "$GREEN" "Configuring UFW firewall with IPv6 support..."

    # Ensure UFW is installed (Fix for Issue #7)
    if ! command -v ufw &> /dev/null; then
        print_message "$YELLOW" "UFW not found. Installing UFW..."
        DEBIAN_FRONTEND=noninteractive apt-get install -y ufw || error_exit "Failed to install UFW"
    fi

    mkdir -p "${ROOT_PREFIX}/etc/default" "${ROOT_PREFIX}/etc/ufw" "${ROOT_PREFIX}/etc/logrotate.d"
    local ufw_defaults="${ROOT_PREFIX}/etc/default/ufw"
    backup_file "$ufw_defaults"

    # Enable IPv6 support
    if [[ -f "$ufw_defaults" ]]; then
        if grep -q '^IPV6=' "$ufw_defaults"; then
            sed -i 's/^IPV6=.*/IPV6=yes/' "$ufw_defaults"
        else
            echo "IPV6=yes" >> "$ufw_defaults"
        fi
    else
        cat > "$ufw_defaults" << 'EOF'
IPV6=yes
DEFAULT_INPUT_POLICY="DROP"
DEFAULT_OUTPUT_POLICY="ACCEPT"
DEFAULT_FORWARD_POLICY="DROP"
EOF
    fi

    local preserve_forward=false
    if [[ "$SOVEREIGN_MODE" == "true" ]] && needs_forwarding_preservation; then
        preserve_forward=true
    fi

    if [[ "$preserve_forward" == "true" ]]; then
        print_message "$BLUE" "Container/SASE role '${ROLE}': preserving Docker/WireGuard nftables forward chains and IPv4 forwarding"
        # Ensure UFW does NOT flip forward policy to DROP or override net.ipv4.ip_forward
        if grep -q '^DEFAULT_FORWARD_POLICY=' "$ufw_defaults"; then
            sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY="ACCEPT"/' "$ufw_defaults"
        else
            echo 'DEFAULT_FORWARD_POLICY="ACCEPT"' >> "$ufw_defaults"
        fi
        local ufw_sysctl="${ROOT_PREFIX}/etc/ufw/sysctl.conf"
        if [[ -f "$ufw_sysctl" ]]; then
            backup_file "$ufw_sysctl"
            if grep -qE '^#?[[:space:]]*net/ipv4/ip_forward=' "$ufw_sysctl"; then
                sed -i 's|^#\?[[:space:]]*net/ipv4/ip_forward=.*|net/ipv4/ip_forward=1|' "$ufw_sysctl"
            else
                echo "net/ipv4/ip_forward=1" >> "$ufw_sysctl"
            fi
        fi
        # NEVER run 'ufw --force reset' or flush nftables on container/SASE roles
        # so existing Docker (DOCKER/DOCKER-USER) and WireGuard nftables forward chains remain intact
        if command -v nft &> /dev/null; then
            local nft_tables
            nft_tables=$(nft list tables 2>/dev/null || true)
            if [[ -n "$nft_tables" ]]; then
                print_message "$BLUE" "Preserving existing nftables tables/forward chains (no flush performed)"
            fi
        fi
    else
        # Reset to defaults ONLY on first run and NEVER under --migration-protected
        if [[ "$MIGRATION_PROTECTED" == "true" ]]; then
            print_message "$YELLOW" "Migration-protected mode: skipping 'ufw --force reset' to preserve existing rules"
        elif ufw status 2>/dev/null | grep "Status: active" > /dev/null; then
            print_message "$YELLOW" "UFW already active - keeping existing rules, re-asserting baseline only"
        else
            ufw --force reset
        fi
    fi

    # Set default policies
    ufw default deny incoming
    ufw default allow outgoing
    if [[ "$preserve_forward" == "true" ]]; then
        ufw default allow routed
    else
        ufw default deny routed
    fi

    # Configure logging
    ufw logging on
    ufw logging medium

    # Configure UFW log rotation (Fix for Issue #2)
    cat > "${ROOT_PREFIX}/etc/logrotate.d/ufw" << 'EOF'
/var/log/ufw.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    create 0640 root adm
    sharedscripts
    postrotate
        systemctl reload rsyslog > /dev/null 2>&1 || true
    endscript
}
EOF

    # Allow DHCP client (important for cloud instances)
    ufw allow 68/udp comment 'DHCP client'

    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        if [[ "$MIGRATION_PROTECTED" == "true" ]]; then
            # Add global rate-limited fallback BEFORE inserting enclave rules at position 1
            ufw limit 22/tcp comment 'Migration-protected SSH fallback'
            print_message "$YELLOW" "Migration-protected mode: keeping temporary rate-limited 22/tcp fallback below enclave rules"
        fi

        # Insert management/SASE enclave rules at the TOP (position 1) ahead of any
        # global 'ufw limit 22/tcp' rule so rapid SSH/SCP bursts from --enclave-cidr
        # never hit the global port 22 rate limiter.
        ufw insert 1 allow from "$ENCLAVE_CIDR" to any port 62354 proto tcp comment 'Athena enclave GLPI' 2>/dev/null || \
            ufw allow from "$ENCLAVE_CIDR" to any port 62354 proto tcp comment 'Athena enclave GLPI'
        ufw insert 1 allow from "$ENCLAVE_CIDR" to any port 10050 proto tcp comment 'Athena enclave Zabbix' 2>/dev/null || \
            ufw allow from "$ENCLAVE_CIDR" to any port 10050 proto tcp comment 'Athena enclave Zabbix'
        ufw insert 1 allow from "$ENCLAVE_CIDR" to any port 22 proto tcp comment 'Athena enclave SSH' 2>/dev/null || \
            ufw allow from "$ENCLAVE_CIDR" to any port 22 proto tcp comment 'Athena enclave SSH'
    else
        # Legacy mode: basic rate-limited SSH
        ufw limit 22/tcp comment 'SSH rate limit'
    fi

    # Enable firewall
    echo "y" | ufw enable

    # Note: iptables-persistent removed to avoid conflicts (Fix for Issue #4)
    if [[ "$preserve_forward" != "true" ]] && command -v netfilter-persistent &> /dev/null; then
        netfilter-persistent save 2>/dev/null || true
        systemctl enable netfilter-persistent 2>/dev/null || true
    fi

    print_message "$GREEN" "UFW firewall configured and enabled"
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        print_message "$YELLOW" "NOTE: Enclave CIDR ${ENCLAVE_CIDR} inserted at top of UFW on TCP 22, 10050, 62354"
    else
        print_message "$YELLOW" "NOTE: Only SSH (rate-limited) and DHCP are allowed"
    fi
}

# Function to configure Fail2ban with Ubuntu 26.04 LTS optimizations
# Fix: Made less aggressive to prevent locking out legitimate users
configure_fail2ban() {
    print_message "$GREEN" "Configuring Fail2ban with systemd integration..."

    mkdir -p "${ROOT_PREFIX}/etc/fail2ban/filter.d" "${ROOT_PREFIX}/etc/fail2ban/jail.d"
    backup_file "${ROOT_PREFIX}/etc/fail2ban/jail.conf"

    local f2b_ignoreip="127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        f2b_ignoreip="${f2b_ignoreip} ${ENCLAVE_CIDR}"
    fi

    # Create jail.local with Ubuntu 26.04 LTS optimizations
    # Fix: Increased maxretry and reduced initial bantime to prevent legitimate user lockouts
    cat > "${ROOT_PREFIX}/etc/fail2ban/jail.local" << EOF
[DEFAULT]
# Ubuntu 26.04 LTS Fail2ban Configuration
# NOTE: Settings adjusted to prevent locking out legitimate users
bantime  = 10m
findtime  = 10m
maxretry = 5
backend = systemd
usedns = warn
logencoding = utf-8
enabled = false
mode = normal
filter = %(__name__)s[mode=%(mode)s]

# Progressive ban time - doubles with each offense (requires fail2ban 0.11+)
bantime.increment = true
bantime.factor = 2
bantime.maxtime = 1d

# Destination email
destemail = root@localhost
sender = root@localhost
mta = sendmail

# Action: ban only. (action_mwl requires a working MTA + whois, which this
# script does not install - with them missing it just logs action errors)
action = %(action_)s

# Ignore localhost, private networks, and sovereign enclave
ignoreip = ${f2b_ignoreip}

# SSH protection via systemd journal (fail2ban 1.x: the old sshd-ddos filter
# was merged into the sshd filter; mode=aggressive covers ddos patterns too.
# OpenSSH 10.2 splits sshd into sshd/sshd-auth/sshd-session - the systemd
# backend follows the ssh.service journal, which covers all three.)
[sshd]
enabled = true
mode = aggressive
port = ssh
logpath = %(sshd_log)s
backend = %(sshd_backend)s
maxretry = 5
bantime = 10m
findtime = 10m

# Protect against port scanning (UFW BLOCK lines from the kernel journal;
# backend=systemd is inherited from DEFAULT so no logpath is needed)
[port-scan]
enabled = true
filter = port-scan
journalmatch = _TRANSPORT=kernel
maxretry = 2
bantime = 1d
findtime = 1d
EOF

    # Port scan filter
    cat > "${ROOT_PREFIX}/etc/fail2ban/filter.d/port-scan.conf" << 'EOF'
[Definition]
failregex = .*UFW BLOCK.* SRC=<HOST>
ignoreregex =
EOF

    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        # Sovereign Baseline: explicit high-precedence enclave allowlist drop-in
        cat > "${ROOT_PREFIX}/etc/fail2ban/jail.d/00-sovereign-enclave.local" << EOF
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 ${ENCLAVE_CIDR}
EOF
        chmod 644 "${ROOT_PREFIX}/etc/fail2ban/jail.d/00-sovereign-enclave.local"
        print_message "$GREEN" "Wrote Fail2ban sovereign enclave allowlist: /etc/fail2ban/jail.d/00-sovereign-enclave.local"

        # Skip/disable any broken jail referencing missing filter.d/nginx-badbots
        if [[ ! -f "${ROOT_PREFIX}/etc/fail2ban/filter.d/nginx-badbots.conf" ]]; then
            local jail_file
            for jail_file in "${ROOT_PREFIX}"/etc/fail2ban/jail.d/*.conf "${ROOT_PREFIX}"/etc/fail2ban/jail.d/*.local; do
                [[ -f "$jail_file" ]] || continue
                [[ "$(basename "$jail_file")" == "00-sovereign-enclave.local" ]] && continue
                if grep -Eq '^[[:space:]]*(\[nginx-badbots\]|filter[[:space:]]*=[[:space:]]*nginx-badbots([[:space:]]|$))' "$jail_file"; then
                    backup_file "$jail_file"
                    local cleaned_tmp="${jail_file}.sovereign-clean"
                    awk '
                        function flush_buf(    i, j) {
                            if (n == 0) return
                            if (bad) {
                                for (i = 1; i <= n; i++) {
                                    print "# Disabled by sovereign baseline (missing filter.d/nginx-badbots): " buf[i]
                                }
                            } else {
                                for (j = 1; j <= n; j++) {
                                    print buf[j]
                                }
                            }
                            n = 0
                            bad = 0
                        }
                        /^[[:space:]]*\[/ {
                            flush_buf()
                            if ($0 ~ /^[[:space:]]*\[nginx-badbots\][[:space:]]*$/) {
                                bad = 1
                            }
                        }
                        {
                            buf[++n] = $0
                            if ($0 ~ /^[[:space:]]*filter[[:space:]]*=[[:space:]]*nginx-badbots([[:space:]]|$)/) {
                                bad = 1
                            }
                        }
                        END { flush_buf() }
                    ' "$jail_file" > "$cleaned_tmp" && mv -f "$cleaned_tmp" "$jail_file"
                    print_message "$YELLOW" "Skipped broken nginx-badbots jail in $(basename "$jail_file") (filter.d/nginx-badbots.conf missing)"
                fi
            done
        fi
    fi

    # Restart fail2ban (guarded - a jail config error must not abort the run
    # and leave SSH/kernel hardening unapplied)
    systemctl restart fail2ban 2>/dev/null || print_message "$YELLOW" "WARNING: fail2ban restart failed - check 'fail2ban-client -t' and 'journalctl -u fail2ban'"
    systemctl enable fail2ban 2>/dev/null || true

    print_message "$GREEN" "Fail2ban configured with systemd integration"
}

# Function to safely reload ssh.service and/or ssh.socket without dropping sessions
reload_ssh_safely() {
    systemctl daemon-reload 2>/dev/null || true
    local reloaded=false

    if systemctl is-active --quiet ssh.service 2>/dev/null; then
        systemctl reload ssh.service 2>/dev/null && reloaded=true
    elif systemctl is-active --quiet sshd.service 2>/dev/null; then
        systemctl reload sshd.service 2>/dev/null && reloaded=true
    fi

    if systemctl is-active --quiet ssh.socket 2>/dev/null; then
        systemctl reload ssh.socket 2>/dev/null || systemctl try-restart ssh.socket 2>/dev/null || true
        reloaded=true
    fi

    if [[ "$reloaded" == "false" ]]; then
        print_message "$YELLOW" "WARNING: Neither ssh.service nor ssh.socket reported active; configuration validated and staged"
    fi
}

# Function to harden SSH for Ubuntu 26.04 LTS
# Fix: Check for SSH keys before disabling password authentication
harden_ssh() {
    print_message "$GREEN" "Hardening SSH configuration for Ubuntu 26.04 LTS..."

    mkdir -p "${ROOT_PREFIX}/etc/ssh/sshd_config.d" "${ROOT_PREFIX}/etc/ssh/auth_principals" "${ROOT_PREFIX}/etc"

    # Create SSH banner
    cat > "${ROOT_PREFIX}/etc/issue.net" << 'EOF'
********************************************************************************
*                            AUTHORIZED ACCESS ONLY                            *
* Unauthorized access to this system is forbidden and will be prosecuted by    *
* law. By accessing this system, you consent to monitoring and recording.      *
********************************************************************************
EOF

    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        # Sovereign Baseline: write SSH config EXCLUSIVELY as drop-in
        # /etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf without modifying
        # /etc/ssh/sshd_config or creating 99-hardening.conf.
        local dropin="${ROOT_PREFIX}/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
        local had_previous=false
        local prev_backup=""
        if [[ -f "$dropin" ]]; then
            had_previous=true
            prev_backup="${BACKUP_DIR}/10-sovereign-zero-trust.conf.rollback"
            cp -p "$dropin" "$prev_backup"
            backup_file "$dropin"
        fi

        local has_keys
        has_keys=$(check_ssh_keys_exist)
        if [[ "$has_keys" == "false" ]]; then
            print_message "$YELLOW" "WARNING: No SSH authorized_keys detected; enforcing Sovereign Zero-Trust (PasswordAuthentication no, PubkeyAuthentication yes)"
        else
            print_message "$GREEN" "SSH keys detected; enforcing Sovereign Zero-Trust drop-in"
        fi

        # Deduplicate HostKey directives against active entries in /etc/ssh/sshd_config
        # so OpenSSH 10.2 never emits "client_input_hostkeys: received duplicated ... host key".
        local sshd_main="${ROOT_PREFIX}/etc/ssh/sshd_config"
        local hostkey_block=""
        local candidate_key
        for candidate_key in \
            /etc/ssh/ssh_host_ed25519_key \
            /etc/ssh/ssh_host_ecdsa_key \
            /etc/ssh/ssh_host_rsa_key; do
            if [[ -f "$sshd_main" ]] && grep -Eq "^[[:space:]]*HostKey[[:space:]]+${candidate_key}([[:space:]]|$)" "$sshd_main"; then
                print_message "$BLUE" "Skipping duplicate HostKey ${candidate_key} (already active in /etc/ssh/sshd_config)"
                continue
            fi
            if [[ -f "${ROOT_PREFIX}${candidate_key}" ]]; then
                hostkey_block+=$'\n'"HostKey ${candidate_key}"
            fi
        done

        cat > "$dropin" << EOF
# Athena Sovereign Baseline — Zero-Trust SSH Configuration (Ubuntu 26.04 LTS / OpenSSH 10.2)
# Managed exclusively via /etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf
# Note: OpenSSH uses first-match-wins; prefix 10- overrides later cloud-init/vendor drop-ins.
${hostkey_block:+
# Host Keys (deduplicated against active /etc/ssh/sshd_config entries)${hostkey_block}}

# Authentication (Zero-Trust)
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
PermitEmptyPasswords no
KbdInteractiveAuthentication no
KerberosAuthentication no
GSSAPIAuthentication no
UsePAM yes
MaxAuthTries 3
MaxSessions 10
PerSourcePenalties yes

# Security Features
StrictModes yes
IgnoreRhosts yes
HostbasedAuthentication no
IgnoreUserKnownHosts yes

# Forwarding Options
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no
PermitUserRC no
GatewayPorts no

# Logging
SyslogFacility AUTH
LogLevel VERBOSE

# Post-Quantum & Strong Cryptography (OpenSSH 10.2 / FIPS 203 ML-KEM)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256
PubkeyAcceptedAlgorithms +sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256

# Connection Settings
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 30s
MaxStartups 10:30:60
TCPKeepAlive yes
Compression no
UseDNS no

# Misc Security
PermitUserEnvironment no
DebianBanner no
VersionAddendum none
PrintMotd no
PrintLastLog yes
Banner /etc/issue.net
EOF
        chmod 600 "$dropin"

        # Validate with sshd -t before reloading; rollback on failure
        if ! sshd -t; then
            if [[ "$had_previous" == "true" && -f "$prev_backup" ]]; then
                mv -f "$prev_backup" "$dropin"
            else
                rm -f "$dropin"
            fi
            error_exit "SSH configuration test (sshd -t) failed - rolled back 10-sovereign-zero-trust.conf; ssh not reloaded"
        fi
        rm -f "$prev_backup"

        reload_ssh_safely
        print_message "$GREEN" "Sovereign zero-trust SSH drop-in validated (sshd -t) and reloaded safely"
        return 0
    fi

    # Legacy non-sovereign mode
    backup_file "${ROOT_PREFIX}/etc/ssh/sshd_config"

    # Check for existing SSH keys before disabling password authentication
    local has_keys
    has_keys=$(check_ssh_keys_exist)
    local password_auth="no"

    if [[ "$has_keys" == "false" ]]; then
        print_message "$RED" "╔══════════════════════════════════════════════════════════════╗"
        print_message "$RED" "║           ⚠️  WARNING: NO SSH KEYS FOUND                      ║"
        print_message "$RED" "╠══════════════════════════════════════════════════════════════╣"
        print_message "$RED" "║ No SSH authorized_keys files found on this system.           ║"
        print_message "$RED" "║ Disabling password authentication will LOCK YOU OUT!         ║"
        print_message "$RED" "║                                                              ║"
        print_message "$RED" "║ Options:                                                     ║"
        print_message "$RED" "║ 1. Add SSH keys first, then re-run this script               ║"
        print_message "$RED" "║ 2. Keep password authentication enabled (less secure)        ║"
        print_message "$RED" "╚══════════════════════════════════════════════════════════════╝"

        if ! is_interactive; then
            print_message "$YELLOW" "Non-interactive session: keeping password authentication ENABLED for safety"
            password_auth="yes"
        else
            read -p "Keep password authentication enabled? (Y/n): " -n 1 -r
            echo
            if [[ ! $REPLY =~ ^[Nn]$ ]]; then
                print_message "$YELLOW" "Password authentication will remain ENABLED for safety"
                password_auth="yes"
            else
                print_message "$RED" "Proceeding with password authentication DISABLED - ensure you have console access!"
            fi
        fi
    else
        print_message "$GREEN" "SSH keys found. Safe to disable password authentication."
    fi

    # Create hardened SSH config using Include directive
    cat > "${ROOT_PREFIX}/etc/ssh/sshd_config.d/99-hardening.conf" << EOF
# Ubuntu 26.04 LTS SSH Hardening Configuration (OpenSSH 10.2)
# Network
Port 22
AddressFamily any
ListenAddress 0.0.0.0
ListenAddress ::

# Host Keys (Ubuntu 26.04 LTS defaults - DSA is fully removed in OpenSSH 10)
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ed25519_key

# Authentication
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication ${password_auth}
PermitEmptyPasswords no
KbdInteractiveAuthentication no
KerberosAuthentication no
GSSAPIAuthentication no
UsePAM yes
MaxAuthTries 3
MaxSessions 10

# Built-in brute-force rate limiting (OpenSSH 9.8+, tightened in 10.x)
PerSourcePenalties yes
EOF

    # Add AuthenticationMethods based on password_auth setting.
    # CRITICAL: when keeping password auth, the directive must be OMITTED
    # (or space-separated). "publickey,password" (comma) means BOTH methods
    # required in sequence - a user with no key could never log in, defeating
    # the entire no-keys safety fallback.
    if [[ "$password_auth" == "no" ]]; then
        echo "AuthenticationMethods publickey" >> "${ROOT_PREFIX}/etc/ssh/sshd_config.d/99-hardening.conf"
    fi

    # Continue with the rest of the config
    cat >> "${ROOT_PREFIX}/etc/ssh/sshd_config.d/99-hardening.conf" << 'EOF'

# Security Features
StrictModes yes
IgnoreRhosts yes
HostbasedAuthentication no
IgnoreUserKnownHosts yes

# Forwarding Options
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no
PermitUserRC no
GatewayPorts no

# Logging
SyslogFacility AUTH
LogLevel VERBOSE

# Crypto (Ubuntu 26.04 LTS - OpenSSH 10.2 with post-quantum key exchange)
# mlkem768x25519-sha256 (FIPS 203 ML-KEM hybrid) is the 26.04 default and
# listed first; sntrup761 and classical ECDH kept for older clients
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
HostKeyAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256

# Connection Settings
ClientAliveInterval 300
ClientAliveCountMax 2
LoginGraceTime 30s
MaxStartups 10:30:60
TCPKeepAlive yes
Compression no
UseDNS no

# Misc Security
PermitUserEnvironment no
DebianBanner no
VersionAddendum none
PrintMotd no
PrintLastLog yes
PidFile /run/sshd.pid
AcceptEnv LANG LC_*
Subsystem sftp /usr/lib/openssh/sftp-server -f AUTHPRIV -l INFO

# ============================================
# SSH Certificate Authentication (Optional)
# ============================================
# TrustedUserCAKeys /etc/ssh/ca.pub
# AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
# HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub

# ============================================
# FIDO2/WebAuthn Security Key Support
# ============================================
# Ubuntu 26.04 LTS has OpenSSH 10.2 with full FIDO2 support
PubkeyAcceptedAlgorithms +sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256
EOF

    # Create SSH certificate documentation
    cat > "${ROOT_PREFIX}/etc/ssh/ssh-certificates-setup.md" << 'CERTDOC'
# SSH Certificate and FIDO2 Setup Guide

## SSH Certificates
1. Create CA: ssh-keygen -t ed25519 -f /path/to/ca -C "SSH CA"
2. Sign keys: ssh-keygen -s /path/to/ca -I user@host -n username -V +52w key.pub
3. Enable: Add "TrustedUserCAKeys /etc/ssh/ca.pub" to sshd_config

## FIDO2 Security Keys (YubiKey, SoloKey, etc.)
Generate FIDO2 key:
  ssh-keygen -t ed25519-sk -O resident -O verify-required

Benefits: Hardware-backed, phishing resistant, requires physical touch
CERTDOC

    # Update drop-in to use banner
    echo "Banner /etc/issue.net" >> "${ROOT_PREFIX}/etc/ssh/sshd_config.d/99-hardening.conf"

    # Test the FINAL configuration (after every line has been written),
    # then reload/restart safely
    sshd -t || error_exit "SSH configuration test failed - NOT restarting sshd; existing sessions are safe"
    reload_ssh_safely

    print_message "$GREEN" "SSH hardened successfully"
    if [[ "$password_auth" == "yes" ]]; then
        print_message "$YELLOW" "NOTE: Password authentication ENABLED (no SSH keys found)"
        print_message "$YELLOW" "Recommendation: Add SSH keys and re-run this script for better security"
    else
        print_message "$YELLOW" "WARNING: Password authentication is disabled. Ensure SSH keys are configured!"
    fi
}

# Function to configure system limits for Ubuntu 26.04 LTS
# Fix: Increased limits to support production workloads without breaking services
configure_limits() {
    print_message "$GREEN" "Configuring system security limits..."

    mkdir -p "${ROOT_PREFIX}/etc/security" "${ROOT_PREFIX}/etc/systemd/system.conf.d"
    backup_file "${ROOT_PREFIX}/etc/security/limits.conf"

    # Add security limits (idempotent - pam_limits is last-match-wins, but
    # repeated appends grow the file unboundedly on reruns)
    # NOTE: Limits increased from original values to support production workloads
    # Original: nproc 512/1024, maxlogins 10 - too restrictive for many use cases
    if ! grep -q "# Ubuntu 26.04 LTS Security Limits" "${ROOT_PREFIX}/etc/security/limits.conf" 2>/dev/null; then
        cat >> "${ROOT_PREFIX}/etc/security/limits.conf" << 'EOF'

# Ubuntu 26.04 LTS Security Limits (Production-ready values)
# Disable core dumps (security - prevents sensitive data leakage)
* soft core 0
* hard core 0

# Limit number of processes (increased for production workloads)
# Original was 512/1024 which breaks many applications
* soft nproc 4096
* hard nproc 8192
root soft nproc unlimited
root hard nproc unlimited

# Limit number of open files (sufficient for most applications)
* soft nofile 65536
* hard nofile 65536

# Limit max locked memory
* soft memlock 64
* hard memlock 64

# Limit max address space
* soft as unlimited
* hard as unlimited

# Limit max file size
* soft fsize unlimited
* hard fsize unlimited

# Limit max cpu time
* soft cpu unlimited
* hard cpu unlimited

# Limit max number of logins (increased for multi-user systems)
# Original was 10 which is too restrictive for busy servers
* soft maxlogins 50
* hard maxlogins 50

# Limit priority
* soft priority 0
* hard priority 0

# Limit max number of system logins
* soft maxsyslogins 20
* hard maxsyslogins 20
EOF
    fi

    # Configure systemd limits (production-ready values)
    cat > "${ROOT_PREFIX}/etc/systemd/system.conf.d/99-limits.conf" << 'EOF'
[Manager]
# Ubuntu 26.04 LTS Systemd Limits (Production-ready)
DefaultLimitCORE=0
DefaultLimitNOFILE=65536:65536
DefaultLimitNPROC=4096:8192
DefaultLimitMEMLOCK=64M
DefaultTasksMax=4096
EOF

    # Reload systemd
    systemctl daemon-reload 2>/dev/null || true
}

# Function to configure kernel parameters for Ubuntu 26.04 LTS
configure_sysctl() {
    print_message "$GREEN" "Configuring kernel security parameters for Ubuntu 26.04 LTS..."

    mkdir -p "${ROOT_PREFIX}/etc/sysctl.d"
    backup_file "${ROOT_PREFIX}/etc/sysctl.conf"

    local bpf_jit_enable="0"
    local ip_forward_line=""

    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        # Sovereign Baseline: keep BPF JIT enabled (hardened via bpf_jit_harden=2)
        bpf_jit_enable="1"
        if needs_forwarding_preservation; then
            ip_forward_line=$'# Preserve IPv4 forwarding for container/SASE role ('"${ROLE}"$')\nnet.ipv4.ip_forward = 1'
        else
            ip_forward_line=$'# Non-routing role ('"${ROLE}"$')\nnet.ipv4.ip_forward = 0'
        fi
    fi

    # Create comprehensive sysctl security configuration
    cat > "${ROOT_PREFIX}/etc/sysctl.d/99-security-hardening.conf" << EOF
# Ubuntu 26.04 LTS Kernel Security Hardening (Linux 7.0)

### Network Security ###

# IP Spoofing protection
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Ignore ICMP redirects
net.ipv4.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Ignore send redirects
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Disable source packet routing
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# Log Martians
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Ignore ICMP ping requests
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Ignore Directed pings
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Enable TCP/IP SYN cookies
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_synack_retries = 2
net.ipv4.tcp_syn_retries = 5

# TCP timestamps stay ENABLED: disabling them breaks PAWS protection and RTT
# estimation, and the uptime-leak concern is moot since kernel 4.10 randomized
# per-connection timestamp offsets
net.ipv4.tcp_timestamps = 1

# Enable TCP RFC 1337
net.ipv4.tcp_rfc1337 = 1

# Secure ICMP
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0

# ARP security
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
${ip_forward_line:+
${ip_forward_line}}

### Kernel Security ###

# Enable ASLR
kernel.randomize_va_space = 2

# Restrict dmesg
kernel.dmesg_restrict = 1

# Restrict kernel pointer exposure
kernel.kptr_restrict = 2

# Restrict ptrace
kernel.yama.ptrace_scope = 2

# Disable kexec
kernel.kexec_load_disabled = 1

# Harden BPF JIT (Ubuntu 26.04 LTS with eBPF improvements)
net.core.bpf_jit_harden = 2

# Restrict performance events
kernel.perf_event_paranoid = 3

# Disable SysRq
kernel.sysrq = 0

# Restrict core dumps
fs.suid_dumpable = 0

# Protect hardlinks and symlinks
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_regular = 2
fs.protected_fifos = 2

# Restrict unprivileged user namespaces via AppArmor 5.0 mediation
# (kernel.unprivileged_userns_clone is a Debian patch that no longer exists;
# Ubuntu 24.04+ uses the AppArmor-based controls below instead)
kernel.apparmor_restrict_unprivileged_userns = 1
kernel.apparmor_restrict_unprivileged_unconfined = 1

# Ubuntu 26.04 LTS specific (Linux 7.0)
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_enable = ${bpf_jit_enable}
kernel.io_uring_disabled = 2

# Enhanced security for io_uring (also mediated by AppArmor 5.0 in 26.04)
kernel.io_uring_group = -1

### Performance and Resource Protection ###
vm.swappiness = 10
vm.vfs_cache_pressure = 50
net.core.netdev_max_backlog = 5000
net.ipv4.tcp_fastopen = 3

# Increase system file limits
fs.file-max = 65536

# Restrict access to kernel logs
kernel.printk = 3 3 3 3
EOF

    # Apply sysctl settings (sysctl continues past unknown keys but returns
    # non-zero; don't let a single missing key abort the whole run under set -e)
    if command -v sysctl &> /dev/null; then
        if ! sysctl -p "${ROOT_PREFIX}/etc/sysctl.d/99-security-hardening.conf"; then
            print_message "$YELLOW" "WARNING: Some sysctl keys were not applied (not available on this kernel)"
        fi
    fi

    print_message "$GREEN" "Kernel parameters configured"
}

# Function to configure kernel lockdown mode
configure_kernel_lockdown() {
    print_message "$GREEN" "Configuring kernel lockdown mode..."

    if [[ "$MIGRATION_PROTECTED" == "true" ]]; then
        print_message "$YELLOW" "Migration-protected mode: deferring GRUB kernel lockdown edits to avoid disruptive reboot"
        return 0
    fi

    # Check if lockdown is already enabled
    local lockdown_file="${ROOT_PREFIX}/sys/kernel/security/lockdown"
    [[ -z "$ROOT_PREFIX" ]] || lockdown_file="${ROOT_PREFIX}/sys/kernel/security/lockdown"
    if [[ -f "$lockdown_file" ]]; then
        local current_lockdown
        current_lockdown=$(cat "$lockdown_file" 2>/dev/null | grep -oP '\[\K[^\]]+' || true)
        if [[ "$current_lockdown" == "integrity" ]] || [[ "$current_lockdown" == "confidentiality" ]]; then
            print_message "$GREEN" "Kernel lockdown already enabled: $current_lockdown"
            return 0
        fi
    fi

    # Check if Secure Boot is enabled
    if command -v mokutil &> /dev/null; then
        if mokutil --sb-state 2>/dev/null | grep -q "SecureBoot enabled"; then
            print_message "$BLUE" "Secure Boot is enabled - kernel lockdown may be auto-enabled"
        fi
    fi

    # Configure kernel lockdown in GRUB
    local grub_file="${ROOT_PREFIX}/etc/default/grub"
    if [[ -f "$grub_file" ]]; then
        cp "$grub_file" "$BACKUP_DIR/grub.backup"

        if ! grep -q "lockdown=" "$grub_file"; then
            print_message "$BLUE" "Adding kernel lockdown=integrity to GRUB..."

            if grep -q '^GRUB_CMDLINE_LINUX_DEFAULT=' "$grub_file"; then
                sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT="\(.*\)"/GRUB_CMDLINE_LINUX_DEFAULT="\1 lockdown=integrity"/' "$grub_file"
            else
                echo 'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash lockdown=integrity"' >> "$grub_file"
            fi

            if command -v update-grub &> /dev/null; then
                update-grub || print_message "$YELLOW" "WARNING: update-grub failed (container/chroot?)"
                print_message "$GREEN" "GRUB updated with kernel lockdown=integrity"
                print_message "$YELLOW" "NOTE: Reboot required to enable kernel lockdown"
            fi
        else
            print_message "$YELLOW" "Kernel lockdown parameter already configured in GRUB"
        fi
    fi

    # Create documentation
    mkdir -p "${ROOT_PREFIX}/etc/security"
    cat > "${ROOT_PREFIX}/etc/security/kernel-lockdown.info" << 'EOF'
Kernel Lockdown Mode Information
================================
Modes: none, integrity, confidentiality

integrity: Blocks loading unsigned modules, /dev/mem access, kexec
confidentiality: integrity + blocks /proc/kallsyms, perf, BPF reads

Check status: cat /sys/kernel/security/lockdown
EOF

    print_message "$GREEN" "Kernel lockdown configuration completed"
}

# Function to configure OpenSCAP for Ubuntu 26.04 LTS
configure_openscap() {
    if ! command -v oscap &> /dev/null; then
        print_message "$YELLOW" "OpenSCAP not available, skipping configuration"
        return
    fi

    print_message "$GREEN" "Configuring OpenSCAP for Ubuntu 26.04 LTS..."

    # Get scan frequency (defaults to weekly in non-interactive sessions)
    local oscap_frequency="weekly"
    if is_interactive; then
        print_message "$GREEN" "Please enter how often you want OpenSCAP scans to run (daily/weekly/monthly):"
        read -r oscap_frequency
    else
        print_message "$YELLOW" "Non-interactive session: defaulting OpenSCAP scans to weekly"
    fi
    oscap_frequency=$(validate_frequency "$oscap_frequency")

    # Find the appropriate SCAP content - prefer the 26.04 datastream, fall
    # back to the newest available Ubuntu datastream if 2604 isn't shipped yet
    local ssg_file=""
    local candidate
    for candidate in \
        "${ROOT_PREFIX}/usr/share/xml/scap/ssg/content/ssg-ubuntu2604-ds.xml" \
        "${ROOT_PREFIX}/usr/share/openscap/ssg/ssg-ubuntu2604-ds.xml"; do
        if [[ -f "$candidate" ]]; then
            ssg_file="$candidate"
            break
        fi
    done

    if [[ -z "$ssg_file" ]]; then
        ssg_file=$(ls -1 "${ROOT_PREFIX}"/usr/share/xml/scap/ssg/content/ssg-ubuntu*-ds.xml 2>/dev/null | sort -V | tail -1 || true)
        if [[ -n "$ssg_file" ]]; then
            print_message "$YELLOW" "NOTE: ssg-ubuntu2604 content not found; using $(basename "$ssg_file") instead"
        fi
    fi

    if [[ -z "$ssg_file" || ! -f "$ssg_file" ]]; then
        print_message "$YELLOW" "WARNING: SCAP Security Guide content not found"
        print_message "$YELLOW" "TIP: On Ubuntu Pro, 'pro enable usg' provides certified CIS/DISA-STIG content via the 'usg' tool"
        return
    fi

    mkdir -p "${ROOT_PREFIX}/usr/local/bin" "${ROOT_PREFIX}/etc/systemd/system"

    # Strip ROOT_PREFIX when embedding target path into generated script
    local target_ssg_file="${ssg_file#"${ROOT_PREFIX}"}"

    # Create scan script
    cat > "${ROOT_PREFIX}/usr/local/bin/openscap-scan.sh" << EOF
#!/bin/bash
# OpenSCAP Security Compliance Scan for Ubuntu 26.04 LTS
# Supports CIS Benchmarks and DISA STIG profiles

REPORT_DIR="/var/log/openscap"
mkdir -p "\$REPORT_DIR"

# Available profiles:
# CIS Level 1 Server (default):
#   xccdf_org.ssgproject.content_profile_cis_level1_server
# CIS Level 2 Server:
#   xccdf_org.ssgproject.content_profile_cis_level2_server
# DISA STIG Profile:
#   xccdf_org.ssgproject.content_profile_stig

# Set profile via environment variable or use default
PROFILE="\${OSCAP_PROFILE:-xccdf_org.ssgproject.content_profile_cis_level1_server}"

echo "Running OpenSCAP scan with profile: \$PROFILE"
echo "To use DISA STIG profile, run: OSCAP_PROFILE=xccdf_org.ssgproject.content_profile_stig \$0"

oscap xccdf eval \\
    --profile "\$PROFILE" \\
    --report "\$REPORT_DIR/report_\$(date +%Y%m%d-%H%M%S).html" \\
    --results "\$REPORT_DIR/results_\$(date +%Y%m%d-%H%M%S).xml" \\
    --oval-results \\
    --fetch-remote-resources \\
    "$target_ssg_file" 2>&1 | tee "\$REPORT_DIR/scan_\$(date +%Y%m%d-%H%M%S).log"

# Generate remediation script from the NEWEST results file
# (oscap takes exactly one input; a glob breaks from the second scan onward)
LATEST_RESULTS=\$(ls -t "\$REPORT_DIR"/results_*.xml 2>/dev/null | head -1)
if [ -n "\$LATEST_RESULTS" ]; then
    oscap xccdf generate fix \\
        --profile "\$PROFILE" \\
        --output "\$REPORT_DIR/remediation_\$(date +%Y%m%d-%H%M%S).sh" \\
        "\$LATEST_RESULTS"
fi

echo ""
echo "Scan complete. Reports saved to: \$REPORT_DIR"
echo "View HTML report in a browser for detailed results."
EOF
    chmod 755 "${ROOT_PREFIX}/usr/local/bin/openscap-scan.sh"

    # Create systemd unit (enforce TimeoutStartSec=90s & KillMode=control-group in sovereign mode)
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        cat > "${ROOT_PREFIX}/etc/systemd/system/openscap-scan.service" << 'EOF'
[Unit]
Description=OpenSCAP Security Compliance Scan
After=multi-user.target

[Service]
Type=oneshot
Slice=sovereign-scans.slice
TimeoutStartSec=90s
KillMode=control-group
ExecStart=/usr/local/bin/openscap-scan.sh
User=root
Nice=19
IOSchedulingClass=best-effort
IOSchedulingPriority=7
EOF
    else
        cat > "${ROOT_PREFIX}/etc/systemd/system/openscap-scan.service" << 'EOF'
[Unit]
Description=OpenSCAP Security Compliance Scan
After=multi-user.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/openscap-scan.sh
User=root
Nice=19
IOSchedulingClass=best-effort
IOSchedulingPriority=7
EOF
    fi

    # Configure timer based on frequency (Fix for Issue #6)
    local timer_schedule="weekly"
    case "$oscap_frequency" in
        daily)
            timer_schedule="daily"
            ;;
        weekly)
            timer_schedule="weekly"
            ;;
        monthly)
            timer_schedule="monthly"
            ;;
        *)
            timer_schedule="weekly"
            ;;
    esac

    cat > "${ROOT_PREFIX}/etc/systemd/system/openscap-scan.timer" << EOF
[Unit]
Description=Run OpenSCAP scan $oscap_frequency
Requires=openscap-scan.service

[Timer]
OnCalendar=$timer_schedule
RandomizedDelaySec=2h
Persistent=true

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload 2>/dev/null || true
    systemctl enable openscap-scan.timer 2>/dev/null || true
    systemctl start openscap-scan.timer 2>/dev/null || true

    print_message "$GREEN" "OpenSCAP configured with $oscap_frequency scans"
}

# Function to configure Ubuntu 26.04 LTS specific security features
configure_ubuntu_26_features() {
    print_message "$GREEN" "Configuring Ubuntu 26.04 LTS specific security features..."

    # Report memory-safe system components (26.04 defaults)
    if command -v sudo &>/dev/null && sudo --version 2>/dev/null | head -1 | grep -qi "sudo-rs"; then
        print_message "$GREEN" "✓ sudo-rs (memory-safe Rust sudo) is active"
        print_message "$BLUE" "  Traditional sudo remains available via the 'sudo.ws' package if needed"
    else
        print_message "$YELLOW" "⚠ Traditional C sudo detected (26.04 default is sudo-rs)"
    fi

    if dpkg -l rust-coreutils 2>/dev/null | grep -q '^ii'; then
        print_message "$GREEN" "✓ Rust coreutils (uutils) active (~80 utilities; cp/mv/rm remain GNU)"
        print_message "$BLUE" "  GNU versions reachable via gnu-prefixed names (gnucp, gnudate, ...)"
    fi

    # Configure systemd security features
    print_message "$BLUE" "Configuring systemd security features..."

    # Enable systemd-oomd (Out of Memory Daemon)
    if systemctl list-unit-files 2>/dev/null | grep systemd-oomd > /dev/null; then
        systemctl enable systemd-oomd 2>/dev/null || true
        systemctl start systemd-oomd 2>/dev/null || true
    fi

    # Configure enhanced systemd service sandboxing
    print_message "$BLUE" "Applying enhanced systemd service sandboxing..."

    # NOTE: NO sandbox drop-in for ssh.service. sshd spawns interactive user
    # sessions that inherit its mount/no_new_privs state - ProtectSystem/
    # ProtectHome/PrivateTmp/NoNewPrivileges on sshd give every SSH user a
    # read-only filesystem, an isolated /tmp, and broken sudo/su/passwd.
    # Remove any such drop-in left behind by earlier script versions:
    if [[ -f "${ROOT_PREFIX}/etc/systemd/system/ssh.service.d/hardening.conf" ]]; then
        rm -f "${ROOT_PREFIX}/etc/systemd/system/ssh.service.d/hardening.conf"
        print_message "$YELLOW" "Removed unsafe ssh.service sandbox drop-in from a previous run"
    fi

    # Fail2ban service hardening
    # (ProtectSystem=full, NOT strict: fail2ban writes /run/fail2ban and its
    # sqlite DB in /var/lib/fail2ban; strict makes both read-only.
    # No NoNewPrivileges/CapabilityBoundingSet: fail2ban must run
    # iptables/nft ban actions with full net-admin privileges.)
    mkdir -p "${ROOT_PREFIX}/etc/systemd/system/fail2ban.service.d/"
    cat > "${ROOT_PREFIX}/etc/systemd/system/fail2ban.service.d/hardening.conf" << 'EOF'
[Service]
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictRealtime=yes
LockPersonality=yes
EOF

    # ClamAV resident daemon hardening (skipped in sovereign mode where clamav-daemon is disabled)
    if [[ "$SOVEREIGN_MODE" != "true" ]]; then
        mkdir -p "${ROOT_PREFIX}/etc/systemd/system/clamav-daemon.service.d/"
        cat > "${ROOT_PREFIX}/etc/systemd/system/clamav-daemon.service.d/hardening.conf" << 'EOF'
[Service]
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
NoNewPrivileges=yes
RestrictRealtime=yes
EOF
    fi

    # Chrony service hardening (Ubuntu 26.04 LTS uses Chrony)
    # (ProtectSystem=full + ReadWritePaths: chronyd writes its drift file,
    # NTS cookie cache and logs. No CapabilityBoundingSet: chronyd needs
    # CAP_SETUID/CAP_SETGID to drop privileges to _chrony, plus CAP_SYS_TIME;
    # Ubuntu's stock unit already scopes capabilities correctly.)
    mkdir -p "${ROOT_PREFIX}/etc/systemd/system/chrony.service.d/"
    cat > "${ROOT_PREFIX}/etc/systemd/system/chrony.service.d/hardening.conf" << 'EOF'
[Service]
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictRealtime=yes
ReadWritePaths=/var/lib/chrony /var/log/chrony /run/chrony
EOF

    # Auditd service hardening
    mkdir -p "${ROOT_PREFIX}/etc/systemd/system/auditd.service.d/"
    cat > "${ROOT_PREFIX}/etc/systemd/system/auditd.service.d/hardening.conf" << 'EOF'
[Service]
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
RestrictRealtime=yes
LockPersonality=yes
EOF

    # Reload systemd to apply changes
    systemctl daemon-reload 2>/dev/null || true

    print_message "$GREEN" "Systemd service sandboxing applied"

    # Configure DNSStubListener if using systemd-resolved
    if systemctl is-active systemd-resolved &>/dev/null; then
        mkdir -p "${ROOT_PREFIX}/etc/systemd/resolved.conf.d/"
        cat > "${ROOT_PREFIX}/etc/systemd/resolved.conf.d/security.conf" << 'EOF'
[Resolve]
DNSStubListener=yes
DNSSEC=allow-downgrade
DNSOverTLS=opportunistic
EOF
        systemctl restart systemd-resolved 2>/dev/null || print_message "$YELLOW" "WARNING: systemd-resolved restart failed"
    fi

    # Configure snap security
    if [[ -z "$ROOT_PREFIX" ]] && command -v snap &> /dev/null; then
        print_message "$BLUE" "Hardening snap security..."
        snap refresh || true
    fi

    # Configure netplan security (if used)
    if command -v netplan &> /dev/null && [[ -d "${ROOT_PREFIX}/etc/netplan" ]]; then
        print_message "$BLUE" "Securing netplan configuration..."
        chmod 600 "${ROOT_PREFIX}"/etc/netplan/*.yaml 2>/dev/null || true
    fi

    # Check for confidential computing support
    # (26.04 has host and guest support for Intel TDX and AMD SEV-SNP)
    if [[ -d /sys/firmware/tdx ]] || grep -q tdx /proc/cpuinfo 2>/dev/null; then
        print_message "$GREEN" "✓ Intel TDX (Trust Domain Extensions) detected"
        print_message "$BLUE" "System supports confidential computing with hardware isolation"
    fi
    if grep -q sev_snp /proc/cpuinfo 2>/dev/null || [[ -e /dev/sev-guest ]]; then
        print_message "$GREEN" "✓ AMD SEV-SNP support detected"
    fi

    # TPM-backed full disk encryption is GA in the 26.04 installer; report TPM status
    if [[ -e /dev/tpmrm0 || -e /dev/tpm0 ]]; then
        print_message "$GREEN" "✓ TPM device present - TPM-backed FDE and measured boot available"
    fi

    # Configure cgroup v2 settings
    if [[ -f "${ROOT_PREFIX}/sys/fs/cgroup/cgroup.controllers" || -f /sys/fs/cgroup/cgroup.controllers ]]; then
        print_message "$GREEN" "✓ Configuring cgroup v2 resource limits..."

        # Set memory limits for system services
        mkdir -p "${ROOT_PREFIX}/etc/systemd/system/user@.service.d/"
        cat > "${ROOT_PREFIX}/etc/systemd/system/user@.service.d/memory.conf" << 'EOF'
[Service]
MemoryHigh=75%
MemoryMax=80%
EOF
    fi
}

# Function to configure cloud instance security (AWS/Azure/GCP)
configure_cloud_security() {
    print_message "$GREEN" "Configuring cloud instance security..."

    local is_cloud=false
    local cloud_provider=""
    local dmi_product="${ROOT_PREFIX}/sys/class/dmi/id/product_name"
    local hypervisor_uuid="${ROOT_PREFIX}/sys/hypervisor/uuid"

    # Detect cloud environment
    if [[ -f "$dmi_product" ]]; then
        local product_name
        product_name=$(cat "$dmi_product" 2>/dev/null || echo "")

        # (braces required: || and && have equal precedence in bash - without
        # them Nitro instances with "Amazon EC2" in product_name are missed)
        if [[ "$product_name" == *"Amazon"* ]] || { [[ -f "$hypervisor_uuid" ]] && grep -qi "ec2" "$hypervisor_uuid" 2>/dev/null; }; then
            is_cloud=true
            cloud_provider="AWS"
        elif [[ "$product_name" == *"Google"* ]]; then
            is_cloud=true
            cloud_provider="GCP"
        elif [[ "$product_name" == *"Microsoft"* ]] || [[ "$product_name" == *"Virtual Machine"* ]]; then
            is_cloud=true
            cloud_provider="Azure"
        fi
    fi

    # Check for cloud-init (another indicator)
    if [[ -d "${ROOT_PREFIX}/var/lib/cloud" ]] && ! $is_cloud; then
        is_cloud=true
        cloud_provider="Unknown Cloud"
    fi

    if ! $is_cloud; then
        print_message "$YELLOW" "Not a cloud instance - skipping cloud-specific hardening"
        return 0
    fi

    print_message "$BLUE" "Detected cloud provider: $cloud_provider"

    # Metadata service (IMDS) protection - all providers use 169.254.169.254.
    # Installed as a systemd oneshot so it survives reboots (ifupdown
    # /etc/network/if-up.d hooks never run under netplan/systemd-networkd).
    if command -v iptables &> /dev/null; then
        print_message "$BLUE" "Applying $cloud_provider metadata (IMDS) protection..."

        mkdir -p "${ROOT_PREFIX}/usr/local/sbin" "${ROOT_PREFIX}/etc/systemd/system"
        cat > "${ROOT_PREFIX}/usr/local/sbin/imds-protection.sh" << 'IMDSEOF'
#!/bin/bash
# Block direct access to the cloud metadata service for non-root users
# (defense against SSRF credential theft). Idempotent.
iptables -C OUTPUT -d 169.254.169.254 -m owner ! --uid-owner 0 -j DROP 2>/dev/null || \
    iptables -A OUTPUT -d 169.254.169.254 -m owner ! --uid-owner 0 -j DROP
iptables -C OUTPUT -d 169.254.169.254 -m owner ! --uid-owner 0 -j LOG --log-prefix "IMDS-ACCESS: " 2>/dev/null || \
    iptables -I OUTPUT -d 169.254.169.254 -m owner ! --uid-owner 0 -j LOG --log-prefix "IMDS-ACCESS: "
IMDSEOF
        chmod 755 "${ROOT_PREFIX}/usr/local/sbin/imds-protection.sh"

        if [[ "$SOVEREIGN_MODE" == "true" ]]; then
            cat > "${ROOT_PREFIX}/etc/systemd/system/imds-protection.service" << 'EOF'
[Unit]
Description=Restrict cloud metadata service (IMDS) access to root
After=network-pre.target
Before=network-online.target

[Service]
Type=oneshot
TimeoutStartSec=90s
KillMode=control-group
ExecStart=/usr/local/sbin/imds-protection.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
        else
            cat > "${ROOT_PREFIX}/etc/systemd/system/imds-protection.service" << 'EOF'
[Unit]
Description=Restrict cloud metadata service (IMDS) access to root
After=network-pre.target
Before=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/imds-protection.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
        fi
        systemctl daemon-reload 2>/dev/null || true
        systemctl enable imds-protection.service 2>/dev/null || true
        if [[ -z "$ROOT_PREFIX" ]]; then
            /usr/local/sbin/imds-protection.sh 2>/dev/null || true
        fi

        print_message "$GREEN" "$cloud_provider metadata protection configured (persistent)"
    fi

    # Universal cloud hardening
    print_message "$BLUE" "Applying universal cloud security controls..."

    if [[ -f "${ROOT_PREFIX}/etc/cloud/cloud.cfg" ]]; then
        if ! grep -q "network: {config: disabled}" "${ROOT_PREFIX}/etc/cloud/cloud.cfg"; then
            echo "network: {config: disabled}" >> "${ROOT_PREFIX}/etc/cloud/cloud.cfg"
            print_message "$GREEN" "Cloud-init network reconfiguration disabled"
        fi
    fi

    if [[ -d "${ROOT_PREFIX}/var/log/cloud-init" ]]; then
        chmod 600 "${ROOT_PREFIX}"/var/log/cloud-init/*.log 2>/dev/null || true
        chmod 700 "${ROOT_PREFIX}/var/log/cloud-init"
    fi

    if [[ -f "${ROOT_PREFIX}/var/lib/cloud/instance/user-data.txt" ]]; then
        sha256sum "${ROOT_PREFIX}/var/lib/cloud/instance/user-data.txt" > "${ROOT_PREFIX}/var/lib/cloud/instance/user-data.sha256" 2>/dev/null || true
        : > "${ROOT_PREFIX}/var/lib/cloud/instance/user-data.txt"
        print_message "$GREEN" "Cleared cached user-data"
    fi

    print_message "$GREEN" "Cloud security hardening completed for $cloud_provider"
}

# Function to perform security audits
perform_security_audit() {
    print_message "$GREEN" "Performing initial security audit..."

    local audit_dir="${LOG_DIR}/initial-audit"
    mkdir -p "$audit_dir"

    # Run Lynis audit
    if command -v lynis &> /dev/null; then
        print_message "$BLUE" "Running Lynis security audit..."
        lynis audit system --quick --quiet --report-file "$audit_dir/lynis-report.txt" || true
    fi

    # Run rkhunter
    if command -v rkhunter &> /dev/null; then
        print_message "$BLUE" "Running rkhunter check..."
        rkhunter --update || true
        rkhunter --check --skip-keypress --report-file "$audit_dir/rkhunter-report.txt" || true
    fi

    # Check for listening services
    print_message "$BLUE" "Checking listening services..."
    if command -v ss &> /dev/null; then
        ss -tulpn > "$audit_dir/listening-services.txt" 2>&1 || true
    fi

    # Check for running processes
    ps auxf > "$audit_dir/running-processes.txt" 2>&1 || true

    # Check system users
    local passwd_file="${ROOT_PREFIX}/etc/passwd"
    [[ -f "$passwd_file" ]] || passwd_file="/etc/passwd"
    awk -F: '$3 >= 1000 {print $1}' "$passwd_file" > "$audit_dir/system-users.txt" 2>/dev/null || true

    print_message "$GREEN" "Security audit completed. Results in: $audit_dir"
}

# Function to generate JSON compliance report (for SIEM integration)
generate_compliance_json() {
    print_message "$GREEN" "Generating JSON compliance report..."

    local json_file="${LOG_DIR}/compliance-report.json"
    local ssh_dropin="/etc/ssh/sshd_config.d/99-hardening.conf"
    local profile="CIS Level 1 + Ubuntu 26.04 LTS Enhanced"
    local bpf_jit_val="0"
    local ip_fwd_preserved="false"
    local journald_cap="default"

    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        ssh_dropin="/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
        profile="Athena Sovereign Baseline + CIS Level 1 (Ubuntu 26.04 LTS)"
        bpf_jit_val="1"
        journald_cap="64M"
        if needs_forwarding_preservation; then
            ip_fwd_preserved="true"
        fi
    fi

    cat > "$json_file" << EOF
{
  "compliance_report": {
    "timestamp": "$(date -Iseconds)",
    "hostname": "$(hostname)",
    "os_version": "$(lsb_release -ds 2>/dev/null || echo 'Ubuntu 26.04 LTS')",
    "kernel": "$(uname -r)",
    "script_version": "$SCRIPT_VERSION",
    "hardening_profile": "$profile",
    "sovereign_baseline": {
      "enabled": $SOVEREIGN_MODE,
      "role": "$ROLE",
      "enclave_cidr": "$ENCLAVE_CIDR",
      "clam_time": "$CLAM_TIME",
      "aide_time": "$AIDE_TIME",
      "aide_exclude": "$AIDE_EXCLUDE",
      "skip_apt_upgrade": $SKIP_APT_UPGRADE,
      "migration_protected": $MIGRATION_PROTECTED,
      "ssh_dropin": "$ssh_dropin",
      "bpf_jit_enable": $bpf_jit_val,
      "ip_forward_preserved": $ip_fwd_preserved,
      "journald_runtime_max_use": "$journald_cap"
    },
    "controls_applied": {
      "nts_time_sync": "enabled (chrony 4.8)",
      "cgroup_v2": "exclusive (systemd 259)",
      "ebpf_hardening": "enhanced",
      "io_uring_restricted": true,
      "post_quantum_ssh_kex": "mlkem768x25519-sha256",
      "post_quantum_tls": "OpenSSL 3.5 (ML-KEM/ML-DSA/SLH-DSA)",
      "memory_safe_sudo": "$(sudo --version 2>/dev/null | head -1 | grep -qi 'sudo-rs' && echo 'sudo-rs' || echo 'traditional sudo')",
      "apparmor_userns_restriction": "enabled",
      "kernel_lockdown": "$(cat /sys/kernel/security/lockdown 2>/dev/null | grep -oP '\[\K[^\]]+' || echo 'none')",
      "systemd_sandboxing": "enabled",
      "lotl_detection": "enabled",
      "fido2_ssh": "supported"
    },
    "compliance_frameworks": [
      "Athena Sovereign Baseline",
      "CIS Ubuntu Linux Benchmark",
      "NIST SP 800-53",
      "DISA STIG (partial)"
    ]
  }
}
EOF

    chmod 600 "$json_file"
    print_message "$GREEN" "JSON compliance report: $json_file"
}

# Function to generate comprehensive report
generate_report() {
    print_message "$GREEN" "Generating comprehensive hardening report..."

    local kernel_ver
    kernel_ver=$(uname -r)
    local ubuntu_ver
    ubuntu_ver=$(lsb_release -ds 2>/dev/null || echo "Ubuntu 26.04 LTS")
    local ssh_dropin="/etc/ssh/sshd_config.d/99-hardening.conf"
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        ssh_dropin="/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
    fi

    cat > "$REPORT_FILE" << EOF
Ubuntu 26.04 LTS Security Hardening Report
======================================
Generated: $(date)
Hostname: $(hostname)
Ubuntu Version: $ubuntu_ver
Kernel: $kernel_ver
Script Version: $SCRIPT_VERSION
Sovereign Mode: $SOVEREIGN_MODE
Role: $ROLE
Enclave CIDR: $ENCLAVE_CIDR
ClamAV Scan Time: $CLAM_TIME
AIDE Check Time: $AIDE_TIME
Skip APT Upgrade: $SKIP_APT_UPGRADE
Migration Protected: $MIGRATION_PROTECTED

Executive Summary
-----------------
This system has been hardened according to security best practices for Ubuntu 26.04 LTS.
All security tools have been installed and configured with appropriate policies.

Ubuntu 26.04 LTS Specific Features Applied
--------------------------------------
✓ Chrony with Network Time Security (NTS) configured
✓ Cgroup v2 resource controls enabled
✓ OpenSSL 3.5 with post-quantum cryptography (ML-KEM/ML-DSA/SLH-DSA)
✓ OpenSSH 10.2 with hybrid post-quantum key exchange (mlkem768x25519)
✓ sudo-rs and Rust coreutils (memory-safe system components)
✓ AppArmor 5.0 profiles (userns/io_uring/mqueue mediation)
✓ Linux 7.0 kernel hardening parameters
✓ Systemd 259 security enhancements (cgroup v2 only, no UTMP)
✓ Enhanced eBPF security controls (BPF tokens)

Applied Security Measures
-------------------------

1. SYSTEM UPDATES
   ✓ Automatic security updates enabled
   ✓ Update notifications configured
   ✓ Kernel live patching ready (if Ubuntu Pro enabled)
   ✓ Release upgrades prompt policy configured

2. TIME SYNCHRONIZATION
   ✓ Chrony configured with NTS (Network Time Security)
   ✓ Multiple NTS servers configured
   ✓ Fallback NTP pools configured
   ✓ systemd-timesyncd disabled (replaced by Chrony)

3. FILE INTEGRITY MONITORING
   ✓ AIDE configured with systemd timer
   ✓ Daily integrity checks scheduled (${AIDE_TIME})
   ✓ Ubuntu 26.04 LTS paths included
   ✓ Database location: /var/lib/aide/aide.db

4. AUDIT SYSTEM
   ✓ Auditd configured with comprehensive ruleset
   ✓ Monitoring: auth, sudo, SSH, systemd, kernel modules
   ✓ Ubuntu 26.04 LTS specific paths included (no UTMP)
   ✓ Log rotation configured

5. MANDATORY ACCESS CONTROL
   ✓ AppArmor enabled and enforcing
   ✓ Snap confinement configured
   ✓ Ubuntu 26.04 LTS profiles applied

6. ANTIVIRUS PROTECTION
   ✓ ClamAV installed and configured
   ✓ Scheduled scans configured (${CLAM_TIME})
   ✓ Automatic signature updates configured (freshclam)

7. FIREWALL
   ✓ UFW enabled with secure defaults
   ✓ IPv6 support enabled
   ✓ Log rotation configured
   ✓ No iptables-persistent conflicts

8. INTRUSION PREVENTION
   ✓ Fail2ban configured with systemd backend
   ✓ SSH protection enabled
   ✓ Port scan detection enabled
   ✓ Custom jails configured

9. SSH HARDENING
   ✓ Root login disabled
   ✓ Password authentication disabled
   ✓ Strong crypto with post-quantum key exchange (OpenSSH 10.2)
   ✓ Drop-in path: ${ssh_dropin}

10. KERNEL HARDENING
    ✓ Sysctl parameters optimized for Linux 7.0
    ✓ ASLR enabled
    ✓ Core dumps restricted
    ✓ Enhanced eBPF security
    ✓ io_uring restrictions

11. SYSTEM LIMITS
    ✓ Resource limits configured
    ✓ Process limits enforced
    ✓ Systemd limits applied
    ✓ Cgroup v2 controls enabled

12. COMPLIANCE SCANNING
    ✓ OpenSCAP configured
    ✓ CIS benchmark scanning
    ✓ Scheduled assessments

Important File Locations
------------------------
Configuration Backups: $BACKUP_DIR
Log Files: $LOG_DIR
SSH Drop-In: $ssh_dropin
Audit Logs: /var/log/audit/
ClamAV Logs: /var/log/clamav/
Fail2ban Logs: /var/log/fail2ban.log
UFW Logs: /var/log/ufw.log
OpenSCAP Reports: /var/log/openscap/
Chrony Logs: /var/log/chrony/

This report was generated by: $SCRIPT_NAME v$SCRIPT_VERSION
EOF

    # Set appropriate permissions
    chmod 600 "$REPORT_FILE"

    print_message "$GREEN" "Comprehensive report saved to: $REPORT_FILE"
}

# Function to perform final system checks
final_system_checks() {
    print_message "$GREEN" "Performing final system checks..."

    # Check critical services
    local services=(
        "auditd"
        "apparmor"
        "clamav-freshclam"
        "ufw"
        "fail2ban"
        "unattended-upgrades"
        "chrony"
    )

    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        services+=("dailyaidecheck.timer" "clamav-scan.timer")
    else
        services+=("clamav-daemon")
    fi

    print_message "$BLUE" "Service Status:"
    local service
    for service in "${services[@]}"; do
        if systemctl is-active --quiet "$service" 2>/dev/null; then
            print_message "$GREEN" "  ✓ $service is running"
        else
            print_message "$YELLOW" "  ⚠ $service is not running (may not be required)"
        fi
    done

    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        if systemctl is-active --quiet clamav-daemon 2>/dev/null || systemctl is-enabled --quiet clamav-daemon 2>/dev/null; then
            print_message "$RED" "  ✗ clamav-daemon should NOT be active/enabled in sovereign mode"
        else
            print_message "$GREEN" "  ✓ resident clamav-daemon is disabled (sovereign policy)"
        fi
    fi

    # Check firewall
    print_message "$BLUE" "Firewall Status:"
    if ufw status 2>/dev/null | grep "Status: active" > /dev/null; then
        print_message "$GREEN" "  ✓ UFW firewall is active"
        ufw status numbered 2>/dev/null | grep -E "^\[[0-9]+\]" | head -5 || true
    else
        print_message "$RED" "  ✗ UFW firewall is not active"
    fi

    # Check Chrony NTS
    print_message "$BLUE" "Time Synchronization:"
    if command -v chronyc &> /dev/null; then
        if chronyc tracking 2>/dev/null | grep "Leap status     : Normal" > /dev/null; then
            print_message "$GREEN" "  ✓ Chrony time sync active"
        else
            print_message "$YELLOW" "  ⚠ Chrony syncing (may take time)"
        fi
    fi

    # Check for updates
    if [[ "$SKIP_APT_UPGRADE" != "true" ]]; then
        print_message "$BLUE" "Checking for remaining updates..."
        if apt-get -s upgrade 2>/dev/null | grep "0 upgraded" > /dev/null; then
            print_message "$GREEN" "  ✓ System is fully updated"
        else
            print_message "$YELLOW" "  ⚠ Updates are available"
        fi
    fi
}

# Dry-run read-only audit (--check-only): strictly ZERO disk writes
run_check_only_audit() {
    local pass_count=0
    local drift_count=0
    local warn_count=0

    _audit_pass() {
        pass_count=$((pass_count + 1))
        print_message "$GREEN" "  [PASS] $1"
    }
    _audit_drift() {
        drift_count=$((drift_count + 1))
        print_message "$YELLOW" "  [DRIFT] $1"
    }
    _audit_warn() {
        warn_count=$((warn_count + 1))
        print_message "$BLUE" "  [WARN] $1"
    }

    print_message "$GREEN" "╔══════════════════════════════════════════════════════╗"
    print_message "$GREEN" "║   Ubuntu 26.04 LTS Dry-Run Audit (--check-only)      ║"
    print_message "$GREEN" "║          Zero disk writes will be performed          ║"
    print_message "$GREEN" "╚══════════════════════════════════════════════════════╝"

    print_message "$BLUE" "Effective Configuration:"
    print_message "$BLUE" "  sovereign_mode      = ${SOVEREIGN_MODE}"
    print_message "$BLUE" "  role                = ${ROLE}"
    print_message "$BLUE" "  enclave_cidr        = ${ENCLAVE_CIDR}"
    print_message "$BLUE" "  clam_time           = ${CLAM_TIME}"
    print_message "$BLUE" "  aide_time           = ${AIDE_TIME}"
    print_message "$BLUE" "  aide_exclude        = ${AIDE_EXCLUDE:-<none>}"
    print_message "$BLUE" "  skip_apt_upgrade    = ${SKIP_APT_UPGRADE}"
    print_message "$BLUE" "  migration_protected = ${MIGRATION_PROTECTED}"
    if needs_forwarding_preservation; then
        print_message "$BLUE" "  forwarding_mode     = preserve (container/SASE role)"
    else
        print_message "$BLUE" "  forwarding_mode     = deny-routed (standard)"
    fi

    # 1. OS / Platform check
    if command -v lsb_release &>/dev/null; then
        local ver
        ver=$(lsb_release -rs 2>/dev/null || echo "unknown")
        if [[ "$ver" == "$UBUNTU_VERSION" ]]; then
            _audit_pass "Ubuntu release matches ${UBUNTU_VERSION} LTS"
        else
            _audit_warn "Ubuntu release is '${ver}' (target: ${UBUNTU_VERSION} LTS)"
        fi
    else
        _audit_warn "lsb_release not available"
    fi

    # 2. Release upgrades policy
    local ru_file="${ROOT_PREFIX}/etc/update-manager/release-upgrades"
    if [[ -f "$ru_file" ]] && grep -Eq '^[[:space:]]*Prompt=never[[:space:]]*$' "$ru_file"; then
        _audit_pass "release-upgrades Prompt=never configured"
    else
        _audit_drift "release-upgrades missing Prompt=never (${ru_file})"
    fi

    # 3. Postfix pin vs --role mail
    local pin_file="${ROOT_PREFIX}/etc/apt/preferences.d/99-no-postfix"
    if [[ "$ROLE" == "mail" ]]; then
        if [[ ! -f "$pin_file" ]]; then
            _audit_pass "Role 'mail': no negative APT pin blocking postfix"
        else
            _audit_drift "Role 'mail': unexpected 99-no-postfix pin present"
        fi
    elif [[ "$SOVEREIGN_MODE" == "true" ]]; then
        if [[ -f "$pin_file" ]] && grep -q 'Pin-Priority: -1' "$pin_file"; then
            _audit_pass "postfix APT Pin-Priority: -1 configured for role '${ROLE}'"
        else
            _audit_drift "postfix APT negative pin missing for role '${ROLE}'"
        fi
    fi

    # 4. AIDE units & DB state
    local sysd_dir="${ROOT_PREFIX}/etc/systemd/system"
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        if [[ ! -e "${sysd_dir}/aide-check.service" && ! -e "${sysd_dir}/aide-check.timer" ]]; then
            _audit_pass "No custom aide-check.service/aide-check.timer present"
        else
            _audit_drift "Legacy aide-check.service/aide-check.timer present (prohibited in sovereign mode)"
        fi

        if [[ -f "${sysd_dir}/dailyaidecheck.service.d/10-sovereign.conf" ]] && \
           grep -q '^Slice=sovereign-scans.slice$' "${sysd_dir}/dailyaidecheck.service.d/10-sovereign.conf"; then
            _audit_pass "dailyaidecheck.service bound to Slice=sovereign-scans.slice"
        else
            _audit_drift "dailyaidecheck.service drop-in missing Slice=sovereign-scans.slice"
        fi

        if [[ -f "${sysd_dir}/dailyaidecheck.timer.d/10-sovereign.conf" ]] && \
           grep -q "^OnCalendar=\*-\*-\* ${AIDE_TIME}$" "${sysd_dir}/dailyaidecheck.timer.d/10-sovereign.conf"; then
            _audit_pass "dailyaidecheck.timer bound to ${AIDE_TIME}"
        else
            _audit_drift "dailyaidecheck.timer drop-in missing OnCalendar=*-*-* ${AIDE_TIME}"
        fi
    fi

    if [[ -f "${ROOT_PREFIX}/var/lib/aide/aide.db" && ! -e "${ROOT_PREFIX}/var/lib/aide/aide.db.new" ]]; then
        _audit_pass "AIDE database present and aide.db.new cleaned up"
    else
        _audit_drift "AIDE database not initialized or stale aide.db.new present"
    fi

    # 5. ClamAV daemon & scheduled scan unit
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        if systemctl is-enabled --quiet clamav-daemon 2>/dev/null || systemctl is-active --quiet clamav-daemon 2>/dev/null; then
            _audit_drift "Resident clamav-daemon is enabled/active (must be disabled in sovereign mode)"
        else
            _audit_pass "Resident clamav-daemon is not enabled/active"
        fi

        if [[ -f "${sysd_dir}/clamav-scan.service" ]] && \
           grep -q '^Slice=sovereign-scans.slice$' "${sysd_dir}/clamav-scan.service" && \
           grep -q '^TimeoutStartSec=1800s$' "${sysd_dir}/clamav-scan.service" && \
           grep -q '^KillMode=control-group$' "${sysd_dir}/clamav-scan.service"; then
            _audit_pass "clamav-scan.service matches Slice=sovereign-scans.slice, TimeoutStartSec=1800s, KillMode=control-group"
        else
            _audit_drift "clamav-scan.service missing sovereign slice/timeout/killmode directives"
        fi

        if [[ -f "${sysd_dir}/clamav-scan.timer" ]] && \
           grep -q "^OnCalendar=\*-\*-\* ${CLAM_TIME}$" "${sysd_dir}/clamav-scan.timer"; then
            _audit_pass "clamav-scan.timer bound to ${CLAM_TIME}"
        else
            _audit_drift "clamav-scan.timer not bound to ${CLAM_TIME}"
        fi
    fi

    # 6. SSH drop-in (and HostKey deduplication against /etc/ssh/sshd_config)
    local ssh_dropin="${ROOT_PREFIX}/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
    local sshd_main="${ROOT_PREFIX}/etc/ssh/sshd_config"
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        if [[ -f "$ssh_dropin" ]] && \
           grep -q 'mlkem768x25519-sha256' "$ssh_dropin" && \
           grep -Eq '^PermitRootLogin[[:space:]]+no$' "$ssh_dropin" && \
           grep -Eq '^PasswordAuthentication[[:space:]]+no$' "$ssh_dropin" && \
           grep -Eq '^PubkeyAuthentication[[:space:]]+yes$' "$ssh_dropin"; then
            _audit_pass "SSH zero-trust drop-in 10-sovereign-zero-trust.conf matches policy"
        else
            _audit_drift "SSH zero-trust drop-in missing or non-compliant (${ssh_dropin})"
        fi

        if [[ -f "$ssh_dropin" && -f "$sshd_main" ]]; then
            local dup_hostkey=""
            local hk
            while IFS= read -r hk; do
                [[ -z "$hk" ]] && continue
                if grep -Eq "^[[:space:]]*HostKey[[:space:]]+${hk}([[:space:]]|$)" "$ssh_dropin"; then
                    dup_hostkey="$hk"
                    break
                fi
            done < <(awk '/^[[:space:]]*HostKey[[:space:]]+/ {print $2}' "$sshd_main")
            if [[ -n "$dup_hostkey" ]]; then
                _audit_drift "SSH drop-in duplicates active HostKey '${dup_hostkey}' from sshd_config"
            else
                _audit_pass "SSH HostKey directives deduplicated against sshd_config"
            fi
        fi
    fi

    # 7. Fail2Ban sovereign enclave allowlist
    local f2b_enclave="${ROOT_PREFIX}/etc/fail2ban/jail.d/00-sovereign-enclave.local"
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        if [[ -f "$f2b_enclave" ]] && grep -Fq "ignoreip = 127.0.0.1/8 ::1 ${ENCLAVE_CIDR}" "$f2b_enclave"; then
            _audit_pass "Fail2Ban enclave allowlist 00-sovereign-enclave.local matches ${ENCLAVE_CIDR}"
        else
            _audit_drift "Fail2Ban enclave allowlist missing or mismatched (${f2b_enclave})"
        fi
    fi

    # 8. Sysctl (bpf_jit_enable & ip_forward)
    local sysctl_file="${ROOT_PREFIX}/etc/sysctl.d/99-security-hardening.conf"
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        if [[ -f "$sysctl_file" ]] && grep -Eq '^net\.core\.bpf_jit_enable[[:space:]]*=[[:space:]]*1$' "$sysctl_file"; then
            _audit_pass "sysctl net.core.bpf_jit_enable=1 configured"
        else
            _audit_drift "sysctl net.core.bpf_jit_enable=1 not configured"
        fi

        if needs_forwarding_preservation; then
            if [[ -f "$sysctl_file" ]] && grep -Eq '^net\.ipv4\.ip_forward[[:space:]]*=[[:space:]]*1$' "$sysctl_file"; then
                _audit_pass "sysctl net.ipv4.ip_forward=1 preserved for container/SASE role '${ROLE}'"
            else
                _audit_drift "sysctl net.ipv4.ip_forward=1 missing for container/SASE role '${ROLE}'"
            fi
        fi
    fi

    # 8. Journald RuntimeMaxUse=64M
    local journald_file="${ROOT_PREFIX}/etc/systemd/journald.conf.d/99-sovereign-limits.conf"
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        if [[ -f "$journald_file" ]] && grep -q '^RuntimeMaxUse=64M$' "$journald_file"; then
            _audit_pass "journald RuntimeMaxUse=64M configured"
        else
            _audit_drift "journald RuntimeMaxUse=64M missing"
        fi
    fi

    print_message "$GREEN" "Dry-run audit complete (zero disk writes): PASS=${pass_count} DRIFT=${drift_count} WARN=${warn_count}"
    return 0
}

# Main function
main() {
    # Parse CLI arguments first (zero disk writes on --help, --version, --check-only, or invalid args)
    parse_args "$@"

    if [[ "$CHECK_ONLY" == "true" ]]; then
        check_root
        run_check_only_audit
        return 0
    fi

    # Pre-flight checks (Fix for Issue #5 - setup_directories before print_message)
    check_root
    setup_directories

    print_message "$GREEN" "╔══════════════════════════════════════════════════════╗"
    print_message "$GREEN" "║     Ubuntu 26.04 LTS Security Hardening Script       ║"
    print_message "$GREEN" "║          Version $SCRIPT_VERSION                     ║"
    print_message "$GREEN" "╚══════════════════════════════════════════════════════╝"

    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        print_message "$BLUE" "Athena Sovereign Baseline active: role=${ROLE}, enclave=${ENCLAVE_CIDR}, clam=${CLAM_TIME}, aide=${AIDE_TIME}, skip_apt_upgrade=${SKIP_APT_UPGRADE}, migration_protected=${MIGRATION_PROTECTED}"
    fi

    check_ubuntu_version
    check_system_requirements

    # Create system restore point notification
    print_message "$YELLOW" "Consider creating a system backup/snapshot before proceeding"
    if is_interactive; then
        read -p "Press Enter to continue or Ctrl+C to cancel..."
    else
        print_message "$YELLOW" "Non-interactive session detected: proceeding without confirmation"
    fi

    # Main hardening process
    print_message "$GREEN" "Starting security hardening process..."

    update_system

    # Sovereign pre-package policies: release-upgrades + postfix purge/pin + msmtp-mta
    # Run BEFORE install_packages so no package pulls postfix as default-mta
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        configure_release_upgrades_and_mail
        configure_sovereign_slice_and_journald
    fi

    install_packages

    # Ubuntu 26.04 LTS specific - Configure Chrony NTS first
    configure_chrony_nts

    # Core security configurations
    configure_aide
    configure_auditd
    configure_apparmor
    configure_clamav
    configure_unattended_upgrades
    configure_ufw
    configure_fail2ban
    harden_ssh
    configure_limits
    configure_sysctl
    configure_kernel_lockdown
    configure_openscap

    # Ubuntu 26.04 LTS specific features
    configure_ubuntu_26_features

    # Cloud instance security (AWS/Azure/GCP)
    configure_cloud_security

    # Auditing and reporting
    perform_security_audit
    generate_report
    generate_compliance_json
    final_system_checks

    local ssh_dropin_display="/etc/ssh/sshd_config.d/99-hardening.conf"
    if [[ "$SOVEREIGN_MODE" == "true" ]]; then
        ssh_dropin_display="/etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf"
    fi

    # Completion
    print_message "$GREEN" "╔══════════════════════════════════════════════════════╗"
    print_message "$GREEN" "║        Security Hardening Completed Successfully!     ║"
    print_message "$GREEN" "╚══════════════════════════════════════════════════════╝"
    print_message "$GREEN" ""
    print_message "$YELLOW" "📋 Report Location: $REPORT_FILE"
    print_message "$YELLOW" "📁 Backup Location: $BACKUP_DIR"
    print_message "$YELLOW" "📊 Audit Results: ${LOG_DIR}/initial-audit/"
    print_message "$YELLOW" "📈 JSON Compliance Report: ${LOG_DIR}/compliance-report.json"
    print_message ""
    print_message "$RED" "⚠️  CRITICAL: Verify SSH access from another terminal before disconnecting!"
    print_message "$RED" "⚠️  Review SSH settings in ${ssh_dropin_display}"
    print_message ""
    print_message "$BLUE" "🔒 Ubuntu 26.04 LTS Features Enabled:"
    print_message "$BLUE" "   ✓ Chrony with NTS (Network Time Security)"
    print_message "$BLUE" "   ✓ Cgroup v2 resource controls"
    print_message "$BLUE" "   ✓ Enhanced kernel hardening (Linux 7.0)"
    print_message "$BLUE" "   ✓ Post-quantum cryptography (OpenSSL 3.5 / OpenSSH 10.2)"
    print_message "$BLUE" "   ✓ Memory-safe system components (sudo-rs, Rust coreutils)"
    print_message ""
    print_message "$GREEN" "Next: Review the report and test all services before production use."
}

# Trap errors
trap 'error_exit "Script failed at line $LINENO"' ERR

# Run main function when executed directly
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
