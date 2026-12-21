#!/usr/bin/env python3
"""Athena Sovereign Baseline contract and --check-only unit test harness.

Compatible with both ``python3 -m unittest`` and ``pytest`` (with JUnit XML
export for SonarQube CI, e.g. ``pytest --junitxml=test-results/junit.xml``).
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HARDENING_SCRIPT = REPO_ROOT / "ubuntu-hardening-26-04.sh"
CLI_ENTRYPOINT = REPO_ROOT / "bin" / "athena-harden"
BASH_E2E_SUITE = REPO_ROOT / "tests" / "test_sovereign_baseline.sh"

VALID_ROLES = (
    "standard",
    "mail",
    "nextcloud",
    "buildmaster",
    "silo",
    "grc",
    "mfa",
    "web",
    "iac",
)
CONTAINER_SASE_ROLES = {
    "nextcloud",
    "buildmaster",
    "silo",
    "grc",
    "mfa",
    "web",
    "iac",
}
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", text)


def snapshot_tree(root: Path) -> list[tuple[str, int, int]]:
    """Return a deterministic (relative_path, size, mtime_ns) snapshot of root."""
    entries: list[tuple[str, int, int]] = []
    for path in sorted(root.rglob("*")):
        st = path.lstat()
        entries.append((str(path.relative_to(root)), st.st_size, st.st_mtime_ns))
    return entries


def make_mock_bin(mock_dir: Path, *, ubuntu_version: str = "26.04") -> None:
    """Create read-only mock system binaries for deterministic --check-only runs."""
    mock_dir.mkdir(parents=True, exist_ok=True)

    lsb = mock_dir / "lsb_release"
    lsb.write_text(
        "#!/bin/bash\n"
        'case "${1:-}" in\n'
        f'  -rs) echo "{ubuntu_version}" ;;\n'
        '  -cs) echo "resolute" ;;\n'
        f'  -ds) echo "Ubuntu {ubuntu_version} LTS" ;;\n'
        f'  *) echo "Ubuntu {ubuntu_version} LTS" ;;\n'
        "esac\n",
        encoding="utf-8",
    )

    systemctl = mock_dir / "systemctl"
    systemctl.write_text(
        "#!/bin/bash\n"
        'case "${1:-}" in\n'
        "  is-enabled|is-active) exit 3 ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        encoding="utf-8",
    )

    for binary in (lsb, systemctl):
        binary.chmod(binary.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def run_cmd(
    args: list[str],
    *,
    root_dir: Path | None = None,
    mock_bin: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if root_dir is not None:
        env["HARDENING_ROOT_DIR"] = str(root_dir)
    else:
        env.pop("HARDENING_ROOT_DIR", None)
    if mock_bin is not None:
        env["PATH"] = f"{mock_bin}:{env.get('PATH', '')}"

    return subprocess.run(
        args,
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )


class TestStaticQualityAndHygiene(unittest.TestCase):
    """Verify shellcheck, bash syntax, executable bits, and repository hygiene."""

    def test_bash_syntax_valid(self) -> None:
        for script in (HARDENING_SCRIPT, CLI_ENTRYPOINT):
            res = run_cmd(["bash", "-n", str(script)])
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script}: {res.stderr}")

    def test_shellcheck_warning_clean(self) -> None:
        shellcheck = shutil.which("shellcheck")
        if shellcheck is None:
            self.skipTest("shellcheck not installed in PATH")
        for script in (HARDENING_SCRIPT, CLI_ENTRYPOINT):
            res = run_cmd([shellcheck, "-S", "warning", str(script)])
            self.assertEqual(
                res.returncode,
                0,
                f"shellcheck -S warning failed on {script.name}:\n{res.stdout}\n{res.stderr}",
            )

    def test_repo_hygiene_and_gitignore(self) -> None:
        self.assertFalse((REPO_ROOT / ".DS_Store").exists(), ".DS_Store must be removed")
        gitignore_lines = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        for entry in (".DS_Store", "*.bak", "build-evidence/"):
            self.assertIn(entry, gitignore_lines, f"{entry} missing from .gitignore")


class TestStrictCliValidation(unittest.TestCase):
    """Verify strict non-interactive CLI argument parsing and validation."""

    def test_help_and_version(self) -> None:
        for cmd in (
            ["bash", str(HARDENING_SCRIPT), "--help"],
            ["bash", str(HARDENING_SCRIPT), "--version"],
            [str(CLI_ENTRYPOINT), "--help"],
            [str(CLI_ENTRYPOINT), "--version"],
        ):
            res = run_cmd(cmd)
            self.assertEqual(res.returncode, 0, f"{cmd} failed: {res.stderr}")

    def test_rejects_invalid_arguments(self) -> None:
        invalid_cases = [
            ["--unknown-flag"],
            ["--role", "invalid"],
            ["--role"],
            ["--enclave-cidr", "300.70.83.0/24"],
            ["--enclave-cidr", "100.70.83.0/33"],
            ["--enclave-cidr", "100.70.83.0"],
            ["--clam-time", "24:00:00"],
            ["--clam-time", "03:60:00"],
            ["--clam-time", "03:00"],
            ["--aide-time", "99:00:00"],
            ["--aide-exclude", "relative/path"],
            ["--aide-exclude", "/srv/ok;/tmp/bad"],
            ["--aide-exclude", ""],
        ]
        for extra_args in invalid_cases:
            with self.subTest(args=extra_args):
                res = run_cmd(["bash", str(HARDENING_SCRIPT), "--sovereign-mode", *extra_args, "--check-only"])
                self.assertEqual(res.returncode, 2, f"Expected exit 2 for {extra_args}, got {res.returncode}")
                self.assertIn("ERROR:", res.stderr)

    def test_flag_equals_syntax_and_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp) / "rootfs"
            mock_bin = Path(tmp) / "mockbin"
            root_dir.mkdir()
            make_mock_bin(mock_bin)

            res = run_cmd(
                [
                    str(CLI_ENTRYPOINT),
                    "--role=web",
                    "--enclave-cidr=100.70.99.0/24",
                    "--clam-time=01:30:00",
                    "--aide-time=05:45:00",
                    "--aide-exclude=/srv/data,/var/lib/app",
                    "--migration-protected",
                    "--no-skip-apt-upgrade",
                    "--check-only",
                ],
                root_dir=root_dir,
                mock_bin=mock_bin,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            out = strip_ansi(res.stdout)
            self.assertIn("sovereign_mode      = true", out)
            self.assertIn("role                = web", out)
            self.assertIn("enclave_cidr        = 100.70.99.0/24", out)
            self.assertIn("clam_time           = 01:30:00", out)
            self.assertIn("aide_time           = 05:45:00", out)
            self.assertIn("aide_exclude        = /srv/data,/var/lib/app", out)
            self.assertIn("skip_apt_upgrade    = false", out)
            self.assertIn("migration_protected = true", out)
            self.assertEqual(snapshot_tree(root_dir), [], "--check-only must perform zero disk writes")


class TestCheckOnlyContract(unittest.TestCase):
    """Verify --check-only dry-run audit behavior and strict zero-disk-write guarantee."""

    def test_zero_disk_writes_across_all_roles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp) / "empty-rootfs"
            mock_bin = Path(tmp) / "mockbin"
            root_dir.mkdir()
            make_mock_bin(mock_bin)

            for role in VALID_ROLES:
                with self.subTest(role=role):
                    res = run_cmd(
                        [
                            str(CLI_ENTRYPOINT),
                            "--role",
                            role,
                            "--clam-time",
                            "02:15:00",
                            "--aide-time",
                            "04:30:00",
                            "--check-only",
                        ],
                        root_dir=root_dir,
                        mock_bin=mock_bin,
                    )
                    self.assertEqual(res.returncode, 0, f"role={role} failed: {res.stderr}")
                    out = strip_ansi(res.stdout)
                    self.assertIn("sovereign_mode      = true", out)
                    self.assertIn(f"role                = {role}", out)
                    self.assertIn("enclave_cidr        = 100.70.83.0/24", out)
                    self.assertIn("skip_apt_upgrade    = true", out)
                    self.assertIn("Dry-run audit complete (zero disk writes)", out)
                    if role in CONTAINER_SASE_ROLES:
                        self.assertIn("forwarding_mode     = preserve (container/SASE role)", out)
                    else:
                        self.assertIn("forwarding_mode     = deny-routed (standard)", out)

            self.assertEqual(
                snapshot_tree(root_dir),
                [],
                "--check-only wrote unexpected files into sandbox rootfs",
            )

    def test_compliant_rootfs_reports_zero_drift_and_detects_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp) / "rootfs"
            mock_bin = Path(tmp) / "mockbin"
            make_mock_bin(mock_bin)

            # Populate a fully compliant Athena Sovereign Baseline rootfs for role=web
            files = {
                "etc/update-manager/release-upgrades": "[DEFAULT]\nPrompt=never\n",
                "etc/apt/preferences.d/99-no-postfix": "Package: postfix postfix-*\nPin: release *\nPin-Priority: -1\n",
                "etc/systemd/system/dailyaidecheck.service.d/10-sovereign.conf": (
                    "[Service]\nSlice=sovereign-scans.slice\nKillMode=control-group\n"
                ),
                "etc/systemd/system/dailyaidecheck.timer.d/10-sovereign.conf": (
                    "[Timer]\nOnCalendar=\nOnCalendar=*-*-* 04:30:00\n"
                ),
                "var/lib/aide/aide.db": "MOCK_AIDE_DB\n",
                "etc/systemd/system/clamav-scan.service": (
                    "[Service]\nType=oneshot\nSlice=sovereign-scans.slice\n"
                    "TimeoutStartSec=1800s\nKillMode=control-group\n"
                ),
                "etc/systemd/system/clamav-scan.timer": "[Timer]\nOnCalendar=*-*-* 02:15:00\n",
                "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nHostKey /etc/ssh/ssh_host_ed25519_key\n",
                "etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf": (
                    "PermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes\n"
                    "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
                ),
                "etc/fail2ban/jail.d/00-sovereign-enclave.local": (
                    "[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 100.70.83.0/24\n"
                ),
                "etc/sysctl.d/99-security-hardening.conf": (
                    "net.core.bpf_jit_enable = 1\nnet.ipv4.ip_forward = 1\n"
                ),
                "etc/systemd/journald.conf.d/99-sovereign-limits.conf": "[Journal]\nRuntimeMaxUse=64M\n",
            }
            for rel, content in files.items():
                target = root_dir / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

            before = snapshot_tree(root_dir)
            res = run_cmd(
                [
                    str(CLI_ENTRYPOINT),
                    "--role",
                    "web",
                    "--clam-time",
                    "02:15:00",
                    "--aide-time",
                    "04:30:00",
                    "--check-only",
                ],
                root_dir=root_dir,
                mock_bin=mock_bin,
            )
            after = snapshot_tree(root_dir)

            self.assertEqual(res.returncode, 0, res.stderr)
            out = strip_ansi(res.stdout)
            self.assertIn("DRIFT=0", out, f"Expected zero drift on compliant rootfs:\n{out}")
            self.assertEqual(before, after, "--check-only must not mutate existing files")

            # Introduce explicit contract regressions and confirm --check-only catches all of them
            (root_dir / "etc/systemd/system/aide-check.service").write_text("[Unit]\n", encoding="utf-8")
            (root_dir / "var/lib/aide/aide.db.new").write_text("STALE\n", encoding="utf-8")
            (root_dir / "etc/sysctl.d/99-security-hardening.conf").write_text(
                "net.core.bpf_jit_enable = 0\nnet.ipv4.ip_forward = 0\n",
                encoding="utf-8",
            )
            (root_dir / "etc/ssh/sshd_config.d/10-sovereign-zero-trust.conf").write_text(
                "HostKey /etc/ssh/ssh_host_ed25519_key\n"
                "PermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes\n"
                "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
                encoding="utf-8",
            )
            (root_dir / "etc/fail2ban/jail.d/00-sovereign-enclave.local").unlink()

            before_reg = snapshot_tree(root_dir)
            res_reg = run_cmd(
                [
                    str(CLI_ENTRYPOINT),
                    "--role",
                    "web",
                    "--clam-time",
                    "02:15:00",
                    "--aide-time",
                    "04:30:00",
                    "--check-only",
                ],
                root_dir=root_dir,
                mock_bin=mock_bin,
            )
            after_reg = snapshot_tree(root_dir)

            self.assertEqual(res_reg.returncode, 0, res_reg.stderr)
            out_reg = strip_ansi(res_reg.stdout)
            self.assertIn("Legacy aide-check.service/aide-check.timer present", out_reg)
            self.assertIn("stale aide.db.new present", out_reg)
            self.assertIn("SSH drop-in duplicates active HostKey '/etc/ssh/ssh_host_ed25519_key'", out_reg)
            self.assertIn("Fail2Ban enclave allowlist missing or mismatched", out_reg)
            self.assertIn("sysctl net.core.bpf_jit_enable=1 not configured", out_reg)
            self.assertIn("sysctl net.ipv4.ip_forward=1 missing", out_reg)
            self.assertIn("DRIFT=6", out_reg)
            self.assertEqual(before_reg, after_reg, "--check-only must never mutate files on drift")

    def test_mail_role_postfix_pin_check_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root_dir = Path(tmp) / "rootfs"
            mock_bin = Path(tmp) / "mockbin"
            root_dir.mkdir()
            make_mock_bin(mock_bin)

            res_clean = run_cmd(
                [str(CLI_ENTRYPOINT), "--role", "mail", "--check-only"],
                root_dir=root_dir,
                mock_bin=mock_bin,
            )
            self.assertEqual(res_clean.returncode, 0, res_clean.stderr)
            self.assertIn("Role 'mail': no negative APT pin blocking postfix", strip_ansi(res_clean.stdout))

            pin = root_dir / "etc/apt/preferences.d/99-no-postfix"
            pin.parent.mkdir(parents=True, exist_ok=True)
            pin.write_text("Pin-Priority: -1\n", encoding="utf-8")

            res_drift = run_cmd(
                [str(CLI_ENTRYPOINT), "--role", "mail", "--check-only"],
                root_dir=root_dir,
                mock_bin=mock_bin,
            )
            self.assertEqual(res_drift.returncode, 0, res_drift.stderr)
            self.assertIn("Role 'mail': unexpected 99-no-postfix pin present", strip_ansi(res_drift.stdout))


class TestSovereignEndToEndBashHarness(unittest.TestCase):
    """Run the full Bash sovereign baseline sandbox harness for unified CI reporting."""

    def test_bash_sovereign_baseline_suite(self) -> None:
        if os.environ.get("SOVEREIGN_SKIP_NESTED_BASH") == "1":
            self.skipTest("Already executed directly by tests/run_tests.sh")
        res = run_cmd(["bash", str(BASH_E2E_SUITE)])
        self.assertEqual(
            res.returncode,
            0,
            f"Bash sovereign baseline suite failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
