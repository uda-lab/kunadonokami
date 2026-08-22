from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
COLLECTOR = REPO_ROOT / "scripts" / "collect-vps-security-snapshot.sh"
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-issue6"
RFC3339_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-rfc3339"
LATER_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-rfc3339-later"
POLICY_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "policies"
SCHEMA_PATH = REPO_ROOT / "schemas" / "reduced-security-summary.schema.json"

sys.path.insert(0, str(REPO_ROOT))

try:
    import jsonschema
except ImportError:  # pragma: no cover - exercised by whether the package exists
    jsonschema = None

from reducers.policy_baseline import (
    Evidence,
    Observation,
    PolicyError,
    evaluate,
    load_policy,
)
from reducers.reduce_snapshot import SSH_LINE_RE, reduce_snapshot


class ReduceSnapshotTest(unittest.TestCase):
    def test_reduce_snapshot_fixture(self) -> None:
        summary = reduce_snapshot(FIXTURE_DIR)

        self.assertIn("collection_health", summary)
        self.assertIn("ssh_summary", summary)

        artifacts = {item["name"]: item for item in summary["collection_health"]["artifacts"]}
        self.assertEqual(artifacts["journal-ssh.txt"]["classification"], "empty_expected")
        self.assertEqual(artifacts["ufw-status.txt"]["classification"], "missing_optional_tool")
        self.assertEqual(artifacts["last.txt"]["classification"], "missing_optional_tool")
        self.assertEqual(artifacts["lastb.txt"]["classification"], "missing_optional_tool")
        self.assertTrue(artifacts["lastb.txt"]["wrapper_exit_mismatch"])

        ssh_summary = summary["ssh_summary"]
        self.assertEqual(ssh_summary["accepted_login_count"], 1)
        self.assertEqual(ssh_summary["failed_auth_count"], 2)
        self.assertEqual(ssh_summary["invalid_user_count"], 2)
        self.assertEqual(ssh_summary["root_auth_attempt_count"], 2)
        self.assertEqual(ssh_summary["accepted_login_sources_overlapping_fail2ban_bans"]["count"], 1)
        self.assertEqual(
            ssh_summary["source_artifacts_used"],
            ["journal-sshd.txt", "auth.log.txt"],
        )

        effective = summary["sshd_effective_config"]["effective_values"]
        effective_sources = summary["sshd_effective_config"]["value_sources"]
        self.assertEqual(effective["PasswordAuthentication"], "no")
        self.assertEqual(effective["PermitRootLogin"], "no")
        self.assertEqual(effective["AllowUsers"], ["deployer"])
        self.assertEqual(effective_sources["PasswordAuthentication"], "10-hardening.conf")

        self.assertTrue(summary["firewall_posture"]["fail2ban_only"])
        self.assertTrue(summary["firewall_posture"]["docker_managed_rules_present"])
        self.assertEqual(summary["listening_services"]["public_bind_count"], 2)
        self.assertEqual(len(summary["listening_services"]["desktop_profile_observations"]), 1)
        self.assertEqual(summary["privileged_groups"]["root_equivalent_groups"], ["sudo", "docker"])

    def test_ssh_line_re_accepts_journalctl_short_iso_offsets(self) -> None:
        """journalctl --output short-iso --utc emits RFC 3339 offsets with a colon."""
        message = "sshd-session[1001]: Accepted publickey for deployer from host port 50100 ssh2"
        for stamp in ("2026-05-18T00:00:01+00:00", "2026-05-18T00:00:01+0000",
                      "2026-05-18T00:00:01Z", "2026-05-18T09:00:01+09:00"):
            with self.subTest(stamp=stamp):
                match = SSH_LINE_RE.match(f"{stamp} sanitized-host {message}")
                self.assertIsNotNone(match)
                self.assertEqual(match.group("timestamp"), stamp)

    def test_reduce_snapshot_rfc3339_fixture(self) -> None:
        """A snapshot in the collector's real output format must yield real counts."""
        summary = reduce_snapshot(RFC3339_FIXTURE_DIR)
        ssh_summary = summary["ssh_summary"]

        self.assertEqual(
            ssh_summary["source_artifacts_used"],
            ["journal-ssh.txt", "auth.log.txt"],
        )
        self.assertEqual(ssh_summary["deduplicated_event_count"], 11)
        self.assertEqual(ssh_summary["accepted_login_count"], 1)
        self.assertEqual(
            ssh_summary["accepted_login_methods"],
            [{"method": "publickey", "count": 1}],
        )
        self.assertEqual(
            ssh_summary["accepted_login_key_types"],
            [{"key_type": "ed25519", "count": 1}],
        )
        self.assertEqual(ssh_summary["accepted_logins"][0]["username"], "deployer")
        self.assertEqual(ssh_summary["failed_auth_count"], 1)
        self.assertEqual(ssh_summary["invalid_user_count"], 1)
        self.assertEqual(ssh_summary["access_denied_count"], 1)
        self.assertEqual(ssh_summary["allowusers_denied_count"], 1)
        # AllowUsers denial, preauth "invalid user root", and the PAM failure.
        self.assertEqual(ssh_summary["root_auth_attempt_count"], 3)
        self.assertEqual(ssh_summary["preauth_disconnect_count"], 2)
        self.assertEqual(ssh_summary["protocol_error_count"], 1)
        self.assertEqual(
            ssh_summary["accepted_login_sources_overlapping_fail2ban_bans"]["count"], 1
        )

    def test_ssh_sources_are_addresses_not_log_keywords(self) -> None:
        """An "invalid user x <addr>" event must attribute to <addr>."""
        ssh_summary = reduce_snapshot(RFC3339_FIXTURE_DIR)["ssh_summary"]
        sources = {item["source"] for item in ssh_summary["top_source_addresses"]}

        self.assertNotIn("invalid", sources)
        self.assertNotIn("authenticating", sources)
        self.assertNotIn("user", sources)
        # Every distinct peer in the fixture is tallied, including events that
        # carry an address but have no dedicated counter.
        self.assertEqual(ssh_summary["unique_source_address_count"], 6)
        self.assertIn("source-b.example.invalid", sources)
        self.assertIn("source-c.example.invalid", sources)

    def test_allowusers_counter_excludes_other_access_controls(self) -> None:
        """DenyUsers and AllowGroups share the prefix but not the directive."""
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            journal = snapshot / "journal-ssh.txt"
            journal.write_text(
                journal.read_text(encoding="utf-8")
                + "2026-05-18T00:00:08+00:00 sanitized-host sshd-session[1008]: "
                "User blocked from source-g.example.invalid not allowed because "
                "listed in DenyUsers\n"
                "2026-05-18T00:00:09+00:00 sanitized-host sshd-session[1009]: "
                "User outsider from source-h.example.invalid not allowed because "
                "none of user's groups are listed in AllowGroups\n",
                encoding="utf-8",
            )

            ssh_summary = reduce_snapshot(snapshot)["ssh_summary"]
            self.assertEqual(ssh_summary["access_denied_count"], 3)
            self.assertEqual(ssh_summary["allowusers_denied_count"], 1)

    def test_collection_health_does_not_invent_failures(self) -> None:
        """Healthy artifacts must not be reported as failed collections."""
        summary = reduce_snapshot(RFC3339_FIXTURE_DIR)
        health = summary["collection_health"]
        artifacts = {item["name"]: item for item in health["artifacts"]}

        self.assertEqual(health["classification_counts"].get("unexpected_failure", 0), 0)

        # A journal body mentioning "No such file or directory" is still a
        # complete collection, not a missing tool.
        self.assertEqual(artifacts["journal-ssh.txt"]["classification"], "ok")
        self.assertEqual(artifacts["auth.log.txt"]["classification"], "ok")
        # 141 is SIGPIPE from a bounded reader, not a failure.
        self.assertEqual(artifacts["last.txt"]["exit_code"], 141)
        self.assertEqual(artifacts["last.txt"]["classification"], "ok")
        # meta.txt has no status line by design.
        self.assertEqual(artifacts["meta.txt"]["classification"], "ok")
        # Exit 127 identifies an absent optional tool whatever the host locale
        # reports, and the structured marker still works on its own.
        self.assertEqual(artifacts["ufw-status.txt"]["classification"], "missing_optional_tool")
        self.assertEqual(artifacts["lastb.txt"]["classification"], "missing_optional_tool")
        self.assertEqual(artifacts["lastb.txt"]["missing_tool"], "lastb")

    def test_collection_health_still_reports_real_failures(self) -> None:
        """A required artifact that genuinely failed must stay a failure."""
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            status = snapshot / "collection-status.txt"
            status.write_text(
                status.read_text(encoding="utf-8").replace(
                    "0 journal-ssh.txt", "2 journal-ssh.txt"
                ),
                encoding="utf-8",
            )

            artifacts = {
                item["name"]: item
                for item in reduce_snapshot(snapshot)["collection_health"]["artifacts"]
            }
            self.assertEqual(artifacts["journal-ssh.txt"]["classification"], "unexpected_failure")
            self.assertEqual(artifacts["journal-ssh.txt"]["reason"], "command exited nonzero")

    def test_sigpipe_is_only_excused_for_bounded_commands(self) -> None:
        """141 from a direct command means it was interrupted, possibly truncated."""
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            status = snapshot / "collection-status.txt"
            status.write_text(
                status.read_text(encoding="utf-8").replace(
                    "0 journal-ssh.txt", "141 journal-ssh.txt"
                ),
                encoding="utf-8",
            )

            artifacts = {
                item["name"]: item
                for item in reduce_snapshot(snapshot)["collection_health"]["artifacts"]
            }
            # journalctl is invoked directly - nothing closes its pipe.
            self.assertEqual(artifacts["journal-ssh.txt"]["classification"], "unexpected_failure")
            # last.txt records "last -a | head -200", so its 141 stays excused.
            self.assertEqual(artifacts["last.txt"]["classification"], "ok")

    def test_time_range_follows_the_collected_since_spec(self) -> None:
        """The window is whatever --since asked for, not a fixed seven days."""
        rfc3339 = reduce_snapshot(RFC3339_FIXTURE_DIR)["snapshot"]
        self.assertEqual(rfc3339["journal_since"], "14 days ago")
        self.assertEqual(rfc3339["time_range"], "since 14 days ago")

        # A snapshot predating --since carries no spec and used seven days.
        legacy = reduce_snapshot(FIXTURE_DIR)["snapshot"]
        self.assertEqual(legacy["journal_since"], "7 days ago")
        self.assertEqual(legacy["time_range"], "since 7 days ago")

    def test_older_snapshots_lack_optional_artifacts_without_failing(self) -> None:
        """Artifacts a snapshot's collector never wrote are not failures."""
        summary = reduce_snapshot(FIXTURE_DIR)
        health = summary["collection_health"]
        artifacts = {item["name"]: item for item in health["artifacts"]}

        for name in ("docker-ps.txt", "authorized-keys.txt", "journal-coverage.txt"):
            with self.subTest(artifact=name):
                self.assertEqual(artifacts[name]["classification"], "absent_optional")
                self.assertFalse(artifacts[name]["present"])
        self.assertEqual(health["classification_counts"].get("unexpected_failure", 0), 0)
        self.assertFalse(summary["containers"]["collected"])
        self.assertFalse(summary["journal_coverage"]["collected"])

    def test_absent_artifact_with_a_status_line_is_still_a_failure(self) -> None:
        """A recorded collection whose file vanished is a real failure."""
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            (snapshot / "docker-ps.txt").unlink()

            artifacts = {
                item["name"]: item
                for item in reduce_snapshot(snapshot)["collection_health"]["artifacts"]
            }
            self.assertEqual(artifacts["docker-ps.txt"]["classification"], "unexpected_failure")

    def test_missing_docker_cli_is_an_expected_optional_absence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            for name in ("docker-ps.txt", "docker-images.txt"):
                (snapshot / name).write_text(
                    "# command: sudo bash -o pipefail -lc docker ps -a\n"
                    "# date_utc: 2026-05-20T00:00:00Z\n\n"
                    "__KUNADONOKAMI_MISSING_TOOL__: docker\n",
                    encoding="utf-8",
                )
            status = snapshot / "collection-status.txt"
            status.write_text(
                status.read_text(encoding="utf-8")
                .replace("0 docker-ps.txt", "127 docker-ps.txt")
                .replace("0 docker-images.txt", "127 docker-images.txt"),
                encoding="utf-8",
            )

            summary = reduce_snapshot(snapshot)
            artifacts = {
                item["name"]: item for item in summary["collection_health"]["artifacts"]
            }
            self.assertEqual(artifacts["docker-ps.txt"]["classification"], "missing_optional_tool")
            self.assertEqual(artifacts["docker-ps.txt"]["missing_tool"], "docker")

            containers = summary["containers"]
            self.assertFalse(containers["collected"])
            self.assertFalse(containers["docker_cli_present"])
            # No count at all, rather than a zero that reads as "no containers".
            self.assertIsNone(containers["container_count"])
            self.assertIn("docker", containers["unavailable_reason"])

    def write_artifact(self, snapshot: Path, name: str, body: str, exit_code: int) -> None:
        """Replace an artifact and its recorded exit code in a snapshot copy."""
        (snapshot / name).write_text(
            f"# command: sudo bash -o pipefail -lc collector body | head -n 200\n"
            f"# date_utc: 2026-05-20T00:00:00Z\n\n{body}\n",
            encoding="utf-8",
        )
        status = snapshot / "collection-status.txt"
        status.write_text(
            status.read_text(encoding="utf-8").replace(f"0 {name}", f"{exit_code} {name}"),
            encoding="utf-8",
        )

    def test_a_failed_collection_is_not_reported_as_an_empty_result(self) -> None:
        """A docker CLI that cannot reach its daemon is not an empty inventory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            self.write_artifact(
                snapshot,
                "docker-ps.txt",
                "docker_error_exit=125\n"
                "Cannot connect to the Docker daemon at unix:///var/run/docker.sock.",
                125,
            )
            self.write_artifact(snapshot, "apt-upgradable.txt", "apt_error_exit=100", 100)
            self.write_artifact(snapshot, "systemd-etc-ls.txt", "find: /etc/systemd/system", 1)

            summary = reduce_snapshot(snapshot)
            artifacts = {
                item["name"]: item for item in summary["collection_health"]["artifacts"]
            }
            self.assertEqual(artifacts["docker-ps.txt"]["classification"], "unexpected_failure")

            containers = summary["containers"]
            self.assertFalse(containers["collected"])
            self.assertIsNone(containers["container_count"])
            self.assertIn("exit 125", containers["unavailable_reason"])
            # The image listing succeeded on its own and keeps its count.
            self.assertTrue(containers["images_collected"])
            self.assertEqual(containers["image_count"], 3)

            patch_state = summary["patch_state"]
            self.assertFalse(patch_state["apt_collected"])
            self.assertIsNone(patch_state["pending_upgrade_count"])
            self.assertIsNone(patch_state["pending_security_upgrade_count"])
            self.assertIn("exit 100", patch_state["unavailable_reason"])

            units = summary["systemd_etc_units"]
            self.assertFalse(units["collected"])
            self.assertIsNone(units["entry_count"])
            self.assertFalse(units["records_symlinks"])

            # A failed apt collection cannot support a pending-updates finding.
            titles = {finding["title"] for finding in summary["findings"]}
            self.assertNotIn("Security updates are pending", titles)

    def test_truncated_listings_report_the_collected_totals(self) -> None:
        """apt sorts by name, so security updates can all sit past the bound."""
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            rows = "\n".join(
                f"pkg{index:03d}/stable 1.0 amd64 [upgradable from: 0.9]"
                for index in range(1, 201)
            )
            self.write_artifact(
                snapshot,
                "apt-upgradable.txt",
                "unattended_upgrades_enabled=enabled\n"
                "unattended_upgrades_active=active\n"
                "total_upgradable=206\n"
                "total_security_upgradable=1\n"
                "# upgradable\n" + rows,
                0,
            )
            containers = "\n".join(
                f"c{index:03d}\timage:{index}\tUp 3 days\t\t2026-04-01 00:00:00 +0000 UTC"
                for index in range(1, 201)
            )
            self.write_artifact(
                snapshot, "docker-ps.txt", "total_containers=205\n# containers\n" + containers, 0
            )

            summary = reduce_snapshot(snapshot)
            patch_state = summary["patch_state"]
            self.assertEqual(patch_state["pending_upgrade_count"], 206)
            # Not one -security line survived the bound, yet the count stands.
            self.assertEqual(patch_state["pending_security_upgrade_count"], 1)
            self.assertTrue(patch_state["pending_upgrade_counts_are_totals"])
            self.assertTrue(patch_state["pending_upgrades_truncated"])
            self.assertEqual(patch_state["listed_upgrade_count"], 200)

            containers_summary = summary["containers"]
            self.assertEqual(containers_summary["container_count"], 205)
            self.assertTrue(containers_summary["container_count_is_total"])
            self.assertTrue(containers_summary["containers_truncated"])
            self.assertEqual(containers_summary["listed_container_count"], 200)

            titles = {finding["title"] for finding in summary["findings"]}
            self.assertIn("Security updates are pending", titles)

    def test_a_bounded_listing_without_totals_is_a_lower_bound(self) -> None:
        """Counts read off a listing that hit the bound cannot claim to be totals."""
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            rows = [
                f"pkg{index:03d}/stable 1.0 amd64 [upgradable from: 0.9]"
                for index in range(1, 199)
            ]
            rows += [
                "openssl/stable-security 3.0 amd64 [upgradable from: 2.9]",
                "openssh/stable-security 9.0 amd64 [upgradable from: 8.9]",
            ]
            self.write_artifact(
                snapshot,
                "apt-upgradable.txt",
                "unattended_upgrades_enabled=enabled\n# upgradable\n" + "\n".join(rows),
                0,
            )

            summary = reduce_snapshot(snapshot)
            patch_state = summary["patch_state"]
            self.assertEqual(patch_state["pending_upgrade_count"], 200)
            self.assertEqual(patch_state["pending_security_upgrade_count"], 2)
            self.assertFalse(patch_state["pending_upgrade_counts_are_totals"])
            self.assertTrue(patch_state["pending_upgrades_truncated"])

            evidence = next(
                finding["evidence"]
                for finding in summary["findings"]
                if finding["title"] == "Security updates are pending"
            )
            self.assertIn("at least 2", evidence)

    def test_container_inventory(self) -> None:
        containers = reduce_snapshot(RFC3339_FIXTURE_DIR)["containers"]

        self.assertEqual(containers["container_count"], 3)
        self.assertEqual(containers["running_container_count"], 2)
        self.assertEqual(containers["image_count"], 3)
        first = containers["containers"][0]
        self.assertEqual(first["name"], "web")
        self.assertEqual(first["image"], "nginx:1.25")
        self.assertEqual(first["ports"], ["0.0.0.0:443->443/tcp", "[::]:443->443/tcp"])
        # A loopback-only publication is not exposure.
        self.assertEqual(
            containers["publicly_published_ports"],
            ["0.0.0.0:443->443/tcp", "[::]:443->443/tcp"],
        )

    def test_patch_state(self) -> None:
        summary = reduce_snapshot(RFC3339_FIXTURE_DIR)
        patch_state = summary["patch_state"]

        self.assertTrue(patch_state["reboot_required"])
        self.assertEqual(patch_state["reboot_required_packages"], ["libc6", "linux-image-sanitized"])
        self.assertEqual(patch_state["boot_time"], "2026-02-01 00:00:00")
        self.assertIn("up 108 days", patch_state["uptime_text"])
        self.assertEqual(patch_state["pending_upgrade_count"], 3)
        self.assertEqual(patch_state["pending_security_upgrade_count"], 2)
        self.assertEqual(patch_state["unattended_upgrades_enabled"], "enabled")

        titles = {finding["title"] for finding in summary["findings"]}
        self.assertIn("The host is running software it has not rebooted into", titles)
        self.assertIn("Security updates are pending", titles)

    def test_authorized_keys_fingerprints(self) -> None:
        summary = reduce_snapshot(RFC3339_FIXTURE_DIR)
        authorized_keys = summary["authorized_keys"]

        self.assertTrue(authorized_keys["file_present"])
        self.assertEqual(authorized_keys["mode"], "600")
        self.assertEqual(authorized_keys["owner"], "deployer:deployer")
        self.assertEqual(authorized_keys["mtime"], "2026-01-04 12:00:00.000000000 +0000")
        self.assertEqual(authorized_keys["key_count"], 2)
        self.assertEqual(
            authorized_keys["keys"][0],
            {
                "bits": 256,
                "fingerprint": "SHA256:sanitizedfingerprintone",
                "comment": "deployer@workstation",
                "type": "ED25519",
            },
        )
        # No key material, only the fingerprint a reviewer can compare.
        self.assertNotIn("ssh-ed25519 AAAA", json.dumps(authorized_keys))

        titles = {finding["title"] for finding in summary["findings"]}
        self.assertIn("authorized_keys contains a legacy key type or length", titles)

    def test_authorized_keys_absent_file_is_not_a_missing_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            (snapshot / "authorized-keys.txt").write_text(
                "# command: bash -o pipefail -lc keyfile=\"$HOME/.ssh/authorized_keys\"\n"
                "# date_utc: 2026-05-20T00:00:00Z\n\n"
                "path=/home/deployer/.ssh/authorized_keys\n"
                "authorized_keys_present=no\n",
                encoding="utf-8",
            )

            summary = reduce_snapshot(snapshot)
            artifacts = {
                item["name"]: item for item in summary["collection_health"]["artifacts"]
            }
            self.assertEqual(artifacts["authorized-keys.txt"]["classification"], "ok")

            authorized_keys = summary["authorized_keys"]
            self.assertTrue(authorized_keys["collected"])
            self.assertFalse(authorized_keys["file_present"])
            self.assertEqual(authorized_keys["key_count"], 0)

    def test_journal_coverage_statement(self) -> None:
        coverage = reduce_snapshot(RFC3339_FIXTURE_DIR)["journal_coverage"]

        self.assertEqual(coverage["earliest_retained"], "2026-05-06T00:00:00+00:00")
        self.assertIn("344.0M", coverage["disk_usage"])
        self.assertEqual(coverage["boot_count"], 2)
        self.assertIn("14 days ago", coverage["statement"])
        self.assertIn("2026-05-06T00:00:00+00:00", coverage["statement"])
        self.assertIn("not evidence that nothing happened", coverage["statement"])

    def test_journal_coverage_survives_a_missing_journalctl(self) -> None:
        """Classification and the coverage statement must not need the payload."""
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            (snapshot / "journal-coverage.txt").write_text(
                "# command: sudo bash -o pipefail -lc journalctl --disk-usage\n"
                "# date_utc: 2026-05-20T00:00:00Z\n\n"
                "__KUNADONOKAMI_MISSING_TOOL__: journalctl\n",
                encoding="utf-8",
            )
            status = snapshot / "collection-status.txt"
            status.write_text(
                status.read_text(encoding="utf-8").replace(
                    "0 journal-coverage.txt", "127 journal-coverage.txt"
                ),
                encoding="utf-8",
            )

            summary = reduce_snapshot(snapshot)
            artifacts = {
                item["name"]: item for item in summary["collection_health"]["artifacts"]
            }
            self.assertEqual(
                artifacts["journal-coverage.txt"]["classification"], "missing_optional_tool"
            )

            coverage = summary["journal_coverage"]
            self.assertFalse(coverage["collected"])
            self.assertIsNone(coverage["earliest_retained"])
            self.assertIn("journalctl", coverage["unavailable_reason"])
            self.assertIn("not evidence that nothing happened", coverage["statement"])

    def test_systemd_etc_listing_reports_symlink_targets(self) -> None:
        units = reduce_snapshot(RFC3339_FIXTURE_DIR)["systemd_etc_units"]

        self.assertEqual(units["entry_count"], 2)
        self.assertEqual(units["regular_file_count"], 1)
        self.assertEqual(units["symlink_count"], 1)
        self.assertTrue(units["records_symlinks"])
        self.assertEqual(
            units["enabled_unit_symlinks"][0],
            {
                "mtime": "2026-05-18 00:01",
                "path": "/etc/systemd/system/multi-user.target.wants/docker.service",
                "target": "/lib/systemd/system/docker.service",
            },
        )

    def test_systemd_etc_listing_without_types_is_marked_as_such(self) -> None:
        """An older listing excluded symlinks, so it cannot speak for them."""
        units = reduce_snapshot(FIXTURE_DIR)["systemd_etc_units"]

        self.assertEqual(units["entry_count"], 1)
        self.assertEqual(units["symlink_count"], 0)
        self.assertFalse(units["records_symlinks"])

    def test_cli_writes_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "summary.json"
            subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "reduce-security-snapshot.py"),
                    str(FIXTURE_DIR),
                    "--output",
                    str(output_path),
                ],
                cwd=REPO_ROOT,
                check=True,
            )
            payload = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertIn("collection_health", payload)
            self.assertIn("ssh_summary", payload)


class PolicyBaselineTest(unittest.TestCase):
    """Comparison against a locally held baseline, and what it refuses to claim."""

    def policy_findings(self, summary: dict) -> list[dict]:
        """Findings the baseline added, i.e. those a policy-free run does not have."""
        baseline_free = {
            (finding["title"], finding["evidence"])
            for finding in reduce_snapshot(RFC3339_FIXTURE_DIR)["findings"]
        }
        return [
            finding
            for finding in summary["findings"]
            if (finding["title"], finding["evidence"]) not in baseline_free
        ]

    def write_policy(self, directory: Path, body: str, name: str = "policy.yml") -> Path:
        path = directory / name
        path.write_text(body, encoding="utf-8")
        return path

    def test_a_matching_policy_produces_no_violation(self) -> None:
        policy = load_policy(POLICY_FIXTURE_DIR / "matching-rfc3339.yml")
        summary = reduce_snapshot(RFC3339_FIXTURE_DIR, policy=policy)

        baseline = summary["policy_baseline"]
        self.assertTrue(baseline["applied"])
        self.assertEqual(baseline["policy_file"], "matching-rfc3339.yml")
        self.assertEqual(baseline["violation_count"], 0)
        self.assertEqual(baseline["cannot_determine_sections"], [])
        self.assertEqual(baseline["warnings"], [])
        self.assertEqual(
            [item["section"] for item in baseline["sections"]],
            [
                "ssh.known_source_addresses",
                "ssh.authorized_key_fingerprints",
                "listening.expected_services",
                "containers.expected",
                "accounts.expected_interactive_users",
                "accounts.expected_sudo_users",
            ],
        )
        self.assertTrue(all(item["status"] == "evaluated" for item in baseline["sections"]))
        self.assertEqual(self.policy_findings(summary), [])

    def test_no_policy_leaves_behaviour_unchanged_and_says_so(self) -> None:
        summary = reduce_snapshot(RFC3339_FIXTURE_DIR)
        baseline = summary["policy_baseline"]

        self.assertFalse(baseline["applied"])
        self.assertIsNone(baseline["policy_file"])
        self.assertEqual(baseline["sections"], [])
        self.assertEqual(baseline["violation_count"], 0)
        self.assertIn("not evidence that the host matches one", baseline["statement"])
        # A baseline the host matches adds nothing, which is what makes the
        # policy-free run's findings the unchanged ones.
        matching = reduce_snapshot(
            RFC3339_FIXTURE_DIR, policy=load_policy(POLICY_FIXTURE_DIR / "matching-rfc3339.yml")
        )
        self.assertEqual(summary["findings"], matching["findings"])

    def test_every_violation_names_its_item_at_the_policy_severity(self) -> None:
        policy = load_policy(POLICY_FIXTURE_DIR / "violating-rfc3339.yml")
        summary = reduce_snapshot(RFC3339_FIXTURE_DIR, policy=policy)
        findings = self.policy_findings(summary)
        self.assertEqual(summary["policy_baseline"]["violation_count"], len(findings))

        expected = {
            # section, the item the finding must name, the policy's severity
            "ssh.known_source_addresses": ("source-a.example.invalid", "critical"),
            "ssh.authorized_key_fingerprints": ("SHA256:sanitizedfingerprinttwo", "medium"),
            "listening.public": ("avahi-daemon", "high"),
            "listening.loopback": ("postgres", "info"),
            "containers.name": ("batch", "low"),
            "containers.image": ("postgres:16", "low"),
            "accounts.expected_interactive_users": ("retired", "high"),
            "accounts.expected_sudo_users": ("agent", "critical"),
        }
        for section, (item, severity) in expected.items():
            with self.subTest(section=section):
                named = [
                    finding
                    for finding in findings
                    if item in finding["title"] or item in finding["evidence"]
                ]
                self.assertTrue(named, f"no finding names {item}")
                self.assertTrue(
                    any(finding["severity"] == severity for finding in named),
                    f"{item} is not reported at {severity}",
                )

        sections = {item["section"]: item for item in summary["policy_baseline"]["sections"]}
        self.assertEqual(sections["ssh.known_source_addresses"]["violation_count"], 1)
        self.assertEqual(sections["listening.expected_services"]["violation_count"], 2)
        self.assertEqual(sections["containers.expected"]["violation_count"], 2)

    def test_the_baseline_catches_the_drift_the_later_snapshot_holds(self) -> None:
        """The same baseline over a later snapshot names what appeared since."""
        policy = load_policy(POLICY_FIXTURE_DIR / "matching-rfc3339.yml")
        summary = reduce_snapshot(LATER_FIXTURE_DIR, policy=policy)
        reported = " ".join(
            f"{finding['title']} {finding['evidence']}" for finding in summary["findings"]
        )

        for item in (
            "SHA256:sanitizedfingerprintthree",
            "tcp/8080",
            "redis:7",
            "builder",
            "svc-backup",
        ):
            with self.subTest(item=item):
                self.assertIn(item, reported)
        self.assertEqual(summary["policy_baseline"]["cannot_determine_sections"], [])

    def test_a_failed_ssh_log_does_not_feed_the_baseline(self) -> None:
        """One healthy log does not vouch for the events in a failed sibling."""
        planted = (
            "2026-05-19T00:00:03+00:00 sanitized-host sshd-session[1099]: Accepted "
            "publickey for deployer from source-z.example.invalid port 50999 ssh2: ED25519"
        )
        policy = load_policy(POLICY_FIXTURE_DIR / "matching-rfc3339.yml")

        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            auth_log = snapshot / "auth.log.txt"
            auth_log.write_text(
                auth_log.read_text(encoding="utf-8") + planted + "\n", encoding="utf-8"
            )

            # Collected cleanly, the same event is compared and violates.
            summary = reduce_snapshot(snapshot, policy=policy)
            section = summary["policy_baseline"]["sections"][0]
            self.assertEqual(section["violation_count"], 1)
            self.assertFalse(section["evidence_is_lower_bound"])
            self.assertIn(
                "source-z.example.invalid",
                " ".join(finding["title"] for finding in summary["findings"]),
            )

            # Recorded as a failed collection, it stops being baseline evidence.
            status = snapshot / "collection-status.txt"
            status.write_text(
                status.read_text(encoding="utf-8").replace("0 auth.log.txt", "1 auth.log.txt"),
                encoding="utf-8",
            )
            summary = reduce_snapshot(snapshot, policy=policy)
            section = summary["policy_baseline"]["sections"][0]

            self.assertEqual(section["status"], "evaluated")
            self.assertEqual(section["violation_count"], 0)
            self.assertTrue(section["evidence_is_lower_bound"])
            self.assertIn("auth.log.txt", section["note"])
            self.assertNotIn(
                "source-z.example.invalid",
                " ".join(finding["title"] for finding in summary["findings"]),
            )
            # The event still exists, and the SSH counters still report it: only
            # the baseline declines to compare it.
            self.assertEqual(summary["ssh_summary"]["accepted_login_count"], 2)

    def test_no_healthy_ssh_log_leaves_the_source_baseline_undetermined(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            status = snapshot / "collection-status.txt"
            body = status.read_text(encoding="utf-8")
            for name in ("journal-ssh.txt", "journal-sshd.txt", "auth.log.txt"):
                body = body.replace(f"0 {name}", f"1 {name}")
            status.write_text(body, encoding="utf-8")

            summary = reduce_snapshot(
                snapshot, policy=load_policy(POLICY_FIXTURE_DIR / "violating-rfc3339.yml")
            )
            section = summary["policy_baseline"]["sections"][0]

            self.assertEqual(section["section"], "ssh.known_source_addresses")
            self.assertEqual(section["status"], "cannot_determine")
            self.assertEqual(section["violation_count"], 0)
            self.assertNotIn(
                "source-a.example.invalid",
                " ".join(finding["title"] for finding in summary["findings"]),
            )

    def test_a_network_covers_the_addresses_inside_it(self) -> None:
        """CIDR entries match by containment; anything else matches literally."""
        with tempfile.TemporaryDirectory() as tmpdir:
            policy = load_policy(
                self.write_policy(
                    Path(tmpdir),
                    "ssh:\n"
                    "  known_source_networks:\n"
                    "    - 198.51.100.0/24\n"
                    "    - 2001:db8::/32\n",
                )
            )
            evidence = Evidence(
                accepted_logins=Observation(
                    items=[
                        {"source": "198.51.100.42", "username": "deployer", "timestamp": "t"},
                        {"source": "2001:db8::5", "username": "deployer", "timestamp": "t"},
                        {"source": "203.0.113.9", "username": "deployer", "timestamp": "t"},
                    ]
                ),
                authorized_keys=Observation(items=[]),
                listening_services=Observation(items=[]),
                containers=Observation(items=[]),
                interactive_accounts=Observation(items=[]),
                privileged_accounts=Observation(items=[]),
            )
            findings, baseline = evaluate(policy, evidence)

            self.assertEqual(baseline["violation_count"], 1)
            self.assertIn("203.0.113.9", findings[0]["title"])

    def test_an_uncollected_section_cannot_be_determined(self) -> None:
        """A failed collection is not a baseline that passed, and not a violation."""
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            ReduceSnapshotTest().write_artifact(
                snapshot,
                "docker-ps.txt",
                "docker_error_exit=125\nCannot connect to the Docker daemon.",
                125,
            )
            ReduceSnapshotTest().write_artifact(
                snapshot, "ss-listening.txt", "ss: command failed", 1
            )
            (snapshot / "authorized-keys.txt").unlink()

            policy = load_policy(POLICY_FIXTURE_DIR / "violating-rfc3339.yml")
            summary = reduce_snapshot(snapshot, policy=policy)
            baseline = summary["policy_baseline"]
            sections = {item["section"]: item for item in baseline["sections"]}

            for name in (
                "containers.expected",
                "ssh.authorized_key_fingerprints",
                "listening.expected_services",
            ):
                with self.subTest(section=name):
                    self.assertEqual(sections[name]["status"], "cannot_determine")
                    self.assertEqual(sections[name]["violation_count"], 0)
                    self.assertIn(name, baseline["cannot_determine_sections"])
                    self.assertTrue(sections[name]["note"])

            titles = " ".join(finding["title"] for finding in summary["findings"])
            self.assertIn("could not be evaluated", titles)
            # The keys and containers the violating policy would have flagged are
            # not reported as absent problems either.
            self.assertNotIn("sanitizedfingerprinttwo", titles)
            self.assertNotIn("postgres:16", titles)
            self.assertNotIn("avahi-daemon", titles)

    def test_a_truncated_listing_makes_a_clean_section_a_lower_bound(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            rows = "\n".join(
                f"c{index:03d}\texpected/image:{index}\tUp 3 days\t\t2026-04-01 00:00:00 +0000 UTC"
                for index in range(1, 201)
            )
            ReduceSnapshotTest().write_artifact(
                snapshot, "docker-ps.txt", "total_containers=205\n# containers\n" + rows, 0
            )
            policy = load_policy(
                self.write_policy(
                    Path(tmpdir), "containers:\n  expected:\n    - image: expected/image:*\n"
                )
            )

            summary = reduce_snapshot(snapshot, policy=policy)
            baseline = summary["policy_baseline"]
            section = baseline["sections"][0]

            self.assertEqual(section["status"], "evaluated")
            self.assertEqual(section["violation_count"], 0)
            self.assertTrue(section["evidence_is_lower_bound"])
            self.assertIn("truncated", section["note"])
            self.assertEqual(baseline["lower_bound_sections"], ["containers.expected"])
            self.assertIn("listed portion alone", baseline["statement"])

    def test_a_misspelled_baseline_key_is_warned_about(self) -> None:
        """A key that silently evaluated to no baseline would look like a clean host."""
        with tempfile.TemporaryDirectory() as tmpdir:
            policy = load_policy(
                self.write_policy(
                    Path(tmpdir),
                    "ssh:\n"
                    "  known_source_adresses:\n"
                    "    - 198.51.100.7\n"
                    "listenning:\n"
                    "  expected_services: []\n"
                    "severity:\n"
                    "  unknown_listening_service: high\n",
                )
            )
            summary = reduce_snapshot(RFC3339_FIXTURE_DIR, policy=policy)
            baseline = summary["policy_baseline"]

            self.assertEqual(baseline["sections"], [])
            warnings = " ".join(baseline["warnings"])
            self.assertIn("ssh.known_source_adresses", warnings)
            self.assertIn("listenning", warnings)
            self.assertIn("severity.unknown_listening_service", warnings)
            titles = " ".join(finding["title"] for finding in summary["findings"])
            self.assertIn("does not evaluate", titles)

    def test_declared_settings_are_not_reported_as_enforced(self) -> None:
        policy = load_policy(REPO_ROOT / "policies" / "example-policy.yml")
        baseline = reduce_snapshot(RFC3339_FIXTURE_DIR, policy=policy)["policy_baseline"]

        self.assertEqual(baseline["warnings"], [])
        self.assertEqual(baseline["sections"], [])
        self.assertIn("ssh.permit_root_login", baseline["declared_but_not_evaluated"])

    def test_a_policy_outside_the_accepted_subset_is_rejected(self) -> None:
        cases = {
            "tab indentation": "ssh:\n\tknown_source_addresses: []\n",
            "a key without a value or block": "ssh:\n  known_source_addresses:\n- 1\n",
            "a list where a mapping belongs": "listening:\n  expected_services:\n    - 22\n",
            "a mapping where a list belongs": "ssh:\n  known_source_addresses:\n    a: b\n",
            "an unknown severity level": "severity:\n  unknown_container: urgent\n",
            "an unknown service field": (
                "listening:\n  expected_services:\n    - protocol: tcp\n"
            ),
            "an empty file": "# nothing but a comment\n",
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            for description, body in cases.items():
                with self.subTest(case=description):
                    path = self.write_policy(Path(tmpdir), body, f"{hash(description)}.yml")
                    with self.assertRaises(PolicyError):
                        load_policy(path)

    def test_a_scalar_that_looks_like_a_key_stays_a_scalar(self) -> None:
        """An IPv6 address carries colons, and a value may carry a '#'."""
        with tempfile.TemporaryDirectory() as tmpdir:
            policy = load_policy(
                self.write_policy(
                    Path(tmpdir),
                    "ssh:  # the section a comment follows\n"
                    "  known_source_addresses:\n"
                    "    - fe80::1\n"
                    '    - "gate#1.example.invalid"\n'
                    "  authorized_key_fingerprints: [SHA256:one, SHA256:two]\n",
                )
            )
            self.assertEqual(
                policy.sections["ssh.known_source_addresses"],
                ["fe80::1", "gate#1.example.invalid"],
            )
            self.assertEqual(
                policy.sections["ssh.authorized_key_fingerprints"],
                ["SHA256:one", "SHA256:two"],
            )

    def test_the_summary_records_the_policy_name_not_its_local_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            directory = Path(tmpdir) / "home-of-someone"
            directory.mkdir()
            path = self.write_policy(
                directory, "ssh:\n  known_source_addresses: []\n", "vps.local.yml"
            )
            summary = reduce_snapshot(RFC3339_FIXTURE_DIR, policy=load_policy(path))

            self.assertEqual(summary["policy_baseline"]["policy_file"], "vps.local.yml")
            self.assertNotIn("home-of-someone", json.dumps(summary))

    def test_cli_accepts_a_policy_and_rejects_a_broken_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = Path(tmpdir) / "summary.json"
            subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "reduce-security-snapshot.py"),
                    str(RFC3339_FIXTURE_DIR),
                    "--policy",
                    str(POLICY_FIXTURE_DIR / "matching-rfc3339.yml"),
                    "--output",
                    str(output_path),
                ],
                cwd=REPO_ROOT,
                check=True,
            )
            payload = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertTrue(payload["policy_baseline"]["applied"])
            self.assertEqual(payload["policy_baseline"]["violation_count"], 0)

            broken = self.write_policy(Path(tmpdir), "ssh:\n\tknown_source_addresses: []\n")
            result = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "reduce-security-snapshot.py"),
                    str(RFC3339_FIXTURE_DIR),
                    "--policy",
                    str(broken),
                    "--output",
                    str(Path(tmpdir) / "unused.json"),
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("tab", result.stderr)


@unittest.skipIf(jsonschema is None, "jsonschema is not installed")
class ReducedSummarySchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def validate(self, summary: dict) -> None:
        jsonschema.validate(instance=json.loads(json.dumps(summary)), schema=self.schema)

    def test_summaries_validate_with_and_without_a_policy(self) -> None:
        self.validate(reduce_snapshot(RFC3339_FIXTURE_DIR))
        for name in ("matching-rfc3339.yml", "violating-rfc3339.yml"):
            with self.subTest(policy=name):
                policy = load_policy(POLICY_FIXTURE_DIR / name)
                self.validate(reduce_snapshot(RFC3339_FIXTURE_DIR, policy=policy))


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "collector needs bash")
class CollectorArgumentTest(unittest.TestCase):
    """The collector's own argument handling, which needs no VPS to exercise."""

    def run_collector(self, *args: str, out_dir: Path | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(COLLECTOR), *args, *([str(out_dir)] if out_dir else [])],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
        )

    def test_since_spec_is_validated_before_anything_runs(self) -> None:
        for spec in ("$(id)", "7 days ago; rm -rf /", "`id`", "-7 days"):
            with self.subTest(spec=spec):
                result = self.run_collector("--since", spec, out_dir=Path("/tmp/unused"))
                self.assertEqual(result.returncode, 2)
                self.assertIn("unsafe --since spec", result.stderr)
        self.assertEqual(self.run_collector("--since").returncode, 2)

    def test_since_spec_reaches_meta(self) -> None:
        """The recorded spec is what the reducer reports as the time range."""
        with tempfile.TemporaryDirectory() as tmpdir:
            # The collector runs privileged commands; a pass-through sudo keeps
            # the run local, and the commands it cannot find here are exactly
            # the missing-tool path the reducer already covers.
            fake_bin = Path(tmpdir) / "bin"
            fake_bin.mkdir()
            (fake_bin / "sudo").write_text('#!/bin/sh\nexec "$@"\n', encoding="utf-8")
            (fake_bin / "sudo").chmod(0o755)
            env = {**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"}

            snapshot = Path(tmpdir) / "snapshot"
            subprocess.run(
                ["bash", str(COLLECTOR), "--since", "30 days ago", str(snapshot)],
                capture_output=True,
                text=True,
                cwd=tmpdir,
                env=env,
            )
            meta = (snapshot / "meta.txt").read_text(encoding="utf-8")
            self.assertIn("journal_since=30 days ago\n", meta)
            self.assertEqual(
                reduce_snapshot(snapshot)["snapshot"]["time_range"], "since 30 days ago"
            )

    def test_since_defaults_to_seven_days(self) -> None:
        source = COLLECTOR.read_text(encoding="utf-8")
        self.assertIn('SINCE="7 days ago"', source)


if __name__ == "__main__":
    unittest.main()
