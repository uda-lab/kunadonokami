from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-issue6"
RFC3339_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-rfc3339"

sys.path.insert(0, str(REPO_ROOT))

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


if __name__ == "__main__":
    unittest.main()
