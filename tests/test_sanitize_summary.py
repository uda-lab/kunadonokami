"""What the agent-sanitised profile removes, and what it must not remove.

The synthetic summary below is written by hand rather than reduced from a
snapshot, because the point is to cover every class of identifier the issue's
field list names - real-looking hostname, local accounts, accepted-login
sources, a repeated attacker source, private and public addresses, AllowUsers,
a bind address on a public interface, privileged-group hints - in one document.
The reducer's own output over the repository fixtures is exercised as well.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Iterator


REPO_ROOT = Path(__file__).resolve().parents[1]
RFC3339_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-rfc3339"
LATER_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-rfc3339-later"
POLICY_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "policies"
SUMMARY_SCHEMA_PATH = REPO_ROOT / "schemas" / "reduced-security-summary.schema.json"
DIFF_SCHEMA_PATH = REPO_ROOT / "schemas" / "snapshot-diff.schema.json"

sys.path.insert(0, str(REPO_ROOT))

try:
    import jsonschema
except ImportError:  # pragma: no cover - exercised by whether the package exists
    jsonschema = None

from reducers.artifact_profiles import AGENT_SANITISED, PRIVATE_REDUCED, PROFILE_FIELD
from reducers.diff_snapshots import diff_snapshots
from reducers.policy_baseline import load_policy
from reducers.reduce_snapshot import reduce_snapshot
from reducers.sanitize_summary import (
    SanitisationError,
    Pseudonyms,
    address_prefix,
    sanitize_document,
)


# The values the sanitiser must not leave anywhere in its output.
PRIVATE_VALUES = (
    "vps01.example.invalid",
    "opsadmin",
    "deploybot",
    "bkpsvc",
    "ssh-users",
    "203.0.113.10",
    "198.51.100.7",
    "198.51.100.20",
    "10.10.0.5",
    "192.168.10.20",
    "10.20.30.40",
    "SHA256:AAAAopsadminkeyone",
    "opsadmin@thinkpad-x1",
    "acme-billing",
    "registry.example.invalid/acme/billing",
    "2026-04-rc1",
    "0123456789ab",
    "vps01.local.yml",
)

# What a reviewer still needs to read once the identifiers are gone.
RETAINED_VALUES = (
    "root",
    "admin",
    "sudo",
    "docker",
    "0.0.0.0:22",
    "127.0.0.1:5432",
    "redis:7",
    "postgres",
    "caddy",
    "publickey",
    "8443",
)


def private_summary() -> dict:
    """A private-reduced summary carrying one of every sensitive field class."""
    return {
        PROFILE_FIELD: PRIVATE_REDUCED,
        "snapshot": {
            "host": "vps01.example.invalid",
            "date_utc": "2026-05-20T00:00:00Z",
            "time_range": "since 14 days ago",
            "journal_since": "14 days ago",
            "snapshot_version": "1",
        },
        "collection_health": {
            "artifacts": [
                {
                    "name": "auth.log.txt",
                    "required": True,
                    "present": True,
                    "exit_code": 0,
                    "classification": "ok",
                    "reason": "artifact collected successfully",
                }
            ],
            "classification_counts": {"ok": 1},
        },
        "ssh_summary": {
            "deduplicated_event_count": 53,
            "accepted_login_count": 2,
            "accepted_logins": [
                {
                    "timestamp": "2026-05-18T00:00:01+00:00",
                    "identifier": "sshd-session",
                    "method": "publickey",
                    "username": "opsadmin",
                    "source": "203.0.113.10",
                    "port": "51000",
                },
                {
                    "timestamp": "2026-05-19T09:30:00+00:00",
                    "identifier": "sshd-session",
                    "method": "publickey",
                    "username": "deploybot",
                    "source": "10.10.0.5",
                    "port": "51002",
                },
            ],
            "failed_auth_count": 51,
            "invalid_user_count": 40,
            "root_auth_attempt_count": 40,
            "unique_source_address_count": 4,
            "top_source_addresses": [
                {"source": "198.51.100.7", "count": 42},
                {"source": "203.0.113.10", "count": 2},
                {"source": "192.168.10.20", "count": 1},
            ],
            "top_targeted_usernames": [
                {"username": "root", "count": 40},
                {"username": "admin", "count": 9},
                {"username": "opsadmin", "count": 2},
            ],
            "accepted_login_sources_overlapping_fail2ban_bans": {
                "count": 1,
                "sources": ["203.0.113.10"],
            },
        },
        "sshd_effective_config": {
            "effective_values": {
                "PermitRootLogin": "no",
                "PasswordAuthentication": "no",
                "AllowUsers": ["opsadmin", "deploybot"],
                "AllowGroups": ["ssh-users", "sudo"],
            },
            "value_sources": {"AllowUsers": "20-access.conf"},
            "drop_in_order": ["20-access.conf"],
        },
        "listening_services": {
            "public_bind_count": 2,
            "loopback_bind_count": 1,
            "public_services": [
                {"proto": "tcp", "local": "0.0.0.0:22", "process": "sshd"},
                {"proto": "tcp", "local": "198.51.100.20:8443", "process": "caddy"},
            ],
            "loopback_services": [
                {"proto": "tcp", "local": "127.0.0.1:5432", "process": "postgres"}
            ],
        },
        "privileged_groups": {
            "collector_user": "opsadmin",
            "collector_user_groups": ["opsadmin", "sudo", "docker", "ssh-users"],
            "root_equivalent_groups": ["sudo", "docker"],
        },
        "containers": {
            "collected": True,
            "container_count": 2,
            "containers": [
                {
                    "name": "acme-billing",
                    "image": "registry.example.invalid/acme/billing:2026-04-rc1",
                    "status": "Up 12 days",
                    "ports": ["198.51.100.20:8443->8443/tcp"],
                },
                {
                    "name": "cache",
                    "image": "redis:7",
                    "status": "Up 12 days",
                    "ports": ["127.0.0.1:6379->6379/tcp"],
                },
            ],
            "publicly_published_ports": ["198.51.100.20:8443->8443/tcp"],
            "images": [
                {
                    "repository": "registry.example.invalid/acme/billing",
                    "tag": "2026-04-rc1",
                    "image_id": "0123456789ab",
                    "size": "210MB",
                },
                {
                    "repository": "redis",
                    "tag": "7",
                    "image_id": "abcdef012345",
                    "size": "41MB",
                },
            ],
        },
        "patch_state": {
            "apt_collected": False,
            "pending_upgrade_count": None,
            "unavailable_reason": "apt could not reach the mirror at 10.20.30.40",
        },
        "authorized_keys": {
            "collected": True,
            "path": "/home/opsadmin/.ssh/authorized_keys",
            "mode": "600",
            "owner": "opsadmin:opsadmin",
            "mtime": "2026-01-04 12:00:00.000000000 +0000",
            "key_count": 1,
            "keys": [
                {
                    "bits": 256,
                    "fingerprint": "SHA256:AAAAopsadminkeyone",
                    "comment": "opsadmin@thinkpad-x1",
                    "type": "ED25519",
                }
            ],
        },
        "policy_baseline": {
            "applied": True,
            "policy_file": "vps01.local.yml",
            "sections": [],
            "violation_count": 2,
            "statement": "Baseline 'vps01.local.yml' evaluated 2 of 2 specified section(s).",
        },
        "findings": [
            {
                "severity": "critical",
                "title": "Accepted SSH login from 203.0.113.10, which the baseline does not list",
                "evidence": (
                    "1 accepted login(s) for opsadmin from 203.0.113.10 "
                    "(first at 2026-05-18T00:00:01+00:00); 203.0.113.10 is not in "
                    "ssh.known_source_addresses."
                ),
                "recommendation": "Confirm the session was yours.",
                "origin": "policy_baseline",
                "subjects": [
                    {"kind": "ssh_source", "value": "203.0.113.10"},
                    {"kind": "local_account", "value": "opsadmin"},
                ],
            },
            {
                "severity": "high",
                "title": "Local account bkpsvc can log in and the baseline does not list it",
                "evidence": (
                    "bkpsvc (uid 1004) has login shell /bin/bash and is not in "
                    "accounts.expected_interactive_users."
                ),
                "recommendation": "Confirm the account is yours.",
                "origin": "policy_baseline",
                "subjects": [{"kind": "local_account", "value": "bkpsvc"}],
            },
            {
                "severity": "low",
                "title": "Collector user belongs to root-equivalent groups",
                "evidence": "Collector user has membership in privileged local groups.",
                "recommendation": "Review whether sudo/docker-equivalent membership is needed.",
            },
        ],
    }


def numeric_leaves(value: Any, path: str = "") -> Iterator[tuple[str, Any]]:
    """Every number and boolean in a document, with the path that reached it."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield from numeric_leaves(item, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from numeric_leaves(item, f"{path}[{index}]")
    elif isinstance(value, (bool, int, float)):
        yield path, value


class SanitisedSummaryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.private = private_summary()
        cls.sanitised = sanitize_document(cls.private)
        cls.blob = json.dumps(cls.sanitised)

    def test_the_profile_is_stamped_agent_sanitised(self) -> None:
        self.assertEqual(self.sanitised[PROFILE_FIELD], AGENT_SANITISED)

    def test_no_private_value_survives(self) -> None:
        for value in PRIVATE_VALUES:
            with self.subTest(value=value):
                self.assertNotIn(value, self.blob)

    def test_the_evidence_a_reviewer_reads_survives(self) -> None:
        for value in RETAINED_VALUES:
            with self.subTest(value=value):
                self.assertIn(value, self.blob)

    def test_the_input_document_is_left_alone(self) -> None:
        self.assertEqual(self.private["snapshot"]["host"], "vps01.example.invalid")
        self.assertEqual(self.private[PROFILE_FIELD], PRIVATE_REDUCED)

    def test_identifiers_become_pseudonyms_of_their_own_class(self) -> None:
        ssh = self.sanitised["ssh_summary"]

        self.assertEqual(self.sanitised["snapshot"]["host"], "host-1")
        self.assertTrue(ssh["accepted_logins"][0]["source"].startswith("source-"))
        self.assertEqual(ssh["accepted_logins"][0]["username"], "user-1")
        self.assertEqual(
            self.sanitised["authorized_keys"]["keys"][0]["fingerprint"], "key-1"
        )
        self.assertEqual(self.sanitised["containers"]["containers"][0]["name"], "container-1")

    def test_an_internal_source_is_marked_as_internal(self) -> None:
        """A login from inside reads differently from a login off the internet."""
        internal = self.sanitised["ssh_summary"]["accepted_logins"][1]["source"]

        self.assertTrue(internal.startswith("private-source-"), internal)

    def test_the_same_address_becomes_the_same_pseudonym_everywhere(self) -> None:
        ssh = self.sanitised["ssh_summary"]
        accepted = ssh["accepted_logins"][0]["source"]
        banned = ssh["accepted_login_sources_overlapping_fail2ban_bans"]["sources"][0]
        by_source = {item["source"]: item["count"] for item in ssh["top_source_addresses"]}

        self.assertEqual(accepted, banned)
        self.assertEqual(by_source[accepted], 2)
        self.assertIn(accepted, self.sanitised["findings"][0]["title"])

    def test_the_same_account_becomes_the_same_pseudonym_everywhere(self) -> None:
        ssh = self.sanitised["ssh_summary"]
        account = ssh["accepted_logins"][0]["username"]
        config = self.sanitised["sshd_effective_config"]["effective_values"]

        self.assertIn(account, config["AllowUsers"])
        self.assertEqual(self.sanitised["privileged_groups"]["collector_user"], account)
        self.assertIn(account, self.sanitised["authorized_keys"]["path"])
        self.assertIn(
            account,
            [item["username"] for item in ssh["top_targeted_usernames"]],
        )

    def test_distinct_identifiers_stay_distinct(self) -> None:
        sources = {item["source"] for item in self.sanitised["ssh_summary"]["top_source_addresses"]}

        self.assertEqual(len(sources), 3)

    def test_every_count_and_flag_is_untouched(self) -> None:
        sanitised = dict(self.sanitised)
        sanitised.pop("sanitisation")

        self.assertEqual(list(numeric_leaves(self.private)), list(numeric_leaves(sanitised)))

    def test_ports_and_wildcard_binds_are_kept(self) -> None:
        services = self.sanitised["listening_services"]["public_services"]
        published = self.sanitised["containers"]["publicly_published_ports"][0]

        self.assertEqual(services[0]["local"], "0.0.0.0:22")
        self.assertTrue(services[1]["local"].endswith(":8443"))
        self.assertTrue(services[1]["local"].startswith("source-"))
        self.assertTrue(published.endswith(":8443->8443/tcp"))

    def test_attacker_targeted_usernames_are_kept(self) -> None:
        targeted = {
            item["username"]: item["count"]
            for item in self.sanitised["ssh_summary"]["top_targeted_usernames"]
        }

        self.assertEqual(targeted["root"], 40)
        self.assertEqual(targeted["admin"], 9)

    def test_root_equivalent_groups_are_kept_and_the_local_group_is_not(self) -> None:
        privileged = self.sanitised["privileged_groups"]

        self.assertEqual(privileged["root_equivalent_groups"], ["sudo", "docker"])
        self.assertIn("sudo", privileged["collector_user_groups"])
        self.assertNotIn("ssh-users", privileged["collector_user_groups"])

    def test_a_public_image_keeps_its_version_and_a_namespaced_one_does_not(self) -> None:
        images = self.sanitised["containers"]["images"]

        self.assertEqual(images[1]["repository"], "redis")
        self.assertEqual(images[1]["tag"], "7")
        self.assertEqual(images[0]["repository"], "image-1")
        self.assertEqual(images[0]["tag"], "image-1-tag")
        self.assertEqual(self.sanitised["containers"]["containers"][1]["image"], "redis:7")

    def test_an_address_in_an_unnamed_field_is_swept_up(self) -> None:
        reason = self.sanitised["patch_state"]["unavailable_reason"]

        self.assertNotIn("10.20.30.40", reason)
        self.assertIn("could not reach the mirror", reason)

    def test_the_baseline_policy_filename_is_dropped(self) -> None:
        baseline = self.sanitised["policy_baseline"]

        self.assertTrue(baseline["applied"])
        self.assertNotIn("vps01", baseline["policy_file"])
        self.assertIn("evaluated 2 of 2", baseline["statement"])

    def test_findings_keep_their_severity_and_their_reasoning(self) -> None:
        findings = self.sanitised["findings"]

        self.assertEqual([item["severity"] for item in findings], ["critical", "high", "low"])
        self.assertIn("ssh.known_source_addresses", findings[0]["evidence"])
        self.assertIn("uid 1004", findings[1]["evidence"])
        self.assertIn("/bin/bash", findings[1]["evidence"])

    def test_a_finding_subject_matches_the_prose_it_names(self) -> None:
        for finding in self.sanitised["findings"]:
            for subject in finding.get("subjects", []):
                with self.subTest(kind=subject["kind"]):
                    self.assertIn(
                        subject["value"], f"{finding['title']} {finding['evidence']}"
                    )

    def test_the_run_is_deterministic(self) -> None:
        self.assertEqual(sanitize_document(private_summary()), self.sanitised)

    def test_sanitising_twice_changes_nothing(self) -> None:
        self.assertEqual(sanitize_document(self.sanitised), self.sanitised)


class SanitisationClaimTest(unittest.TestCase):
    """The output must not overstate what pseudonymisation bought."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.sanitised = sanitize_document(private_summary())
        cls.block = cls.sanitised["sanitisation"]

    def test_the_guarantee_is_stated_as_best_effort(self) -> None:
        self.assertEqual(self.block["guarantee"], "best-effort")

    def test_the_disclaimer_denies_a_formal_guarantee(self) -> None:
        self.assertIn("not a formal anonymity guarantee", self.block["disclaimer"])

    def test_nothing_in_the_document_claims_anonymity(self) -> None:
        for text in re.findall(r'"[^"]*"', json.dumps(self.sanitised)):
            if "anonym" in text.lower():
                with self.subTest(text=text[:60]):
                    self.assertIn("not a formal anonymity guarantee", text)

    def test_the_mapping_is_not_emitted(self) -> None:
        self.assertFalse(self.block["pseudonym_map_emitted"])
        self.assertNotIn("host-1", json.dumps(self.block))

    def test_the_block_says_pseudonyms_do_not_carry_between_documents(self) -> None:
        self.assertIn("is not this document's source-1", self.block["consistency"])

    def test_the_block_counts_what_it_replaced_by_class(self) -> None:
        counts = {item["class"]: item["count"] for item in self.block["pseudonymised_classes"]}

        self.assertEqual(counts["host"], 1)
        self.assertEqual(counts["source"], 6)
        self.assertEqual(counts["key"], 1)

    def test_the_block_points_at_the_field_by_field_policy(self) -> None:
        self.assertEqual(self.block["reference"], "docs/artifact-profiles.md")
        self.assertTrue((REPO_ROOT / self.block["reference"]).exists())


class AddressClassTest(unittest.TestCase):
    def test_addresses_that_carry_no_host_identity_are_kept(self) -> None:
        for value in ("0.0.0.0", "::", "127.0.0.1", "::1", "224.0.0.251"):
            with self.subTest(address=value):
                self.assertIsNone(address_prefix(value))

    def test_internal_and_public_addresses_are_told_apart(self) -> None:
        self.assertEqual(address_prefix("10.0.0.5"), "private-source")
        self.assertEqual(address_prefix("192.168.1.1"), "private-source")
        self.assertEqual(address_prefix("fe80::1"), "private-source")
        self.assertEqual(address_prefix("203.0.113.10"), "source")
        self.assertEqual(address_prefix("2001:db8::1"), "source")

    def test_a_name_is_treated_as_identifying(self) -> None:
        self.assertEqual(address_prefix("vps01.example.invalid"), "source")


class VerificationTest(unittest.TestCase):
    def test_the_sanitiser_refuses_to_emit_a_document_it_did_not_clean(self) -> None:
        """The guard is what makes a missed field loud instead of silent."""
        pseudonyms = Pseudonyms()
        pseudonyms.register("vps01.example.invalid", "host")

        with self.assertRaises(SanitisationError):
            from reducers.sanitize_summary import _verify

            _verify({"note": "collected on vps01.example.invalid"}, pseudonyms)

    def test_a_timestamp_is_not_mistaken_for_an_address(self) -> None:
        document = {
            PROFILE_FIELD: PRIVATE_REDUCED,
            "snapshot": {"host": "h"},
            "collection_health": {"artifacts": [], "classification_counts": {}},
            "ssh_summary": {"note": "seen at 2026-05-18T00:00:01+00:00 and 12:30:45"},
            "findings": [],
        }

        sanitised = sanitize_document(document)

        self.assertIn("2026-05-18T00:00:01+00:00", sanitised["ssh_summary"]["note"])
        self.assertIn("12:30:45", sanitised["ssh_summary"]["note"])


class StructuralKeyTest(unittest.TestCase):
    """Field names are structure. An identifier that reads like one must not
    rename it, and must not be read back as a leak either."""

    def summary_with_host(self, host: str) -> dict:
        summary = private_summary()
        summary["snapshot"]["host"] = host
        return summary

    def test_a_host_named_after_a_field_leaves_the_schema_intact(self) -> None:
        for host in ("snapshot", "findings", "old", "new", "summary"):
            with self.subTest(host=host):
                sanitised = sanitize_document(self.summary_with_host(host))

                self.assertIn("snapshot", sanitised)
                self.assertIn("findings", sanitised)
                self.assertIn("collection_health", sanitised)
                self.assertEqual(sanitised["snapshot"]["host"], "host-1")

    def test_a_snapshot_directory_named_after_a_field_leaves_the_delta_intact(self) -> None:
        delta = diff_snapshots(RFC3339_FIXTURE_DIR, LATER_FIXTURE_DIR)
        for side, name in (("old_snapshot", "snapshot"), ("new_snapshot", "old")):
            delta["diff"][side]["directory"] = name

        sanitised = sanitize_document(delta)

        self.assertIn("old_snapshot", sanitised["diff"])
        self.assertIn("new_snapshot", sanitised["diff"])
        directories = [
            sanitised["diff"][side]["directory"] for side in ("old_snapshot", "new_snapshot")
        ]
        self.assertNotIn("snapshot", directories)
        self.assertNotIn("old", directories)
        self.assertEqual(len(set(directories)), 2)
        for entry in sanitised["categories"]["ssh"]["changed"]:
            self.assertIn("old", entry)
            self.assertIn("new", entry)

    @unittest.skipIf(jsonschema is None, "jsonschema is not installed")
    def test_such_a_delta_still_validates(self) -> None:
        delta = diff_snapshots(RFC3339_FIXTURE_DIR, LATER_FIXTURE_DIR)
        delta["diff"]["old_snapshot"]["directory"] = "old"
        schema = json.loads(DIFF_SCHEMA_PATH.read_text(encoding="utf-8"))

        jsonschema.validate(instance=sanitize_document(delta), schema=schema)


class PseudonymCollisionTest(unittest.TestCase):
    """A real identifier that looks like a generated label is still an
    identifier, and mapping it to itself would hide it."""

    def test_a_host_called_host_1_is_not_mapped_to_itself(self) -> None:
        summary = private_summary()
        summary["snapshot"]["host"] = "host-1"

        sanitised = sanitize_document(summary)

        self.assertNotEqual(sanitised["snapshot"]["host"], "host-1")
        self.assertTrue(sanitised["snapshot"]["host"].startswith("host-"))

    def test_an_account_called_user_1_is_not_mapped_to_itself(self) -> None:
        summary = private_summary()
        summary["ssh_summary"]["accepted_logins"][0]["username"] = "user-1"
        summary["sshd_effective_config"]["effective_values"]["AllowUsers"] = ["user-1"]

        sanitised = sanitize_document(summary)
        account = sanitised["ssh_summary"]["accepted_logins"][0]["username"]

        self.assertNotEqual(account, "user-1")
        self.assertEqual(sanitised["sshd_effective_config"]["effective_values"], {
            **sanitised["sshd_effective_config"]["effective_values"],
            "AllowUsers": [account],
        })

    def test_a_document_full_of_label_shaped_names_is_still_processed(self) -> None:
        summary = private_summary()
        summary["snapshot"]["host"] = "host-1"
        summary["containers"]["containers"][0]["name"] = "container-1"
        summary["containers"]["containers"][1]["name"] = "container-2"

        sanitised = sanitize_document(summary)
        names = [item["name"] for item in sanitised["containers"]["containers"]]

        self.assertNotIn("container-1", names)
        self.assertNotIn("container-2", names)
        self.assertEqual(len(set(names)), 2)


class KeyOwnershipTest(unittest.TestCase):
    """`authorized_keys` names accounts the rest of the summary never mentions."""

    def summary_with_key_owner(self, path: str, owner: str) -> dict:
        summary = private_summary()
        summary["authorized_keys"]["path"] = path
        summary["authorized_keys"]["owner"] = owner
        return summary

    def test_an_account_known_only_from_the_key_file_is_pseudonymised(self) -> None:
        summary = self.summary_with_key_owner(
            "/home/keyowner/.ssh/authorized_keys", "keyowner:keyowner"
        )

        sanitised = sanitize_document(summary)
        blob = json.dumps(sanitised)

        self.assertNotIn("keyowner", blob)
        self.assertRegex(sanitised["authorized_keys"]["path"], r"^/home/user-\d+/\.ssh/authorized_keys$")
        self.assertRegex(sanitised["authorized_keys"]["owner"], r"^user-\d+:user-\d+$")

    def test_a_home_outside_slash_home_is_still_covered(self) -> None:
        summary = self.summary_with_key_owner(
            "/srv/deploy/keyowner/.ssh/authorized_keys", "keyowner:staff"
        )

        sanitised = sanitize_document(summary)

        self.assertNotIn("keyowner", json.dumps(sanitised))
        self.assertIn("staff", sanitised["authorized_keys"]["owner"])

    def test_a_root_owned_key_file_reads_as_root(self) -> None:
        summary = self.summary_with_key_owner("/root/.ssh/authorized_keys", "root:root")

        sanitised = sanitize_document(summary)

        self.assertEqual(sanitised["authorized_keys"]["path"], "/root/.ssh/authorized_keys")
        self.assertEqual(sanitised["authorized_keys"]["owner"], "root:root")

    def test_two_comments_on_one_key_stay_two_comments(self) -> None:
        summary = private_summary()
        summary["authorized_keys"]["keys"].append(
            {
                "bits": 256,
                "fingerprint": "SHA256:AAAAopsadminkeytwo",
                "comment": "opsadmin@laptop",
                "type": "ED25519",
            }
        )

        comments = [
            key["comment"] for key in sanitize_document(summary)["authorized_keys"]["keys"]
        ]

        self.assertEqual(len(set(comments)), 2)
        self.assertNotIn("thinkpad-x1", json.dumps(comments))


class SanitisedFixtureSummaryTest(unittest.TestCase):
    """The same rules over the reducer's real output for a repository fixture."""

    @classmethod
    def setUpClass(cls) -> None:
        policy = load_policy(POLICY_FIXTURE_DIR / "violating-rfc3339.yml")
        cls.private = reduce_snapshot(RFC3339_FIXTURE_DIR, policy=policy)
        cls.sanitised = sanitize_document(cls.private)
        cls.blob = json.dumps(cls.sanitised)

    def test_the_fixture_host_account_and_key_are_gone(self) -> None:
        for value in (
            "sanitized-host",
            "deployer",
            "SHA256:sanitizedfingerprintone",
            "legacy-backup@retired-host",
            "registry.example.invalid/batch",
            "violating-rfc3339.yml",
        ):
            with self.subTest(value=value):
                self.assertIn(value, json.dumps(self.private))
                self.assertNotIn(value, self.blob)

    def test_the_fixture_findings_keep_their_severities(self) -> None:
        self.assertEqual(
            [item["severity"] for item in self.private["findings"]],
            [item["severity"] for item in self.sanitised["findings"]],
        )

    def test_every_count_and_flag_is_untouched(self) -> None:
        sanitised = dict(self.sanitised)
        sanitised.pop("sanitisation")

        self.assertEqual(list(numeric_leaves(self.private)), list(numeric_leaves(sanitised)))


class SanitisedDiffTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.private = diff_snapshots(RFC3339_FIXTURE_DIR, LATER_FIXTURE_DIR)
        cls.sanitised = sanitize_document(cls.private)
        cls.blob = json.dumps(cls.sanitised)

    def test_the_delta_is_stamped_agent_sanitised(self) -> None:
        self.assertEqual(self.sanitised[PROFILE_FIELD], AGENT_SANITISED)

    def test_host_accounts_and_keys_are_gone_from_the_delta(self) -> None:
        for value in (
            "sanitized-host",
            "sanitized-snapshot-rfc3339",
            "builder",
            "svc-backup",
            "SHA256:sanitizedfingerprintthree",
        ):
            with self.subTest(value=value):
                self.assertIn(value, json.dumps(self.private))
                self.assertNotIn(value, self.blob)

    def test_what_changed_still_reads_as_a_change(self) -> None:
        accounts = self.sanitised["categories"]["accounts"]
        added = {item["key"]: item["fields"] for item in accounts["added"]}

        self.assertEqual(accounts["change_count"], 4)
        self.assertTrue(all(key.startswith("user-") for key in added))
        self.assertTrue(any(fields["uid_zero"] for fields in added.values()))

    def test_the_delta_stops_calling_itself_as_sensitive_as_the_snapshot(self) -> None:
        self.assertIn("agent-sanitised profile", self.sanitised["diff"]["sensitivity"])

    def test_a_comment_that_changed_on_a_known_key_is_pseudonymised(self) -> None:
        """The changed entry carries the comments in old/new and no fields at all."""
        delta = diff_snapshots(RFC3339_FIXTURE_DIR, LATER_FIXTURE_DIR)
        delta["categories"]["ssh"]["changed"].append(
            {
                "kind": "authorized_key",
                "key": "SHA256:sanitizedfingerprintone",
                "field": "comment",
                "old": "owner@thinkpad-x1",
                "new": "owner@newlaptop",
            }
        )

        sanitised = sanitize_document(delta)
        entry = next(
            item
            for item in sanitised["categories"]["ssh"]["changed"]
            if item["kind"] == "authorized_key" and item.get("field") == "comment"
        )
        blob = json.dumps(sanitised)

        self.assertNotIn("thinkpad-x1", blob)
        self.assertNotIn("newlaptop", blob)
        self.assertNotEqual(entry["old"], entry["new"])
        self.assertTrue(entry["key"].startswith("key-"))

    def test_a_key_file_that_changed_hands_is_pseudonymised(self) -> None:
        delta = diff_snapshots(RFC3339_FIXTURE_DIR, LATER_FIXTURE_DIR)
        delta["categories"]["ssh"]["changed"].extend(
            [
                {
                    "kind": "authorized_keys_file",
                    "key": "authorized_keys",
                    "field": "path",
                    "old": "/home/keyowner/.ssh/authorized_keys",
                    "new": "/home/otherowner/.ssh/authorized_keys",
                },
                {
                    "kind": "authorized_keys_file",
                    "key": "authorized_keys",
                    "field": "owner",
                    "old": "keyowner:keyowner",
                    "new": "otherowner:otherowner",
                },
            ]
        )

        blob = json.dumps(sanitize_document(delta))

        self.assertNotIn("keyowner", blob)
        self.assertNotIn("otherowner", blob)

    def test_the_interval_and_the_rates_survive(self) -> None:
        self.assertEqual(
            self.sanitised["diff"]["interval"]["statement"],
            self.private["diff"]["interval"]["statement"],
        )
        self.assertEqual(
            self.sanitised["activity_rates"],
            self.private["activity_rates"],
        )


@unittest.skipIf(jsonschema is None, "jsonschema is not installed")
class SanitisedSchemaTest(unittest.TestCase):
    def test_a_sanitised_summary_validates(self) -> None:
        schema = json.loads(SUMMARY_SCHEMA_PATH.read_text(encoding="utf-8"))
        for label, summary in {
            "synthetic": private_summary(),
            "fixture": reduce_snapshot(RFC3339_FIXTURE_DIR),
        }.items():
            with self.subTest(summary=label):
                jsonschema.validate(instance=sanitize_document(summary), schema=schema)

    def test_a_sanitised_delta_validates(self) -> None:
        schema = json.loads(DIFF_SCHEMA_PATH.read_text(encoding="utf-8"))
        delta = diff_snapshots(RFC3339_FIXTURE_DIR, LATER_FIXTURE_DIR)

        jsonschema.validate(instance=sanitize_document(delta), schema=schema)


class CliTest(unittest.TestCase):
    def run_script(self, name: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / name), *args],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
        )

    def test_the_reducer_writes_the_private_profile_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "summary.json"
            result = self.run_script(
                "reduce-security-snapshot.py",
                str(RFC3339_FIXTURE_DIR),
                "--output",
                str(output),
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(summary[PROFILE_FIELD], PRIVATE_REDUCED)
            self.assertEqual(summary["snapshot"]["host"], "sanitized-host")

    def test_the_reducer_sanitises_in_process_with_profile_agent(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "summary.json"
            result = self.run_script(
                "reduce-security-snapshot.py",
                str(RFC3339_FIXTURE_DIR),
                "--profile",
                "agent",
                "--output",
                str(output),
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(summary[PROFILE_FIELD], AGENT_SANITISED)
            self.assertNotIn("sanitized-host", output.read_text(encoding="utf-8"))

    def test_the_two_profiles_do_not_overwrite_each_other(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot = Path(tmpdir) / "snapshot"
            shutil.copytree(RFC3339_FIXTURE_DIR, snapshot)
            for profile in ("private", "agent"):
                result = self.run_script(
                    "reduce-security-snapshot.py", str(snapshot), "--profile", profile
                )
                self.assertEqual(result.returncode, 0, result.stderr)

            private = json.loads((snapshot / "reduced-security-summary.json").read_text())
            agent = json.loads((snapshot / "agent-security-summary.json").read_text())

            self.assertEqual(private[PROFILE_FIELD], PRIVATE_REDUCED)
            self.assertEqual(agent[PROFILE_FIELD], AGENT_SANITISED)

    def test_the_differ_sanitises_in_process_with_profile_agent(self) -> None:
        result = self.run_script(
            "diff-security-snapshots.py",
            str(RFC3339_FIXTURE_DIR),
            str(LATER_FIXTURE_DIR),
            "--profile",
            "agent",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)[PROFILE_FIELD], AGENT_SANITISED)
        self.assertNotIn("sanitized-host", result.stdout)

    def test_the_standalone_sanitiser_matches_the_in_process_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            private = Path(tmpdir) / "summary.json"
            self.run_script(
                "reduce-security-snapshot.py", str(RFC3339_FIXTURE_DIR), "--output", str(private)
            )
            result = self.run_script("sanitize-reduced-summary.py", str(private))

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(result.stdout),
                sanitize_document(reduce_snapshot(RFC3339_FIXTURE_DIR)),
            )

    def test_the_standalone_sanitiser_writes_a_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            source = Path(tmpdir) / "in.json"
            output = Path(tmpdir) / "out.json"
            source.write_text(json.dumps(private_summary()), encoding="utf-8")
            result = self.run_script(
                "sanitize-reduced-summary.py", str(source), "--output", str(output)
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(output.read_text(encoding="utf-8"))[PROFILE_FIELD],
                AGENT_SANITISED,
            )

    def test_the_standalone_sanitiser_rejects_a_file_that_is_not_a_document(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            source = Path(tmpdir) / "in.json"
            source.write_text("[]", encoding="utf-8")
            result = self.run_script("sanitize-reduced-summary.py", str(source))

            self.assertEqual(result.returncode, 2)
            self.assertIn("not a Kunadonokami JSON document", result.stderr)


class RepositoryStaysSyntheticTest(unittest.TestCase):
    """Nothing committed here may look like a real host.

    Documentation ranges, loopback, and the reserved TLDs are the only
    identifiers a fixture, an example, or a policy is allowed to carry.
    """

    SCANNED = ("tests/fixtures", "examples", "policies", "prompts")
    ALLOWED_NETWORKS = (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    )
    # Flagging by real top-level domain rather than by "not reserved": a log
    # line is full of dotted names - fail2ban.actions, docker.service - that are
    # not hostnames at all, and a rule that guesses at those cries wolf.
    REAL_TLDS = (
        "com",
        "net",
        "org",
        "io",
        "dev",
        "app",
        "ai",
        "co",
        "jp",
        "uk",
        "us",
        "de",
        "fr",
        "eu",
        "cloud",
        "host",
        "site",
        "online",
        "xyz",
        "info",
        "biz",
        "me",
    )
    HOSTNAME_RE = re.compile(r"\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+\b")
    FILE_SUFFIXES = (".txt", ".json", ".yml", ".yaml", ".md")

    def scanned_files(self) -> Iterator[Path]:
        for directory in self.SCANNED:
            for path in sorted((REPO_ROOT / directory).rglob("*")):
                if path.is_file() and path.suffix in self.FILE_SUFFIXES:
                    yield path

    def test_no_committed_address_is_outside_the_documentation_ranges(self) -> None:
        for path in self.scanned_files():
            text = path.read_text(encoding="utf-8", errors="replace")
            for candidate in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d)", text):
                try:
                    address = ipaddress.ip_address(candidate)
                except ValueError:
                    continue
                if address.is_loopback or address.is_unspecified or address.is_multicast:
                    continue
                with self.subTest(path=str(path.relative_to(REPO_ROOT)), address=candidate):
                    self.assertTrue(
                        any(address in network for network in self.ALLOWED_NETWORKS),
                        f"{candidate} is not a documentation address",
                    )

    def test_no_committed_hostname_uses_a_real_top_level_domain(self) -> None:
        for path in self.scanned_files():
            text = path.read_text(encoding="utf-8", errors="replace")
            for candidate in self.HOSTNAME_RE.findall(text):
                tld = candidate.rsplit(".", 1)[-1]
                with self.subTest(path=str(path.relative_to(REPO_ROOT)), name=candidate):
                    self.assertNotIn(tld, self.REAL_TLDS, f"{candidate} names a real domain")


if __name__ == "__main__":
    unittest.main()
