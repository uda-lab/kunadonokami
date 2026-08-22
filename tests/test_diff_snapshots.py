from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
OLD_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-rfc3339"
NEW_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-rfc3339-later"
LEGACY_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-issue6"
SCHEMA_PATH = REPO_ROOT / "schemas" / "snapshot-diff.schema.json"

sys.path.insert(0, str(REPO_ROOT))

from reducers.diff_snapshots import diff_snapshots

try:
    import jsonschema
except ImportError:  # pragma: no cover - exercised only without the dependency
    jsonschema = None


def keys(items: list[dict[str, object]], kind: str) -> set[str]:
    return {item["key"] for item in items if item["kind"] == kind}


def changes(items: list[dict[str, object]], kind: str) -> dict[tuple[str, str], dict[str, object]]:
    return {(item["key"], item["field"]): item for item in items if item["kind"] == kind}


def copy_snapshot(tmpdir: str, source: Path, name: str = "snapshot") -> Path:
    destination = Path(tmpdir) / name
    shutil.copytree(source, destination)
    return destination


def rewrite(path: Path, old: str, new: str) -> None:
    path.write_text(path.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")


class SelfDiffTest(unittest.TestCase):
    def test_a_snapshot_against_itself_has_an_empty_delta(self) -> None:
        delta = diff_snapshots(OLD_FIXTURE, OLD_FIXTURE)

        self.assertTrue(delta["summary"]["empty_delta"])
        self.assertEqual(delta["summary"]["change_count"], 0)
        self.assertEqual(delta["summary"]["changed_categories"], [])
        for name, category in delta["categories"].items():
            with self.subTest(category=name):
                self.assertEqual(category["added"], [])
                self.assertEqual(category["removed"], [])
                self.assertEqual(category["changed"], [])
                self.assertEqual(category["status"], "unchanged")
        self.assertTrue(delta["diff"]["interval"]["self_comparison"])

    def test_two_copies_of_one_snapshot_also_produce_an_empty_delta(self) -> None:
        """Nothing about the empty delta may depend on the paths being equal."""
        with tempfile.TemporaryDirectory() as tmpdir:
            first = copy_snapshot(tmpdir, OLD_FIXTURE, "first")
            second = copy_snapshot(tmpdir, OLD_FIXTURE, "second")

            delta = diff_snapshots(first, second)
            self.assertTrue(delta["summary"]["empty_delta"])
            self.assertFalse(delta["diff"]["interval"]["self_comparison"])
            self.assertEqual(delta["diff"]["interval"]["seconds"], 0)

    def test_output_is_deterministic(self) -> None:
        first = json.dumps(diff_snapshots(OLD_FIXTURE, NEW_FIXTURE), sort_keys=False)
        second = json.dumps(diff_snapshots(OLD_FIXTURE, NEW_FIXTURE), sort_keys=False)
        self.assertEqual(first, second)


class PlantedChangeTest(unittest.TestCase):
    """The paired fixtures carry one planted change per category."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.delta = diff_snapshots(OLD_FIXTURE, NEW_FIXTURE)

    def category(self, name: str) -> dict[str, object]:
        return self.delta["categories"][name]

    def test_every_category_reports_its_planted_change(self) -> None:
        self.assertFalse(self.delta["summary"]["empty_delta"])
        self.assertEqual(
            self.delta["summary"]["changed_categories"],
            [
                "accounts",
                "ssh",
                "listening_services",
                "persistence",
                "firewall",
                "containers",
                "collection_health",
            ],
        )

    def test_accounts(self) -> None:
        accounts = self.category("accounts")

        self.assertEqual(keys(accounts["added"], "user"), {"builder", "svc-backup"})
        self.assertEqual(keys(accounts["removed"], "user"), {"retired"})
        shell = changes(accounts["changed"], "user")[("deployer", "shell")]
        self.assertEqual((shell["old"], shell["new"]), ("/bin/bash", "/bin/sh"))
        # A new account with uid 0 is an added user that says so about itself.
        added = {item["key"]: item["fields"] for item in accounts["added"]}
        self.assertTrue(added["svc-backup"]["uid_zero"])
        self.assertFalse(added["builder"]["uid_zero"])

    def test_ssh_keys_and_config(self) -> None:
        ssh = self.category("ssh")

        self.assertEqual(
            keys(ssh["added"], "authorized_key"), {"SHA256:sanitizedfingerprintthree"}
        )
        self.assertEqual(
            keys(ssh["removed"], "authorized_key"), {"SHA256:sanitizedfingerprinttwo"}
        )
        self.assertIn(("authorized_keys", "mtime"), changes(ssh["changed"], "authorized_keys_file"))

        # The drop-in that caused the change is named on both sides.
        root_login = changes(ssh["changed"], "sshd_config")[("PermitRootLogin", "value")]
        self.assertEqual((root_login["old"], root_login["new"]), ("no", "yes"))
        self.assertEqual(root_login["old_source"], "10-hardening.conf")
        self.assertEqual(root_login["new_source"], "05-override.conf")
        self.assertEqual(keys(ssh["added"], "sshd_config_drop_in"), {"05-override.conf"})

    def test_listening_services(self) -> None:
        services = self.category("listening_services")

        self.assertEqual(keys(services["added"], "listening_service"), {"tcp 0.0.0.0:8080"})
        self.assertEqual(keys(services["removed"], "listening_service"), {"tcp 127.0.0.1:5432"})
        added = {item["key"]: item["fields"] for item in services["added"]}
        self.assertEqual(added["tcp 0.0.0.0:8080"]["process"], "node")
        self.assertEqual(added["tcp 0.0.0.0:8080"]["exposure"], "public")

    def test_persistence(self) -> None:
        persistence = self.category("persistence")

        self.assertEqual(
            keys(persistence["added"], "systemd_unit_file"),
            {"/etc/systemd/system/telemetry.service"},
        )
        self.assertEqual(
            keys(persistence["added"], "systemd_unit_symlink"),
            {"/etc/systemd/system/multi-user.target.wants/telemetry.service"},
        )
        # A retargeted enabling symlink is the persistence change worth catching.
        target = changes(persistence["changed"], "systemd_unit_symlink")[
            ("/etc/systemd/system/multi-user.target.wants/docker.service", "target")
        ]
        self.assertEqual(target["old"], "/lib/systemd/system/docker.service")
        self.assertEqual(target["new"], "/etc/systemd/system/docker.service")
        self.assertEqual(keys(persistence["added"], "cron_entry"), {"/etc/cron.d/backup"})

    def test_firewall(self) -> None:
        firewall = self.category("firewall")

        posture = changes(firewall["changed"], "firewall_posture")
        self.assertEqual(posture[("posture", "inbound_default_deny")]["old"], False)
        self.assertEqual(posture[("posture", "inbound_default_deny")]["new"], True)
        self.assertEqual(posture[("posture", "summary")]["new"], "inbound_default_deny")
        self.assertEqual(keys(firewall["added"], "nft_table"), {"inet base"})

    def test_containers(self) -> None:
        containers = self.category("containers")

        self.assertEqual(keys(containers["added"], "container"), {"cache"})
        image = changes(containers["changed"], "container")[("web", "image")]
        self.assertEqual((image["old"], image["new"]), ("nginx:1.25", "nginx:1.27"))
        self.assertEqual(
            keys(containers["added"], "image"),
            {"nginx:1.27@00000000dddd", "redis:7@00000000eeee"},
        )
        self.assertEqual(keys(containers["removed"], "image"), {"nginx:1.25@00000000aaaa"})
        self.assertEqual(
            keys(containers["added"], "published_port"), {"0.0.0.0:6379->6379/tcp"}
        )

    def test_collection_health_regression_is_its_own_signal(self) -> None:
        health = self.category("collection_health")

        regression = changes(health["changed"], "artifact_health")[
            ("lslogins-failed.txt", "classification")
        ]
        self.assertEqual((regression["old"], regression["new"]), ("ok", "unexpected_failure"))
        self.assertTrue(regression["regression"])
        self.assertEqual(self.delta["summary"]["collection_health_regressions"], 1)

    def test_the_interval_is_computed_and_stated(self) -> None:
        interval = self.delta["diff"]["interval"]

        self.assertEqual(interval["days"], 14.0)
        self.assertTrue(interval["known"])
        self.assertTrue(interval["same_host"])
        self.assertIn("14.0 days", interval["statement"])
        self.assertEqual(self.delta["diff"]["warnings"], [])

    def test_growth_counters_are_rated_not_item_diffed(self) -> None:
        counters = {item["name"]: item for item in self.delta["activity_rates"]["counters"]}

        failed = counters["failed_auth_count"]
        self.assertEqual(failed["measure"], "windowed_count")
        self.assertEqual(failed["old"]["per_day"], round(1 / 14, 4))
        self.assertEqual(failed["new"]["per_day"], round(3 / 14, 4))
        self.assertIn("not over the interval", failed["note"])
        # A ban total has no window to divide by, so it gets no rate at all.
        bans = counters["aggregate_ban_event_count"]
        self.assertIsNone(bans["old"]["per_day"])
        self.assertEqual(bans["delta"], 2)
        self.assertEqual(counters["sshd_banned_count"]["measure"], "gauge")
        # None of this belongs in a category as an added or removed item.
        for name, category in self.delta["categories"].items():
            with self.subTest(category=name):
                self.assertNotIn("ban", keys(category["added"], "counter"))


class UnknownRatherThanUnchangedTest(unittest.TestCase):
    def test_an_artifact_the_old_collector_never_wrote_is_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            old = copy_snapshot(tmpdir, OLD_FIXTURE, "old")
            for name in ("docker-ps.txt", "docker-images.txt"):
                (old / name).unlink()
                rewrite(old / "collection-status.txt", f"0 {name}\n", "")

            containers = diff_snapshots(old, NEW_FIXTURE)["categories"]["containers"]

            self.assertEqual(containers["status"], "unknown")
            self.assertEqual(containers["added"], [])
            self.assertEqual(containers["removed"], [])
            self.assertEqual(containers["changed"], [])
            reasons = " ".join(item["reason"] for item in containers["unknown"])
            self.assertIn("unknown rather than unchanged", reasons)
            self.assertIn("docker-ps.txt", reasons)

    def test_a_failed_collection_on_one_side_is_unknown(self) -> None:
        """A docker daemon that cannot be reached is not an empty inventory."""
        with tempfile.TemporaryDirectory() as tmpdir:
            new = copy_snapshot(tmpdir, NEW_FIXTURE, "new")
            (new / "docker-ps.txt").write_text(
                "# command: sudo bash -o pipefail -lc docker ps -a\n"
                "# date_utc: 2026-06-03T00:00:00Z\n\n"
                "docker_error_exit=125\n"
                "Cannot connect to the Docker daemon at unix:///var/run/docker.sock.\n",
                encoding="utf-8",
            )
            rewrite(new / "collection-status.txt", "0 docker-ps.txt", "125 docker-ps.txt")

            containers = diff_snapshots(OLD_FIXTURE, new)["categories"]["containers"]

            self.assertEqual({item["scope"] for item in containers["unknown"]}, {"containers"})
            self.assertEqual(keys(containers["added"], "container"), set())
            self.assertEqual(changes(containers["changed"], "container"), {})
            # The image listing succeeded on both sides and still compares.
            self.assertTrue(containers["evidence"]["docker-images.txt"]["new"]["collected"])
            self.assertEqual(
                keys(containers["added"], "image"),
                {"nginx:1.27@00000000dddd", "redis:7@00000000eeee"},
            )

    def test_an_unknown_scope_keeps_a_matching_category_out_of_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            new = copy_snapshot(tmpdir, OLD_FIXTURE, "new")
            (new / "authorized-keys.txt").unlink()
            rewrite(new / "collection-status.txt", "0 authorized-keys.txt\n", "")

            ssh = diff_snapshots(OLD_FIXTURE, new)["categories"]["ssh"]

            self.assertEqual(ssh["status"], "partially_unknown")
            self.assertEqual(ssh["changed"], [])
            self.assertEqual({item["scope"] for item in ssh["unknown"]}, {"authorized_keys"})

    def test_a_scope_missing_one_required_input_on_both_sides_is_unknown(self) -> None:
        """An effective config read without the drop-ins is not the same value."""
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshots = []
            for name, source in (("old", OLD_FIXTURE), ("new", NEW_FIXTURE)):
                snapshot = copy_snapshot(tmpdir, source, name)
                (snapshot / "sshd_config_d.txt").write_text(
                    "# command: sudo bash -o pipefail -lc cat /etc/ssh/sshd_config.d/*.conf\n"
                    "# date_utc: 2026-06-03T00:00:00Z\n\n"
                    "cat: /etc/ssh/sshd_config.d: Permission denied\n",
                    encoding="utf-8",
                )
                rewrite(
                    snapshot / "collection-status.txt",
                    "0 sshd_config_d.txt",
                    "1 sshd_config_d.txt",
                )
                snapshots.append(snapshot)

            ssh = diff_snapshots(*snapshots)["categories"]["ssh"]

            # Both main configs are identical, so the drop-in that reverses
            # PermitRootLogin is the whole difference, and neither snapshot
            # could read it. The scope has to say so rather than stay silent.
            self.assertEqual(changes(ssh["changed"], "sshd_config"), {})
            reason = next(
                item["reason"] for item in ssh["unknown"] if item["scope"] == "sshd_config"
            )
            self.assertIn("sshd_config_d.txt", reason)
            self.assertIn("cannot speak for it", reason)

    def test_alternative_firewall_sources_survive_an_absent_tool(self) -> None:
        """A host without ufw is not a host whose firewall cannot be compared."""
        firewall = diff_snapshots(OLD_FIXTURE, OLD_FIXTURE)["categories"]["firewall"]

        self.assertFalse(firewall["evidence"]["ufw-status.txt"]["old"]["collected"])
        self.assertEqual(firewall["unknown"], [])
        self.assertEqual(firewall["status"], "unchanged")

    def test_dangling_images_are_not_collapsed_into_one(self) -> None:
        """Every dangling image reports itself as <none>:<none>."""
        rows = [
            "nginx\t1.25\t00000000aaaa\t142MB\t2026-03-01 00:00:00 +0000 UTC",
            "<none>\t<none>\t00000000f001\t20MB\t2026-03-02 00:00:00 +0000 UTC",
            "<none>\t<none>\t00000000f002\t21MB\t2026-03-03 00:00:00 +0000 UTC",
            "postgres\t16\t00000000bbbb\t431MB\t2026-03-01 00:00:00 +0000 UTC",
        ]
        gained = rows[:3] + ["<none>\t<none>\t00000000f003\t22MB\t2026-05-30 00:00:00 +0000 UTC"] + rows[3:]

        with tempfile.TemporaryDirectory() as tmpdir:
            snapshots = []
            for name, listing in (("old", rows), ("new", gained)):
                snapshot = copy_snapshot(tmpdir, OLD_FIXTURE, name)
                (snapshot / "docker-images.txt").write_text(
                    "# command: sudo bash -o pipefail -lc docker image ls | head -n 200\n"
                    "# date_utc: 2026-05-20T00:00:00Z\n\n"
                    f"total_images={len(listing)}\n# images\n" + "\n".join(listing) + "\n",
                    encoding="utf-8",
                )
                snapshots.append(snapshot)

            containers = diff_snapshots(*snapshots)["categories"]["containers"]

            # The listing is not truncated, so nothing but the item comparison
            # can report the new image.
            self.assertEqual(
                keys(containers["added"], "image"), {"<none>:<none>@00000000f003"}
            )
            self.assertEqual(keys(containers["removed"], "image"), set())
            self.assertEqual(containers["status"], "changed")

    def test_an_older_snapshot_format_reports_what_it_cannot_speak_to(self) -> None:
        delta = diff_snapshots(LEGACY_FIXTURE, OLD_FIXTURE)
        categories = delta["categories"]

        self.assertEqual(categories["containers"]["status"], "unknown")
        self.assertEqual({item["scope"] for item in categories["ssh"]["unknown"]}, {"authorized_keys"})
        # The old listing recorded regular files only, so it cannot be read as
        # evidence that no unit was enabled by symlink.
        persistence = categories["persistence"]
        self.assertIn("systemd_unit_symlinks", {item["scope"] for item in persistence["unknown"]})
        self.assertEqual(keys(persistence["added"], "systemd_unit_symlink"), set())
        # Artifacts both snapshots collected still compare normally.
        self.assertFalse(categories["accounts"]["has_unknown"])
        self.assertEqual(keys(categories["accounts"]["added"], "user"), {"retired"})
        self.assertIn("containers", delta["summary"]["unknown_categories"])

    def test_an_empty_old_format_listing_still_cannot_speak_for_symlinks(self) -> None:
        """An empty listing looks alike in both formats; the command does not."""
        with tempfile.TemporaryDirectory() as tmpdir:
            old = copy_snapshot(tmpdir, OLD_FIXTURE, "old")
            (old / "systemd-etc-ls.txt").write_text(
                "# command: sudo bash -o pipefail -lc find /etc/systemd/system -maxdepth 2 "
                '-type f -printf "%TY-%Tm-%Td %TH:%TM %p\\n" | sort\n'
                "# date_utc: 2026-05-20T00:00:00Z\n\n",
                encoding="utf-8",
            )

            persistence = diff_snapshots(old, NEW_FIXTURE)["categories"]["persistence"]

            self.assertIn(
                "systemd_unit_symlinks", {item["scope"] for item in persistence["unknown"]}
            )
            self.assertEqual(keys(persistence["added"], "systemd_unit_symlink"), set())
            # The regular files the old command did list still compare.
            self.assertEqual(
                keys(persistence["added"], "systemd_unit_file"),
                {
                    "/etc/systemd/system/ssh.service.d/override.conf",
                    "/etc/systemd/system/telemetry.service",
                },
            )

    def test_a_bounded_listing_cannot_speak_for_what_it_cut_off(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            new = copy_snapshot(tmpdir, NEW_FIXTURE, "new")
            rows = "\n".join(
                f"c{index:03d}\timage:{index}\tUp 3 days\t\t2026-04-01 00:00:00 +0000 UTC"
                for index in range(1, 201)
            )
            (new / "docker-ps.txt").write_text(
                "# command: sudo bash -o pipefail -lc docker ps -a | head -n 200\n"
                "# date_utc: 2026-06-03T00:00:00Z\n\n"
                f"total_containers=260\n# containers\n{rows}\n",
                encoding="utf-8",
            )

            containers = diff_snapshots(OLD_FIXTURE, new)["categories"]["containers"]

            reasons = " ".join(item["reason"] for item in containers["unknown"])
            self.assertIn("bounded", reasons)
            # Past the bound only the collector's own total can speak.
            count = changes(containers["changed"], "container_inventory")[
                ("containers", "container_count")
            ]
            self.assertEqual((count["old"], count["new"]), (3, 260))


class DiffMetadataTest(unittest.TestCase):
    def test_an_unreadable_collection_time_leaves_the_interval_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            new = copy_snapshot(tmpdir, NEW_FIXTURE, "new")
            rewrite(new / "meta.txt", "date_utc=2026-06-03T00:00:00Z", "date_utc=")

            interval = diff_snapshots(OLD_FIXTURE, new)["diff"]["interval"]

            self.assertFalse(interval["known"])
            self.assertIsNone(interval["days"])
            self.assertIn("unknown", interval["statement"])

    def test_swapped_arguments_are_called_out(self) -> None:
        warnings = diff_snapshots(NEW_FIXTURE, OLD_FIXTURE)["diff"]["warnings"]
        self.assertTrue(any("may be swapped" in warning for warning in warnings))

    def test_comparing_two_hosts_is_called_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            new = copy_snapshot(tmpdir, NEW_FIXTURE, "new")
            rewrite(new / "meta.txt", "host=sanitized-host", "host=other-sanitized-host")

            delta = diff_snapshots(OLD_FIXTURE, new)

            self.assertFalse(delta["diff"]["interval"]["same_host"])
            self.assertTrue(any("different hosts" in item for item in delta["diff"]["warnings"]))

    def test_the_delta_records_its_own_sensitivity(self) -> None:
        self.assertIn("sensitive", diff_snapshots(OLD_FIXTURE, NEW_FIXTURE)["diff"]["sensitivity"])


class ActivityRateTest(unittest.TestCase):
    """The denominator has to be the interval the evidence covers."""

    def counters(self, old: Path, new: Path) -> dict[str, dict[str, object]]:
        delta = diff_snapshots(old, new)
        return {item["name"]: item for item in delta["activity_rates"]["counters"]}

    def test_the_requested_window_is_the_denominator_when_the_journal_reaches_back(self) -> None:
        failed = self.counters(OLD_FIXTURE, NEW_FIXTURE)["failed_auth_count"]

        self.assertEqual(failed["new"]["coverage_days"], 14.0)
        self.assertEqual(failed["new"]["coverage_basis"], "requested_window")
        self.assertEqual(failed["new"]["per_day"], round(3 / 14, 4))

    def test_short_journal_retention_shortens_the_denominator(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            new = copy_snapshot(tmpdir, NEW_FIXTURE, "new")
            rewrite(
                new / "journal-coverage.txt",
                "2026-05-06T00:00:00+00:00 sanitized-host systemd[1]",
                "2026-05-27T00:00:00+00:00 sanitized-host systemd[1]",
            )

            failed = self.counters(OLD_FIXTURE, new)["failed_auth_count"]

            # 14 days were asked for; journald held seven.
            self.assertEqual(failed["new"]["requested_window"], "14 days ago")
            self.assertEqual(failed["new"]["coverage_days"], 7.0)
            self.assertEqual(failed["new"]["coverage_basis"], "journal_retention")
            self.assertEqual(failed["new"]["per_day"], round(3 / 7, 4))

    def test_a_raw_auth_log_copy_leaves_the_rate_unknown(self) -> None:
        """--include-raw-auth-log copies whatever logrotate left, over no stated span."""
        with tempfile.TemporaryDirectory() as tmpdir:
            new = copy_snapshot(tmpdir, NEW_FIXTURE, "new")
            (new / "auth.log.txt").write_text(
                "Jun  1 00:00:01 sanitized-host sshd[3001]: Accepted publickey for deployer "
                "from source-a.example.invalid port 50100 ssh2: ED25519 SHA256:sanitized\n"
                "Jun  1 00:00:05 sanitized-host sshd[3005]: Failed password for invalid user "
                "oracle from source-g.example.invalid port 50400 ssh2\n",
                encoding="utf-8",
            )

            delta = diff_snapshots(OLD_FIXTURE, new)
            failed = {
                item["name"]: item for item in delta["activity_rates"]["counters"]
            }["failed_auth_count"]

            self.assertIsNone(failed["new"]["per_day"])
            self.assertIsNone(failed["new"]["coverage_days"])
            self.assertIn("log rotation", failed["new"]["coverage_unknown_reason"])
            # The count itself is still reported; only the rate is withheld.
            self.assertIsNotNone(failed["new"]["value"])
            self.assertIsNone(failed["per_day_change"])
            self.assertIn(
                "ssh_activity_rate", {item["scope"] for item in delta["activity_rates"]["unknown"]}
            )

    def test_unrecorded_journal_retention_leaves_the_rate_unknown(self) -> None:
        """Without retention, a window that was asked for is not one that was covered."""
        counters = self.counters(LEGACY_FIXTURE, OLD_FIXTURE)
        old_side = counters["failed_auth_count"]["old"]

        self.assertIsNone(old_side["per_day"])
        self.assertIn("journal retention", old_side["coverage_unknown_reason"])
        self.assertEqual(old_side["requested_window"], "7 days ago")


@unittest.skipIf(jsonschema is None, "jsonschema is not installed")
class SchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def validate(self, delta: dict[str, object]) -> None:
        jsonschema.validate(instance=json.loads(json.dumps(delta)), schema=self.schema)

    def test_fixture_deltas_validate(self) -> None:
        for label, pair in {
            "self": (OLD_FIXTURE, OLD_FIXTURE),
            "planted": (OLD_FIXTURE, NEW_FIXTURE),
            "legacy": (LEGACY_FIXTURE, OLD_FIXTURE),
        }.items():
            with self.subTest(delta=label):
                self.validate(diff_snapshots(*pair))


class CliTest(unittest.TestCase):
    def run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "diff-security-snapshots.py"), *args],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
        )

    def test_cli_writes_json_to_a_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "delta.json"
            result = self.run_cli(str(OLD_FIXTURE), str(NEW_FIXTURE), "--output", str(output))

            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(
                payload["summary"]["change_count"],
                diff_snapshots(OLD_FIXTURE, NEW_FIXTURE)["summary"]["change_count"],
            )
            self.assertFalse(payload["summary"]["empty_delta"])

    def test_cli_prints_json_to_stdout(self) -> None:
        result = self.run_cli(str(OLD_FIXTURE), str(OLD_FIXTURE))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["summary"]["empty_delta"])

    def test_cli_rejects_a_directory_that_is_not_a_snapshot(self) -> None:
        result = self.run_cli(str(REPO_ROOT / "schemas"), str(OLD_FIXTURE))

        self.assertEqual(result.returncode, 2)
        self.assertIn("not a snapshot", result.stderr)


if __name__ == "__main__":
    unittest.main()
