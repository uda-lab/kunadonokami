#!/usr/bin/env python3
"""Compare two snapshots of the same host and report what changed between them.

The comparison runs over snapshot directories rather than over two reduced
summaries: accounts and cron entries are collected by the collector but are not
part of the reduced summary, so a summary-to-summary diff would report two of
the required categories as unknown even when both snapshots hold the evidence.
Everything the reduced summary already derives is taken from it unchanged.

The output never claims that something is unchanged on evidence it does not
have. A scope whose artifact was collected on one side only, or on neither, is
reported as unknown.
"""
from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from reducers.artifact_profiles import PRIVATE_REDUCED, PROFILE_FIELD
from reducers.sanitize_summary import sanitize_document
from reducers.reduce_snapshot import (
    COLLECTED_CLASSIFICATIONS,
    COMMAND_HEADER_RE,
    SYSTEMD_ENTRY_RE,
    SYSTEMD_LEGACY_ENTRY_RE,
    parse_accounts,
    read_text,
    reduce_snapshot,
    strip_headers,
    write_json,
)


DIFF_FORMAT_VERSION = 1

# "ls -la /etc/cron*" prints one section per directory argument.
CRON_SECTION_RE = re.compile(r"^(?P<path>/\S*):$")
CRON_ENTRY_RE = re.compile(
    r"^(?P<mode>[bcdlps-][rwxsStT-]{9}[.+@]?)\s+\d+\s+(?P<owner>\S+)\s+(?P<group>\S+)\s+"
    r"(?P<size>\d+)\s+(?P<mtime>\w{3}\s+\d{1,2}\s+(?:\d{2}:\d{2}|\s*\d{4}))\s+(?P<name>.+)$"
)
# The clause an older collector's find command lacked, so its listing could
# never have contained a symlink.
SYSTEMD_SYMLINK_CLAUSE_RE = re.compile(r"-type\s+l\b")
# "Journal begins at Wed 2026-05-06 00:00:00 UTC" - a weekday, then the stamp.
JOURNAL_BEGINS_TIMESTAMP_RE = re.compile(r"(?P<stamp>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")
NFT_TABLE_RE = re.compile(r"^table\s+(?P<family>\S+)\s+(?P<name>\S+)\s*\{")
NFT_CHAIN_RE = re.compile(r"^\s+chain\s+(?P<name>\S+)\s*\{")
# journal windows are recorded as a --since spec, not as a duration.
SINCE_WINDOW_RE = re.compile(
    r"^(?P<count>\d+)\s+(?P<unit>hour|hours|day|days|week|weeks)\s+ago$", re.IGNORECASE
)
WINDOW_UNIT_DAYS = {"hour": 1 / 24, "day": 1.0, "week": 7.0}

SSH_LOG_ARTIFACTS = ("journal-ssh.txt", "journal-sshd.txt", "auth.log.txt")

SSHD_DIRECTIVES = (
    "PermitRootLogin",
    "PasswordAuthentication",
    "KbdInteractiveAuthentication",
    "PubkeyAuthentication",
    "MaxAuthTries",
    "LoginGraceTime",
    "X11Forwarding",
    "AllowUsers",
)

FIREWALL_POSTURE_FIELDS = (
    "summary",
    "inbound_default_deny",
    "base_firewall_detected",
    "fail2ban_only",
    "docker_managed_rules_present",
    "ufw_enabled",
    "nftables_rules_present",
    "iptables_rules_present",
)

WINDOWED_SSH_COUNTERS = (
    "deduplicated_event_count",
    "accepted_login_count",
    "failed_auth_count",
    "invalid_user_count",
    "access_denied_count",
    "root_auth_attempt_count",
    "preauth_disconnect_count",
    "protocol_error_count",
    "unique_source_address_count",
)

WINDOWED_COUNT_NOTE = (
    "Counted over the interval each snapshot's own journal covers, not over the "
    "interval between the snapshots, so the two values are rates to compare "
    "rather than a total to subtract."
)
BAN_EVENT_NOTE = (
    "Ban events are read from whatever fail2ban log rotation still holds, which "
    "the snapshot does not record, so no rate can be derived from them."
)
GAUGE_NOTE = "A count of what was banned at collection time, not a total that accumulates."


def parse_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None


def window_days(since_spec: str | None) -> float | None:
    """Convert a journal --since spec into days, when it states a fixed span."""
    if not since_spec:
        return None
    match = SINCE_WINDOW_RE.match(since_spec.strip())
    if not match:
        return None
    unit = match.group("unit").lower().rstrip("s")
    return round(int(match.group("count")) * WINDOW_UNIT_DAYS[unit], 4)


def parse_cron_entries(snapshot_dir: Path) -> dict[str, dict[str, object]]:
    """Cron files as absolute path -> mode, size, and mtime."""
    entries: dict[str, dict[str, object]] = {}
    current_dir = ""
    for raw in strip_headers(read_text(snapshot_dir / "cron-ls.txt")).splitlines():
        line = raw.rstrip()
        if not line.strip() or line.startswith("total "):
            continue
        section = CRON_SECTION_RE.match(line.strip())
        if section:
            current_dir = section.group("path")
            continue
        match = CRON_ENTRY_RE.match(line)
        if not match:
            continue
        name, _, target = match.group("name").partition(" -> ")
        name = name.strip()
        if name in {".", ".."}:
            continue
        path = name if name.startswith("/") else f"{current_dir.rstrip('/')}/{name}"
        entries[path] = {
            "mode": match.group("mode"),
            "owner": match.group("owner"),
            "size": int(match.group("size")),
            "mtime": " ".join(match.group("mtime").split()),
            **({"target": target.strip()} if target else {}),
        }
    return entries


def parse_systemd_entries(snapshot_dir: Path) -> tuple[dict[str, dict[str, object]], dict[str, dict[str, object]], bool]:
    """Unit files and enabling symlinks under /etc/systemd/system.

    The third value is False for an older listing that recorded regular files
    only: such a listing cannot speak for symlinks at all. The recorded command
    decides that, because a listing that happens to be empty looks the same in
    both formats while only one of them ever looked for a symlink.
    """
    files: dict[str, dict[str, object]] = {}
    symlinks: dict[str, dict[str, object]] = {}
    body = read_text(snapshot_dir / "systemd-etc-ls.txt")
    header = COMMAND_HEADER_RE.search(body)
    records_symlinks = bool(header and SYSTEMD_SYMLINK_CLAUSE_RE.search(header.group("command")))
    if not header:
        records_symlinks = True
    for raw in strip_headers(body).splitlines():
        line = raw.strip()
        if not line:
            continue
        match = SYSTEMD_ENTRY_RE.match(line)
        if match:
            entry = {"mtime": match.group("mtime")}
            if match.group("type") == "l":
                entry["target"] = (match.group("target") or "").strip()
                symlinks[match.group("path")] = entry
            else:
                files[match.group("path")] = entry
            continue
        legacy = SYSTEMD_LEGACY_ENTRY_RE.match(line)
        if legacy:
            records_symlinks = False
            files[legacy.group("path")] = {"mtime": legacy.group("mtime")}
    return files, symlinks, records_symlinks


def parse_nft_tables(snapshot_dir: Path) -> dict[str, dict[str, object]]:
    """nftables tables as "<family> <name>" -> the chains they declare."""
    tables: dict[str, dict[str, object]] = {}
    current: str | None = None
    for raw in strip_headers(read_text(snapshot_dir / "nft-list-ruleset.txt")).splitlines():
        table = NFT_TABLE_RE.match(raw.strip())
        if table:
            current = f"{table.group('family')} {table.group('name')}"
            tables.setdefault(current, {"chains": []})
            continue
        chain = NFT_CHAIN_RE.match(raw)
        if chain and current:
            tables[current]["chains"].append(chain.group("name"))
    for entry in tables.values():
        entry["chains"] = sorted(entry["chains"])
    return tables


@dataclass
class SnapshotView:
    """A snapshot's reduced summary alongside the artifacts it was reduced from."""

    path: Path
    summary: dict[str, Any]
    health: dict[str, Any] = field(init=False)

    def __post_init__(self) -> None:
        self.health = {
            item["name"]: item for item in self.summary["collection_health"]["artifacts"]
        }

    def collected(self, artifact: str) -> bool:
        item = self.health.get(artifact)
        return bool(item) and item["classification"] in COLLECTED_CLASSIFICATIONS

    def health_state(self, artifact: str) -> dict[str, Any]:
        item = self.health.get(artifact, {})
        return {
            "collected": self.collected(artifact),
            "classification": item.get("classification"),
            "reason": item.get("reason"),
        }

    def section(self, name: str) -> dict[str, Any]:
        return self.summary.get(name, {})


def like_for_like(
    old: SnapshotView, new: SnapshotView, artifacts: Sequence[str], sources: str = "all_required"
) -> bool:
    """Whether both sides collected the same evidence, and enough of it.

    Evidence one side has and the other does not cannot support a comparison.
    Beyond that, what "enough" means depends on how the artifacts relate.
    Under "all_required" every artifact contributes something the others cannot
    stand in for: an effective sshd_config read without the drop-ins is not the
    same value, so one artifact missing from both sides still leaves the scope
    unknown. Under "alternative_sources" the artifacts are interchangeable
    views of one thing - a host runs nftables or ufw or neither - and any one
    of them collected on both sides is a like-for-like basis.
    """
    if any(old.collected(artifact) != new.collected(artifact) for artifact in artifacts):
        return False
    collected = [artifact for artifact in artifacts if old.collected(artifact)]
    if sources == "alternative_sources":
        return bool(collected)
    return len(collected) == len(artifacts)


@dataclass
class CategoryBuilder:
    """Accumulates one category's deltas, its evidence, and what stayed unknown."""

    old: SnapshotView
    new: SnapshotView
    added: list[dict[str, object]] = field(default_factory=list)
    removed: list[dict[str, object]] = field(default_factory=list)
    changed: list[dict[str, object]] = field(default_factory=list)
    unknown: list[dict[str, object]] = field(default_factory=list)
    evidence: dict[str, dict[str, object]] = field(default_factory=dict)
    comparable_scopes: int = 0

    def scope(self, name: str, artifacts: Sequence[str], sources: str = "all_required") -> bool:
        """Decide whether a scope can be compared, recording why when it cannot.

        A scope backed by an artifact one side collected and the other did not
        is unknown: the absent side may simply never have looked. A scope whose
        required evidence neither side collected is unknown for the same reason.
        Only a like-for-like evidence base supports the word "unchanged".
        """
        for artifact in artifacts:
            self.evidence[artifact] = {
                "old": self.old.health_state(artifact),
                "new": self.new.health_state(artifact),
            }

        if like_for_like(self.old, self.new, artifacts, sources):
            self.comparable_scopes += 1
            return True

        asymmetric = [
            artifact
            for artifact in artifacts
            if self.old.collected(artifact) != self.new.collected(artifact)
        ]
        for artifact in asymmetric:
            side = "new" if self.new.collected(artifact) else "old"
            missing = self.old if side == "new" else self.new
            self.unknown.append(
                {
                    "scope": name,
                    "artifacts": [artifact],
                    "reason": (
                        f"{artifact} was collected in the {side} snapshot only "
                        f"({missing.health_state(artifact)['reason']}), so this scope "
                        "is unknown rather than unchanged"
                    ),
                }
            )
        if asymmetric:
            return False

        missing_from_both = [
            artifact for artifact in artifacts if not self.old.collected(artifact)
        ]
        if sources == "alternative_sources" or len(missing_from_both) == len(artifacts):
            self.unknown.append(
                {
                    "scope": name,
                    "artifacts": list(artifacts),
                    "reason": "not collected in either snapshot, so this scope is unknown",
                }
            )
        else:
            # The artifacts that did arrive cannot stand in for the one that did
            # not, so what they agree on is not the value being compared.
            self.unknown.append(
                {
                    "scope": name,
                    "artifacts": missing_from_both,
                    "reason": (
                        f"{', '.join(missing_from_both)} was not collected in either snapshot, "
                        "and the rest of this scope's evidence cannot speak for it, so the "
                        "scope is unknown rather than unchanged"
                    ),
                }
            )
        return False

    def note_unknown(self, scope: str, artifacts: Sequence[str], reason: str) -> None:
        self.unknown.append({"scope": scope, "artifacts": list(artifacts), "reason": reason})

    def extend(self, delta: tuple[list, list, list]) -> None:
        added, removed, changed = delta
        self.added.extend(added)
        self.removed.extend(removed)
        self.changed.extend(changed)

    def build(self) -> dict[str, object]:
        """Assemble the category, naming what the comparison could not cover.

        "unchanged" is reserved for a category that was compared in full. A
        category with an uncomparable scope reads as partially unknown even when
        everything comparable matched, because the scope that could not be
        compared is exactly where a change would hide.
        """
        if self.added or self.removed or self.changed:
            status = "changed"
        elif self.comparable_scopes == 0:
            status = "unknown"
        elif self.unknown:
            status = "partially_unknown"
        else:
            status = "unchanged"
        return {
            "status": status,
            "change_count": len(self.added) + len(self.removed) + len(self.changed),
            "has_unknown": bool(self.unknown),
            "added": sort_items(self.added),
            "removed": sort_items(self.removed),
            "changed": sort_items(self.changed),
            "unknown": sorted(self.unknown, key=lambda item: (item["scope"], item["reason"])),
            "evidence": dict(sorted(self.evidence.items())),
        }


def sort_items(items: list[dict[str, object]]) -> list[dict[str, object]]:
    return sorted(items, key=lambda item: (item["kind"], item["key"], item.get("field") or ""))


def diff_entries(
    kind: str,
    old: dict[str, dict[str, object]],
    new: dict[str, dict[str, object]],
    compared_fields: Iterable[str],
) -> tuple[list[dict[str, object]], list[dict[str, object]], list[dict[str, object]]]:
    """Compare two keyed collections field by field."""
    added = [{"kind": kind, "key": key, "fields": new[key]} for key in sorted(set(new) - set(old))]
    removed = [{"kind": kind, "key": key, "fields": old[key]} for key in sorted(set(old) - set(new))]
    changed: list[dict[str, object]] = []
    for key in sorted(set(old) & set(new)):
        for name in compared_fields:
            before = old[key].get(name)
            after = new[key].get(name)
            if before != after:
                changed.append(
                    {"kind": kind, "key": key, "field": name, "old": before, "new": after}
                )
    return added, removed, changed


def diff_accounts(old: SnapshotView, new: SnapshotView) -> dict[str, object]:
    builder = CategoryBuilder(old, new)
    if builder.scope("accounts", ["passwd-users.txt"]):
        builder.extend(
            diff_entries(
                "user",
                parse_accounts(old.path),
                parse_accounts(new.path),
                ("uid", "shell", "uid_zero"),
            )
        )
    return builder.build()


def diff_ssh(old: SnapshotView, new: SnapshotView) -> dict[str, object]:
    builder = CategoryBuilder(old, new)

    if builder.scope("authorized_keys", ["authorized-keys.txt"]):
        old_keys = old.section("authorized_keys")
        new_keys = new.section("authorized_keys")
        builder.extend(
            diff_entries(
                "authorized_key",
                {key["fingerprint"]: key for key in old_keys.get("keys", [])},
                {key["fingerprint"]: key for key in new_keys.get("keys", [])},
                ("type", "bits", "comment"),
            )
        )
        builder.extend(
            diff_entries(
                "authorized_keys_file",
                {"authorized_keys": old_keys},
                {"authorized_keys": new_keys},
                ("path", "file_present", "mode", "owner", "mtime"),
            )
        )

    if builder.scope("sshd_config", ["sshd_config.txt", "sshd_config_d.txt"]):
        old_config = old.section("sshd_effective_config")
        new_config = new.section("sshd_effective_config")
        old_values = old_config.get("effective_values", {})
        new_values = new_config.get("effective_values", {})
        old_sources = old_config.get("value_sources", {})
        new_sources = new_config.get("value_sources", {})
        for directive in SSHD_DIRECTIVES:
            before = old_values.get(directive)
            after = new_values.get(directive)
            if before == after:
                continue
            # The drop-in a value comes from is the part an owner acts on.
            builder.changed.append(
                {
                    "kind": "sshd_config",
                    "key": directive,
                    "field": "value",
                    "old": before,
                    "new": after,
                    "old_source": old_sources.get(directive),
                    "new_source": new_sources.get(directive),
                }
            )

    if builder.scope("sshd_config_drop_ins", ["sshd_config_d_ls.txt"]):
        old_order = old.section("sshd_effective_config").get("drop_in_order", [])
        new_order = new.section("sshd_effective_config").get("drop_in_order", [])
        builder.extend(
            diff_entries(
                "sshd_config_drop_in",
                {name: {} for name in old_order},
                {name: {} for name in new_order},
                (),
            )
        )
        # The order decides which drop-in wins a directive, so a reshuffle is a
        # change even when the set of files is the same.
        if old_order != new_order:
            builder.changed.append(
                {
                    "kind": "sshd_config_drop_in_order",
                    "key": "drop_in_order",
                    "field": "order",
                    "old": old_order,
                    "new": new_order,
                }
            )

    return builder.build()


def diff_listening_services(old: SnapshotView, new: SnapshotView) -> dict[str, object]:
    builder = CategoryBuilder(old, new)
    if builder.scope("listening_services", ["ss-listening.txt"]):
        builder.extend(
            diff_entries(
                "listening_service",
                listening_map(old.section("listening_services")),
                listening_map(new.section("listening_services")),
                ("process",),
            )
        )
    return builder.build()


def listening_map(section: dict[str, object]) -> dict[str, dict[str, object]]:
    services: dict[str, dict[str, object]] = {}
    for exposure in ("public", "loopback"):
        for item in section.get(f"{exposure}_services", []):
            key = f"{item['proto']} {item['local']}"
            services[key] = {**item, "exposure": exposure}
    return services


def diff_persistence(old: SnapshotView, new: SnapshotView) -> dict[str, object]:
    builder = CategoryBuilder(old, new)

    if builder.scope("systemd_units", ["systemd-etc-ls.txt"]):
        old_files, old_symlinks, old_typed = parse_systemd_entries(old.path)
        new_files, new_symlinks, new_typed = parse_systemd_entries(new.path)
        builder.extend(diff_entries("systemd_unit_file", old_files, new_files, ("mtime",)))
        if old_typed and new_typed:
            builder.extend(
                diff_entries("systemd_unit_symlink", old_symlinks, new_symlinks, ("target", "mtime"))
            )
        else:
            side = "old" if not old_typed else "new"
            builder.note_unknown(
                "systemd_unit_symlinks",
                ["systemd-etc-ls.txt"],
                f"the {side} listing recorded regular files only, so enabling symlinks "
                "cannot be compared",
            )

    if builder.scope("cron", ["cron-ls.txt"]):
        builder.extend(
            diff_entries(
                "cron_entry",
                parse_cron_entries(old.path),
                parse_cron_entries(new.path),
                ("mode", "owner", "size", "mtime", "target"),
            )
        )

    return builder.build()


def diff_firewall(old: SnapshotView, new: SnapshotView) -> dict[str, object]:
    builder = CategoryBuilder(old, new)

    # A host runs one of these, or none of them, so a firewall the snapshot
    # never had a tool for is not missing evidence.
    posture_artifacts = ["nft-list-ruleset.txt", "ufw-status.txt", "iptables-save.txt"]
    if builder.scope("firewall_posture", posture_artifacts, sources="alternative_sources"):
        old_posture = old.section("firewall_posture")
        new_posture = new.section("firewall_posture")
        for name in FIREWALL_POSTURE_FIELDS:
            before = old_posture.get(name)
            after = new_posture.get(name)
            if before != after:
                builder.changed.append(
                    {
                        "kind": "firewall_posture",
                        "key": "posture",
                        "field": name,
                        "old": before,
                        "new": after,
                    }
                )

    if builder.scope("nftables_tables", ["nft-list-ruleset.txt"]):
        builder.extend(
            diff_entries(
                "nft_table",
                parse_nft_tables(old.path),
                parse_nft_tables(new.path),
                ("chains",),
            )
        )

    return builder.build()


def diff_containers(old: SnapshotView, new: SnapshotView) -> dict[str, object]:
    builder = CategoryBuilder(old, new)

    if builder.scope("containers", ["docker-ps.txt"]):
        old_section = old.section("containers")
        new_section = new.section("containers")
        builder.extend(
            diff_entries(
                "container",
                container_map(old_section),
                container_map(new_section),
                ("image", "ports"),
            )
        )
        builder.extend(
            diff_entries(
                "published_port",
                {port: {} for port in old_section.get("publicly_published_ports", [])},
                {port: {} for port in new_section.get("publicly_published_ports", [])},
                (),
            )
        )
        truncated = [
            side
            for side, section in (("old", old_section), ("new", new_section))
            if section.get("containers_truncated")
        ]
        if truncated:
            builder.note_unknown(
                "containers",
                ["docker-ps.txt"],
                f"the {' and '.join(truncated)} container listing was bounded by the "
                "collector, so containers past the bound are not compared",
            )
            # Past the bound the recorded totals are the only evidence left.
            builder.extend(
                diff_entries(
                    "container_inventory",
                    {"containers": old_section},
                    {"containers": new_section},
                    ("container_count",),
                )
            )

    if builder.scope("container_images", ["docker-images.txt"]):
        old_section = old.section("containers")
        new_section = new.section("containers")
        # The key already carries every field, so presence is the whole comparison.
        builder.extend(diff_entries("image", image_map(old_section), image_map(new_section), ()))
        truncated = [
            side
            for side, section in (("old", old_section), ("new", new_section))
            if section.get("images_truncated")
        ]
        if truncated:
            builder.note_unknown(
                "container_images",
                ["docker-images.txt"],
                f"the {' and '.join(truncated)} image listing was bounded by the "
                "collector, so images past the bound are not compared",
            )
            builder.extend(
                diff_entries(
                    "container_inventory",
                    {"images": old_section},
                    {"images": new_section},
                    ("image_count",),
                )
            )

    return builder.build()


def container_map(section: dict[str, object]) -> dict[str, dict[str, object]]:
    # Uptime and creation time move on their own, so only what the container is
    # and what it publishes takes part in the comparison.
    return {
        item["name"]: {"image": item["image"], "ports": item["ports"]}
        for item in section.get("containers", [])
    }


def image_map(section: dict[str, object]) -> dict[str, dict[str, object]]:
    """Images keyed by the identity of a listing row, not by its tag.

    Every dangling image reports itself as <none>:<none>, and one image can
    carry several tags, so neither the tag nor the id identifies a row on its
    own. Keying by both keeps every image in the comparison; a rebuild under an
    existing tag then reads as the old image leaving and a new one arriving,
    which is what happened.
    """
    return {
        f"{item['repository']}:{item['tag']}@{item['image_id']}": {
            "repository": item["repository"],
            "tag": item["tag"],
            "image_id": item["image_id"],
        }
        for item in section.get("images", [])
    }


def diff_collection_health(old: SnapshotView, new: SnapshotView) -> dict[str, object]:
    """Compare the collectors' own verdicts.

    An artifact that was collected and now is not is a change in what the next
    review can see, so it is reported as a change rather than dropped.
    """
    builder = CategoryBuilder(old, new)
    # Every snapshot carries its own verdicts, so this category is always
    # comparable: an argument without collection-status.txt is rejected outright.
    builder.comparable_scopes += 1
    builder.evidence["collection-status.txt"] = {
        "old": {"collected": True, "classification": "ok", "reason": "status lines are the evidence"},
        "new": {"collected": True, "classification": "ok", "reason": "status lines are the evidence"},
    }
    old_health = old.health
    new_health = new.health

    for name in sorted(set(old_health) | set(new_health)):
        before = old_health.get(name, {}).get("classification")
        after = new_health.get(name, {}).get("classification")
        if before == after:
            continue
        was_collected = old.collected(name)
        is_collected = new.collected(name)
        builder.changed.append(
            {
                "kind": "artifact_health",
                "key": name,
                "field": "classification",
                "old": before,
                "new": after,
                "regression": was_collected and not is_collected,
                "recovery": is_collected and not was_collected,
            }
        )
    return builder.build()


@dataclass
class Coverage:
    """The interval a snapshot's event counts actually cover.

    Not the interval that was asked for: journald can hold less than the
    --since spec requested, and a raw auth.log copy holds whatever logrotate
    left, which the snapshot does not record. Dividing a count by the requested
    window in either case states a rate the evidence does not support.
    """

    days: float | None = None
    start: str | None = None
    basis: str | None = None
    requested_window: str | None = None
    unknown_reason: str | None = None


def parse_journal_timestamp(value: str | None) -> datetime | None:
    """Read the earliest retained entry, in either shape journalctl prints."""
    parsed = parse_utc(value)
    if parsed:
        return parsed
    if not value:
        return None
    # "Journal begins at Wed 2026-05-06 00:00:00 UTC" keeps a weekday and a
    # zone name, neither of which fromisoformat accepts.
    match = JOURNAL_BEGINS_TIMESTAMP_RE.search(value)
    if not match:
        return None
    try:
        stamp = datetime.strptime(match.group("stamp"), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    return stamp.replace(tzinfo=timezone.utc)


def event_coverage(view: SnapshotView) -> Coverage:
    """Derive the interval a snapshot's SSH event counts can be divided by."""
    requested = view.section("snapshot").get("journal_since")
    coverage = Coverage(requested_window=requested)

    if uses_raw_auth_log(view):
        coverage.unknown_reason = (
            "the snapshot copied the raw /var/log/auth.log, whose span is set by log "
            "rotation and is not recorded, so the counts cover an unknown interval"
        )
        return coverage

    collected_at = parse_utc(view.section("snapshot").get("date_utc"))
    requested_days = window_days(requested)
    if collected_at is None or requested_days is None:
        coverage.unknown_reason = (
            "the collection time or the requested journal window could not be read, "
            "so the interval the counts cover is unknown"
        )
        return coverage

    journal = view.section("journal_coverage")
    retained_from = parse_journal_timestamp(journal.get("earliest_retained"))
    if not journal.get("collected") or retained_from is None:
        coverage.unknown_reason = (
            "journal retention was not recorded, so the counts cannot be shown to "
            "cover the whole window that was requested"
        )
        return coverage

    requested_from = collected_at - timedelta(days=requested_days)
    effective_from = max(requested_from, retained_from)
    days = round((collected_at - effective_from).total_seconds() / 86400, 4)
    if days <= 0:
        coverage.unknown_reason = (
            "the retained journal ends before the snapshot was collected, so the "
            "counts cover no interval that can be divided by"
        )
        return coverage

    coverage.days = days
    coverage.start = effective_from.isoformat()
    coverage.basis = "journal_retention" if effective_from > requested_from else "requested_window"
    return coverage


def uses_raw_auth_log(view: SnapshotView) -> bool:
    """Whether the events were read from a raw auth.log rather than a journal query.

    The collector's --include-raw-auth-log mode copies the file with no command
    header, which is what tells the two modes apart after the fact.
    """
    if "auth.log.txt" not in view.section("ssh_summary").get("source_artifacts_used", []):
        return False
    return not COMMAND_HEADER_RE.search(read_text(view.path / "auth.log.txt"))


def counter_side(value: object, coverage: Coverage | None, comparable: bool) -> dict[str, object]:
    return {
        "value": value if comparable else None,
        "requested_window": coverage.requested_window if coverage else None,
        "coverage_start": coverage.start if coverage else None,
        "coverage_days": coverage.days if coverage else None,
        "coverage_basis": coverage.basis if coverage else None,
        "coverage_unknown_reason": coverage.unknown_reason if coverage else None,
        "per_day": rate(value, coverage.days) if comparable and coverage else None,
    }


def counter_entry(
    name: str,
    measure: str,
    old_value: object,
    new_value: object,
    old_coverage: Coverage | None,
    new_coverage: Coverage | None,
    comparable: bool,
    note: str,
) -> dict[str, object]:
    old_side = counter_side(old_value, old_coverage, comparable)
    new_side = counter_side(new_value, new_coverage, comparable)
    old_rate = old_side["per_day"]
    new_rate = new_side["per_day"]
    delta = (
        new_value - old_value
        if comparable and isinstance(old_value, int) and isinstance(new_value, int)
        else None
    )
    return {
        "name": name,
        "measure": measure,
        "comparable": comparable,
        "old": old_side,
        "new": new_side,
        "delta": delta,
        "per_day_change": (
            round(new_rate - old_rate, 4)
            if isinstance(old_rate, float) and isinstance(new_rate, float)
            else None
        ),
        "note": note,
    }


def rate(value: object, days: float | None) -> float | None:
    if not isinstance(value, int) or not days:
        return None
    return round(value / days, 4)


def build_activity_rates(old: SnapshotView, new: SnapshotView) -> dict[str, object]:
    """Summarise counters that only grow with traffic as rates, never as items.

    Diffing a ban total or an event count item by item would invent a story out
    of arithmetic: the two snapshots count over their own windows, which need
    not be the same length or even overlap.
    """
    unknown: list[dict[str, object]] = []
    counters: list[dict[str, object]] = []

    def comparable(
        scope: str, artifacts: Sequence[str], subject: str, sources: str = "all_required"
    ) -> bool:
        if like_for_like(old, new, artifacts, sources):
            return True
        unknown.append(
            {
                "scope": scope,
                "artifacts": list(artifacts),
                "reason": f"{subject} was not collected the same way on both sides",
            }
        )
        return False

    # The reducer reads whichever of these units the host logs to, so one of
    # them is a basis and none of them is not.
    ssh_comparable = comparable(
        "ssh_activity", SSH_LOG_ARTIFACTS, "the SSH log", sources="alternative_sources"
    )

    old_coverage = event_coverage(old)
    new_coverage = event_coverage(new)
    for side, coverage in (("old", old_coverage), ("new", new_coverage)):
        if coverage.unknown_reason:
            unknown.append(
                {
                    "scope": "ssh_activity_rate",
                    "artifacts": ["journal-coverage.txt", "auth.log.txt", "meta.txt"],
                    "reason": (
                        f"the {side} snapshot states no interval its SSH counts cover: "
                        f"{coverage.unknown_reason}"
                    ),
                }
            )

    old_ssh = old.section("ssh_summary")
    new_ssh = new.section("ssh_summary")
    for name in WINDOWED_SSH_COUNTERS:
        counters.append(
            counter_entry(
                name=name,
                measure="windowed_count",
                old_value=old_ssh.get(name),
                new_value=new_ssh.get(name),
                old_coverage=old_coverage,
                new_coverage=new_coverage,
                comparable=ssh_comparable,
                note=WINDOWED_COUNT_NOTE,
            )
        )

    log_comparable = comparable(
        "fail2ban_ban_events", ["fail2ban-log.txt"], "the fail2ban log"
    )
    counters.append(
        counter_entry(
            name="aggregate_ban_event_count",
            measure="log_derived_count",
            old_value=old.section("fail2ban").get("aggregate_ban_event_count"),
            new_value=new.section("fail2ban").get("aggregate_ban_event_count"),
            old_coverage=None,
            new_coverage=None,
            comparable=log_comparable,
            note=BAN_EVENT_NOTE,
        )
    )

    jail_comparable = comparable(
        "fail2ban_jail", ["fail2ban-sshd.txt"], "the fail2ban jail status"
    )
    counters.append(
        counter_entry(
            name="sshd_banned_count",
            measure="gauge",
            old_value=old.section("fail2ban").get("sshd_banned_count"),
            new_value=new.section("fail2ban").get("sshd_banned_count"),
            old_coverage=None,
            new_coverage=None,
            comparable=jail_comparable,
            note=GAUGE_NOTE,
        )
    )

    return {"counters": counters, "unknown": unknown}


def build_interval(old: SnapshotView, new: SnapshotView) -> tuple[dict[str, object], list[str]]:
    """State the gap the delta covers, because a delta without one invites guesses."""
    warnings: list[str] = []
    old_date = old.section("snapshot").get("date_utc")
    new_date = new.section("snapshot").get("date_utc")
    old_time = parse_utc(old_date)
    new_time = parse_utc(new_date)
    self_diff = old.path == new.path

    seconds: int | None = None
    days: float | None = None
    if old_time and new_time:
        seconds = int((new_time - old_time).total_seconds())
        days = round(seconds / 86400, 4)

    if self_diff:
        statement = (
            "Both arguments name the same snapshot directory, so this is a self-comparison "
            "and any delta would be a defect in the comparison itself."
        )
    elif seconds is None:
        statement = (
            "The collection time of at least one snapshot could not be read, so the interval "
            "the delta covers is unknown. A change of unknown age cannot be read as recent."
        )
    elif seconds == 0:
        statement = (
            f"Both snapshots record the same collection time ({old_date}), so the delta covers "
            "no interval."
        )
    else:
        statement = (
            f"The delta covers {abs(days)} days, from {old_date} to {new_date}."
        )
        if seconds < 0:
            warnings.append(
                "The snapshot given as OLD was collected after the one given as NEW; "
                "the arguments may be swapped."
            )

    old_host = old.section("snapshot").get("host")
    new_host = new.section("snapshot").get("host")
    same_host = None if not (old_host and new_host) else old_host == new_host
    if same_host is False:
        warnings.append(
            f"The snapshots record different hosts ({old_host!r} and {new_host!r}); "
            "the delta compares two hosts rather than one host over time."
        )
    if same_host is None:
        warnings.append("At least one snapshot records no host, so the two cannot be matched up.")

    return (
        {
            "old_date_utc": old_date,
            "new_date_utc": new_date,
            "known": seconds is not None,
            "seconds": seconds,
            "days": days,
            "self_comparison": self_diff,
            "same_host": same_host,
            "statement": statement,
        },
        warnings,
    )


def diff_snapshots(old_dir: Path, new_dir: Path) -> dict[str, object]:
    old = SnapshotView(path=old_dir.resolve(), summary=reduce_snapshot(old_dir))
    new = SnapshotView(path=new_dir.resolve(), summary=reduce_snapshot(new_dir))

    categories = {
        "accounts": diff_accounts(old, new),
        "ssh": diff_ssh(old, new),
        "listening_services": diff_listening_services(old, new),
        "persistence": diff_persistence(old, new),
        "firewall": diff_firewall(old, new),
        "containers": diff_containers(old, new),
        "collection_health": diff_collection_health(old, new),
    }
    interval, warnings = build_interval(old, new)

    change_count = sum(category["change_count"] for category in categories.values())
    regressions = [
        item
        for item in categories["collection_health"]["changed"]
        if item.get("regression")
    ]

    return {
        PROFILE_FIELD: PRIVATE_REDUCED,
        "diff": {
            "format_version": DIFF_FORMAT_VERSION,
            "old_snapshot": snapshot_identity(old),
            "new_snapshot": snapshot_identity(new),
            "interval": interval,
            "warnings": warnings,
            "sensitivity": (
                "This delta quotes the same host detail as the reduced summary - accounts, "
                "key fingerprints, addresses, images - and is as sensitive as the snapshots "
                "it came from."
            ),
        },
        "summary": {
            "empty_delta": change_count == 0,
            "change_count": change_count,
            "changed_categories": [
                name for name, category in categories.items() if category["status"] == "changed"
            ],
            "unknown_categories": [
                name for name, category in categories.items() if category["status"] == "unknown"
            ],
            "categories_with_unknown_scopes": [
                name for name, category in categories.items() if category["has_unknown"]
            ],
            "collection_health_regressions": len(regressions),
        },
        "categories": categories,
        "activity_rates": build_activity_rates(old, new),
    }


def snapshot_identity(view: SnapshotView) -> dict[str, object]:
    snapshot = view.section("snapshot")
    return {
        # The directory name, not its path: the delta records provenance without
        # also recording where the owner keeps their snapshots.
        "directory": view.path.name,
        "host": snapshot.get("host"),
        "date_utc": snapshot.get("date_utc"),
        "journal_since": snapshot.get("journal_since"),
        "snapshot_version": snapshot.get("snapshot_version"),
    }


def snapshot_directory(value: str) -> Path:
    path = Path(value)
    if not path.is_dir():
        raise argparse.ArgumentTypeError(f"{value} is not a directory")
    if not (path / "collection-status.txt").exists():
        raise argparse.ArgumentTypeError(f"{value} has no collection-status.txt and is not a snapshot")
    return path


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare two Kunadonokami snapshots and report what changed between them.",
    )
    parser.add_argument("old", type=snapshot_directory, help="Path to the earlier snapshot directory")
    parser.add_argument("new", type=snapshot_directory, help="Path to the later snapshot directory")
    parser.add_argument(
        "--output",
        type=Path,
        help="Write JSON to this file. Defaults to standard output.",
    )
    parser.add_argument(
        "--profile",
        choices=("private", "agent"),
        default="private",
        help=(
            "Which artifact profile to write. 'private' (the default) quotes the hosts' "
            "own names, addresses, and fingerprints and is as sensitive as the snapshots. "
            "'agent' pseudonymises them for a session the owner does not control. See "
            "docs/artifact-profiles.md."
        ),
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    delta = diff_snapshots(args.old, args.new)
    if args.profile == "agent":
        delta = sanitize_document(delta)
    if args.output:
        write_json(args.output, delta)
    else:
        print(json.dumps(delta, indent=2, sort_keys=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
