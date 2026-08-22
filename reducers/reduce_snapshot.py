#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from reducers.artifact_profiles import PRIVATE_REDUCED, PROFILE_FIELD
from reducers.policy_baseline import (
    AUTHORIZED_KEY_LISTING_LIMIT,
    NON_INTERACTIVE_SHELLS,
    ROOT_EQUIVALENT_GROUPS,
    Evidence,
    Observation,
    Policy,
    PolicyError,
    evaluate,
    load_policy,
    no_policy_summary,
)
from reducers.sanitize_summary import sanitize_document


KNOWN_ARTIFACTS = {
    "collection-status.txt": {"optional": False, "can_be_empty": False},
    "meta.txt": {"optional": False, "can_be_empty": False},
    "journal-ssh.txt": {"optional": False, "can_be_empty": True},
    "journal-sshd.txt": {"optional": False, "can_be_empty": True},
    "auth.log.txt": {"optional": False, "can_be_empty": True},
    "fail2ban-status.txt": {"optional": True, "can_be_empty": True},
    "fail2ban-sshd.txt": {"optional": True, "can_be_empty": True},
    "fail2ban-log.txt": {"optional": True, "can_be_empty": True},
    "ss-listening.txt": {"optional": False, "can_be_empty": True},
    "nft-list-ruleset.txt": {"optional": True, "can_be_empty": True},
    "ufw-status.txt": {"optional": True, "can_be_empty": True},
    "iptables-save.txt": {"optional": True, "can_be_empty": True},
    "systemctl-failed.txt": {"optional": False, "can_be_empty": True},
    "systemctl-running.txt": {"optional": False, "can_be_empty": False},
    "sshd_config.txt": {"optional": False, "can_be_empty": False},
    "sshd_config_d_ls.txt": {"optional": True, "can_be_empty": True},
    "sshd_config_d.txt": {"optional": True, "can_be_empty": True},
    "last.txt": {"optional": True, "can_be_empty": True},
    "lastb.txt": {"optional": True, "can_be_empty": True},
    "wtmpdb-last.txt": {"optional": True, "can_be_empty": True},
    "lslogins-failed.txt": {"optional": True, "can_be_empty": True},
    "passwd-users.txt": {"optional": False, "can_be_empty": False},
    "cron-ls.txt": {"optional": False, "can_be_empty": True},
    "systemd-etc-ls.txt": {"optional": False, "can_be_empty": True},
    "journal-coverage.txt": {"optional": True, "can_be_empty": False},
    "docker-ps.txt": {"optional": True, "can_be_empty": True},
    "docker-images.txt": {"optional": True, "can_be_empty": True},
    "uptime.txt": {"optional": True, "can_be_empty": False},
    "reboot-required.txt": {"optional": True, "can_be_empty": False},
    "apt-upgradable.txt": {"optional": True, "can_be_empty": True},
    "authorized-keys.txt": {"optional": True, "can_be_empty": False},
}

DEFAULT_JOURNAL_SINCE = "7 days ago"

DESKTOP_SERVICE_PATTERNS = {
    "avahi-daemon": "mDNS responder",
    "cupsd": "printing service",
    "wpa_supplicant": "wireless supplicant",
}

TARGET_DIRECTIVES = {
    "permitrootlogin",
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "pubkeyauthentication",
    "maxauthtries",
    "logingracetime",
    "x11forwarding",
    "allowusers",
}

SSH_LINE_RE = re.compile(
    r"^(?P<timestamp>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)|"
    r"(?:\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)))\s+"
    r"(?P<host>\S+)\s+(?P<identifier>[\w.@-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)
ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<source>\S+)\s+port\s+(?P<port>\d+)(?:\s+ssh2(?::\s+(?P<key_type>[A-Za-z0-9_-]+))?)?",
    re.IGNORECASE,
)
FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:(invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<source>\S+)\s+port\s+(?P<port>\d+)",
    re.IGNORECASE,
)
INVALID_USER_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<source>\S+)\s+port\s+(?P<port>\d+)",
    re.IGNORECASE,
)
PAM_AUTH_RE = re.compile(
    r"pam_\w+\(sshd(?::auth)?\): authentication failure;",
    re.IGNORECASE,
)
# OpenSSH writes the peer address in several shapes. Order matters: the
# "invalid user <name> <addr>" form also contains a "from" whose next token is
# the word "invalid", so the specific patterns must be tried first.
SOURCE_PATTERNS = (
    re.compile(r"rhost=(?P<source>\S+)"),
    re.compile(
        r"\b(?:invalid|authenticating)\s+user\s+\S+\s+(?P<source>\S+)\s+port\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bfrom\s+(?P<source>\S+)", re.IGNORECASE),
    re.compile(r"\bby\s+(?P<source>\S+)\s+port\b", re.IGNORECASE),
)
# Tokens that follow "from" in a message where the address comes later.
SOURCE_STOPWORDS = frozenset({"invalid", "authenticating", "user"})
PREAUTH_USER_RE = re.compile(
    r"\b(?:invalid|authenticating)\s+user\s+(?P<user>\S+)", re.IGNORECASE
)
# sshd shares this prefix across AllowUsers, DenyUsers, AllowGroups, and
# DenyGroups rejections, so the reason has to be read before attributing a
# denial to a specific directive.
ACCESS_DENIED_RE = re.compile(
    r"User\s+(?P<user>\S+)\s+from\s+(?P<source>\S+)\s+not allowed because\s+(?P<reason>.+)",
    re.IGNORECASE,
)
ALLOWUSERS_REASON_RE = re.compile(r"not listed in AllowUsers", re.IGNORECASE)
COMMAND_HEADER_RE = re.compile(r"^#\s*command:\s*(?P<command>.*)$", re.MULTILINE)
# A reader that closes the pipe early, which is what makes SIGPIPE expected.
BOUNDED_READER_RE = re.compile(r"\|\s*(?:head|tail)\b")
# Artifacts the collector writes without recording a status line for them.
STATUS_EXEMPT_ARTIFACTS = frozenset({"collection-status.txt", "meta.txt"})
# 127: command not found. 141: 128 + SIGPIPE, i.e. a bounded reader closed the pipe.
EXIT_COMMAND_NOT_FOUND = 127
EXIT_SIGPIPE = 141
STATUS_LINE_RE = re.compile(r"^(?P<code>-?\d+)\s+(?P<name>\S+)$")
MISSING_TOOL_MARKER_RE = re.compile(r"__KUNADONOKAMI_MISSING_TOOL__:\s*(?P<tool>\S+)")
FAIL2BAN_BANNED_RE = re.compile(r"Currently banned:\s*(?P<count>\d+)", re.IGNORECASE)
FAIL2BAN_JAILS_RE = re.compile(r"Jail list:\s*(?P<value>.*)", re.IGNORECASE)
FAIL2BAN_BANNED_LIST_RE = re.compile(r"Banned IP list:\s*(?P<value>.*)", re.IGNORECASE)
LISTEN_LINE_RE = re.compile(
    r"^(?P<proto>\S+)\s+\S+\s+\S+\s+\S+\s+(?P<local>\S+)\s+(?P<peer>\S+)(?:\s+users:\(\((?P<users>.*)\)\))?"
)
# Sections inside an artifact whose body carries more than one command's output.
SECTION_MARKER_RE = re.compile(r"^#\s*(?P<name>[a-z_]+)\s*$")
KEY_VALUE_RE = re.compile(r"^(?P<key>[a-z_]+)=(?P<value>.*)$")
# find -printf output: mtime, type, path, and a target for symlinks.
SYSTEMD_ENTRY_RE = re.compile(
    r"^(?P<mtime>\d{4}-\d\d-\d\d \d\d:\d\d)\s+(?P<type>[fl])\s+(?P<path>.+?)"
    r"(?:\s+->\s+(?P<target>.*))?$"
)
# The same listing before the collector recorded entry types.
SYSTEMD_LEGACY_ENTRY_RE = re.compile(r"^(?P<mtime>\d{4}-\d\d-\d\d \d\d:\d\d)\s+(?P<path>/\S.*)$")
APT_UPGRADABLE_RE = re.compile(r"^(?P<package>[^/\s]+)/(?P<suite>\S+)\s")
SSH_FINGERPRINT_RE = re.compile(
    r"^(?P<bits>\d+)\s+(?P<fingerprint>\S+)\s+(?P<comment>.*?)\s*\((?P<type>[A-Za-z0-9_-]+)\)$"
)
# One stat line carries several fields, so its keys are read individually rather
# than through the one-key-per-line reader. mtime runs to the end of the line.
STAT_FIELD_RE = re.compile(r"\b(?P<key>mode|owner|size)=(?P<value>\S+)")
STAT_MTIME_RE = re.compile(r"\bmtime=(?P<value>.+)$")
JOURNAL_BEGINS_RE = re.compile(r"Journal begins at\s+(?P<value>[^,]+)")
JOURNAL_TIMESTAMP_RE = re.compile(r"^(?P<value>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\b")
BOOT_ID_RE = re.compile(r"\b[0-9a-f]{32}\b")
# ssh-keygen reports RSA below this many bits as a legacy key worth replacing.
MIN_MODERN_RSA_BITS = 3072
LEGACY_KEY_TYPES = frozenset({"dsa", "dss"})
PASSWD_ENTRY_RE = re.compile(r"^(?P<name>[^:#\s]+):(?P<uid>\d+):(?P<shell>\S*)$")
# "uid=1000(deployer) gid=1000(deployer) groups=..." as id(1) prints it.
COLLECTOR_USER_RE = re.compile(r"uid=\d+\((?P<name>[^)]+)\)")
# The artifacts an SSH event can be read from; a baseline over SSH sources is
# undetermined when none of them was collected.
SSH_LOG_ARTIFACTS = ("journal-ssh.txt", "journal-sshd.txt", "auth.log.txt")
MAX_LISTED_UPGRADES = 50
# The line bound the collector applies to its listings.
BOUNDED_LISTING_LIMIT = 200
# Classifications whose payload may be read as evidence.
COLLECTED_CLASSIFICATIONS = frozenset({"ok", "empty_expected"})


@dataclass
class ArtifactHealth:
    name: str
    required: bool
    present: bool
    exit_code: int | None
    classification: str
    reason: str
    wrapper_exit_mismatch: bool = False
    missing_tool: str | None = None


def read_text(path: Path) -> str:
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def strip_headers(text: str) -> str:
    lines = []
    in_header = True
    for line in text.splitlines():
        if in_header and line.startswith("#"):
            continue
        if in_header and not line.strip():
            continue
        in_header = False
        lines.append(line)
    return "\n".join(lines).strip()


def parse_collection_status(text: str) -> dict[str, int]:
    status: dict[str, int] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = STATUS_LINE_RE.match(line)
        if match:
            status[match.group("name")] = int(match.group("code"))
    return status


MISSING_TOOL_TEXT_PATTERNS = (
    r"(?i)\bcommand not found\b",
    r"(?i)\bnot found\b",
    r"(?i)\bno such file or directory\b",
    r"(?i)\bunknown command\b",
    r"(?i)\bunit \S+ could not be found\b",
)


def detect_missing_tool(body: str) -> str | None:
    """Identify an artifact whose command never ran because its tool is absent.

    The structured marker is authoritative. The text patterns are a fallback for
    wrappers that swallow the failure into exit 0, and they are matched only
    against the first non-empty line: a missing tool reports itself immediately,
    whereas a collected log can mention the same words at any depth. Scanning the
    whole body misclassifies healthy artifacts - an sshd journal containing
    "lastlog_openseek: ... No such file or directory" is a complete collection,
    not a missing tool.
    """
    marker = MISSING_TOOL_MARKER_RE.search(body)
    if marker:
        return marker.group("tool")

    first_line = next((line for line in body.splitlines() if line.strip()), "")
    for pattern in MISSING_TOOL_TEXT_PATTERNS:
        if re.search(pattern, first_line):
            return "unknown"
    return None


def command_is_bounded(raw_body: str) -> bool:
    """Report whether the artifact's recorded command pipes into a bounded reader.

    Only such a command can legitimately die of SIGPIPE. A direct command that
    exits 141 was interrupted, and its artifact may be truncated.
    """
    header = COMMAND_HEADER_RE.search(raw_body)
    return bool(header and BOUNDED_READER_RE.search(header.group("command")))


def detect_empty_expected(name: str, body: str) -> bool:
    normalized = body.strip()
    if not normalized:
        return True
    if normalized == "-- No entries --":
        return True
    if name == "systemctl-failed.txt" and "0 loaded units listed" in normalized:
        return True
    if name == "fail2ban-log.txt" and not normalized:
        return True
    if name.endswith(".txt") and normalized in {"Status: inactive", "Status: inactive\n"}:
        return True
    return False


def classify_artifact(
    snapshot_dir: Path,
    name: str,
    status_map: dict[str, int],
) -> ArtifactHealth:
    artifact = snapshot_dir / name
    spec = KNOWN_ARTIFACTS[name]
    required = not spec["optional"]
    present = artifact.exists()
    raw_body = read_text(artifact) if present else ""
    body = strip_headers(raw_body) if present else ""
    exit_code = status_map.get(name)
    missing_tool = detect_missing_tool(body)
    wrapper_exit_mismatch = exit_code == 0 and bool(missing_tool)

    if not present:
        # An optional artifact with no status line was never attempted, which is
        # what a snapshot taken by an older collector looks like. A status line
        # without a file is a real failure.
        if spec["optional"] and exit_code is None:
            return ArtifactHealth(
                name=name,
                required=required,
                present=False,
                exit_code=None,
                classification="absent_optional",
                reason="artifact not collected by the snapshot's collector version",
            )
        return ArtifactHealth(
            name=name,
            required=required,
            present=False,
            exit_code=exit_code,
            classification="unexpected_failure",
            reason="artifact file missing",
        )

    if exit_code is None:
        if name in STATUS_EXEMPT_ARTIFACTS:
            return ArtifactHealth(
                name=name,
                required=required,
                present=True,
                exit_code=0,
                classification="ok",
                reason="artifact collected successfully",
            )
        return ArtifactHealth(
            name=name,
            required=required,
            present=True,
            exit_code=None,
            classification="unexpected_failure",
            reason="artifact missing from collection-status.txt",
        )

    if exit_code == EXIT_COMMAND_NOT_FOUND and missing_tool is None:
        missing_tool = "unknown"

    if missing_tool:
        classification = "missing_optional_tool" if spec["optional"] else "unexpected_failure"
        reason = "expected optional tool missing" if spec["optional"] else "required command missing"
        return ArtifactHealth(
            name=name,
            required=required,
            present=True,
            exit_code=exit_code,
            classification=classification,
            reason=reason,
            wrapper_exit_mismatch=wrapper_exit_mismatch,
            missing_tool=missing_tool,
        )

    if exit_code == EXIT_SIGPIPE and command_is_bounded(raw_body):
        return ArtifactHealth(
            name=name,
            required=required,
            present=True,
            exit_code=exit_code,
            classification="ok",
            reason="artifact collected successfully, output bounded by a downstream reader",
        )

    if exit_code != 0:
        return ArtifactHealth(
            name=name,
            required=required,
            present=True,
            exit_code=exit_code,
            classification="unexpected_failure",
            reason="command exited nonzero",
        )

    if detect_empty_expected(name, body) and spec["can_be_empty"]:
        return ArtifactHealth(
            name=name,
            required=required,
            present=True,
            exit_code=exit_code,
            classification="empty_expected",
            reason="artifact is empty by design on this host",
        )

    return ArtifactHealth(
        name=name,
        required=required,
        present=True,
        exit_code=exit_code,
        classification="ok",
        reason="artifact collected successfully",
    )


def parse_meta(text: str) -> dict[str, str]:
    meta: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        meta[key] = value
    return meta


def hash_message(message: str) -> str:
    return hashlib.sha256(message.encode("utf-8")).hexdigest()[:16]


def extract_source(message: str) -> str | None:
    for pattern in SOURCE_PATTERNS:
        match = pattern.search(message)
        if match:
            source = match.group("source")
            if source.lower() in SOURCE_STOPWORDS:
                continue
            return source
    return None


def extract_named_value(message: str, key: str) -> str | None:
    match = re.search(rf"{re.escape(key)}=(\S+)", message)
    if match:
        return match.group(1)
    return None


def normalize_ssh_sources(snapshot_dir: Path) -> tuple[list[dict[str, str]], list[str]]:
    sources: list[tuple[str, list[str]]] = [
        ("journal-ssh.txt", strip_headers(read_text(snapshot_dir / "journal-ssh.txt")).splitlines()),
        ("journal-sshd.txt", strip_headers(read_text(snapshot_dir / "journal-sshd.txt")).splitlines()),
        ("auth.log.txt", strip_headers(read_text(snapshot_dir / "auth.log.txt")).splitlines()),
    ]

    populated = [name for name, lines in sources if any(line.strip() and line.strip() != "-- No entries --" for line in lines)]
    preferred: list[str] = []
    if any(name in {"journal-ssh.txt", "journal-sshd.txt"} for name in populated):
        preferred = [name for name in ("journal-ssh.txt", "journal-sshd.txt") if name in populated]
    if "auth.log.txt" in populated or not preferred:
        preferred.append("auth.log.txt")

    seen: set[tuple[str, str, str]] = set()
    events: list[dict[str, str]] = []

    for name, lines in sources:
        if name not in preferred:
            continue
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped == "-- No entries --":
                continue
            match = SSH_LINE_RE.match(stripped)
            if not match:
                continue
            identifier = match.group("identifier")
            if identifier not in {"sshd", "sshd-session", "sudo"} and "ssh" not in identifier:
                continue
            message = match.group("message")
            if "sudo" in identifier and "ssh" not in message.lower():
                continue
            dedupe_key = (
                match.group("timestamp"),
                match.group("pid") or "",
                hash_message(message),
            )
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            events.append(
                {
                    "timestamp": match.group("timestamp"),
                    "host": match.group("host"),
                    "identifier": identifier,
                    "pid": match.group("pid") or "",
                    "message": message,
                    "source_artifact": name,
                }
            )
    return events, preferred


def top_items(counter: Counter[str], key_name: str, limit: int = 5) -> list[dict[str, object]]:
    return [{key_name: value, "count": count} for value, count in counter.most_common(limit)]


def parse_ssh_summary(snapshot_dir: Path, fail2ban_banned_sources: set[str]) -> dict[str, object]:
    events, source_artifacts = normalize_ssh_sources(snapshot_dir)
    accepted_logins: list[dict[str, str]] = []
    accepted_methods: Counter[str] = Counter()
    accepted_key_types: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    targeted_usernames: Counter[str] = Counter()
    failed_auth_count = 0
    invalid_user_count = 0
    access_denied_count = 0
    allowusers_denied_count = 0
    root_auth_attempt_count = 0
    preauth_disconnect_count = 0
    protocol_error_count = 0

    for event in events:
        message = event["message"]
        accepted = ACCEPTED_RE.search(message)
        if accepted:
            method = accepted.group("method").lower()
            user = accepted.group("user")
            source = accepted.group("source")
            key_type = accepted.group("key_type") or ""
            accepted_methods[method] += 1
            if key_type:
                accepted_key_types[key_type.lower()] += 1
            source_counts[source] += 1
            targeted_usernames[user] += 1
            accepted_logins.append(
                {
                    "timestamp": event["timestamp"],
                    "identifier": event["identifier"],
                    "method": method,
                    "username": user,
                    "source": source,
                    "port": accepted.group("port"),
                    # Which artifact the event was read from, so a reader of the
                    # login can weigh it against that artifact's collection health.
                    "source_artifact": event["source_artifact"],
                    **({"key_type": key_type.lower()} if key_type else {}),
                }
            )
            if user == "root":
                root_auth_attempt_count += 1
            continue

        failed = FAILED_RE.search(message)
        if failed:
            failed_auth_count += 1
            user = failed.group("user")
            source = failed.group("source")
            source_counts[source] += 1
            targeted_usernames[user] += 1
            if "invalid user" in message.lower():
                invalid_user_count += 1
            if user == "root":
                root_auth_attempt_count += 1
            continue

        invalid = INVALID_USER_RE.search(message)
        if invalid:
            invalid_user_count += 1
            source = invalid.group("source")
            user = invalid.group("user")
            source_counts[source] += 1
            targeted_usernames[user] += 1
            if user == "root":
                root_auth_attempt_count += 1
            continue

        pam_auth = PAM_AUTH_RE.search(message)
        if pam_auth:
            failed_auth_count += 1
            source = extract_named_value(message, "rhost") or "unknown"
            user = extract_named_value(message, "user") or "unknown"
            source_counts[source] += 1
            targeted_usernames[user] += 1
            if user == "root":
                root_auth_attempt_count += 1
            continue

        denied = ACCESS_DENIED_RE.search(message)
        if denied:
            access_denied_count += 1
            if ALLOWUSERS_REASON_RE.search(denied.group("reason")):
                allowusers_denied_count += 1
            user = denied.group("user")
            source_counts[denied.group("source")] += 1
            targeted_usernames[user] += 1
            if user == "root":
                root_auth_attempt_count += 1
            continue

        if "[preauth]" in message.lower():
            preauth_disconnect_count += 1
            source = extract_source(message)
            if source:
                source_counts[source] += 1
            preauth_user = PREAUTH_USER_RE.search(message)
            if preauth_user:
                user = preauth_user.group("user")
                targeted_usernames[user] += 1
                if user == "root":
                    root_auth_attempt_count += 1
            continue

        if any(token in message.lower() for token in ("kex_exchange_identification", "unable to negotiate", "bad protocol version", "banner exchange")):
            protocol_error_count += 1
            source = extract_source(message)
            if source:
                source_counts[source] += 1
            continue

        # Unclassified but addressed events - "Connection closed by <addr>",
        # "Timeout before authentication for connection from <addr>" - still
        # tell a reviewer who is touching the host, so they belong in the
        # source tally even though they get no dedicated counter.
        source = extract_source(message)
        if source:
            source_counts[source] += 1

    accepted_overlap = sorted(
        {item["source"] for item in accepted_logins if item["source"] in fail2ban_banned_sources}
    )

    return {
        "source_artifacts_used": source_artifacts,
        "deduplicated_event_count": len(events),
        "accepted_login_count": len(accepted_logins),
        "accepted_login_methods": top_items(accepted_methods, "method"),
        "accepted_login_key_types": top_items(accepted_key_types, "key_type"),
        "accepted_logins": accepted_logins,
        "failed_auth_count": failed_auth_count,
        "invalid_user_count": invalid_user_count,
        "access_denied_count": access_denied_count,
        "allowusers_denied_count": allowusers_denied_count,
        "root_auth_attempt_count": root_auth_attempt_count,
        "preauth_disconnect_count": preauth_disconnect_count,
        "protocol_error_count": protocol_error_count,
        "unique_source_address_count": len(source_counts),
        "top_source_addresses": top_items(source_counts, "source"),
        "top_targeted_usernames": top_items(targeted_usernames, "username"),
        "accepted_login_sources_overlapping_fail2ban_bans": {
            "count": len(accepted_overlap),
            "sources": accepted_overlap,
        },
    }


def parse_fail2ban(snapshot_dir: Path) -> tuple[dict[str, object], set[str]]:
    status_body = strip_headers(read_text(snapshot_dir / "fail2ban-status.txt"))
    sshd_body = strip_headers(read_text(snapshot_dir / "fail2ban-sshd.txt"))
    log_body = strip_headers(read_text(snapshot_dir / "fail2ban-log.txt"))

    jail_match = FAIL2BAN_JAILS_RE.search(status_body)
    jails = []
    if jail_match:
        jails = [value.strip() for value in jail_match.group("value").split(",") if value.strip()]

    banned_match = FAIL2BAN_BANNED_RE.search(sshd_body)
    banned_count = int(banned_match.group("count")) if banned_match else 0

    banned_sources: set[str] = set()
    banned_list_match = FAIL2BAN_BANNED_LIST_RE.search(sshd_body)
    if banned_list_match:
        banned_sources = {value for value in banned_list_match.group("value").split() if value}

    aggregate_ban_events = sum(1 for line in log_body.splitlines() if " ban " in f" {line.lower()} ")

    return (
        {
            "enabled": bool(jails or "status for the jail" in sshd_body.lower()),
            "active_jails": jails,
            "sshd_banned_count": banned_count,
            "aggregate_ban_event_count": aggregate_ban_events,
        },
        banned_sources,
    )


def parse_sshd_drop_in_order(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        match = re.search(r"(/etc/ssh/sshd_config\.d/\S+\.conf|\S+\.conf)", line)
        if match:
            names.append(Path(match.group(1)).name)
    return names


def split_drop_in_segments(text: str, order: list[str]) -> list[tuple[str, list[str]]]:
    lines = text.splitlines()
    if any(line.startswith("# file: ") for line in lines):
        segments: list[tuple[str, list[str]]] = []
        current_name = "drop-in"
        current_lines: list[str] = []
        for line in lines:
            if line.startswith("# file: "):
                if current_lines:
                    segments.append((current_name, current_lines))
                current_name = Path(line.split(": ", 1)[1].strip()).name
                current_lines = []
                continue
            current_lines.append(line)
        if current_lines:
            segments.append((current_name, current_lines))
        return segments

    cleaned = [line for line in lines if line.strip() and not line.startswith("#")]
    if not cleaned:
        return []
    name = ",".join(order) if order else "sshd_config.d"
    return [(name, cleaned)]


def parse_sshd_effective_config(snapshot_dir: Path) -> dict[str, object]:
    main_lines = read_text(snapshot_dir / "sshd_config.txt").splitlines()
    drop_in_order = parse_sshd_drop_in_order(read_text(snapshot_dir / "sshd_config_d_ls.txt"))
    drop_in_segments = split_drop_in_segments(read_text(snapshot_dir / "sshd_config_d.txt"), drop_in_order)

    combined: list[tuple[str, str]] = []
    include_inserted = False
    for line in main_lines:
        stripped = line.strip()
        combined.append(("sshd_config", line))
        if stripped.lower().startswith("include ") and "sshd_config.d" in stripped and not include_inserted:
            for name, segment_lines in drop_in_segments:
                for segment_line in segment_lines:
                    combined.append((name, segment_line))
            include_inserted = True
    if not include_inserted:
        for name, segment_lines in drop_in_segments:
            for segment_line in segment_lines:
                combined.append((name, segment_line))

    effective: dict[str, dict[str, object]] = {}
    in_match_block = False

    for source_name, line in combined:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.lower().startswith("match "):
            in_match_block = True
            continue
        if in_match_block:
            continue
        key, _, value = stripped.partition(" ")
        if not value:
            continue
        normalized_key = key.lower()
        if normalized_key not in TARGET_DIRECTIVES or normalized_key in effective:
            continue
        parsed_value: object
        if normalized_key == "allowusers":
            parsed_value = value.split()
        else:
            parsed_value = value.strip()
        effective[normalized_key] = {"value": parsed_value, "source": source_name}

    return {
        "effective_values": {
            "PermitRootLogin": effective.get("permitrootlogin", {}).get("value"),
            "PasswordAuthentication": effective.get("passwordauthentication", {}).get("value"),
            "KbdInteractiveAuthentication": effective.get("kbdinteractiveauthentication", {}).get("value"),
            "PubkeyAuthentication": effective.get("pubkeyauthentication", {}).get("value"),
            "MaxAuthTries": effective.get("maxauthtries", {}).get("value"),
            "LoginGraceTime": effective.get("logingracetime", {}).get("value"),
            "X11Forwarding": effective.get("x11forwarding", {}).get("value"),
            "AllowUsers": effective.get("allowusers", {}).get("value"),
        },
        "value_sources": {
            "PermitRootLogin": effective.get("permitrootlogin", {}).get("source"),
            "PasswordAuthentication": effective.get("passwordauthentication", {}).get("source"),
            "KbdInteractiveAuthentication": effective.get("kbdinteractiveauthentication", {}).get("source"),
            "PubkeyAuthentication": effective.get("pubkeyauthentication", {}).get("source"),
            "MaxAuthTries": effective.get("maxauthtries", {}).get("source"),
            "LoginGraceTime": effective.get("logingracetime", {}).get("source"),
            "X11Forwarding": effective.get("x11forwarding", {}).get("source"),
            "AllowUsers": effective.get("allowusers", {}).get("source"),
        },
        "drop_in_order": drop_in_order,
    }


def is_loopback(address: str) -> bool:
    host = address
    if address.startswith("[") and "]" in address:
        host = address[1:].split("]", 1)[0]
    elif ":" in address:
        host = address.rsplit(":", 1)[0]
    return host in {"127.0.0.1", "::1", "localhost"}


def is_public_bind(address: str) -> bool:
    return not is_loopback(address)


def first_process_name(users_field: str | None) -> str | None:
    if not users_field:
        return None
    match = re.search(r'"(?P<name>[^"]+)"', users_field)
    if match:
        return match.group("name")
    return None


def parse_listening_services(snapshot_dir: Path) -> dict[str, object]:
    body = strip_headers(read_text(snapshot_dir / "ss-listening.txt"))
    public_services = []
    loopback_services = []
    desktop_observations = []

    for raw in body.splitlines():
        line = raw.strip()
        if not line or line.lower().startswith("netid "):
            continue
        match = LISTEN_LINE_RE.match(line)
        if not match:
            continue
        local = match.group("local")
        proto = match.group("proto")
        process = first_process_name(match.group("users"))
        item = {"proto": proto, "local": local, "process": process}
        if process in DESKTOP_SERVICE_PATTERNS:
            desktop_observations.append(
                {
                    "process": process,
                    "observation": DESKTOP_SERVICE_PATTERNS[process],
                }
            )
        if is_public_bind(local):
            public_services.append(item)
        else:
            loopback_services.append(item)

    return {
        "public_bind_count": len(public_services),
        "loopback_bind_count": len(loopback_services),
        "public_services": public_services,
        "loopback_services": loopback_services,
        "desktop_profile_observations": desktop_observations,
    }


def parse_firewall_posture(snapshot_dir: Path, fail2ban_enabled: bool) -> dict[str, object]:
    nft_body = strip_headers(read_text(snapshot_dir / "nft-list-ruleset.txt"))
    ufw_body = strip_headers(read_text(snapshot_dir / "ufw-status.txt"))
    iptables_body = strip_headers(read_text(snapshot_dir / "iptables-save.txt"))

    nft_has_default_deny = bool(re.search(r"chain\s+input\s*\{[^}]*policy\s+(drop|reject)", nft_body, re.IGNORECASE | re.DOTALL))
    iptables_default_deny = bool(re.search(r"^:INPUT\s+(DROP|REJECT)\b", iptables_body, re.IGNORECASE | re.MULTILINE))
    ufw_default_deny = "default: deny (incoming)" in ufw_body.lower()
    docker_managed_rules_present = any(token in f"{nft_body}\n{iptables_body}".lower() for token in ("docker", "docker-user", "docker-forward"))

    nft_non_docker_rules = [
        line for line in nft_body.splitlines()
        if line.strip() and "docker" not in line.lower() and "table ip6 filter" not in line.lower()
    ]
    iptables_non_docker_rules = [
        line for line in iptables_body.splitlines()
        if line.strip() and "docker" not in line.lower()
    ]
    base_firewall_detected = any(
        [
            nft_has_default_deny,
            iptables_default_deny,
            ufw_default_deny,
            any(re.search(r"\binput\b", line, re.IGNORECASE) and re.search(r"\b(drop|reject|accept)\b", line, re.IGNORECASE) for line in nft_non_docker_rules),
            any(line.startswith("-A INPUT ") for line in iptables_non_docker_rules),
        ]
    )

    fail2ban_only = fail2ban_enabled and not base_firewall_detected
    if nft_has_default_deny or iptables_default_deny or ufw_default_deny:
        summary = "inbound_default_deny"
    elif fail2ban_only:
        summary = "fail2ban_only"
    elif base_firewall_detected:
        summary = "custom_base_firewall"
    else:
        summary = "no_base_firewall_evidence"

    return {
        "summary": summary,
        "inbound_default_deny": nft_has_default_deny or iptables_default_deny or ufw_default_deny,
        "base_firewall_detected": base_firewall_detected,
        "fail2ban_only": fail2ban_only,
        "docker_managed_rules_present": docker_managed_rules_present,
        "ufw_enabled": "status: active" in ufw_body.lower(),
        "nftables_rules_present": bool(nft_body),
        "iptables_rules_present": bool(iptables_body),
    }


def parse_privileged_groups(snapshot_dir: Path) -> dict[str, object]:
    meta = read_text(snapshot_dir / "meta.txt")
    collector_user = parse_meta(meta).get("collector_user", "")
    groups = []
    match = re.search(r"groups=([^\n]+)", collector_user)
    if match:
        for token in match.group(1).split(","):
            token = token.strip()
            group_match = re.search(r"\(([^)]+)\)", token)
            if group_match:
                groups.append(group_match.group(1))
    root_equivalent = [group for group in groups if group in {"sudo", "docker", "wheel"}]
    name_match = COLLECTOR_USER_RE.search(collector_user)
    return {
        "collector_user": name_match.group("name") if name_match else None,
        "collector_user_groups": groups,
        "root_equivalent_groups": root_equivalent,
    }


def parse_accounts(snapshot_dir: Path) -> dict[str, dict[str, object]]:
    """Local accounts as name -> uid and login shell."""
    accounts: dict[str, dict[str, object]] = {}
    for line in strip_headers(read_text(snapshot_dir / "passwd-users.txt")).splitlines():
        match = PASSWD_ENTRY_RE.match(line.strip())
        if not match:
            continue
        uid = int(match.group("uid"))
        accounts[match.group("name")] = {
            "uid": uid,
            "shell": match.group("shell"),
            "uid_zero": uid == 0,
        }
    return accounts


@dataclass
class ArtifactBody:
    """An artifact's payload alongside the health verdict for its collection."""

    present: bool
    body: str
    missing_tool: str | None
    classification: str
    reason: str
    exit_code: int | None

    @property
    def collected(self) -> bool:
        """Whether the payload may be read as evidence.

        A file that exists is not the same as a collection that worked: a docker
        CLI that cannot reach its daemon writes an error and exits nonzero, and
        reading that as an empty inventory would turn a failure into a
        reassuring answer.
        """
        return self.classification in COLLECTED_CLASSIFICATIONS


def read_artifact(
    snapshot_dir: Path, name: str, health: dict[str, ArtifactHealth]
) -> ArtifactBody:
    item = health[name]
    body = strip_headers(read_text(snapshot_dir / name)) if item.present else ""
    return ArtifactBody(
        present=item.present,
        body=body,
        missing_tool=item.missing_tool,
        classification=item.classification,
        reason=item.reason,
        exit_code=item.exit_code,
    )


def resolve_count(total: int | None, listed: int) -> tuple[int, bool, bool]:
    """Reconcile a recorded total with a bounded listing.

    Returns the count to report, whether it is the true total, and whether the
    listing was truncated. Without a recorded total, a listing that reaches the
    collector's bound is assumed truncated rather than complete.
    """
    if total is None:
        return listed, False, listed >= BOUNDED_LISTING_LIMIT
    return total, True, total > listed


def split_sections(body: str) -> dict[str, list[str]]:
    """Split a body on its "# <name>" marker lines.

    Lines before the first marker land under "". Markers are the collector's own,
    so a body that has none - a missing-tool marker, an empty result - still
    reduces to a single section rather than an error.
    """
    sections: dict[str, list[str]] = {"": []}
    current = ""
    for line in body.splitlines():
        marker = SECTION_MARKER_RE.match(line.strip())
        if marker:
            current = marker.group("name")
            sections.setdefault(current, [])
            continue
        sections[current].append(line)
    return sections


def parse_key_values(lines: Iterable[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in lines:
        match = KEY_VALUE_RE.match(line.strip())
        if match:
            values[match.group("key")] = match.group("value").strip()
    return values


def unavailable_reason(artifact: ArtifactBody) -> str | None:
    if artifact.collected:
        return None
    if not artifact.present:
        return "artifact not collected by the snapshot's collector version"
    if artifact.missing_tool:
        return f"tool not installed on the host: {artifact.missing_tool}"
    exit_code = f" (exit {artifact.exit_code})" if artifact.exit_code is not None else ""
    return f"collection failed: {artifact.reason}{exit_code}"


def parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value.strip())
    except ValueError:
        return None


def published_port_is_public(mapping: str) -> bool:
    """Report whether a docker port mapping publishes beyond the loopback."""
    host_side = mapping.split("->", 1)[0].strip()
    if ":" not in host_side:
        return False
    host = host_side.rsplit(":", 1)[0].strip("[]")
    return not (host in {"127.0.0.1", "::1", "localhost"} or host.startswith("127."))


def listing_rows(artifact: ArtifactBody, section: str) -> tuple[list[str], int | None]:
    """Return a listing's rows and the total the collector counted for it."""
    sections = split_sections(artifact.body)
    rows = sections[section] if section in sections else sections[""]
    totals = parse_key_values(sections.get("", []))
    return rows, parse_int(totals.get(f"total_{section}"))


def parse_containers(
    snapshot_dir: Path, health: dict[str, ArtifactHealth]
) -> dict[str, object]:
    ps_artifact = read_artifact(snapshot_dir, "docker-ps.txt", health)
    images_artifact = read_artifact(snapshot_dir, "docker-images.txt", health)

    containers: list[dict[str, object]] = []
    public_ports: list[str] = []
    running_count = 0
    container_rows, container_total = ([], None)
    image_rows, image_total = ([], None)
    if ps_artifact.collected:
        container_rows, container_total = listing_rows(ps_artifact, "containers")
        for line in container_rows:
            if not line.strip():
                continue
            fields = line.split("\t")
            if len(fields) < 2:
                continue
            name, image = fields[0].strip(), fields[1].strip()
            status = fields[2].strip() if len(fields) > 2 else ""
            ports_field = fields[3].strip() if len(fields) > 3 else ""
            created = fields[4].strip() if len(fields) > 4 else ""
            ports = [port.strip() for port in ports_field.split(",") if port.strip()]
            if status.lower().startswith("up"):
                running_count += 1
            public_ports.extend(port for port in ports if published_port_is_public(port))
            containers.append(
                {
                    "name": name,
                    "image": image,
                    "status": status,
                    "ports": ports,
                    "created": created,
                }
            )

    images: list[dict[str, str]] = []
    if images_artifact.collected:
        image_rows, image_total = listing_rows(images_artifact, "images")
        for line in image_rows:
            if not line.strip():
                continue
            fields = [field.strip() for field in line.split("\t")]
            if len(fields) < 2:
                continue
            images.append(
                {
                    "repository": fields[0],
                    "tag": fields[1],
                    "image_id": fields[2] if len(fields) > 2 else "",
                    "size": fields[3] if len(fields) > 3 else "",
                }
            )

    # A count of zero from a failed collection would read as "no containers",
    # so an unavailable inventory reports no count at all.
    container_count: int | None
    image_count: int | None
    if ps_artifact.collected:
        container_count, container_count_is_total, containers_truncated = resolve_count(
            container_total, len(containers)
        )
    else:
        container_count, container_count_is_total, containers_truncated = None, False, False
    if images_artifact.collected:
        image_count, image_count_is_total, images_truncated = resolve_count(
            image_total, len(images)
        )
    else:
        image_count, image_count_is_total, images_truncated = None, False, False

    return {
        "collected": ps_artifact.collected,
        "docker_cli_present": ps_artifact.missing_tool is None if ps_artifact.present else None,
        "unavailable_reason": unavailable_reason(ps_artifact),
        "container_count": container_count,
        "container_count_is_total": container_count_is_total,
        "listed_container_count": len(containers),
        "containers_truncated": containers_truncated,
        # Counted over the listed containers, so a lower bound once truncated.
        "running_container_count": running_count,
        "containers": containers,
        "publicly_published_ports": sorted(set(public_ports)),
        "images_collected": images_artifact.collected,
        "images_unavailable_reason": unavailable_reason(images_artifact),
        "image_count": image_count,
        "image_count_is_total": image_count_is_total,
        "listed_image_count": len(images),
        "images_truncated": images_truncated,
        "images": images,
    }


def parse_patch_state(
    snapshot_dir: Path, health: dict[str, ArtifactHealth]
) -> dict[str, object]:
    uptime_artifact = read_artifact(snapshot_dir, "uptime.txt", health)
    reboot_artifact = read_artifact(snapshot_dir, "reboot-required.txt", health)
    apt_artifact = read_artifact(snapshot_dir, "apt-upgradable.txt", health)

    boot_time = None
    uptime_text = None
    if uptime_artifact.collected:
        lines = [line for line in uptime_artifact.body.splitlines() if line.strip()]
        values = parse_key_values(lines)
        boot_time = values.get("boot_time") or None
        remaining = [line.strip() for line in lines if not KEY_VALUE_RE.match(line.strip())]
        uptime_text = remaining[0] if remaining else None

    reboot_required: bool | None = None
    reboot_packages: list[str] = []
    if reboot_artifact.collected:
        sections = split_sections(reboot_artifact.body)
        values = parse_key_values(sections.get("", []))
        if "reboot_required" in values:
            reboot_required = values["reboot_required"].lower() == "yes"
        reboot_packages = [
            line.strip() for line in sections.get("reboot_required_packages", []) if line.strip()
        ]

    pending_upgrades: list[dict[str, str]] = []
    listed_security_count = 0
    unattended_enabled = None
    unattended_active = None
    total_upgradable: int | None = None
    total_security: int | None = None
    if apt_artifact.collected:
        sections = split_sections(apt_artifact.body)
        values = parse_key_values(sections.get("", []))
        unattended_enabled = values.get("unattended_upgrades_enabled")
        unattended_active = values.get("unattended_upgrades_active")
        total_upgradable = parse_int(values.get("total_upgradable"))
        total_security = parse_int(values.get("total_security_upgradable"))
        for line in sections.get("upgradable", []):
            match = APT_UPGRADABLE_RE.match(line.strip())
            if not match:
                continue
            suite = match.group("suite")
            if "-security" in suite:
                listed_security_count += 1
            pending_upgrades.append({"package": match.group("package"), "suite": suite})

    # apt sorts by package name, so the security updates may sit entirely past
    # the listing's boundary. The counts the collector took over the whole
    # output are authoritative; the listed counts are only a lower bound.
    upgrade_count, counts_are_totals, upgrades_truncated = resolve_count(
        total_upgradable, len(pending_upgrades)
    )
    security_count = total_security if total_security is not None else listed_security_count

    if not apt_artifact.collected:
        upgrade_count = None
        security_count = None
        counts_are_totals = False
        upgrades_truncated = False

    return {
        "uptime_collected": uptime_artifact.collected,
        "boot_time": boot_time,
        "uptime_text": uptime_text,
        "reboot_state_collected": reboot_artifact.collected,
        "reboot_required": reboot_required,
        "reboot_required_packages": reboot_packages,
        "apt_collected": apt_artifact.collected,
        "pending_upgrade_count": upgrade_count,
        "pending_security_upgrade_count": security_count,
        "pending_upgrade_counts_are_totals": counts_are_totals,
        "listed_upgrade_count": len(pending_upgrades),
        "pending_upgrades_truncated": upgrades_truncated,
        "pending_upgrades": pending_upgrades[:MAX_LISTED_UPGRADES],
        "unattended_upgrades_enabled": unattended_enabled,
        "unattended_upgrades_active": unattended_active,
        "unavailable_reason": unavailable_reason(apt_artifact),
    }


def parse_authorized_keys(
    snapshot_dir: Path, health: dict[str, ArtifactHealth]
) -> dict[str, object]:
    artifact = read_artifact(snapshot_dir, "authorized-keys.txt", health)
    result: dict[str, object] = {
        "collected": artifact.collected,
        "unavailable_reason": unavailable_reason(artifact),
        "path": None,
        "file_present": None,
        "mode": None,
        "owner": None,
        "size": None,
        "mtime": None,
        "key_count": 0,
        "keys": [],
    }
    if not artifact.collected:
        return result

    sections = split_sections(artifact.body)
    head_lines = sections.get("", [])
    values = parse_key_values(head_lines)
    result["path"] = values.get("path")
    if "authorized_keys_present" in values:
        result["file_present"] = values["authorized_keys_present"].lower() == "yes"
    for line in head_lines:
        stripped = line.strip()
        for field in STAT_FIELD_RE.finditer(stripped):
            result[field.group("key")] = field.group("value")
        mtime = STAT_MTIME_RE.search(stripped)
        if mtime:
            result["mtime"] = mtime.group("value").strip()

    keys: list[dict[str, object]] = []
    for line in sections.get("fingerprints", []):
        match = SSH_FINGERPRINT_RE.match(line.strip())
        if not match:
            continue
        keys.append(
            {
                "bits": int(match.group("bits")),
                "fingerprint": match.group("fingerprint"),
                "comment": match.group("comment"),
                "type": match.group("type").upper(),
            }
        )
    result["keys"] = keys
    result["key_count"] = len(keys)
    return result


def legacy_authorized_keys(authorized_keys: dict[str, object]) -> list[dict[str, object]]:
    """Keys whose type or length is weak enough to be worth naming on its own."""
    legacy = []
    for key in authorized_keys.get("keys", []):  # type: ignore[union-attr]
        key_type = str(key.get("type", "")).lower()
        bits = key.get("bits")
        if key_type in LEGACY_KEY_TYPES:
            legacy.append(key)
        elif key_type == "rsa" and isinstance(bits, int) and bits < MIN_MODERN_RSA_BITS:
            legacy.append(key)
    return legacy


def parse_journal_coverage(
    snapshot_dir: Path, health: dict[str, ArtifactHealth], requested_since: str
) -> dict[str, object]:
    artifact = read_artifact(snapshot_dir, "journal-coverage.txt", health)
    non_evidence_note = (
        "An empty journal result for a period outside the retained range is not "
        "evidence that nothing happened."
    )
    if not artifact.collected:
        return {
            "collected": False,
            "unavailable_reason": unavailable_reason(artifact),
            "requested_since": requested_since,
            "earliest_retained": None,
            "disk_usage": None,
            "boot_count": None,
            "statement": (
                f"Journal artifacts cover the window requested with --since {requested_since!r}. "
                "Journal retention was not recorded in this snapshot, so an empty result cannot "
                f"be told apart from a period journald no longer holds. {non_evidence_note}"
            ),
        }

    sections = split_sections(artifact.body)
    earliest = None
    for line in sections.get("earliest_retained", []):
        stripped = line.strip()
        if not stripped:
            continue
        begins = JOURNAL_BEGINS_RE.search(stripped)
        if begins:
            earliest = begins.group("value").strip()
            break
        timestamp = JOURNAL_TIMESTAMP_RE.match(stripped)
        if timestamp:
            earliest = timestamp.group("value")
            break

    disk_usage = next(
        (line.strip() for line in sections.get("disk_usage", []) if line.strip()), None
    )
    boot_lines = [line for line in sections.get("boots", []) if BOOT_ID_RE.search(line)]

    retained = (
        f"journald retains entries from {earliest}"
        if earliest
        else "The earliest retained journal entry could not be parsed"
    )
    statement = (
        f"Journal artifacts cover the window requested with --since {requested_since!r}. "
        f"{retained}. {non_evidence_note}"
    )

    return {
        "collected": True,
        "unavailable_reason": None,
        "requested_since": requested_since,
        "earliest_retained": earliest,
        "disk_usage": disk_usage,
        "boot_count": len(boot_lines),
        "statement": statement,
    }


def parse_systemd_etc_units(
    snapshot_dir: Path, health: dict[str, ArtifactHealth]
) -> dict[str, object]:
    artifact = read_artifact(snapshot_dir, "systemd-etc-ls.txt", health)
    symlinks: list[dict[str, str]] = []
    regular_files = 0
    untyped_entries = 0

    if not artifact.collected:
        return {
            "collected": False,
            "unavailable_reason": unavailable_reason(artifact),
            "entry_count": None,
            "regular_file_count": None,
            "symlink_count": None,
            "records_symlinks": False,
            "enabled_unit_symlinks": [],
        }

    for line in artifact.body.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = SYSTEMD_ENTRY_RE.match(stripped)
        if match:
            if match.group("type") == "l":
                symlinks.append(
                    {
                        "mtime": match.group("mtime"),
                        "path": match.group("path"),
                        "target": (match.group("target") or "").strip(),
                    }
                )
            else:
                regular_files += 1
            continue
        if SYSTEMD_LEGACY_ENTRY_RE.match(stripped):
            untyped_entries += 1

    return {
        "collected": True,
        "unavailable_reason": None,
        "entry_count": len(symlinks) + regular_files + untyped_entries,
        "regular_file_count": regular_files,
        "symlink_count": len(symlinks),
        # Older snapshots listed regular files only, so their listing cannot be
        # read as evidence that no unit is enabled by symlink.
        "records_symlinks": untyped_entries == 0,
        "enabled_unit_symlinks": symlinks,
    }


def build_findings(
    ssh_summary: dict[str, object],
    sshd_effective_config: dict[str, object],
    listening_services: dict[str, object],
    firewall_posture: dict[str, object],
    privileged_groups: dict[str, object],
    patch_state: dict[str, object],
    authorized_keys: dict[str, object],
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    effective = sshd_effective_config["effective_values"]

    if effective.get("PasswordAuthentication") not in {None, "no"}:
        findings.append(
            {
                "severity": "medium",
                "title": "SSH password authentication is enabled or unspecified",
                "evidence": "Effective PasswordAuthentication is not 'no'.",
                "recommendation": "Confirm the intended SSH auth policy across sshd_config and drop-ins.",
            }
        )
    if effective.get("PermitRootLogin") not in {None, "no"}:
        findings.append(
            {
                "severity": "medium",
                "title": "SSH root login is not explicitly disabled",
                "evidence": "Effective PermitRootLogin is not 'no'.",
                "recommendation": "Set PermitRootLogin no unless there is a documented operational need.",
            }
        )
    if listening_services["desktop_profile_observations"]:
        findings.append(
            {
                "severity": "low",
                "title": "Desktop-oriented services are present on a VPS profile",
                "evidence": "Detected services typically associated with workstation installs.",
                "recommendation": "Review whether mDNS, printing, or wireless services should remain installed on this host.",
            }
        )
    if firewall_posture["fail2ban_only"]:
        findings.append(
            {
                "severity": "low",
                "title": "Firewall posture appears to rely on fail2ban without a base inbound policy",
                "evidence": "No default-deny base firewall was detected outside Docker-managed rules.",
                "recommendation": "Consider a host or provider-level inbound allowlist/deny policy in addition to fail2ban.",
            }
        )
    if privileged_groups["root_equivalent_groups"]:
        findings.append(
            {
                "severity": "low",
                "title": "Collector user belongs to root-equivalent groups",
                "evidence": "Collector user has membership in privileged local groups.",
                "recommendation": "Review whether sudo/docker-equivalent group membership is still necessary.",
            }
        )
    if patch_state["reboot_required"]:
        findings.append(
            {
                "severity": "low",
                "title": "The host is running software it has not rebooted into",
                "evidence": "/var/run/reboot-required is present on the host.",
                "recommendation": "Schedule a reboot so kernel and library updates take effect.",
            }
        )
    pending_security = patch_state["pending_security_upgrade_count"]
    if isinstance(pending_security, int) and pending_security > 0:
        # Without the collector's own totals the count comes from a bounded
        # listing, so it can only be stated as a lower bound.
        counted = (
            f"{pending_security}"
            if patch_state["pending_upgrade_counts_are_totals"]
            else f"at least {pending_security}"
        )
        findings.append(
            {
                "severity": "low",
                "title": "Security updates are pending",
                "evidence": f"{counted} upgradable packages come from a -security suite.",
                "recommendation": "Apply pending security updates, or confirm unattended-upgrades is doing so.",
            }
        )
    legacy_keys = legacy_authorized_keys(authorized_keys)
    if legacy_keys:
        described = ", ".join(f"{key['type']} {key['bits']}-bit" for key in legacy_keys)
        findings.append(
            {
                "severity": "low",
                "title": "authorized_keys contains a legacy key type or length",
                "evidence": f"Accepted keys include {described}.",
                "recommendation": "Replace legacy keys with ed25519 or RSA of at least 3072 bits.",
            }
        )
    if ssh_summary["accepted_login_count"] == 0 and ssh_summary["failed_auth_count"]:
        findings.append(
            {
                "severity": "info",
                "title": "SSH noise without accepted logins",
                "evidence": "Failed authentication activity was observed without an accepted login in the reduced summary.",
                "recommendation": "Continue routine monitoring; prioritize accepted-login review when present.",
            }
        )
    return findings


def artifact_collected(health: dict[str, ArtifactHealth], name: str) -> bool:
    return health[name].classification in COLLECTED_CLASSIFICATIONS


def collect_baseline_evidence(
    snapshot_dir: Path,
    health: dict[str, ArtifactHealth],
    ssh_summary: dict[str, object],
    listening_services: dict[str, object],
    containers: dict[str, object],
    authorized_keys: dict[str, object],
    privileged_groups: dict[str, object],
) -> Evidence:
    """Gather what a baseline reads, together with what the snapshot cannot say.

    Every observation carries its own availability, because a baseline over an
    artifact the snapshot never collected has to report that it could not be
    evaluated rather than that nothing was out of place.
    """
    # A log that failed halfway is still readable, and the ssh_summary counters
    # read it. A baseline must not: an event from a partially written artifact
    # would either raise a violation the host never saw, or let a failed log
    # stand in for a clean comparison. The baseline reads the artifacts that
    # collected cleanly, and says so when the others held events too.
    ssh_logs_collected = [name for name in SSH_LOG_ARTIFACTS if artifact_collected(health, name)]
    ssh_logs_failed = [name for name in SSH_LOG_ARTIFACTS if name not in ssh_logs_collected]
    collected_logins = [
        login
        for login in ssh_summary["accepted_logins"]  # type: ignore[union-attr]
        if login.get("source_artifact") in ssh_logs_collected
    ]
    accepted_logins = Observation(
        items=collected_logins,
        available=bool(ssh_logs_collected),
        unavailable_reason=(
            None
            if ssh_logs_collected
            else "no SSH log artifact was collected, so accepted logins are unknown"
        ),
        lower_bound_note=(
            f"{', '.join(ssh_logs_failed)} did not collect cleanly, so logins recorded "
            "only there were not compared"
            if ssh_logs_collected and ssh_logs_failed
            else None
        ),
    )

    keys = list(authorized_keys["keys"])  # type: ignore[arg-type]
    key_listing_truncated = len(keys) >= AUTHORIZED_KEY_LISTING_LIMIT
    authorized_key_observation = Observation(
        items=keys,
        available=bool(authorized_keys["collected"]),
        unavailable_reason=authorized_keys["unavailable_reason"],  # type: ignore[arg-type]
        lower_bound_note=(
            f"the key listing reached the collector's bound of "
            f"{AUTHORIZED_KEY_LISTING_LIMIT} lines, so keys past it were not compared"
            if key_listing_truncated
            else None
        ),
    )

    listening_collected = artifact_collected(health, "ss-listening.txt")
    services = [
        {**service, "exposure": "public"}
        for service in listening_services["public_services"]  # type: ignore[union-attr]
    ] + [
        {**service, "exposure": "loopback"}
        for service in listening_services["loopback_services"]  # type: ignore[union-attr]
    ]
    listening_observation = Observation(
        items=services,
        available=listening_collected,
        unavailable_reason=(
            None if listening_collected else unavailable_reason(read_artifact(snapshot_dir, "ss-listening.txt", health))
        ),
    )

    container_observation = Observation(
        items=list(containers["containers"]),  # type: ignore[arg-type]
        available=bool(containers["collected"]),
        unavailable_reason=containers["unavailable_reason"],  # type: ignore[arg-type]
        lower_bound_note=(
            "the container listing was truncated, so containers past it were not compared"
            if containers["containers_truncated"]
            else None
        ),
    )

    accounts_collected = artifact_collected(health, "passwd-users.txt")
    interactive = [
        {"name": name, **values}
        for name, values in sorted(parse_accounts(snapshot_dir).items())
        if str(values["shell"]) not in NON_INTERACTIVE_SHELLS
    ]
    interactive_observation = Observation(
        items=interactive,
        available=accounts_collected,
        unavailable_reason=(
            None
            if accounts_collected
            else unavailable_reason(read_artifact(snapshot_dir, "passwd-users.txt", health))
        ),
    )

    collector_user = privileged_groups["collector_user"]
    groups = [
        group
        for group in privileged_groups["collector_user_groups"]  # type: ignore[union-attr]
        if group in ROOT_EQUIVALENT_GROUPS
    ]
    privileged_observation = Observation(
        items=(
            [{"name": collector_user, "groups": groups}] if collector_user and groups else []
        ),
        available=bool(collector_user),
        unavailable_reason=(
            None
            if collector_user
            else "meta.txt records no collector user, so no group membership is known"
        ),
        # The snapshot records group membership for the collector user alone. It
        # never enumerates /etc/group, so it cannot speak for other accounts.
        lower_bound_note=(
            "the snapshot records group membership for the collector user only, so "
            "other accounts were not compared"
        ),
    )

    return Evidence(
        accepted_logins=accepted_logins,
        authorized_keys=authorized_key_observation,
        listening_services=listening_observation,
        containers=container_observation,
        interactive_accounts=interactive_observation,
        privileged_accounts=privileged_observation,
    )


def reduce_snapshot(snapshot_dir: Path, policy: Policy | None = None) -> dict[str, object]:
    status_map = parse_collection_status(read_text(snapshot_dir / "collection-status.txt"))
    health = [classify_artifact(snapshot_dir, name, status_map) for name in KNOWN_ARTIFACTS]
    health_by_name = {item.name: item for item in health}
    meta = parse_meta(read_text(snapshot_dir / "meta.txt"))
    fail2ban, fail2ban_banned_sources = parse_fail2ban(snapshot_dir)
    ssh_summary = parse_ssh_summary(snapshot_dir, fail2ban_banned_sources)
    sshd_effective_config = parse_sshd_effective_config(snapshot_dir)
    listening_services = parse_listening_services(snapshot_dir)
    firewall_posture = parse_firewall_posture(snapshot_dir, bool(fail2ban.get("enabled")))
    privileged_groups = parse_privileged_groups(snapshot_dir)
    containers = parse_containers(snapshot_dir, health_by_name)
    patch_state = parse_patch_state(snapshot_dir, health_by_name)
    authorized_keys = parse_authorized_keys(snapshot_dir, health_by_name)
    systemd_etc_units = parse_systemd_etc_units(snapshot_dir, health_by_name)
    # Snapshots taken before --since existed carry no spec and used seven days.
    journal_since = meta.get("journal_since") or DEFAULT_JOURNAL_SINCE
    journal_coverage = parse_journal_coverage(snapshot_dir, health_by_name, journal_since)

    findings = build_findings(
        ssh_summary=ssh_summary,
        sshd_effective_config=sshd_effective_config,
        listening_services=listening_services,
        firewall_posture=firewall_posture,
        privileged_groups=privileged_groups,
        patch_state=patch_state,
        authorized_keys=authorized_keys,
    )

    if policy is None:
        policy_baseline = no_policy_summary()
    else:
        evidence = collect_baseline_evidence(
            snapshot_dir,
            health_by_name,
            ssh_summary,
            listening_services,
            containers,
            authorized_keys,
            privileged_groups,
        )
        policy_findings, policy_baseline = evaluate(policy, evidence)
        findings.extend(policy_findings)

    summary = {
        PROFILE_FIELD: PRIVATE_REDUCED,
        "snapshot": {
            "host": meta.get("host"),
            "date_utc": meta.get("date_utc"),
            "time_range": f"since {journal_since}",
            "journal_since": journal_since,
            "snapshot_version": meta.get("snapshot_version"),
        },
        "collection_health": {
            "artifacts": [
                {
                    "name": item.name,
                    "required": item.required,
                    "present": item.present,
                    "exit_code": item.exit_code,
                    "classification": item.classification,
                    "reason": item.reason,
                    **({"wrapper_exit_mismatch": True} if item.wrapper_exit_mismatch else {}),
                    **({"missing_tool": item.missing_tool} if item.missing_tool else {}),
                }
                for item in health
            ],
            "classification_counts": dict(Counter(item.classification for item in health)),
        },
        "ssh_summary": ssh_summary,
        "ssh": {
            "accepted_login_count": ssh_summary["accepted_login_count"],
            "failed_login_count": ssh_summary["failed_auth_count"],
            "invalid_user_count": ssh_summary["invalid_user_count"],
            "preauth_noise_count": ssh_summary["preauth_disconnect_count"],
            "unique_source_ip_count": ssh_summary["unique_source_address_count"],
            "top_usernames": ssh_summary["top_targeted_usernames"],
            "top_source_ips": ssh_summary["top_source_addresses"],
        },
        "fail2ban": fail2ban,
        "sshd_effective_config": sshd_effective_config,
        "listening_services": listening_services,
        "firewall_posture": firewall_posture,
        "privileged_groups": privileged_groups,
        "containers": containers,
        "patch_state": patch_state,
        "authorized_keys": authorized_keys,
        "systemd_etc_units": systemd_etc_units,
        "journal_coverage": journal_coverage,
        "policy_baseline": policy_baseline,
        "findings": findings,
    }
    return summary


def write_json(path: Path, payload: dict[str, object]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reduce a Kunadonokami snapshot into compact JSON artifacts.")
    parser.add_argument("snapshot_dir", type=Path, help="Path to the extracted snapshot directory")
    parser.add_argument(
        "--output",
        type=Path,
        help=(
            "Write JSON to this file. Defaults to <snapshot_dir>/reduced-security-summary.json, "
            "or <snapshot_dir>/agent-security-summary.json under --profile agent"
        ),
    )
    parser.add_argument(
        "--policy",
        type=Path,
        help=(
            "Compare the snapshot against this baseline policy file. Without it no "
            "baseline is applied, and the summary says so."
        ),
    )
    parser.add_argument(
        "--profile",
        choices=("private", "agent"),
        default="private",
        help=(
            "Which artifact profile to write. 'private' (the default) quotes the host's "
            "own names, addresses, and fingerprints and is as sensitive as the snapshot. "
            "'agent' pseudonymises them for a session the owner does not control. See "
            "docs/artifact-profiles.md."
        ),
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    policy = None
    if args.policy is not None:
        try:
            policy = load_policy(args.policy)
        except PolicyError as error:
            print(f"error: {error}", file=sys.stderr)
            return 2

    snapshot_dir = args.snapshot_dir.resolve()
    summary = reduce_snapshot(snapshot_dir, policy=policy)
    # The two profiles get their own filenames. One overwriting the other in
    # place would leave the owner unable to tell which document they are holding.
    default_name = "reduced-security-summary.json"
    if args.profile == "agent":
        summary = sanitize_document(summary)
        default_name = "agent-security-summary.json"
    output_path = args.output or (snapshot_dir / default_name)
    write_json(output_path, summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
