#!/usr/bin/env python3
"""Compare a snapshot against a baseline the host's owner states in a policy file.

The policy says what is expected: which addresses accepted logins come from,
which keys the host accepts, which services listen, which containers exist,
which accounts can log in. Anything outside those lists becomes a finding that
names it, at the severity the policy assigns.

A baseline never turns an absence of evidence into a pass. A section whose
artifact was not collected is reported as undetermined, not as clean, and a
section read from a truncated listing states its clean result as a lower bound
over the listed portion only.

The policy is read by the small parser below rather than by a YAML library: the
repository is stdlib-only, and the subset a policy needs - nested maps, lists of
scalars, lists of maps, scalars - is small enough to parse strictly. Anything
outside the subset is rejected with the line that caused it rather than guessed
at.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path


class PolicyError(Exception):
    """A policy file that cannot be read as the restricted subset accepted here."""


SEVERITY_LEVELS = ("info", "low", "medium", "high", "critical")

# Severity names and their defaults. The first five are the vocabulary
# policies/example-policy.yml already declared; the rest name the comparisons
# added with the baseline sections.
DEFAULT_SEVERITIES = {
    "accepted_login_from_unknown_ip": "high",
    "password_authentication_enabled": "high",
    "root_login_enabled": "high",
    "unknown_public_listening_service": "medium",
    "high_volume_preauth_noise_only": "info",
    "unknown_loopback_listening_service": "low",
    "unknown_authorized_key": "high",
    "unknown_container": "medium",
    "unknown_interactive_user": "medium",
    "unknown_sudo_user": "high",
}

SECTION_SSH_SOURCES = "ssh.known_source_addresses"
SECTION_KEY_FINGERPRINTS = "ssh.authorized_key_fingerprints"
SECTION_LISTENING = "listening.expected_services"
SECTION_CONTAINERS = "containers.expected"
SECTION_INTERACTIVE_USERS = "accounts.expected_interactive_users"
SECTION_SUDO_USERS = "accounts.expected_sudo_users"

# Baseline keys this reducer evaluates, as policy key -> dotted section name.
# ssh.known_source_networks is an alias: addresses and networks are compared the
# same way, and splitting them is a convenience for whoever writes the file.
EVALUATED_KEYS = {
    ("ssh", "known_source_addresses"): SECTION_SSH_SOURCES,
    ("ssh", "known_source_networks"): SECTION_SSH_SOURCES,
    ("ssh", "authorized_key_fingerprints"): SECTION_KEY_FINGERPRINTS,
    ("listening", "expected_services"): SECTION_LISTENING,
    ("containers", "expected"): SECTION_CONTAINERS,
    ("accounts", "expected_interactive_users"): SECTION_INTERACTIVE_USERS,
    ("accounts", "expected_sudo_users"): SECTION_SUDO_USERS,
}

# Keys a policy may carry that state an intention for a human reader or for
# another stage. They are recognised so that they are not reported as typos, and
# reported as declared-but-not-evaluated so that nobody reads them as enforced.
DECLARATIVE_KEYS = {
    "ssh": {
        "expected_public_port",
        "permit_password_authentication",
        "permit_root_login",
        "allowed_interactive_users",
    },
    "noise_handling": {
        "collapse_preauth",
        "max_raw_lines_for_ai_review",
        "summarize_repeated_ips",
    },
    "review": {
        "require_human_approval_for_all_actions",
        "allow_autonomous_remediation",
        "allow_vps_shell_access_for_agent",
        "allow_sudo_for_agent",
    },
}

NON_INTERACTIVE_SHELLS = frozenset(
    {"", "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/dev/null"}
)

ROOT_EQUIVALENT_GROUPS = frozenset({"sudo", "wheel", "docker", "admin"})

# ssh-keygen -lf output is bounded by the collector at this many lines, so a key
# listing that reaches it cannot speak for the rest of the file.
AUTHORIZED_KEY_LISTING_LIMIT = 100

NO_POLICY_STATEMENT = (
    "No policy baseline was supplied, so nothing in this summary was compared "
    "against an expected baseline. The absence of baseline findings here is not "
    "evidence that the host matches one."
)


# ---------------------------------------------------------------------------
# Policy file parsing
# ---------------------------------------------------------------------------

# A key separator is a colon followed by whitespace or by the end of the line,
# which is what keeps an IPv6 address such as "fe80::1" a scalar.
KEY_RE = re.compile(r"^(?P<key>[A-Za-z_][A-Za-z0-9_.-]*):(?:[ \t]+(?P<rest>\S.*))?$")
INT_RE = re.compile(r"^-?\d+$")


@dataclass
class _Line:
    number: int
    indent: int
    content: str


def _where(filename: str, line: _Line, message: str) -> str:
    return f"{filename}:{line.number}: {message}"


def _strip_comment(raw: str) -> str:
    """Drop a trailing comment, leaving a '#' that sits inside a quoted value."""
    quote = ""
    for position, character in enumerate(raw):
        if quote:
            if character == quote:
                quote = ""
            continue
        if character in "\"'":
            quote = character
            continue
        if character == "#" and (position == 0 or raw[position - 1] in " \t"):
            return raw[:position]
    return raw


def _tokenize(text: str, filename: str) -> list[_Line]:
    """Split the file into indented content lines.

    A list marker is split off its item, so "- proto: tcp" becomes a marker at
    the item's indent and a content line at the column the item starts in. That
    is the same rule YAML applies, and it lets the block parser treat an inline
    item and a continuation line identically.
    """
    lines: list[_Line] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        leading = raw[: len(raw) - len(raw.lstrip())]
        if "\t" in leading:
            raise PolicyError(
                f"{filename}:{number}: indentation uses a tab; use spaces"
            )
        content = _strip_comment(raw)
        if not content.strip():
            continue
        indent = len(content) - len(content.lstrip(" "))
        stripped = content.strip()
        while stripped == "-" or stripped.startswith("- "):
            lines.append(_Line(number, indent, "-"))
            rest = stripped[1:]
            indent += 1 + (len(rest) - len(rest.lstrip(" ")))
            stripped = rest.strip()
            if not stripped:
                break
        if stripped:
            lines.append(_Line(number, indent, stripped))
    return lines


def _scalar(raw: str, line: _Line, filename: str) -> object:
    text = raw.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    if text in {"[]", "{}"}:
        return [] if text == "[]" else {}
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1]
        if "[" in inner or "]" in inner or "{" in inner:
            raise PolicyError(_where(filename, line, "nested inline lists are not supported"))
        return [_scalar(part, line, filename) for part in inner.split(",") if part.strip()]
    if text.startswith(("{", "[")) or text.endswith(("}", "]")):
        raise PolicyError(_where(filename, line, f"unsupported value {text!r}"))
    lowered = text.lower()
    if lowered in {"true", "yes"}:
        return True
    if lowered in {"false", "no"}:
        return False
    if lowered in {"null", "~"}:
        return None
    if INT_RE.match(text):
        return int(text)
    return text


def _parse_block(lines: list[_Line], index: int, indent: int, filename: str) -> tuple[object, int]:
    line = lines[index]
    if line.content == "-":
        return _parse_list(lines, index, indent, filename)
    if KEY_RE.match(line.content):
        return _parse_map(lines, index, indent, filename)
    return _scalar(line.content, line, filename), index + 1


def _parse_map(lines: list[_Line], index: int, indent: int, filename: str) -> tuple[dict, int]:
    result: dict[str, object] = {}
    while index < len(lines) and lines[index].indent == indent:
        line = lines[index]
        match = KEY_RE.match(line.content)
        if not match:
            raise PolicyError(
                _where(filename, line, f"expected 'key: value', found {line.content!r}")
            )
        key = match.group("key")
        if key in result:
            raise PolicyError(_where(filename, line, f"duplicate key {key!r}"))
        rest = match.group("rest")
        index += 1
        if rest is not None:
            result[key] = _scalar(rest, line, filename)
            continue
        opens_block = index < len(lines) and (
            lines[index].indent > indent
            or (lines[index].indent == indent and lines[index].content == "-")
        )
        if opens_block:
            result[key], index = _parse_block(lines, index, lines[index].indent, filename)
        else:
            result[key] = None
    if index < len(lines) and lines[index].indent > indent:
        raise PolicyError(_where(filename, lines[index], "unexpected indentation"))
    return result, index


def _parse_list(lines: list[_Line], index: int, indent: int, filename: str) -> tuple[list, int]:
    items: list[object] = []
    while index < len(lines) and lines[index].indent == indent and lines[index].content == "-":
        marker = lines[index]
        index += 1
        if index >= len(lines) or lines[index].indent <= indent:
            raise PolicyError(_where(filename, marker, "list item has no value"))
        value, index = _parse_block(lines, index, lines[index].indent, filename)
        items.append(value)
    if index < len(lines) and lines[index].indent > indent:
        raise PolicyError(_where(filename, lines[index], "unexpected indentation"))
    return items, index


def parse_policy_document(text: str, filename: str) -> dict[str, object]:
    lines = _tokenize(text, filename)
    if not lines:
        raise PolicyError(f"{filename}: the policy file states no settings")
    if lines[0].indent != 0:
        raise PolicyError(_where(filename, lines[0], "the first setting must not be indented"))
    document, index = _parse_block(lines, 0, 0, filename)
    if index != len(lines):
        raise PolicyError(_where(filename, lines[index], "unexpected indentation"))
    if not isinstance(document, dict):
        raise PolicyError(f"{filename}: the policy must be a mapping of sections")
    return document


# ---------------------------------------------------------------------------
# Policy validation
# ---------------------------------------------------------------------------


@dataclass
class Policy:
    """A validated baseline: what to compare, how severe a mismatch is."""

    path: Path
    severities: dict[str, str]
    sections: dict[str, list]
    warnings: list[str] = field(default_factory=list)
    declared_not_evaluated: list[str] = field(default_factory=list)

    def severity(self, name: str) -> str:
        return self.severities.get(name, DEFAULT_SEVERITIES[name])


def _string_list(value: object, filename: str, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise PolicyError(f"{filename}: {where} must be a list, not {type(value).__name__}")
    items: list[str] = []
    for entry in value:
        if isinstance(entry, (dict, list)):
            raise PolicyError(f"{filename}: {where} must be a list of plain values")
        items.append(str(entry))
    return items


def _mapping_list(
    value: object, filename: str, where: str, allowed: set[str], shorthand: str | None
) -> list[dict[str, str]]:
    """Read a list whose entries are field maps, or scalars when a shorthand exists."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise PolicyError(f"{filename}: {where} must be a list, not {type(value).__name__}")
    entries: list[dict[str, str]] = []
    for entry in value:
        if isinstance(entry, dict):
            unknown = sorted(set(entry) - allowed)
            if unknown:
                raise PolicyError(
                    f"{filename}: {where} entry has unknown field(s) "
                    f"{', '.join(unknown)}; expected {', '.join(sorted(allowed))}"
                )
            fields = {key: str(item) for key, item in entry.items() if item is not None}
            if not fields:
                raise PolicyError(f"{filename}: {where} entry states no fields")
            entries.append(fields)
            continue
        if isinstance(entry, list):
            raise PolicyError(f"{filename}: {where} entry must be a mapping")
        if shorthand is None:
            raise PolicyError(
                f"{filename}: {where} entry must be a mapping of "
                f"{', '.join(sorted(allowed))}"
            )
        entries.append({shorthand: str(entry)})
    return entries


def build_policy(document: dict[str, object], path: Path) -> Policy:
    filename = path.name
    severities: dict[str, str] = {}
    warnings: list[str] = []
    declared: list[str] = []
    sections: dict[str, list] = {}

    raw_severity = document.get("severity")
    if raw_severity is not None:
        if not isinstance(raw_severity, dict):
            raise PolicyError(f"{filename}: severity must be a mapping of name to level")
        for name, level in raw_severity.items():
            if not isinstance(level, str) or level.lower() not in SEVERITY_LEVELS:
                raise PolicyError(
                    f"{filename}: severity {name!r} is {level!r}; expected one of "
                    f"{', '.join(SEVERITY_LEVELS)}"
                )
            if name not in DEFAULT_SEVERITIES:
                warnings.append(
                    f"severity.{name} is not a severity this reducer assigns, so it has no effect"
                )
                continue
            severities[name] = level.lower()

    for top_key, value in document.items():
        if top_key == "severity":
            continue
        known_here = {key for section, key in EVALUATED_KEYS if section == top_key}
        declarative_here = DECLARATIVE_KEYS.get(top_key, set())
        if not known_here and not declarative_here:
            warnings.append(f"{top_key} is not a section this reducer reads, so it has no effect")
            continue
        if value is None:
            continue
        if not isinstance(value, dict):
            raise PolicyError(f"{filename}: {top_key} must be a mapping of settings")
        for key, entry in value.items():
            if key in declarative_here:
                declared.append(f"{top_key}.{key}")
                continue
            if key not in known_here:
                warnings.append(
                    f"{top_key}.{key} is not a baseline this reducer evaluates, "
                    "so it has no effect"
                )
                continue
            section = EVALUATED_KEYS[(top_key, key)]
            where = f"{top_key}.{key}"
            if section == SECTION_LISTENING:
                parsed = _mapping_list(
                    entry, filename, where, {"proto", "port", "process"}, None
                )
            elif section == SECTION_CONTAINERS:
                parsed = _mapping_list(entry, filename, where, {"name", "image"}, "pattern")
            else:
                parsed = _string_list(entry, filename, where)
            sections.setdefault(section, []).extend(parsed)

    return Policy(
        path=path,
        severities=severities,
        sections=sections,
        warnings=warnings,
        declared_not_evaluated=sorted(declared),
    )


def load_policy(path: Path) -> Policy:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise PolicyError(f"{path}: cannot read the policy file: {error}") from error
    return build_policy(parse_policy_document(text, path.name), path)


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------


@dataclass
class Observation:
    """What a snapshot can say about one kind of item.

    An unavailable observation is not an empty one: the section it feeds is
    reported as undetermined. A lower-bound observation lists part of the truth,
    so a violation found in it stands while an absence of violations does not.
    """

    items: list
    available: bool = True
    unavailable_reason: str | None = None
    lower_bound_note: str | None = None


@dataclass
class Evidence:
    accepted_logins: Observation
    authorized_keys: Observation
    listening_services: Observation
    containers: Observation
    interactive_accounts: Observation
    privileged_accounts: Observation


# ---------------------------------------------------------------------------
# Baseline comparison
# ---------------------------------------------------------------------------


def _finding(
    severity: str,
    title: str,
    evidence: str,
    recommendation: str,
    subjects: list[dict[str, str]] | None = None,
) -> dict[str, object]:
    """A baseline finding, naming the concrete items its prose quotes.

    A baseline finding is the one place in the summary that quotes an address, a
    fingerprint, or an account inside free text. Recording those subjects as data
    is what lets the sanitiser pseudonymise them instead of guessing at prose.
    """
    finding: dict[str, object] = {
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "recommendation": recommendation,
        "origin": "policy_baseline",
    }
    if subjects:
        finding["subjects"] = subjects
    return finding


def _source_matches(source: str, expected: list[str]) -> bool:
    """Match a login source against literal entries and CIDR networks."""
    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        address = ipaddress.ip_address(source)
    except ValueError:
        address = None
    for entry in expected:
        candidate = entry.strip()
        if not candidate:
            continue
        if candidate.lower() == source.lower():
            return True
        if address is None:
            continue
        try:
            network = ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            return True
    return False


def _normalize_fingerprint(value: str) -> str:
    """Compare fingerprints as ssh-keygen prints them, with or without the prefix."""
    text = value.strip()
    if text.lower().startswith("sha256:"):
        text = text[len("SHA256:") :]
    return text


def _port_of(local: str) -> str:
    host, _, port = local.rpartition(":")
    return port if host else local


def _service_matches(service: dict, expected: list[dict[str, str]]) -> bool:
    port = _port_of(str(service.get("local", "")))
    proto = str(service.get("proto", "")).lower()
    process = service.get("process")
    for entry in expected:
        if "proto" in entry and entry["proto"].lower() != proto:
            continue
        if "port" in entry and entry["port"] != port:
            continue
        if "process" in entry:
            # A service whose process the snapshot did not record cannot be
            # matched by an entry that names one.
            if process is None or entry["process"] != process:
                continue
        return True
    return False


def _container_matches(container: dict, expected: list[dict[str, str]]) -> bool:
    name = str(container.get("name", ""))
    image = str(container.get("image", ""))
    for entry in expected:
        if "pattern" in entry:
            if fnmatchcase(name, entry["pattern"]) or fnmatchcase(image, entry["pattern"]):
                return True
            continue
        if "name" in entry and not fnmatchcase(name, entry["name"]):
            continue
        if "image" in entry and not fnmatchcase(image, entry["image"]):
            continue
        return True
    return False


def _ssh_source_findings(policy: Policy, expected: list[str], logins: list[dict]) -> list[dict]:
    unexpected: dict[str, list[dict]] = {}
    for login in logins:
        source = str(login.get("source", ""))
        if not source or _source_matches(source, expected):
            continue
        unexpected.setdefault(source, []).append(login)
    findings = []
    for source, items in sorted(unexpected.items()):
        users = sorted({str(item.get("username", "")) for item in items})
        when = sorted(str(item.get("timestamp", "")) for item in items)
        findings.append(
            _finding(
                policy.severity("accepted_login_from_unknown_ip"),
                f"Accepted SSH login from {source}, which the baseline does not list",
                f"{len(items)} accepted login(s) for {', '.join(users)} from {source} "
                f"(first at {when[0]}); {source} is not in "
                f"{SECTION_SSH_SOURCES}.",
                "Confirm the session was yours. Add the address or its network to the "
                "baseline if it is expected, and treat it as unexplained access if it is not.",
                subjects=[{"kind": "ssh_source", "value": source}]
                + [{"kind": "local_account", "value": user} for user in users if user],
            )
        )
    return findings


def _authorized_key_findings(policy: Policy, expected: list[str], keys: list[dict]) -> list[dict]:
    allowed = {_normalize_fingerprint(entry) for entry in expected}
    findings = []
    for key in keys:
        fingerprint = str(key.get("fingerprint", ""))
        if _normalize_fingerprint(fingerprint) in allowed:
            continue
        comment = str(key.get("comment", "")).strip()
        described = f"{key.get('type', 'unknown')} {key.get('bits', '?')}-bit"
        findings.append(
            _finding(
                policy.severity("unknown_authorized_key"),
                f"authorized_keys accepts {fingerprint}, which the baseline does not list",
                f"{fingerprint} ({described}, comment {comment!r}) is accepted by the host "
                f"and is not in {SECTION_KEY_FINGERPRINTS}.",
                "Verify the key against the machine that holds it. Remove it from "
                "authorized_keys if it is not yours, or add its fingerprint to the baseline.",
                subjects=[{"kind": "authorized_key", "value": fingerprint}]
                + ([{"kind": "authorized_key_comment", "value": comment}] if comment else []),
            )
        )
    return findings


def _listening_findings(
    policy: Policy, expected: list[dict[str, str]], services: list[dict]
) -> list[dict]:
    findings = []
    for service in services:
        if _service_matches(service, expected):
            continue
        exposure = service.get("exposure", "public")
        severity_name = (
            "unknown_public_listening_service"
            if exposure == "public"
            else "unknown_loopback_listening_service"
        )
        process = service.get("process") or "an unrecorded process"
        local = service.get("local", "")
        proto = service.get("proto", "")
        findings.append(
            _finding(
                policy.severity(severity_name),
                f"Listening service {proto}/{_port_of(str(local))} ({process}) is outside "
                "the policy baseline",
                f"{proto} {local} is served by {process} on a {exposure} bind and matches "
                f"no entry in {SECTION_LISTENING}.",
                "Identify the service. Add it to the baseline if you put it there, and "
                "close it otherwise.",
                subjects=[{"kind": "listening_service", "value": str(local)}],
            )
        )
    return findings


def _container_findings(
    policy: Policy, expected: list[dict[str, str]], containers: list[dict]
) -> list[dict]:
    findings = []
    for container in containers:
        if _container_matches(container, expected):
            continue
        name = container.get("name", "")
        image = container.get("image", "")
        status = str(container.get("status", "")).strip()
        findings.append(
            _finding(
                policy.severity("unknown_container"),
                f"Container {name} runs {image}, which the baseline does not list",
                f"Container {name!r} from image {image!r} ({status or 'status unrecorded'}) "
                f"matches no entry in {SECTION_CONTAINERS}.",
                "Confirm you started this container. Add it to the baseline if you did, "
                "and inspect it if you did not.",
                subjects=[
                    {"kind": "container", "value": str(name)},
                    {"kind": "image", "value": str(image)},
                ],
            )
        )
    return findings


def _interactive_user_findings(
    policy: Policy, expected: list[str], accounts: list[dict]
) -> list[dict]:
    allowed = {entry.strip() for entry in expected}
    findings = []
    for account in accounts:
        name = str(account.get("name", ""))
        if name in allowed:
            continue
        findings.append(
            _finding(
                policy.severity("unknown_interactive_user"),
                f"Local account {name} can log in and the baseline does not list it",
                f"{name} (uid {account.get('uid')}) has login shell "
                f"{account.get('shell')} and is not in {SECTION_INTERACTIVE_USERS}.",
                "Confirm the account is yours. Remove it or disable its shell if it is not.",
                subjects=[{"kind": "local_account", "value": name}],
            )
        )
    return findings


def _sudo_user_findings(policy: Policy, expected: list[str], accounts: list[dict]) -> list[dict]:
    allowed = {entry.strip() for entry in expected}
    findings = []
    for account in accounts:
        name = str(account.get("name", ""))
        if name in allowed:
            continue
        groups = ", ".join(account.get("groups", []))
        findings.append(
            _finding(
                policy.severity("unknown_sudo_user"),
                f"Account {name} holds root-equivalent group membership the baseline "
                "does not list",
                f"{name} belongs to {groups}, which is root-equivalent, and is not in "
                f"{SECTION_SUDO_USERS}.",
                "Confirm the account needs that membership, or remove it from the group.",
                subjects=[{"kind": "local_account", "value": name}]
                + [{"kind": "group", "value": group} for group in account.get("groups", [])],
            )
        )
    return findings


def _section_record(
    name: str, expected: list, observation: Observation, violations: list[dict]
) -> dict[str, object]:
    if not observation.available:
        return {
            "section": name,
            "status": "cannot_determine",
            "expected_entry_count": len(expected),
            "violation_count": 0,
            "evidence_is_lower_bound": False,
            "note": observation.unavailable_reason,
        }
    lower_bound = observation.lower_bound_note is not None
    return {
        "section": name,
        "status": "evaluated",
        "expected_entry_count": len(expected),
        "violation_count": len(violations),
        "evidence_is_lower_bound": lower_bound,
        "note": observation.lower_bound_note,
    }


def no_policy_summary() -> dict[str, object]:
    """What the summary records when the reducer was given no baseline."""
    return {
        "applied": False,
        "policy_file": None,
        "sections": [],
        "violation_count": 0,
        "cannot_determine_sections": [],
        "lower_bound_sections": [],
        "declared_but_not_evaluated": [],
        "warnings": [],
        "statement": NO_POLICY_STATEMENT,
    }


def evaluate(policy: Policy, evidence: Evidence) -> tuple[list[dict[str, str]], dict[str, object]]:
    """Compare the snapshot against the baseline and report what it could not compare."""
    handlers = (
        (SECTION_SSH_SOURCES, evidence.accepted_logins, _ssh_source_findings),
        (SECTION_KEY_FINGERPRINTS, evidence.authorized_keys, _authorized_key_findings),
        (SECTION_LISTENING, evidence.listening_services, _listening_findings),
        (SECTION_CONTAINERS, evidence.containers, _container_findings),
        (SECTION_INTERACTIVE_USERS, evidence.interactive_accounts, _interactive_user_findings),
        (SECTION_SUDO_USERS, evidence.privileged_accounts, _sudo_user_findings),
    )

    findings: list[dict[str, str]] = []
    records: list[dict[str, object]] = []
    for name, observation, handler in handlers:
        if name not in policy.sections:
            continue
        expected = policy.sections[name]
        violations = handler(policy, expected, observation.items) if observation.available else []
        findings.extend(violations)
        records.append(_section_record(name, expected, observation, violations))

    undetermined = [item for item in records if item["status"] == "cannot_determine"]
    lower_bound = [
        item
        for item in records
        if item["status"] == "evaluated" and item["evidence_is_lower_bound"]
    ]

    if undetermined:
        described = "; ".join(f"{item['section']}: {item['note']}" for item in undetermined)
        findings.append(
            _finding(
                "info",
                "Part of the policy baseline could not be evaluated from this snapshot",
                f"{described}. An unevaluated section is not a section that passed.",
                "Collect the missing artifacts before reading the baseline as clean.",
            )
        )
    if policy.warnings:
        findings.append(
            _finding(
                "info",
                "The policy file states settings this reducer does not evaluate",
                "; ".join(policy.warnings) + ".",
                "Correct the names. A misspelled baseline key is no baseline at all, "
                "and it looks exactly like a host with nothing to report.",
            )
        )

    evaluated = [item for item in records if item["status"] == "evaluated"]
    statement = (
        f"Baseline {policy.path.name!r} evaluated {len(evaluated)} of "
        f"{len(records)} specified section(s) against this snapshot."
    )
    if undetermined:
        statement += (
            f" {len(undetermined)} section(s) could not be evaluated because the "
            "evidence they read was not collected, which is not a pass."
        )
    if lower_bound:
        statement += (
            f" {len(lower_bound)} section(s) rest on evidence the snapshot lists only in "
            "part, so a clean result there covers the listed portion alone."
        )

    summary = {
        "applied": True,
        "policy_file": policy.path.name,
        "sections": records,
        "violation_count": sum(int(item["violation_count"]) for item in records),
        "cannot_determine_sections": [str(item["section"]) for item in undetermined],
        "lower_bound_sections": [str(item["section"]) for item in lower_bound],
        "declared_but_not_evaluated": policy.declared_not_evaluated,
        "warnings": policy.warnings,
        "statement": statement,
    }
    return findings, summary
