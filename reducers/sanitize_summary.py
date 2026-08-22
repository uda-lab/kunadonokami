#!/usr/bin/env python3
"""Pseudonymise a private reduced summary, or a snapshot diff, for an agent.

The reducer's own output quotes the host it came from: its name, the accounts on
it, the addresses that reached it, the fingerprints it accepts, the images it
runs. That is the right content for a review the owner runs on their own machine
and the wrong content for a session the owner does not control.

This module rewrites such a document into the agent-sanitised profile. The work
is deterministic pseudonymisation rather than deletion, because the reasoning a
reviewer does over these artifacts is mostly about repetition: the same address
appearing twice, an accepted login from a source that also shows up in the
fail2ban ban list, an account that holds a group it should not. Replacing every
occurrence of one value with one pseudonym keeps all of that and drops the value.

The mapping is built per run and is never written into the output. Emitting it
would undo the pseudonymisation. It also means two documents sanitised in
separate runs do not share a numbering.

What is kept is as deliberate as what is replaced; `docs/artifact-profiles.md`
holds the field-by-field reasoning and is the document to change first.
"""

from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable

from reducers.artifact_profiles import AGENT_SANITISED, PROFILE_FIELD

DISCLAIMER = (
    "Best-effort risk reduction, not a formal anonymity guarantee. Counts, "
    "timestamps, ports, software versions, and configuration values are preserved "
    "on purpose, and a reader who already knows this host may still recognise it "
    "from them. Read the output before sending it anywhere the raw summary could "
    "not go."
)

CONSISTENCY = (
    "Pseudonyms are consistent inside this document: one value always becomes the "
    "same pseudonym, so repetition and overlap survive. The mapping is built per "
    "run and is not emitted, so source-1 in another document is not this "
    "document's source-1."
)

RETAINED_BY_DESIGN = (
    "event counts, rates, timestamps, and the intervals they cover",
    "port numbers, and loopback, wildcard, and multicast bind addresses",
    "well-known system and attacker-targeted account names, and root-equivalent group names",
    "process names, package names, and unit, cron, and system paths",
    "image names published under no namespace, with their tags",
    "sshd configuration values, apart from the accounts and groups they name",
    "collection health, truncation flags, and every cannot-determine statement",
)

REFERENCE = "docs/artifact-profiles.md"

REDACTED_POLICY_FILE = "redacted-baseline-policy"

# Accounts every Debian/Ubuntu host has, plus the names attackers dial for.
# Keeping them is what lets a reviewer read `root_auth_attempt_count` and the
# targeted-username list at all, and none of them identifies the owner.
KEPT_USERNAMES = frozenset(
    {
        "root",
        "admin",
        "administrator",
        "user",
        "test",
        "guest",
        "oracle",
        "ubuntu",
        "debian",
        "centos",
        "pi",
        "ftp",
        "ftpuser",
        "git",
        "jenkins",
        "postgres",
        "mysql",
        "nagios",
        "daemon",
        "bin",
        "sys",
        "sync",
        "games",
        "man",
        "lp",
        "mail",
        "news",
        "uucp",
        "proxy",
        "www-data",
        "backup",
        "list",
        "irc",
        "gnats",
        "nobody",
        "sshd",
        "syslog",
        "messagebus",
        "systemd-network",
        "systemd-resolve",
        "systemd-timesync",
        "uuidd",
        "tcpdump",
        "_apt",
    }
)

# Group names that mean the same thing on every host. `sudo`, `docker`, and
# `wheel` in particular are the finding, so replacing them would erase it.
KEPT_GROUPS = frozenset(
    {
        "root",
        "sudo",
        "docker",
        "wheel",
        "adm",
        "admin",
        "staff",
        "users",
        "disk",
        "shadow",
        "lxd",
        "kvm",
        "netdev",
        "plugdev",
        "dialout",
        "cdrom",
        "floppy",
        "audio",
        "video",
        "tty",
        "systemd-journal",
        "crontab",
        "www-data",
        "mail",
        "src",
        "sys",
        "bin",
        "daemon",
    }
)

INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    )
)

_IPV4_CANDIDATE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d)")
_IPV6_CANDIDATE = re.compile(r"(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_IMAGE_PSEUDONYM = re.compile(r"^image-\d+$")


class SanitisationError(RuntimeError):
    """Raised when the sanitiser cannot vouch for its own output."""


class Pseudonyms:
    """A per-run map from a real value to the name that stands in for it.

    Numbering follows first sight in a fixed traversal order, so the same input
    document always produces the same output document.
    """

    def __init__(self) -> None:
        self._assigned: dict[str, str] = {}
        self._family: dict[str, str] = {}
        self._counters: dict[str, int] = {}

    def register(self, value: object, prefix: str, family: str | None = None) -> str | None:
        """Give `value` a numbered pseudonym, or return the one it already has."""
        text = _text(value)
        if text is None:
            return None
        if text in self._assigned:
            return self._assigned[text]
        family = family or prefix
        self._counters[family] = self._counters.get(family, 0) + 1
        return self._store(text, f"{prefix}-{self._counters[family]}", family)

    def assign(self, value: object, pseudonym: str, family: str) -> str | None:
        """Give `value` a pseudonym chosen by the caller rather than a number."""
        text = _text(value)
        if text is None:
            return None
        if text in self._assigned:
            return self._assigned[text]
        return self._store(text, pseudonym, family)

    def _store(self, text: str, pseudonym: str, family: str) -> str:
        self._assigned[text] = pseudonym
        self._family[text] = family
        return pseudonym

    @property
    def originals(self) -> list[str]:
        return list(self._assigned)

    def counts(self) -> list[dict[str, object]]:
        counts: dict[str, int] = {}
        for family in self._family.values():
            counts[family] = counts.get(family, 0) + 1
        return [{"class": name, "count": counts[name]} for name in sorted(counts)]

    def substitution(self) -> re.Pattern[str] | None:
        """One pattern over every registered value, longest first.

        Longest first matters: a key comment contains the account name, and an
        image reference contains its repository. The longer value has to win, or
        the tail of it would survive.

        A short value is matched as a whole token only. A container called `db`
        must not rewrite `wtmpdb-last.txt`, and a value that short cannot be
        recognised inside a longer word anyway. A value long enough to be
        distinctive is matched wherever it appears, so that a hostname inside a
        subdomain or a path still goes.
        """
        if not self._assigned:
            return None
        ordered = sorted(self._assigned, key=len, reverse=True)
        return re.compile("|".join(_branch(value) for value in ordered))

    def replace_in(self, value: Any) -> Any:
        pattern = self.substitution()
        if pattern is None:
            return value
        return _walk_strings(value, lambda text: pattern.sub(lambda m: self._assigned[m.group(0)], text))


# Below this length a value is only replaced where it stands as its own token.
DISTINCTIVE_LENGTH = 6


def _branch(value: str) -> str:
    if len(value) >= DISTINCTIVE_LENGTH:
        return re.escape(value)
    return rf"(?<![\w-]){re.escape(value)}(?![\w-])"


def _text(value: object) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if text.strip() else None


def _walk_strings(value: Any, rewrite) -> Any:
    if isinstance(value, dict):
        return {rewrite(str(key)): _walk_strings(item, rewrite) for key, item in value.items()}
    if isinstance(value, list):
        return [_walk_strings(item, rewrite) for item in value]
    if isinstance(value, str):
        return rewrite(value)
    return value


def _each_string(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _each_string(item)
    elif isinstance(value, list):
        for item in value:
            yield from _each_string(item)
    elif isinstance(value, str):
        yield value


def _as_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


# ---------------------------------------------------------------------------
# What each class of identifier becomes
# ---------------------------------------------------------------------------


def address_prefix(value: str) -> str | None:
    """The pseudonym prefix for a login source or bind address.

    None means the value carries no host identity and stays as it is: a reviewer
    reading `0.0.0.0:22` or `127.0.0.1:5432` is reading exposure, not an address.
    Internal addresses are pseudonymised like public ones, since they describe
    the owner's topology, but under their own prefix so that "this login came
    from inside" survives.

    The internal ranges are listed rather than taken from `is_private`, which
    also covers the documentation ranges this repository's fixtures use as
    stand-ins for public addresses.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return "source"  # a name rather than a literal, and names identify hosts
    if address.is_unspecified or address.is_loopback or address.is_multicast:
        return None
    if any(address in network for network in INTERNAL_NETWORKS if address.version == network.version):
        return "private-source"
    return "source"


def _register_source(value: object, pseudonyms: Pseudonyms) -> None:
    text = _text(value)
    if text is None:
        return
    prefix = address_prefix(text)
    if prefix is None:
        return
    pseudonyms.register(text, prefix, family="source")


def _register_user(value: object, pseudonyms: Pseudonyms) -> None:
    text = _text(value)
    if text is None or text.lower() in KEPT_USERNAMES:
        return
    pseudonyms.register(text, "user")


def _register_group(value: object, pseudonyms: Pseudonyms) -> None:
    text = _text(value)
    if text is None or text.lower() in KEPT_GROUPS:
        return
    # A primary group usually carries the account's own name. Registering by
    # value means it lands on the account's pseudonym rather than a second one.
    pseudonyms.register(text, "group")


def _register_container(value: object, pseudonyms: Pseudonyms) -> None:
    text = _text(value)
    if text is None:
        return
    pseudonyms.register(text, "container")


def _split_image(reference: str) -> tuple[str, str | None]:
    """Split `repository[:tag]`, leaving a registry port attached to the host."""
    repository, separator, tag = reference.rpartition(":")
    if not separator or "/" in tag:
        return reference, None
    return repository, tag


def _repository_is_private(repository: str) -> bool:
    """Namespaced images name the owner; single-segment library images do not.

    `nginx:1.25` is a public catalogue entry and is exactly the evidence a
    reviewer needs to reason about versions. `registry.example.invalid/batch` and
    `someorg/internal-api` name where the owner builds and what they build.
    """
    return "/" in repository


def _register_image(value: object, pseudonyms: Pseudonyms) -> str | None:
    reference = _text(value)
    if reference is None:
        return None
    repository, _tag = _split_image(reference)
    if not _repository_is_private(repository):
        return None
    pseudonym = pseudonyms.register(repository, "image")
    if pseudonym is not None:
        pseudonyms.assign(reference, pseudonym, "image")
    return pseudonym


def _register_image_row(row: dict, pseudonyms: Pseudonyms) -> None:
    repository = _text(row.get("repository"))
    if repository is None or not _repository_is_private(repository):
        return
    tag = _text(row.get("tag"))
    reference = f"{repository}:{tag}" if tag else repository
    pseudonym = _register_image(reference, pseudonyms)
    if pseudonym is None:
        return
    pseudonyms.assign(row.get("image_id"), f"{pseudonym}-id", "image")


def _register_key(row: dict, pseudonyms: Pseudonyms) -> None:
    pseudonym = pseudonyms.register(row.get("fingerprint"), "key")
    if pseudonym is None:
        return
    pseudonyms.assign(row.get("comment"), f"{pseudonym}-comment", "key_comment")


def _register_count_keys(items: object, register, pseudonyms: Pseudonyms) -> None:
    """Register the keyed side of a `{"<key>": value, "count": n}` list."""
    for item in items or []:
        if not isinstance(item, dict):
            continue
        for name, value in item.items():
            if name != "count":
                register(value, pseudonyms)


def _register_subject(subject: dict, pseudonyms: Pseudonyms) -> None:
    kind = str(subject.get("kind", ""))
    value = subject.get("value")
    if kind == "ssh_source":
        _register_source(value, pseudonyms)
    elif kind == "local_account":
        _register_user(value, pseudonyms)
    elif kind == "group":
        _register_group(value, pseudonyms)
    elif kind == "authorized_key":
        pseudonyms.register(value, "key")
    elif kind == "authorized_key_comment":
        pseudonyms.register(value, "key-comment", family="key_comment")
    elif kind == "container":
        _register_container(value, pseudonyms)
    elif kind == "image":
        _register_image(value, pseudonyms)
    # A listening service is named by its bind address and port, and the address
    # sweep below decides that one.


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------


def _collect_summary(summary: dict, pseudonyms: Pseudonyms) -> None:
    """Register a reduced summary's identifiers, in document order."""
    snapshot = summary.get("snapshot") or {}
    pseudonyms.register(snapshot.get("host"), "host")

    ssh = summary.get("ssh_summary") or {}
    for login in ssh.get("accepted_logins") or []:
        _register_source(login.get("source"), pseudonyms)
        _register_user(login.get("username"), pseudonyms)
    _register_count_keys(ssh.get("top_source_addresses"), _register_source, pseudonyms)
    _register_count_keys(ssh.get("top_targeted_usernames"), _register_user, pseudonyms)
    overlap = ssh.get("accepted_login_sources_overlapping_fail2ban_bans") or {}
    for source in overlap.get("sources") or []:
        _register_source(source, pseudonyms)

    legacy = summary.get("ssh") or {}
    _register_count_keys(legacy.get("top_source_ips"), _register_source, pseudonyms)
    _register_count_keys(legacy.get("top_usernames"), _register_user, pseudonyms)

    effective = (summary.get("sshd_effective_config") or {}).get("effective_values") or {}
    for directive in ("AllowUsers", "DenyUsers"):
        for name in _as_list(effective.get(directive)):
            _register_user(name, pseudonyms)
    for directive in ("AllowGroups", "DenyGroups"):
        for name in _as_list(effective.get(directive)):
            _register_group(name, pseudonyms)

    privileged = summary.get("privileged_groups") or {}
    _register_user(privileged.get("collector_user"), pseudonyms)
    for group in privileged.get("collector_user_groups") or []:
        _register_group(group, pseudonyms)

    containers = summary.get("containers") or {}
    for container in containers.get("containers") or []:
        _register_container(container.get("name"), pseudonyms)
        _register_image(container.get("image"), pseudonyms)
    for row in containers.get("images") or []:
        _register_image_row(row, pseudonyms)

    for row in (summary.get("authorized_keys") or {}).get("keys") or []:
        _register_key(row, pseudonyms)

    baseline = summary.get("policy_baseline") or {}
    pseudonyms.assign(baseline.get("policy_file"), REDACTED_POLICY_FILE, "policy_file")

    for finding in summary.get("findings") or []:
        for subject in finding.get("subjects") or []:
            _register_subject(subject, pseudonyms)


def _sweep_addresses(document: Any, pseudonyms: Pseudonyms) -> None:
    """Register address literals anywhere in the document, named field or not.

    The named fields above are the ones this repository knows it writes. This
    pass is the answer to the ones it does not: an address quoted inside a
    collector error message, or a field a later change adds. Every candidate is
    parsed before it is registered, so a timestamp is never mistaken for one.
    """
    for text in _each_string(document):
        for candidate in _IPV4_CANDIDATE.findall(text) + _IPV6_CANDIDATE.findall(text):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            _register_source(candidate, pseudonyms)


# ---------------------------------------------------------------------------
# Diff documents
# ---------------------------------------------------------------------------

_DIFF_ENTRY_LISTS = ("added", "removed", "changed", "unknown")


def _collect_diff_entry(entry: dict, pseudonyms: Pseudonyms) -> None:
    kind = str(entry.get("kind", ""))
    key = entry.get("key")
    fields = entry.get("fields") if isinstance(entry.get("fields"), dict) else {}
    values = [entry.get("old"), entry.get("new")]

    if kind == "user":
        _register_user(key, pseudonyms)
    elif kind == "authorized_key":
        row = dict(fields)
        row.setdefault("fingerprint", key)
        _register_key(row, pseudonyms)
    elif kind == "container":
        _register_container(key, pseudonyms)
        _register_image(fields.get("image"), pseudonyms)
        if entry.get("field") == "image":
            for value in values:
                _register_image(value, pseudonyms)
    elif kind == "image":
        row = dict(fields)
        _register_image_row(row, pseudonyms)
        pseudonym = _register_image(f"{row.get('repository')}:{row.get('tag')}", pseudonyms)
        if pseudonym is not None:
            pseudonyms.assign(key, f"{pseudonym}@{pseudonym}-id", "image")
    elif kind == "sshd_config" and str(key) in ("AllowUsers", "DenyUsers"):
        for value in values:
            for name in _as_list(value):
                _register_user(name, pseudonyms)
    elif kind == "sshd_config" and str(key) in ("AllowGroups", "DenyGroups"):
        for value in values:
            for name in _as_list(value):
                _register_group(name, pseudonyms)
    elif kind in ("cron_entry", "systemd_unit_file", "systemd_unit_symlink"):
        _register_user(fields.get("owner"), pseudonyms)
    # Listening services, published ports, firewall posture, nft tables, and
    # artifact health are named by addresses, ports, and vocabulary the sweep or
    # the retain rules already decide.


def _collect_diff(delta: dict, pseudonyms: Pseudonyms) -> None:
    header = delta.get("diff") or {}
    for side in ("old_snapshot", "new_snapshot"):
        identity = header.get(side) or {}
        pseudonyms.register(identity.get("host"), "host")
        pseudonyms.register(identity.get("directory"), "snapshot")

    categories = delta.get("categories") or {}
    for _name, category in categories.items():
        if not isinstance(category, dict):
            continue
        for list_name in _DIFF_ENTRY_LISTS:
            for entry in category.get(list_name) or []:
                if isinstance(entry, dict):
                    _collect_diff_entry(entry, pseudonyms)


# ---------------------------------------------------------------------------
# Sanitisation
# ---------------------------------------------------------------------------


SANITISED_DIFF_SENSITIVITY = (
    "This delta was pseudonymised for the agent-sanitised profile. It still states "
    "what changed, when, and how often, which is enough for a reader who already "
    "knows the host to recognise it. See the sanitisation block."
)


def is_diff_document(document: dict) -> bool:
    return "diff" in document and "categories" in document


def _rewrite_private_image_tags(document: Any) -> None:
    """Drop the tag of an image whose repository was pseudonymised.

    The tag of a namespaced image is the owner's build label - a date, a branch,
    a customer - and it says nothing a public version number would say. It is
    rewritten here rather than substituted because a bare tag like `16` is too
    short to replace safely everywhere it might appear.
    """
    if isinstance(document, dict):
        repository = document.get("repository")
        if isinstance(repository, str) and _IMAGE_PSEUDONYM.match(repository):
            if "tag" in document:
                document["tag"] = f"{repository}-tag"
        for value in document.values():
            _rewrite_private_image_tags(value)
    elif isinstance(document, list):
        for value in document:
            _rewrite_private_image_tags(value)


def _verify(document: Any, pseudonyms: Pseudonyms) -> None:
    """Fail rather than emit a document that still holds a value we replaced.

    The check runs the substitution pattern over the finished document, so it
    asks exactly what the substitution promised: no registered value is left
    where the sanitiser would have replaced one.

    The message names counts only. A sanitiser that printed the value it failed
    to remove would leak it into whatever log caught the error.
    """
    pattern = pseudonyms.substitution()
    if pattern is None:
        return
    survivors = pattern.findall(json.dumps(document))
    if survivors:
        raise SanitisationError(
            f"{len(survivors)} identifier(s) survived sanitisation; "
            "the document was not emitted"
        )


def _sanitisation_block(pseudonyms: Pseudonyms) -> dict[str, object]:
    return {
        "method": "deterministic pseudonymisation, applied to one document at a time",
        "guarantee": "best-effort",
        "disclaimer": DISCLAIMER,
        "pseudonym_map_emitted": False,
        "consistency": CONSISTENCY,
        "pseudonymised_classes": pseudonyms.counts(),
        "retained_by_design": list(RETAINED_BY_DESIGN),
        "reference": REFERENCE,
    }


def sanitize_document(document: dict) -> dict:
    """Return the agent-sanitised form of a reduced summary or a snapshot diff."""
    if document.get(PROFILE_FIELD) == AGENT_SANITISED:
        # Sanitising twice would renumber pseudonyms that are already pseudonyms
        # and lose the distinction between an internal and an external source.
        return copy.deepcopy(document)

    pseudonyms = Pseudonyms()
    is_diff = is_diff_document(document)
    if is_diff:
        _collect_diff(document, pseudonyms)
    else:
        _collect_summary(document, pseudonyms)
    _sweep_addresses(document, pseudonyms)

    sanitised = pseudonyms.replace_in(copy.deepcopy(document))
    _rewrite_private_image_tags(sanitised)
    _verify(sanitised, pseudonyms)

    if is_diff and isinstance(sanitised.get("diff"), dict):
        # The private delta calls itself as sensitive as its snapshots. Left
        # alone, the sanitised copy would carry a statement about a document it
        # is no longer.
        sanitised["diff"]["sensitivity"] = SANITISED_DIFF_SENSITIVITY

    sanitised[PROFILE_FIELD] = AGENT_SANITISED
    sanitised["sanitisation"] = _sanitisation_block(pseudonyms)
    return _ordered(sanitised)


def _ordered(document: dict) -> dict:
    """Keep the profile and its disclaimer at the top, where a reader starts."""
    lead = [PROFILE_FIELD, "sanitisation"]
    ordered = {name: document[name] for name in lead if name in document}
    ordered.update({name: value for name, value in document.items() if name not in lead})
    return ordered


# Kept under its module name for callers that only handle summaries.
sanitize_summary = sanitize_document


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Rewrite a reduced security summary, or a snapshot diff, into the "
            "agent-sanitised profile."
        ),
    )
    parser.add_argument("input", type=Path, help="Path to the JSON document to sanitise")
    parser.add_argument(
        "--output",
        type=Path,
        help="Write JSON to this file. Defaults to standard output.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        document = json.loads(args.input.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"error: {args.input}: {error}", file=sys.stderr)
        return 2
    if not isinstance(document, dict):
        print(f"error: {args.input}: not a Kunadonokami JSON document", file=sys.stderr)
        return 2

    sanitised = sanitize_document(document)
    payload = json.dumps(sanitised, indent=2, sort_keys=False)
    if args.output:
        args.output.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
