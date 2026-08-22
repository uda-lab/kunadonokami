# Artifact profiles

Kunadonokami produces several artifacts from one collection, and they do not
carry the same risk. This is the one place that says which is which. README,
`docs/workflow.md`, `docs/threat-model.md`, and the reviewer skill point here
rather than restating the field rules, so a rule changes in one place.

Every JSON artifact states its own profile in an `artifact_profile` field.

## The four profiles

### 1. Raw snapshot

The collector's output directory and its `.tar.gz`: logs, configuration,
listings, and the collection status file.

Sensitive. Local only. Never committed, never uploaded, never pasted. Contains
whole log lines, so it holds material no reduction stage ever sees again.
`.gitignore` covers `security-snapshot-*/` and `security-snapshot-*.tar.gz`.

### 2. Private reduced summary — `private-reduced`

What `scripts/reduce-security-snapshot.py` writes by default, and what
`scripts/diff-security-snapshots.py` writes for a delta between two snapshots.

Still sensitive. It quotes the host's name, the accounts on it, the addresses
that reached it, the fingerprints it accepts, the images it runs, and — when a
baseline was supplied — findings that name all of those in prose. It is the
right artifact for a review the owner runs on their own machine, and it is not
repo-safe and not safe to paste into a session the owner does not control.

### 3. Agent-facing sanitised summary — `agent-sanitised`

The same document with local identifiers pseudonymised, produced by
`reducers/sanitize_summary.py`:

```bash
# during reduction, or while comparing two snapshots
scripts/reduce-security-snapshot.py --profile agent SNAPSHOT_DIR
scripts/diff-security-snapshots.py --profile agent OLD_SNAPSHOT NEW_SNAPSHOT

# or over a summary or a delta that already exists
scripts/sanitize-reduced-summary.py reduced-security-summary.json --output agent-summary.json
scripts/sanitize-reduced-summary.py delta.json --output agent-delta.json
```

This is the preferred handoff artifact whenever the AI session is not fully
private and trusted. It carries a `sanitisation` block stating that the work is
best-effort and not a formal anonymity guarantee.

### 4. Repo-safe example — `repo-safe-example`

Material committed to this repository: `examples/`, `tests/fixtures/`,
`policies/example-policy.yml`. Synthetic, never derived from a real host.
Addresses come from the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), names from the reserved TLDs (`.invalid`, `.example`,
`.test`), hosts from the `sanitized-host` convention. `tests/` enforces both
rules over everything committed under those paths.

## The handoff rule

Hand over the least sensitive artifact that still supports the review.

- Fully private, owner-controlled session: the private reduced summary is
  acceptable, and the raw snapshot may be read where the summary is not enough.
- Anything else — a hosted assistant, a shared workspace, a session whose
  retention the owner does not control: the agent-sanitised summary.
- A public repository, an issue, a pull request: nothing but synthetic material.
  Sanitise by hand what has to be quoted, and check it before posting.

A reviewer that finds the sanitised summary insufficient should say which field
it needs and why, rather than asking for the private artifact by reflex.

## Sensitivity of the current output

Classifications:

- **safe** — carries no host identity; kept as it is.
- **kept** — sensitive in the abstract but retained on purpose, because the
  review is about it and the value does not identify the owner.
- **pseudonymised** — replaced with a stable per-document pseudonym.
- **redacted** — replaced with a fixed marker; the value has no review use.

### `snapshot`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| `host` | sensitive | pseudonymised, `host-1` |
| `date_utc`, `time_range`, `journal_since`, `snapshot_version` | safe | kept |

### `collection_health`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| `artifacts[].name`, `classification`, `reason`, `exit_code`, `missing_tool`, `wrapper_exit_mismatch` | safe | kept |
| `classification_counts` | safe | kept |

Fixed vocabulary and filenames. What the collection could not see is exactly
what must survive to the reviewer, so none of it is touched.

### `ssh_summary` and the `ssh` compatibility block

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| every `*_count`, `deduplicated_event_count`, `unique_source_address_count` | safe | kept |
| `accepted_logins[].source`, `top_source_addresses[].source`, `top_source_ips[].source`, `accepted_login_sources_overlapping_fail2ban_bans.sources` | sensitive | pseudonymised, `source-1` / `private-source-2` |
| `accepted_logins[].username`, `top_targeted_usernames[].username`, `top_usernames[].username` | mixed | well-known names kept, owner accounts pseudonymised as `user-1` |
| `accepted_logins[].timestamp`, `method`, `key_type`, `port`, `identifier`, `source_artifact` | safe | kept |
| `accepted_login_methods`, `accepted_login_key_types`, `source_artifacts_used` | safe | kept |

Addresses keep their class. An internal source becomes `private-source-N`, so
"this login came from inside the network" survives the substitution, and the
counts attached to each pseudonym are unchanged. `root`, `admin`, `ubuntu`,
`test`, `oracle` and the rest of the brute-force dictionary are kept, along
with the Debian system accounts: they identify nobody, and dropping them would
make the targeted-username list unreadable. The client's source port is kept —
it is per-connection noise, not an identifier.

### `fail2ban`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| `enabled`, `active_jails`, `sshd_banned_count`, `aggregate_ban_event_count` | safe | kept |

Banned addresses reach the summary only through the accepted-login overlap
above, which is pseudonymised there.

### `sshd_effective_config`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| `effective_values.AllowUsers`, `DenyUsers` | sensitive | pseudonymised as accounts |
| `effective_values.AllowGroups`, `DenyGroups` | sensitive | well-known groups kept, others pseudonymised |
| every other directive value | kept | kept |
| `value_sources`, `drop_in_order` | kept | kept |

Hardening values are the finding. Drop-in filenames (`10-hardening.conf`) are
owner-chosen but describe configuration structure rather than identity, and a
reviewer reads first-match-wins ordering from them.

### `listening_services`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| `public_bind_count`, `loopback_bind_count` | safe | kept |
| `*_services[].local` — port | safe | kept |
| `*_services[].local` — wildcard and loopback address | safe | kept |
| `*_services[].local` — specific bind address | sensitive | address pseudonymised, port kept |
| `*_services[].process` | kept | kept |
| `desktop_profile_observations` | safe | kept |

`0.0.0.0:22` and `127.0.0.1:5432` describe exposure, not identity, and are the
whole point of the section. A bind to a particular interface address names the
host, so the address goes and the port stays.

Process names are kept. A reviewer's judgement about an unexpected listener is
made from the process name; replacing it would leave a port number and no way to
reason about it. A process named after the owner's product is the residual cost.

### `firewall_posture`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| all fields | safe | kept |

Booleans and a summary word. No rule text or address list reaches the summary.

### `privileged_groups`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| `collector_user` | sensitive | pseudonymised as an account |
| `collector_user_groups` | mixed | `sudo`, `docker`, `wheel` and other standard groups kept; others pseudonymised |
| `root_equivalent_groups` | kept | kept |

`sudo` and `docker` are the finding, not the leak. A group name the owner
invented is pseudonymised, and a primary group carrying the account's own name
lands on the account's pseudonym rather than a second one.

### `containers`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| counts, truncation flags, `collected`, `docker_cli_present` | safe | kept |
| `containers[].name` | sensitive | pseudonymised, `container-1` |
| `containers[].image`, `images[].repository` — no namespace (`nginx:1.25`) | kept | kept |
| `containers[].image`, `images[].repository` — namespaced (`registry.example.invalid/acme/billing`) | sensitive | pseudonymised, `image-1` |
| `images[].tag`, `images[].image_id` for a namespaced image | sensitive | replaced, `image-1-tag` / `image-1-id` |
| `images[].tag`, `image_id`, `size` for a public image | kept | kept |
| `containers[].status`, `created`, `ports`, `publicly_published_ports` | safe | kept, with bind addresses handled as above |

A library image name is a public catalogue entry, and its tag is the version a
reviewer needs to reason about known vulnerabilities. A namespaced reference
names where the owner builds and what they build, and its tag is a build label —
a date, a branch, a customer — that says nothing a public version says.

### `patch_state`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| all fields | kept | kept, with any address in `unavailable_reason` pseudonymised |

A pending-update list is an inventory of unpatched software, which is why the
private summary is private. It is also the entire content of the patch review,
so the sanitised profile keeps it.

### `authorized_keys`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| `keys[].fingerprint` | sensitive | pseudonymised, `key-1` |
| `keys[].comment` | sensitive | pseudonymised, `key-comment-1` |
| `keys[].bits`, `type` | kept | kept |
| `path`, `owner` | sensitive | the account and group named in them are pseudonymised |
| `mode`, `mtime`, `size`, `key_count`, `file_present` | kept | kept |

Key material is never collected anywhere in this repository. A fingerprint still
identifies a key and a comment usually names a person or a machine, so both go;
the key's type and length stay, because "RSA 2048-bit" is the finding. The
mtime stays: an `authorized_keys` untouched across the reviewed window is the
strongest evidence in the artifact that no key was added.

Comments are numbered in their own right rather than after the key they sit on,
so that two comments on one fingerprint — the two sides of a comment that
changed between snapshots — stay two comments rather than collapsing into
"changed from X to X". The account is read from the path and from the owner as
well as from the login records, because a file collected with sudo can belong
to an account that appears nowhere else in the summary.

### `systemd_etc_units`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| counts, `records_symlinks`, `collected` | safe | kept |
| `enabled_unit_symlinks[].path`, `target`, `mtime` | kept | kept |

Unit paths are kept deliberately. Persistence review is recognition work — a
reviewer tells `docker.service` from something that should not be there — and a
list of `unit-1.service`, `unit-2.service` cannot be reviewed at all. A unit
named after the owner's product is the residual cost, and it is the reason the
sanitised profile is best-effort rather than a guarantee.

### `journal_coverage`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| all fields | safe | kept |

Retention ranges, disk usage, and the statement about what the window can speak
to. The statement is what stops an empty result being read as reassurance.

### `policy_baseline`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| `policy_file` | sensitive | redacted, `redacted-baseline-policy` |
| `applied`, `sections[]`, `violation_count`, `cannot_determine_sections`, `lower_bound_sections`, `declared_but_not_evaluated`, `warnings`, `statement` | safe | kept |

The baseline file is never committed and its path is never recorded, because the
path names a local directory. Its basename often names the host, so the
sanitised profile drops that too. Which sections were evaluated, which could not
be, and which rest on a truncated listing are the reviewer's honesty controls
and are kept intact.

### `findings`

| Field | Class | Agent-sanitised |
| --- | --- | --- |
| `severity`, `title`, `evidence`, `recommendation` | mixed | the identifiers quoted inside them are substituted |
| `origin` | safe | kept |
| `subjects[]` | sensitive | pseudonymised by kind |

The reducer's own findings quote counts and key types and never name a host, an
account, or an address. Baseline findings do, by design: a finding that will not
say which address logged in is not worth reading. Those findings carry
`origin: "policy_baseline"` and a `subjects` list naming, as data, every
concrete item their prose quotes, which is what lets the sanitiser pseudonymise
them rather than guess at prose.

### Snapshot delta fields

The delta is sanitised by the same tool and by the same rules: accounts, key
fingerprints and comments, container names, namespaced images, and `AllowUsers`
entries are pseudonymised wherever they appear as an entry `key`, in `fields`,
or as an `old`/`new` value; addresses are pseudonymised anywhere in the
document; snapshot directory names become `snapshot-1` and `snapshot-2`.

Kept: the interval and its statement, every change count and category status,
the unknown lists, the activity rates and their coverage notes, cron and
systemd paths, artifact health entries, firewall posture, and the shells and
uids of changed accounts. The delta's own `sensitivity` sentence is rewritten,
because a sanitised copy must not keep calling itself as sensitive as a raw
snapshot.

## What sanitisation does and does not do

It is deterministic pseudonymisation, not deletion. One value always becomes one
pseudonym inside one document, so a repeated attacker source stays recognisably
repeated, an accepted login from an address that also appears in the fail2ban
ban set still overlaps it, and every count is unchanged.

The mapping is built per run and is never written into the output; emitting it
would undo the work. Two documents sanitised in separate runs therefore do not
share a numbering: `source-1` in a delta is not `source-1` in the summary. To
compare across documents, sanitise on a private machine and match by hand, or
compare the private artifacts and hand over only the conclusion.

Only values are rewritten. A field name is structure, never an identifier, and
renaming one would delete a schema-required field the moment a host, a snapshot
directory, or an account happened to be called `snapshot` or `old`. A pseudonym
is also never allowed to read as one of the values it replaces: a host really
called `host-1` gets a different label, and where the label's own wording is
one of those values — a snapshot directory called `snapshot` — the tool falls
back to a neutral `redactedN`.

The tool refuses to emit a document in which a value it registered survives, so
a field it fails to cover is loud rather than silent.

What it does not do:

- **It is not a formal anonymity guarantee.** Timestamps, counts, ports,
  package versions, unit and cron paths, and process names are all kept on
  purpose. A reader who already knows the host can still recognise it, and a
  reader who obtains a second document can correlate the two by their contents.
- It cannot pseudonymise what a field does not distinguish. A process, unit, or
  package name that embeds the owner's product name is kept, because the review
  depends on reading it.
- It does not review the document for you. Read the output before sending it
  somewhere the private summary could not go.
- It has no opinion about raw snapshots. There is no sanitised raw profile;
  raw artifacts stay local.
