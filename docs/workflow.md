# Workflow

## Stage 1: Owner-side collection

The preferred model is local control with transient VPS execution. From a local
checkout, the owner copies the collector to the VPS, runs it there, then removes
the temporary copy:

```bash
scripts/run-vps-collection.sh vps
```

This stage may use `sudo`.

The output is a snapshot directory and a `.tar.gz` archive. A full repository
checkout on the VPS is optional, not the default assumption.

### Journal window

Journal artifacts cover the last seven days by default. When the period under
review is longer — an absence of several weeks — pass the window explicitly:

```bash
scripts/run-vps-collection.sh --since "30 days ago" vps
```

The effective spec is recorded as `journal_since` in `meta.txt`, and the reducer
reports it as the snapshot's time range. A journal query cannot reach past what
journald retains, which is why the snapshot records the retained range as well.

### What the artifacts are for

Beyond the SSH, firewall, and service artifacts:

* `journal-coverage.txt` — earliest retained journal entry, journal disk usage,
  and boot list. Without it, `-- No entries --` for an older window cannot be
  told apart from "journald no longer holds that period", and those two
  readings support opposite conclusions about an absence window.
* `docker-ps.txt`, `docker-images.txt` — which containers exist, which images
  they run, and which ports they publish. On a host whose operator account is in
  the `docker` group, that group is root-equivalent, so container surface is
  part of the host's attack surface.
* `uptime.txt`, `reboot-required.txt`, `apt-upgradable.txt` — boot time, whether
  a reboot is pending, pending upgrades with their suites, and the
  `unattended-upgrades` unit state. "Not rebooted in months with pending
  security updates" answers "what changed while I was away" as directly as the
  SSH log does.
* `authorized-keys.txt` — `ssh-keygen -lf` output for the collector user's
  `~/.ssh/authorized_keys` (bits, SHA256 fingerprint, comment, key type) plus
  the file's mode, owner, and mtime. Fingerprints, not key material: that is the
  form a reviewer can compare against known keys, and an mtime untouched for
  months is strong evidence that no key was added during an absence window.
* `systemd-etc-ls.txt` — units under `/etc/systemd/system`, including the
  symlinks that enable them, with their targets. A listing restricted to regular
  files hides exactly the persistence mechanism a reviewer looks for.

Every one of these is optional. An absent tool is recorded as exit 127 with a
`__KUNADONOKAMI_MISSING_TOOL__` marker and reduces to `missing_optional_tool`;
an artifact a snapshot's collector never wrote reduces to `absent_optional`. A
tool that runs but fails — an unreachable docker daemon — exits nonzero, and the
reducer reports that section as unavailable with a reason rather than as an
empty result. A failed collection is never evidence of absence.

The container and upgrade listings are bounded at 200 lines. Because apt sorts
by package name, security updates can sit entirely past that boundary, so the
collector counts the whole output before bounding it and records
`total_upgradable`, `total_security_upgradable`, `total_containers`, and
`total_images` alongside the listing. Those totals are what the reduced summary
reports; the listings themselves are marked truncated.

## Stage 2: Transfer

Copy the archive to a local machine or isolated analysis environment.

Do not give the AI reviewer SSH access to the VPS.
Do not make remote `curl | sh` execution the standard path for privileged
collection; prefer a reviewed local copy or pinned release artifact.

## Stage 3: Deterministic reduction

Reducers should convert raw logs into compact structured artifacts.

Primary reducer entrypoint:

```bash
scripts/reduce-security-snapshot.py security-snapshot-example
```

Examples:

* count failed SSH attempts,
* group repeated IPs,
* extract accepted logins,
* identify usernames targeted by attackers,
* summarise fail2ban state,
* summarise listening services,
* flag weak SSH configuration,
* inventory containers, images, and published ports,
* report patch and reboot state,
* list accepted SSH key fingerprints with the file's mode and mtime,
* state what interval the journal artifacts can speak to,
* classify collection health and expected optional-tool absence,
* compare the host against a local policy baseline when one is supplied.

### Comparing against a policy baseline

A snapshot answers "what is on this host". Whether that is expected is a
question about the owner's baseline, which the snapshot cannot hold: only the
owner knows which address their laptop dials in from, which key fingerprint sits
on it, which container they started. State that in a policy file and pass it:

```bash
scripts/reduce-security-snapshot.py --policy policies/vps.local.yml SNAPSHOT_DIR
```

The baseline sections are `ssh.known_source_addresses` and
`ssh.known_source_networks`, `ssh.authorized_key_fingerprints`,
`listening.expected_services`, `containers.expected`,
`accounts.expected_interactive_users`, and `accounts.expected_sudo_users`.
Anything outside them becomes a finding that names the item — the address, the
fingerprint, the proto/port/process, the image, the username — at the severity
the policy's `severity:` map assigns. `policies/example-policy.yml` documents
every section with synthetic values and lists the severity names and their
defaults.

**A real policy lives beside the example and is never committed.** It names
addresses, key fingerprints, services, and accounts, which is exactly the
material the snapshots themselves are kept out of the repository for. Name it
`policies/<host>.local.yml`; `.gitignore` covers `policies/*.local.yml` and
`.local.yaml`. The reduced summary records the policy's basename only, because
the path names a local directory. Findings derived from a baseline quote
concrete hosts, keys, and addresses in their prose, so each one also records
those items as `subjects`. That is what lets the sanitised profile pseudonymise
them instead of parsing prose, and it drops the basename as well.

Policy files are read by a strict parser for a small YAML subset — nested maps,
lists of scalars, lists of field maps, scalars, `#` comments — so the repository
stays stdlib-only. A file outside that subset is rejected with the line that
caused it rather than half-read. Keys outside the vocabulary are reported as
warnings in the summary and as an `info` finding, because a misspelled baseline
key would otherwise be silently no baseline at all, and a host with no baseline
looks exactly like a host with nothing to report.

That is also why the summary always carries a `policy_baseline` block. Without
`--policy` it records `applied: false`: no comparison was made, which is not the
same as a comparison that found nothing. With a policy, a section whose evidence
was not collected — a failed `docker ps`, an absent `authorized-keys.txt`, no
SSH log at all — is reported as `cannot_determine`, never as a pass. A section
read from a truncated listing is marked as a lower bound: a violation found in
the listed portion stands, while the absence of one covers the listed portion
only. The same rule governs the SSH source baseline when one log collected and
another failed — the baseline compares the logins the healthy artifacts hold and
reports the rest as uncompared, rather than either flagging an event a half
written log happens to contain or letting a failed log pass for a clean
comparison. The sudo baseline is a lower bound by construction, since the
snapshot records group membership for the collector user alone.

### Comparing against a previous snapshot

One snapshot describes a host; two describe what happened to it. Keeping the
previous snapshot directory is what makes that comparison possible, so keep the
old one when a new collection lands rather than replacing it:

```bash
scripts/diff-security-snapshots.py OLD_SNAPSHOT NEW_SNAPSHOT
```

The delta covers accounts, authorized keys and effective `sshd_config`,
listening services, systemd and cron persistence, firewall posture, containers,
and collection health. It states the interval between the two snapshots,
because a change of unknown age reads as a recent one.

It also states what it could not compare. An artifact one snapshot collected
and the other did not is reported as unknown, never as unchanged: the other
collector may simply never have looked. Counters that only grow with traffic —
ban totals, event counts — are reported as rates instead of being subtracted,
because the two snapshots count over their own windows, which need not be the
same length or even overlap. The denominator is the interval a snapshot's
journal actually covers, not the one `--since` asked for: journald may hold
less, and `--include-raw-auth-log` copies a file whose span log rotation
decides. Where that interval cannot be established the rate is left unknown
rather than divided by a window the evidence does not support. An artifact that
was collected before and is failing now is reported as a change in its own
right, since it changes what the next review can see.

Keeping a snapshot for comparison means keeping its sensitivity. An old
snapshot is exactly as revealing as a new one, and the delta quotes both:
accounts, key fingerprints, addresses, images. Retained snapshots and the delta
JSON stay local and uncommitted, like the reduced summary.

### Choosing what to hand over

The reducer and the differ write the `private-reduced` profile, which quotes the
host's own names, accounts, addresses, fingerprints, and images. For a session
that is not fully private and trusted, produce the sanitised profile instead:

```bash
scripts/reduce-security-snapshot.py --profile agent SNAPSHOT_DIR
scripts/diff-security-snapshots.py --profile agent OLD_SNAPSHOT NEW_SNAPSHOT
scripts/sanitize-reduced-summary.py reduced-security-summary.json --output agent-summary.json
```

The sanitiser pseudonymises deterministically rather than deleting, so counts
and correlations survive: a repeated attacker source stays recognisably
repeated, and an accepted login that overlaps a fail2ban ban still overlaps it.
The mapping is per run and is not emitted, so pseudonyms do not carry between
documents. `docs/artifact-profiles.md` is the one place stating what each field
costs, which values are kept and why, and the rule for choosing an artifact:
hand over the least sensitive one that still supports the review.

## Stage 4: AI-assisted review

The AI reviewer reads the snapshot and reduced artifacts.

Expected output:

* evidence of compromise or no evidence found,
* high-priority findings,
* medium/low-priority findings,
* background noise summary,
* manual read-only checks,
* suggested next actions.

## Stage 5: Human-approved action

The owner applies any remediation manually.

No automated patching or firewall modification is performed by Kunadonokami.
