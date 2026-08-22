# Reducers

Reducers convert raw snapshot files into compact structured artifacts for AI review.

The reducer layer should be deterministic and auditable.

## Responsibilities

Reducers may:

- parse SSH log lines,
- classify `[preauth]` noise,
- count repeated source IPs,
- count targeted usernames,
- extract accepted logins,
- summarise fail2ban state,
- parse listening services,
- flag weak SSH configuration,
- de-duplicate events across `journal-ssh.txt` and `journal-sshd.txt` (both
  units may exist on the same host and will produce overlapping log lines).

Reducers should not:

- call an LLM,
- connect to the VPS,
- run sudo,
- modify firewall rules,
- edit configuration files.

## Recommended output

Reducers should emit JSON artifacts matching schemas in `schemas/`.

The main target artifact is:

```text
reduced-security-summary.json
```

Current entrypoints:

```text
scripts/reduce-security-snapshot.py <snapshot-dir> [--profile private|agent]
scripts/diff-security-snapshots.py <old-snapshot-dir> <new-snapshot-dir> [--profile private|agent]
scripts/sanitize-reduced-summary.py <summary-or-delta.json> [--output PATH]
```

Both reducers stamp their output `artifact_profile: "private-reduced"`, which is
sensitive. `reducers/sanitize_summary.py` rewrites either document into the
`agent-sanitised` profile by pseudonymising local identifiers deterministically;
`docs/artifact-profiles.md` is the field-by-field policy it implements and the
document to change first.

The diff compares two snapshot directories rather than two reduced summaries:
accounts and cron entries are collected but not reduced, so a summary-to-summary
comparison would have to report them as unknown. Everything the reduced summary
already derives is taken from it unchanged.

Current reducer coverage:

- collection health classification,
- SSH activity summary with journal de-duplication,
- effective `sshd_config` review across drop-ins,
- fail2ban summary,
- listening-service and firewall-posture summary,
- privileged-group hints from collector metadata,
- container inventory with publicly published ports,
- patch and reboot state,
- accepted SSH key fingerprints with file mode and mtime,
- `/etc/systemd/system` entries including enabled-unit symlinks,
- journal coverage, stating what interval the snapshot can speak to,
- a delta between two snapshots, stating the interval it covers and reporting
  what it could not compare as unknown rather than as unchanged.

## Future reducer candidates

* normalized SSH event export
* filesystem persistence anomaly reducer
