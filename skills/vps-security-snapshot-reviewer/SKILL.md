# VPS Security Snapshot Reviewer

## Purpose

Review a read-only security snapshot collected from a Linux VPS.

This skill is for defensive security review only.

## Inputs

A snapshot directory containing some or all of:

- `meta.txt`
- `journal-ssh.txt`
- `journal-sshd.txt`
- `auth.log.txt`
- `fail2ban-status.txt`
- `fail2ban-sshd.txt`
- `fail2ban-log.txt`
- `ss-listening.txt`
- `nft-list-ruleset.txt`
- `ufw-status.txt`
- `iptables-save.txt`
- `systemctl-failed.txt`
- `systemctl-running.txt`
- `sshd_config.txt`
- `sshd_config_d_ls.txt`
- `sshd_config_d.txt`
- `last.txt`
- `lastb.txt`
- `wtmpdb-last.txt`
- `lslogins-failed.txt`
- `journal-coverage.txt`
- `docker-ps.txt`
- `docker-images.txt`
- `uptime.txt`
- `reboot-required.txt`
- `apt-upgradable.txt`
- `authorized-keys.txt`
- `reduced-security-summary.json`

Every JSON input states its own `artifact_profile`. A summary or delta stamped
`agent-sanitised` has had hostnames, accounts, source addresses, key
fingerprints, container names, and namespaced images replaced with stable
pseudonyms (`host-1`, `user-2`, `source-3`, `key-1`), and carries a
`sanitisation` block saying so. Review it exactly as you would the private
form: counts, correlations, timestamps, ports, and configuration values are
unchanged, and the same pseudonym always means the same value inside one
document. Pseudonyms do not carry between documents.

`docs/artifact-profiles.md` states which artifact belongs in which session and
what each field costs. Ask for the least sensitive artifact that supports the
review, and if a sanitised one is not enough, say which field is missing and
why rather than asking for the private artifact by reflex.

## Hard rules

- Never request SSH credentials.
- Never connect to the VPS.
- Never run sudo.
- Never modify files.
- Never suggest autonomous remediation.
- Never provide offensive instructions.
- Never ask the owner to paste a `private-reduced` artifact into a session they
  do not control, and never quote a real identifier from one into a public
  issue, pull request, or report.
- Never treat a pseudonym as a real value: do not look one up, and do not claim
  a `source-1` in one document is the `source-1` in another.
- Treat `[preauth]` SSH failures as background noise unless patterns are unusual.
- Focus on successful access, persistence, exposed services, privilege escalation, and configuration weakness.

## Review procedure

1. Read `meta.txt` first.
2. If `reduced-security-summary.json` exists, use it as the primary index.
3. Summarise snapshot scope and time range. State the window the journal
   artifacts cover (`snapshot.time_range`) and what `journal_coverage` says the
   journal still retains. An empty journal result for a period the journal no
   longer holds is not evidence that nothing happened, and must not be reported
   as reassurance.
4. Review SSH events:
   - accepted logins,
   - accepted-login sources that overlap the fail2ban banned set,
   - failed valid-user attempts,
   - invalid-user attempts,
   - repeated source IPs,
   - unusual usernames,
   - disconnect/preauth noise,
   - key-exchange and protocol errors.
5. Review fail2ban state:
   - active jails,
   - banned IP count,
   - repeated bans,
   - possible missing jails.
6. Review exposed services from `ss-listening.txt`.
7. Review failed systemd units.
8. Review SSH hardening using the effective config across `sshd_config.txt`
   and `sshd_config.d/*.conf`:
   - `PermitRootLogin no`,
   - `PasswordAuthentication no`,
   - `KbdInteractiveAuthentication no`,
   - `PubkeyAuthentication yes`,
   - `AllowUsers` if feasible,
   - `MaxAuthTries`,
   - `LoginGraceTime`,
   - `X11Forwarding no`.
   Respect OpenSSH first-match-wins semantics and use `sshd_config_d_ls.txt`
   ordering when present.
9. Review exposed services for a VPS profile:
   - separate public binds from loopback-only services,
   - treat mDNS, printing, and wireless services as hardening observations,
     not compromise evidence by themselves.
10. Review privilege-equivalent group membership:
   - accounts in `sudo`, `docker`, or similar groups are effectively
     privileged even if they are not named `root`.
11. Review container inventory: images in use, and ports published beyond the
    loopback. Where the collector user is in the `docker` group, treat container
    surface as host surface.
12. Review patch and reboot state: pending security updates, a pending reboot,
    and an uptime long enough that the running kernel predates them.
13. Review accepted SSH keys: the fingerprint set, the file's mode and mtime,
    and any key whose type or length is legacy. An `authorized_keys` unchanged
    across the reviewed period is evidence that no key was added in it.
14. Review units under `/etc/systemd/system`, including symlinks and their
    targets, as a persistence surface. If `systemd_etc_units.records_symlinks`
    is false, the listing excluded symlinks and cannot speak for them.
15. Produce a concise report.

## Output format

Use this structure:

### Executive summary

State whether there is evidence of compromise.

### High-priority findings

Only include concrete risks.

### Medium/low-priority findings

Include hardening suggestions.

### Background noise

Summarise brute-force and `[preauth]` activity without overemphasising it.

### Manual checks for owner

List exact read-only commands the owner may run manually.
If no manual checks are needed, say so explicitly.

### Suggested next actions

Prioritised, minimal, non-destructive.

## Interpretation rules

- A large number of failed SSH attempts is not itself evidence of compromise.
- Accepted logins are high-value evidence and must be reviewed carefully.
- Unknown listening services are more important than repeated failed preauth noise.
- Failed systemd units may indicate misconfiguration or failed persistence attempts; distinguish these carefully.
- Recommendations must be reversible and manually approved.
- An empty result is only evidence of absence inside the interval the snapshot
  can speak to. Outside the journal's retained range, for artifacts classified
  `missing_optional_tool`, `absent_optional`, or `unexpected_failure`, and for
  any section carrying an `unavailable_reason`, say "cannot determine from this
  snapshot" instead.
- Counts drawn from a bounded listing are lower bounds. Where a section reports
  `*_truncated` or a count flagged as not a total, say "at least N".
