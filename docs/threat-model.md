# Threat model

## Assets

Kunadonokami protects:

- VPS integrity,
- SSH access control,
- server configuration confidentiality,
- operational privacy,
- owner credentials and SSH keys,
- reliability of security review.

## Main risks

### 1. Direct compromise of the VPS

Examples:

- successful SSH login by an attacker,
- weak password authentication,
- exposed management services,
- compromised user account,
- persistence via systemd, cron, shell profile, or SSH keys.

### 2. Agent-induced risk

Examples:

- giving the agent sudo access,
- giving the agent SSH credentials,
- allowing unrestricted shell execution on production,
- allowing an MCP/tool server to expose unsafe operations,
- hallucinated firewall or SSH changes.

### 3. Snapshot leakage

Snapshots may contain sensitive information:

- hostnames,
- usernames,
- IP addresses,
- listening services,
- container names, images, and published ports,
- accepted SSH key fingerprints, comments, and types,
- patch level and pending updates,
- deployment patterns,
- operational baseline.

Snapshots should be treated as sensitive artifacts, and so is the reduced
summary derived from one: it quotes the same material in reduced form.
`docs/artifact-profiles.md` classifies every field of the current output and
says which artifact may be handed to whom. Where a session is not fully private,
the sanitised profile is the artifact to hand over, and it is best-effort risk
reduction rather than a formal anonymity guarantee.

Retaining an earlier snapshot so a later one can be compared against it retains
that snapshot's sensitivity for as long as it is kept, and a delta between two
snapshots quotes both. Treat retained snapshots and the delta as the same class
of artifact as the snapshot itself.

Key material itself is never collected: `authorized_keys` is recorded as
`ssh-keygen -lf` fingerprints. A fingerprint still identifies a key, and a key
comment usually names a person or a machine, so both stay inside the sensitive
set. A pending-update list is an inventory of unpatched software and should be
treated the same way.

### 4. Collector supply-chain risk

Examples:

- piping remotely fetched code directly into a privileged shell,
- running an unreviewed collector revision on the VPS,
- leaving mutable tool checkouts or temporary scripts on the VPS longer than needed.

## Security boundaries

The owner may run privileged collection.

The AI reviewer may read only copied snapshot artifacts.

The repository and analysis workflow may stay local. The VPS only needs a
reviewed collector copy long enough to create the snapshot.

The AI reviewer must not:

- connect to the VPS,
- request credentials,
- run sudo,
- modify live configuration,
- autonomously remediate findings.

## Local policy

Public repository code should not encode the owner's real infrastructure assumptions.

Keep private:

- actual hostnames,
- VPS provider details,
- trusted IP ranges,
- real usernames,
- real service topology,
- suppression rules,
- normal traffic baseline,
- exact response thresholds.

The reducer reads such a baseline when it is given one with `--policy`, and the
findings it derives quote the very items listed above. That file belongs beside
the synthetic example as `policies/*.local.yml`, which is gitignored. Its
findings are private-reduced material; the sanitised profile keeps them, with
the addresses, fingerprints, images, and accounts they name pseudonymised and
the policy's own filename dropped.
