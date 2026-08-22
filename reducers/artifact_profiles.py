"""The artifact profiles a Kunadonokami document can be stamped with.

Every artifact this repository produces says which profile it belongs to, because
the profiles differ in who may read them. `docs/artifact-profiles.md` holds the
per-field reasoning; this module holds the names the documents carry.
"""

from __future__ import annotations

PROFILE_FIELD = "artifact_profile"

# The reducer's and the differ's own output. It quotes concrete hosts, accounts,
# addresses, key fingerprints, images, and baseline findings, so it is private.
PRIVATE_REDUCED = "private-reduced"

# The same document with local identifiers pseudonymised, for a session the owner
# does not fully control. Best effort, not a formal anonymity guarantee.
AGENT_SANITISED = "agent-sanitised"

# Synthetic or fully sanitised material that may live in the public repository.
REPO_SAFE_EXAMPLE = "repo-safe-example"

PROFILES = (PRIVATE_REDUCED, AGENT_SANITISED, REPO_SAFE_EXAMPLE)

PRIVATE_NOTICE = (
    "This document quotes concrete host detail and is not public-safe. Sanitise it "
    "with the agent-sanitised profile before handing it to a session the owner does "
    "not control."
)
