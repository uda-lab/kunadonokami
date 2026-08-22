"""Every artifact says which profile it belongs to, and the repo keeps its word."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
RFC3339_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-rfc3339"
LATER_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "sanitized-snapshot-rfc3339-later"
EXAMPLE_SUMMARY = REPO_ROOT / "examples" / "sanitized-snapshot" / "reduced-security-summary.json"

sys.path.insert(0, str(REPO_ROOT))

from reducers.artifact_profiles import (
    AGENT_SANITISED,
    PRIVATE_REDUCED,
    PROFILE_FIELD,
    REPO_SAFE_EXAMPLE,
)
from reducers.diff_snapshots import diff_snapshots
from reducers.reduce_snapshot import reduce_snapshot


class ProfileStampTest(unittest.TestCase):
    def test_reducer_output_is_stamped_private(self) -> None:
        summary = reduce_snapshot(RFC3339_FIXTURE_DIR)

        self.assertEqual(summary[PROFILE_FIELD], PRIVATE_REDUCED)

    def test_diff_output_is_stamped_private(self) -> None:
        delta = diff_snapshots(RFC3339_FIXTURE_DIR, LATER_FIXTURE_DIR)

        self.assertEqual(delta[PROFILE_FIELD], PRIVATE_REDUCED)

    def test_committed_example_is_stamped_repo_safe(self) -> None:
        example = json.loads(EXAMPLE_SUMMARY.read_text(encoding="utf-8"))

        self.assertEqual(example[PROFILE_FIELD], REPO_SAFE_EXAMPLE)

    def test_the_three_profiles_are_distinct(self) -> None:
        self.assertEqual(
            len({PRIVATE_REDUCED, AGENT_SANITISED, REPO_SAFE_EXAMPLE}),
            3,
        )


if __name__ == "__main__":
    unittest.main()
