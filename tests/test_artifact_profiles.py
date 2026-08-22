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
from reducers.policy_baseline import load_policy
from reducers.reduce_snapshot import reduce_snapshot

POLICY_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "policies"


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


class BaselineFindingSubjectTest(unittest.TestCase):
    """A baseline finding names in data every concrete item its prose quotes."""

    @classmethod
    def setUpClass(cls) -> None:
        policy = load_policy(POLICY_FIXTURE_DIR / "violating-rfc3339.yml")
        cls.summary = reduce_snapshot(RFC3339_FIXTURE_DIR, policy=policy)
        cls.baseline_findings = [
            finding
            for finding in cls.summary["findings"]
            if finding.get("origin") == "policy_baseline"
        ]

    def test_the_baseline_produced_findings(self) -> None:
        self.assertTrue(self.baseline_findings)

    def test_every_quoting_finding_records_its_subjects(self) -> None:
        for finding in self.baseline_findings:
            with self.subTest(title=finding["title"]):
                self.assertTrue(finding.get("subjects"), finding["title"])

    def test_every_subject_value_appears_in_the_prose(self) -> None:
        for finding in self.baseline_findings:
            prose = f"{finding['title']} {finding['evidence']}"
            for subject in finding.get("subjects", []):
                with self.subTest(subject=subject["value"]):
                    self.assertIn(subject["value"], prose)

    def test_reducer_findings_are_not_marked_as_baseline_findings(self) -> None:
        titles = {
            finding["title"]
            for finding in self.summary["findings"]
            if "origin" not in finding
        }

        self.assertIn("Collector user belongs to root-equivalent groups", titles)


if __name__ == "__main__":
    unittest.main()
