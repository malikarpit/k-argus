"""L0 identity/claim consistency only; this suite proves no runtime invariant."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = "specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md"


class InvariantCrosswalkConsistency(unittest.TestCase):
    def setUp(self):
        self.canonical = dict(re.findall(
            r"^### `(INV-E0[1-7])`: (.+)$", (ROOT / SOURCE).read_text(), re.MULTILINE))
        self.assertEqual(len(self.canonical), 7)
        self.crosswalk = (ROOT / "docs/requirements/invariants.md").read_text()

    def test_active_problem1_identities_match_canonical_source(self):
        marker = "## 2. Canonical Problem 1 identities"
        self.assertIn(marker, self.crosswalk)
        section = self.crosswalk.split(marker, 1)[1].split("\n## ", 1)[0]
        rows = [line.split("|")[1:-1] for line in section.splitlines()
                if line.startswith("| `INV-E")]
        self.assertEqual(len(rows), 7)
        found = {cells[0].strip().strip("`"): cells[1].strip() for cells in rows}
        self.assertEqual(found, self.canonical)
        for cells in rows:
            self.assertIn(SOURCE, cells[2])

    @unittest.skipUnless((ROOT / "AGENTS.md").is_file(), "Internal AGENTS.md omitted from public repository")
    def test_operating_summary_keeps_canonical_id_meanings(self):
        agents = (ROOT / "AGENTS.md").read_text()
        section = agents.split("### Problem 1:", 1)[1].split("### Problem 2:", 1)[0]
        for identity, title in self.canonical.items():
            with self.subTest(identity=identity):
                self.assertIn(f"`{identity}` ({title})", section)

    def test_quarantined_historical_rows_cannot_claim_verified(self):
        marker = "## 4. Historical unverified mappings"
        self.assertIn(marker, self.crosswalk)
        section = self.crosswalk.split(marker, 1)[1]
        rows = [line for line in section.splitlines() if line.startswith("| `")]
        self.assertTrue(rows)
        for row in rows:
            self.assertEqual(row.split("|")[-2].strip(), "`UNVERIFIED_MAPPING`")

    def test_modality_ceiling_uses_requirement_not_replay_invariant(self):
        text = (ROOT / "docs/requirements/modality-specification-and-budgets.md").read_text()
        lines = [line for line in text.splitlines() if "Envelope Ceiling" in line]
        self.assertEqual(len(lines), 1)
        self.assertIn("REQ-PROTO-001", lines[0])
        self.assertNotIn("INV-E07", lines[0])


if __name__ == "__main__":
    unittest.main()
