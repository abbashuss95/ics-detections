"""Consistency checks that need no Suricata or Zeek. Run with: python3 -m unittest -v"""

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CAT = json.loads((ROOT / "detections.json").read_text(encoding="utf-8"))
RULES = (ROOT / "rules" / "suricata" / "ics-detections.rules").read_text()
ZEEK = (ROOT / "zeek" / "ics-detections" / "main.zeek").read_text()
SITE = json.loads((ROOT / "config" / "site.json").read_text())

RULE_LINES = [ln for ln in RULES.splitlines() if ln.startswith("alert ")]
SIDS = {int(m.group(1)): ln for ln in RULE_LINES for m in [re.search(r"\bsid:(\d+);", ln)]}


class Catalog(unittest.TestCase):
    def test_report_has_print_margins(self):
        run_py = (ROOT / "run.py").read_text()
        self.assertRegex(run_py, r"@page\{size:A4;margin:1\dmm")
        self.assertIn("break-inside:avoid", run_py)
        for page in ("docs/report.html", "docs/examples/your-capture/report.html"):
            self.assertIn("@page{size:A4;margin:", (ROOT / page).read_text(), page)

    def test_ids_are_unique_and_ordered(self):
        ids = [d["id"] for d in CAT["detections"]]
        self.assertEqual(ids, [f"ICSD-{i:03d}" for i in range(1, len(ids) + 1)])

    def test_every_rule_is_in_the_catalog(self):
        listed = {s for d in CAT["detections"] for s in d["suricata_sids"]}
        self.assertEqual(set(SIDS), listed)

    def test_rule_messages_start_with_their_id(self):
        for d in CAT["detections"]:
            for sid in d["suricata_sids"]:
                self.assertIn(f'msg:"{d["id"]} ', SIDS[sid], sid)

    def test_rule_metadata_matches_catalog(self):
        for d in CAT["detections"]:
            for sid in d["suricata_sids"]:
                for a in d["attack"]:
                    self.assertIn(f"mitre_technique_id {a['id']}", SIDS[sid], sid)

    def test_zeek_notices_exist(self):
        for d in CAT["detections"]:
            name = d["zeek_notice"].split("::")[1]
            self.assertRegex(ZEEK, rf"\b{name},", d["id"])
            self.assertIn(f'"{d["id"]}', ZEEK, d["id"])

    def test_samples_exist_and_each_has_an_owner(self):
        samples = {p.name for p in (ROOT / "samples").glob("*.pcap")}
        used = {s for d in CAT["detections"] for s in d["samples"]}
        self.assertTrue(used <= samples, used - samples)
        self.assertEqual(samples - used, {"00-normal-operations.pcap"})

    def test_every_detection_is_explained(self):
        for d in CAT["detections"]:
            for key in ("title", "why", "why_ar", "how", "false_positives"):
                self.assertTrue(d[key].strip(), (d["id"], key))
            self.assertTrue(d["attack"] and d["otcc"], d["id"])

    def test_site_has_every_variable(self):
        used = set(re.findall(r"\$([A-Z0-9_]+)", RULES))
        self.assertTrue(used <= set(SITE), used - set(SITE))


if __name__ == "__main__":
    unittest.main()
