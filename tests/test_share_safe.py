"""Share-safe projections retain evidence identities, never source descriptions."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scubatank.reporting import build_report, render_html, render_markdown, share_safe_report, validate_report, write_reports
from test_reporting import example

ROOT = Path(__file__).resolve().parents[1]
SENTINEL = "private-description-do-not-share"


def sensitive_report():
    finding, arguments = example()
    finding["message"] = SENTINEL
    finding["limitations"] = [SENTINEL]
    finding["paths"][0]["claim"] = SENTINEL
    finding["paths"][0]["limitations"] = [SENTINEL]
    for action in finding["remediation"]:
        action.update(title=SENTINEL, rationale=SENTINEL, owner=SENTINEL, exception=SENTINEL)
    for framework in ("nist", "attack"):
        for mapping in finding["mappings"][framework]:
            mapping.update(title=SENTINEL, rationale=SENTINEL)
    arguments["limitations"] = [SENTINEL]
    arguments["scope"]["description"] = SENTINEL
    arguments["sources"][0].update(producer=SENTINEL, path=SENTINEL, exclusions=[SENTINEL], collection_errors=[SENTINEL],
        observations=[{"ref": "graph#/extra", "value": {"description": SENTINEL}}])
    arguments["sources"][0]["scope"]["description"] = SENTINEL
    for entity in arguments["entities"]:
        entity.update(kind=SENTINEL, label=SENTINEL, properties={"description": SENTINEL})
    arguments["edges"][0].update(type=SENTINEL, properties={"description": SENTINEL}, semantics=SENTINEL,
                                  prerequisites=[SENTINEL], limitations=[SENTINEL])
    arguments["evidence"]["graph#/records/0"]["value"] = {"description": SENTINEL}
    arguments["upstream_findings"] = [{"id": "graph:MS.AAD.3.1v1", "source_id": "graph", "policy_id": "MS.AAD.3.1v1",
        "product": SENTINEL, "result": SENTINEL, "criticality": SENTINEL, "details": SENTINEL, "operator_note": SENTINEL,
        "annotations": {"Requirement": SENTINEL}, "evidence_refs": ["graph#/records/0"]}]
    return build_report([finding], **arguments)


class ShareSafeTests(unittest.TestCase):
    def test_projection_removes_descriptions_payloads_and_properties_but_keeps_ids_hashes(self):
        original = sensitive_report()
        unchanged = copy.deepcopy(original)
        safe = share_safe_report(original)
        validate_report(safe)
        self.assertEqual(original, unchanged)
        self.assertNotIn(SENTINEL, json.dumps(safe))
        self.assertEqual(safe["counts"], original["counts"])
        self.assertEqual(safe["findings"][0]["finding_id"], original["findings"][0]["finding_id"])
        self.assertEqual(safe["sources"][0]["sha256"], original["sources"][0]["sha256"])
        self.assertEqual(set(safe["evidence"]), set(original["evidence"]))
        self.assertTrue(all("value" not in record for record in safe["evidence"].values()))
        self.assertTrue(all(not entity["properties"] for entity in safe["entities"]))
        self.assertEqual(safe["entities"][0]["label"], safe["entities"][0]["id"])

    def test_share_safe_write_applies_to_all_four_outputs(self):
        with tempfile.TemporaryDirectory(dir=ROOT / ".build") as temporary:
            outputs = write_reports(sensitive_report(), temporary, share_safe=True)
            for kind, path in outputs.items():
                with self.subTest(kind=kind):
                    self.assertNotIn(SENTINEL, path.read_text(encoding="utf-8"))
            safe = json.loads(outputs["json"].read_text(encoding="utf-8"))
            validate_report(safe)
            self.assertNotIn("value", safe["evidence"]["graph#/records/0"])

    def test_structured_path_counts_survive_share_safe_projection(self):
        finding, arguments = example()
        finding["paths"][0].update(other_path_count=12,
            path_count_scope="additional shortest routes to selected control-plane groups within 12 edges")
        report = build_report([finding], **arguments)
        safe = share_safe_report(report)
        self.assertEqual(safe["findings"][0]["paths"][0]["other_path_count"], 12)
        self.assertEqual(safe["findings"][0]["paths"][0]["path_count_scope"], finding["paths"][0]["path_count_scope"])

    def test_report_generation_makes_no_socket_calls(self):
        report = sensitive_report()
        with tempfile.TemporaryDirectory(dir=ROOT / ".build") as temporary:
            with patch("socket.socket", side_effect=AssertionError("network is forbidden")), patch("socket.create_connection", side_effect=AssertionError("network is forbidden")):
                outputs = write_reports(report, temporary, share_safe=True)
        self.assertEqual(len(outputs), 4)

    def test_why_unknown_precedes_actions_in_html_and_markdown(self):
        finding, arguments = example()
        finding.update(status="Unknown", missing_evidence=["qualifiers not available"], confidence="Unknown")
        report = build_report([finding], **arguments)
        for text in (render_html(report), render_markdown(report)):
            self.assertLess(text.index("Why Unknown?"), text.index("Proposed remediation"))
            self.assertIn("qualifiers not available", text)
        safe = share_safe_report(report)
        self.assertEqual(safe["findings"][0]["status"], "Unknown")
        self.assertTrue(safe["findings"][0]["missing_evidence"])


if __name__ == "__main__":
    unittest.main()
