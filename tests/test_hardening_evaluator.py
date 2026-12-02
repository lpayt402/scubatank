"""Offline scale, candidate bounds, and conservative control-plane joins."""
import time
import unittest
from unittest.mock import patch

from pathlib import Path

from scubatank import assessment, evaluator
from scubatank.importers import import_manifest
from test_evaluator import AD, CLOUD, WHEN, bundle, fact


def entity(identifier, kind="ADGroup", boundary="forest-a", properties=None):
    return {"id": identifier, "kind": kind, "boundary_id": boundary,
            "native_id": identifier, "label": identifier,
            "properties": properties or {}, "evidence_refs": ["graph#/nodes/" + identifier]}


def membership(identifier, source, target):
    return {"id": identifier, "source_id": source, "target_id": target, "type": "MemberOf",
            "semantics": "upstream-derived", "properties": {"denied": False, "preconditions": {}},
            "evidence_refs": ["graph#/edges/" + identifier]}


def linked_user_graph():
    data = bundle()
    data["edges"] = []
    for subject, predicate in ((AD, "enabled"), (CLOUD, "enabled"), (CLOUD, "active_privileged_role")):
        fact(data, subject, predicate, True)
    return data


class HardeningEvaluatorTests(unittest.TestCase):
    def identity_candidates(self, data):
        return [c for c in evaluator.prepare_candidates(data, as_of=WHEN)
                if c["rule_id"] == "ST.CORR.IDENTITY.003" and c["entity_ids"]]

    def test_one_user_one_shortest_path_and_additional_shortest_route_count(self):
        data = linked_user_graph()
        for identifier in ("group-a", "group-b", "control-a", "control-b"):
            data["entities"].append(entity(identifier))
        data["edges"] = [membership("a1", AD, "group-a"), membership("a2", AD, "group-b"),
                         membership("b1", "group-a", "control-a"), membership("b2", "group-b", "control-a"),
                         membership("c1", "group-a", "control-b")]
        fact(data, "control-a", "ad_control_plane", True)
        fact(data, "control-b", "ad_control_plane", True)
        data["identity_links"].append(dict(data["identity_links"][0], id="duplicate-observation"))
        candidates = self.identity_candidates(data)
        self.assertEqual(len(candidates), 1)
        candidate = candidates[0]
        self.assertEqual(candidate["context"]["shortest_path_edge_ids"], ["a1", "b1"])
        self.assertEqual(candidate["context"]["other_path_count"], 2)
        self.assertEqual(candidate["edge_ids"], ["a1", "b1"])
        self.assertEqual(set(candidate["checks"].values()), {True})
        self.assertFalse(candidate["integrity_gaps"])

    def test_positive_control_plane_target_preferred_over_false_target(self):
        data = linked_user_graph()
        for identifier, value in (("not-control", False), ("control", True)):
            data["entities"].append(entity(identifier))
            data["edges"].append(membership(identifier, AD, identifier))
            fact(data, identifier, "ad_control_plane", value)
        candidate = self.identity_candidates(data)[0]
        self.assertEqual(candidate["context"]["shortest_path_edge_ids"], ["control"])
        self.assertIs(candidate["checks"]["ad_control_plane"], True)

    def test_unlinked_user_has_one_explicit_unknown_candidate(self):
        data = linked_user_graph()
        data["identity_links"] = []
        candidates = self.identity_candidates(data)
        self.assertEqual(len(candidates), 1)
        self.assertIsNone(candidates[0]["checks"]["identity_link"])

    def test_false_group_cannot_hide_an_unconfirmed_tier_zero_proposal(self):
        data = linked_user_graph()
        data["entities"].extend([entity("false-control"), entity("tier-zero", properties={"isTierZero": True})])
        data["edges"].extend([membership("false-control", AD, "false-control"), membership("proposal", AD, "tier-zero")])
        fact(data, "false-control", "ad_control_plane", False)
        candidate = self.identity_candidates(data)[0]
        self.assertIsNone(candidate["checks"]["ad_control_plane"])
        self.assertEqual(candidate["context"]["shortest_path_edge_ids"], ["proposal"])

    def test_tier_zero_property_without_confirmation_is_unknown(self):
        data = linked_user_graph()
        data["entities"].append(entity("tier-zero", properties={"isTierZero": True}))
        data["edges"].append(membership("member", AD, "tier-zero"))
        candidate = self.identity_candidates(data)[0]
        self.assertIsNone(candidate["checks"]["ad_control_plane"])
        self.assertTrue(candidate["gaps"])
        self.assertEqual(candidate["context"]["shortest_path_edge_ids"], ["member"])

    def test_missing_each_qualifier_fails_closed_with_explanation(self):
        for properties in ({}, {"denied": False}, {"preconditions": {}}):
            data = linked_user_graph()
            data["entities"].append(entity("control"))
            edge = membership("member", AD, "control")
            edge["properties"] = properties
            data["edges"].append(edge)
            fact(data, "control", "ad_control_plane", True)
            with self.subTest(properties=properties):
                candidate = self.identity_candidates(data)[0]
                self.assertTrue(any("qualifiers not available" in gap for gap in candidate["integrity_gaps"]))

    def test_scope_excluded_nodes_cannot_supply_facts_links_or_intermediate_paths(self):
        for excluded in (AD, CLOUD, "intermediate", "control"):
            data = linked_user_graph()
            data["entities"].extend([entity("intermediate"), entity("control")])
            data["edges"] = [membership("first", AD, "intermediate"), membership("second", "intermediate", "control")]
            fact(data, "control", "ad_control_plane", True)
            next(record for record in data["entities"] if record["id"] == excluded)["properties"]["correlation_excluded"] = True
            candidates = self.identity_candidates(data)
            with self.subTest(excluded=excluded):
                self.assertTrue(not candidates or all(candidate["gaps"] for candidate in candidates))
                join = evaluator.Join(data, WHEN, 168)
                self.assertNotIn(excluded, join.entities)
                self.assertFalse(any(item["subject_id"] == excluded for item in join.facts))
                self.assertFalse(any(excluded in (edge["source_id"], edge["target_id"]) for edge in join.edges))
                self.assertFalse(any(excluded in (link["ad_entity_id"], link["cloud_entity_id"]) for link in join.links))

    def test_membership_does_not_walk_wrong_forest_or_non_group_intermediate(self):
        for boundary, kind in (("forest-b", "ADGroup"), ("forest-a", "ADComputer")):
            data = linked_user_graph()
            data["entities"].extend([entity("intermediate", kind, boundary), entity("control")])
            data["edges"] = [membership("first", AD, "intermediate"), membership("second", "intermediate", "control")]
            fact(data, "control", "ad_control_plane", True)
            self.assertIsNone(self.identity_candidates(data)[0]["checks"]["membership_path"])

    def test_candidate_limit_retains_details_and_counts_unknown_remainder(self):
        data = bundle()
        for index in range(8):
            data["edges"].append(dict(data["edges"][0], id="reset-" + str(index)))
        for limit in (0, 3):
            with patch.object(evaluator, "MAX_CANDIDATES", limit):
                candidates = evaluator.prepare_candidates(data, as_of=WHEN)
            summaries = [c for c in candidates if "omitted_candidate_count" in c["context"]]
            details = [c for c in candidates if "omitted_candidate_count" not in c["context"]]
            with self.subTest(limit=limit):
                self.assertEqual(len(details), limit)
                self.assertLessEqual(len(summaries), len(evaluator.RULES))
                self.assertEqual(candidates.issues[0]["code"], "CandidateLimitExceeded")
                self.assertEqual(sum(c["context"]["omitted_candidate_count"] for c in summaries),
                                 candidates.issues[0]["omitted_candidate_count"])
                self.assertTrue(all(c["gaps"] and c["checks"]["candidate_limit"] is None for c in summaries))
                self.assertEqual(len({c["candidate_id"] for c in candidates}), len(candidates))

    def test_overflow_summary_report_retains_unknown_count_without_opa(self):
        fixture = Path(__file__).resolve().parents[1] / "fixtures/demo"
        data = import_manifest(fixture / "manifest.json")
        # Isolate result packaging from the external OPA runtime. These summaries
        # all lack a required predicate and are explicitly Unknown.
        def unknown_decisions(candidates, **kwargs):
            return [{"candidate_id": c["candidate_id"], "rule_id": c["rule_id"], "status": "Unknown"}
                    for c in candidates]
        with patch.object(evaluator, "MAX_CANDIDATES", 0), patch.object(assessment, "evaluate", side_effect=unknown_decisions):
            report = assessment.assess(data, as_of="2026-10-02T08:00:00Z", evidence_root=fixture)
        self.assertLessEqual(len(report["findings"]), len(evaluator.RULES))
        self.assertTrue(all(finding["status"] == "Unknown" for finding in report["findings"]))
        self.assertGreater(sum(finding["omitted_candidate_count"] for finding in report["findings"]), 6)
        self.assertTrue(any("CandidateLimitExceeded" in issue for issue in report["limitations"]))

    def test_default_window_is_168_hours(self):
        data = linked_user_graph()
        data["sources"][0]["collected_at"] = "2026-09-29T12:00:00Z"
        data["sources"][0]["observation_window"] = {"oldest_at": "2026-09-29T12:00:00Z", "newest_at": "2026-09-29T12:00:00Z"}
        data["entities"].append(entity("control"))
        data["edges"].append(membership("member", AD, "control"))
        fact(data, "control", "ad_control_plane", True)
        self.assertFalse(self.identity_candidates(data)[0]["integrity_gaps"])
        narrowed = evaluator.prepare_candidates(data, as_of=WHEN, max_age_hours=24)
        self.assertTrue(next(c for c in narrowed if c["rule_id"] == evaluator.RULES[1])["integrity_gaps"])

    def test_synthetic_4000_users_26000_edges_under_30_seconds(self):
        data = bundle()
        data["entities"], data["edges"], data["identity_links"], data["facts"] = [], [], [], []
        groups = ["group-" + str(index) for index in range(500)]
        data["entities"].extend(entity(group) for group in groups)
        for index, group in enumerate(groups):
            for offset in range(1, 5):
                data["edges"].append(membership("nested-%d-%d" % (index, offset), group, groups[(index + offset) % 500]))
        fact(data, groups[-1], "ad_control_plane", True)
        for index in range(4000):
            ad, cloud = "ad-user-" + str(index), "cloud-user-" + str(index)
            data["entities"].extend([entity(ad, "ADUser"), entity(cloud, "CloudUser", "tenant-a")])
            data["identity_links"].append({"id": "link-" + str(index), "ad_entity_id": ad, "cloud_entity_id": cloud,
                                           "method": "established_id_link", "conflict": False, "evidence_refs": ["graph#/links/" + str(index)]})
            for subject, predicate in ((ad, "enabled"), (cloud, "enabled"), (cloud, "active_privileged_role")):
                fact(data, subject, predicate, True)
            for offset in range(6):
                data["edges"].append(membership("user-%d-%d" % (index, offset), ad, groups[(index + offset) % 500]))
        self.assertEqual(len(data["edges"]), 26000)
        started = time.perf_counter()
        candidates = evaluator.prepare_candidates(data, as_of=WHEN)
        elapsed = time.perf_counter() - started
        self.assertEqual(len([c for c in candidates if c["rule_id"] == evaluator.RULES[1]]), 4000)
        self.assertFalse(candidates.issues)
        self.assertLess(elapsed, 30, "4000-user/26000-edge offline joins took %.3fs" % elapsed)
        print("\nSCALE: 4000 users / 26000 edges / %.3f seconds" % elapsed)


if __name__ == "__main__":
    unittest.main()
