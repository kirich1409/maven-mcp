"""OSV batch coverage and uncertainty at the tool boundary."""

import json
import unittest
import unittest.mock

from _helpers import mock_urlopen, server


def _deps(count):
    return [{"groupId": "g", "artifactId": f"a{i}", "version": "1"} for i in range(count)]


def _json(value):
    return 200, json.dumps(value).encode()


class BatchCoverageTest(unittest.TestCase):
    def test_ambiguous_batch_leaves_every_input_unverified(self):
        hit = {"vulns": [{"id": "GHSA-known"}]}
        cases = [
            None, [], {}, {"results": None}, {"results": {}},
            {"results": []}, {"results": [hit]}, {"results": [hit, {}, {}]},
            {"error": "failed", "results": [{}, {}]},
        ]
        for malformed in (
            None, 1, "bad", [], {"error": "failed"}, {"unexpected": True},
            {"vulns": None}, {"vulns": {}}, {"vulns": "bad"}, {"vulns": [1]},
            {"vulns": [{}]}, {"vulns": [{"id": 5}]}, {"vulns": [{"id": " "}]},
            {"vulns": [{"id": "\ud800"}]}, {"vulns": [{"id": "CVE-A", "modified": []}]},
            {"vulns": [], "next_page_token": []},
        ):
            cases.append({"results": [hit, malformed]})
        for response in [_json(case) for case in cases] + [(200, b"{bad")]:
            with self.subTest(response=response), unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen([response]),
            ) as request:
                out = server.handle_get_dependency_vulnerabilities({"dependencies": _deps(2)})
                self.assertEqual(out["capabilityUnavailable"], "invalid_response")
                self.assertEqual(out["results"], [
                    {**dep, "capabilityUnavailable": "invalid_response",
                     "vulnerabilities": [], "vulnerabilityCount": 0}
                    for dep in _deps(2)
                ])
                self.assertEqual(request.call_count, 1)  # No ID can be assigned reliably.

    def test_empty_result_for_each_input_is_complete(self):
        response = _json({"results": [{}, {"vulns": []}]})
        with unittest.mock.patch("urllib.request.urlopen", side_effect=mock_urlopen([response])):
            out = server.query_osv_batch(_deps(2))
        self.assertEqual(out, [{**dep, "vulnerabilities": []} for dep in _deps(2)])

    def test_failed_middle_chunk_preserves_order_and_good_siblings(self):
        responses = [
            _json({"results": [{}, {"vulns": [{"id": "GHSA-a"}]}]}),
            _json({"results": [{}]}),
            _json({"results": [{"vulns": [{"id": "MAL-b"}]}]}),
            _json({"id": "GHSA-a", "summary": "First"}),
            _json({"id": "MAL-b", "summary": "Last"}),
        ]
        with unittest.mock.patch.object(server, "OSV_QUERYBATCH_MAX", 2), unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses),
        ):
            rows = server.query_osv_batch(_deps(5))
        self.assertEqual([r["artifactId"] for r in rows], ["a0", "a1", "a2", "a3", "a4"])
        self.assertEqual([r.get("capabilityUnavailable") for r in rows],
                         [None, None, "invalid_response", "invalid_response", None])
        self.assertEqual([v["summary"] for r in rows for v in r["vulnerabilities"]],
                         ["First", "Last"])
        self.assertTrue(rows[4]["vulnerabilities"][0]["malicious"])

    def test_additional_page_marks_only_its_row_and_keeps_known_ids(self):
        responses = [
            _json({"results": [{"vulns": [{"id": "GHSA-a"}], "next_page_token": "more"}, {}]}),
            _json({"id": "GHSA-a", "summary": "First"}),
        ]
        with unittest.mock.patch("urllib.request.urlopen", side_effect=mock_urlopen(responses)):
            out = server.handle_get_dependency_vulnerabilities({"dependencies": _deps(2)})
        hit, complete = out["results"]
        self.assertEqual(hit["capabilityUnavailable"], "truncated")
        self.assertEqual(hit["vulnerabilities"][0]["id"], "GHSA-a")
        self.assertNotIn("safeUpgrade", hit)
        self.assertNotIn("capabilityUnavailable", complete)

    def test_unverified_after_version_does_not_clear_an_advisory(self):
        before = {**_deps(1)[0], "vulnerabilities": [{"id": "GHSA-a"}]}
        after = {**_deps(1)[0], "version": "2", "vulnerabilities": [],
                 "capabilityUnavailable": "invalid_response"}
        change = {"groupId": "g", "artifactId": "a0", "fromVersions": ["1"], "toVersions": ["2"]}
        target = {"groupId": "g", "artifactId": "a0", "fromVersion": "1", "toVersion": "2"}
        delta = server._classify_vuln_delta([target], {"changed": [change]}, [before, after])
        self.assertEqual(delta["vulnerabilities"]["fixed"], [])
        self.assertNotIn("vulnerabilityDelta", delta["targets"][0])
        self.assertEqual(delta["capabilityUnavailable"], "invalid_response")

    def test_unverified_before_version_cannot_establish_a_new_advisory(self):
        before = {**_deps(1)[0], "vulnerabilities": [], "capabilityUnavailable": "invalid_response"}
        after = {**_deps(1)[0], "version": "2", "vulnerabilities": [{"id": "GHSA-a"}]}
        change = {"groupId": "g", "artifactId": "a0", "fromVersions": ["1"], "toVersions": ["2"]}
        delta = server._classify_vuln_delta([], {"changed": [change]}, [before, after])
        self.assertEqual(delta["vulnerabilities"]["introduced"], [])
        self.assertEqual(delta["vulnerabilities"]["uncompared"][0]["id"], "GHSA-a")
        self.assertTrue(delta["fixesIncomplete"])

    def test_path_query_propagates_an_incomplete_osv_result(self):
        graph = {"ok": True, "nodes": _deps(2), "edges": [], "partial": False, "truncated": False}
        with unittest.mock.patch.object(server, "resolve_pom_graph", return_value=graph), \
                unittest.mock.patch("urllib.request.urlopen", side_effect=mock_urlopen([
                    _json({"results": [{}]}),
                ])):
            out = server.get_vulnerability_paths("g", "a0", "1")
        self.assertTrue(out["partial"])
        self.assertEqual(out["capabilityUnavailable"], "invalid_response")
        self.assertEqual(out["vulnerabilityPaths"], [])
