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


def _scan(deps):
    return {
        "buildSystem": "gradle",
        "resolvedBy": "gradle",
        "dependencies": [
            {
                **dep,
                "source": {"kind": "module-direct", "file": "build.gradle"},
                "usages": [{"module": "app", "configuration": "implementation"}],
            }
            for dep in deps
        ],
    }


class AuditCoverageTest(unittest.TestCase):
    def _audit(self, deps, responses, *, metadata=None, **args):
        from test_output_schemas import validate_against_schema

        def versions(group_id, artifact_id, ctx):
            return {"versions": ["1", "1.1"] if artifact_id == "a3" else ["1"]}

        with unittest.mock.patch.object(server, "scan_project", return_value=_scan(deps)), \
                unittest.mock.patch.object(server, "fetch_metadata", side_effect=metadata or versions), \
                unittest.mock.patch.object(server, "check_relocation", return_value=None), \
                unittest.mock.patch("urllib.request.urlopen", side_effect=mock_urlopen(responses)) as request:
            out = server.handle_audit_project_dependencies(args)
        self.assertEqual(request.call_count, len(responses))
        tool = next(t for t in server.TOOLS if t["name"] == "audit_project_dependencies")
        validate_against_schema(out, tool["outputSchema"])
        return out

    def test_unreachable_rows_are_issues_even_without_findings(self):
        self.assertTrue(server._has_audit_issue({
            "capabilityUnavailable": "unreachable", "vulnerabilities": [], "candidates": [],
        }))

    def test_filtered_and_full_counts_with_a_failed_batch_and_overlapping_upgrade(self):
        for filtered in (False, True):
            with self.subTest(filtered=filtered), unittest.mock.patch.object(
                server, "OSV_QUERYBATCH_MAX", 2,
            ):
                out = self._audit(_deps(5), [
                    _json({"results": [{}, {}]}),
                    (403, b""),
                    _json({"results": [{"vulns": [{"id": "GHSA-known"}]}]}),
                    _json({"id": "GHSA-known", "summary": "Known"}),
                ], onlyIssues=filtered)
            by_id = {row["artifactId"]: row for row in out["dependencies"]}
            self.assertEqual(list(by_id), ["a2", "a3", "a4"] if filtered else [f"a{i}" for i in range(5)])
            self.assertEqual(by_id["a3"]["candidates"][0]["version"], "1.1")
            self.assertEqual(by_id["a4"]["vulnerabilities"][0]["id"], "GHSA-known")
            self.assertNotIn("incompleteChecks", by_id["a4"])
            for key in ("a2", "a3"):
                self.assertEqual(by_id[key]["incompleteChecks"], ["vulnerabilities"])
                self.assertEqual(by_id[key]["capabilityUnavailable"], "unreachable")
            self.assertTrue(out["partial"])
            self.assertEqual(out["capabilityUnavailable"], "unreachable")
            expected = {
                "total": 5, "upgradeable": 1, "vulnerable": 1, "incomplete": 2,
                "incompleteChecks": 2, "advisoriesWithoutDetails": 0, "disabledChecks": ["licenses"],
            }
            if filtered:
                expected.update({"withIssues": 3, "clean": 2})
            self.assertEqual(out["summary"], expected)

    def test_incomplete_check_retained_when_deadline_expires_before_osv(self):
        clock = [0.0]

        def finish_metadata(*args):
            clock[0] = server.TOOL_DEADLINE
            return {"versions": ["1"]}

        with unittest.mock.patch.object(server, "_now", lambda: clock[0]), \
                unittest.mock.patch.object(server, "query_osv_batch") as query:
            out = self._audit(_deps(1), [], metadata=finish_metadata, onlyIssues=True)
        query.assert_not_called()
        self.assertEqual(out["dependencies"][0]["capabilityUnavailable"], "deadline")
        self.assertEqual(out["dependencies"][0]["incompleteChecks"], ["vulnerabilities"])
        self.assertEqual(out["summary"]["clean"], 0)
        self.assertEqual(out["summary"]["incomplete"], 1)
        self.assertTrue(out["partial"])

    def test_disabled_checks_are_distinct_from_missing_results(self):
        out = self._audit(_deps(1), [], includeVulnerabilities=False, onlyIssues=True)
        self.assertEqual(out["dependencies"], [])
        self.assertEqual(out["summary"]["disabledChecks"], ["vulnerabilities", "licenses"])
        self.assertEqual(out["summary"]["incompleteChecks"], 0)
        self.assertEqual(out["summary"]["clean"], 1)
        self.assertNotIn("capabilityUnavailable", out)
        self.assertNotIn("partial", out)

    def test_partial_metadata_and_ambiguous_osv_count_each_row_once(self):
        def partial_metadata(*args):
            return {"versions": ["1"], "_repositoryErrors": [
                {"url": "https://repo.example", "message": "HTTP 503", "status": 503},
            ]}

        out = self._audit(_deps(2), [_json({"results": [{}]})],
                          metadata=partial_metadata, onlyIssues=True)
        for row in out["dependencies"]:
            self.assertEqual(row["incompleteChecks"], ["versions", "vulnerabilities"])
            self.assertEqual(row["capabilityUnavailable"], "invalid_response")
        self.assertEqual(out["summary"]["incompleteChecks"], 4)
        self.assertEqual(out["summary"]["incomplete"], 2)
        self.assertEqual(out["summary"]["withIssues"], 2)
        self.assertEqual(out["summary"]["clean"], 0)

    def test_missing_pin_and_unknown_license_keep_requested_checks_visible(self):
        deps = _deps(2)
        del deps[1]["version"]
        with unittest.mock.patch.object(server, "resolve_dependency_license", side_effect=OSError):
            out = self._audit(deps, [_json({"results": [{}]})], includeLicenses=True, onlyIssues=True)
        first, second = out["dependencies"]
        self.assertEqual(first["incompleteChecks"], ["licenses"])
        self.assertEqual(second["incompleteChecks"], ["versions", "vulnerabilities", "licenses"])
        self.assertEqual(out["summary"]["incompleteChecks"], 4)
        self.assertEqual(out["summary"]["disabledChecks"], [])
        self.assertEqual(out["summary"]["withIssues"], 2)
        self.assertEqual(out["summary"]["clean"], 0)

    def test_deadline_between_batches_keeps_first_hit_and_marks_unsent_rows(self):
        clock = [100.0]
        sent = []

        def post(req, *args, **kwargs):
            sent.append((req.get_method(), kwargs["timeout"]))
            clock[0] += 0.25
            return mock_urlopen([_json({"results": [{"vulns": [{"id": "MAL-a"}]}, {}]})])(req)

        with unittest.mock.patch.object(server, "scan_project", return_value=_scan(_deps(5))), \
                unittest.mock.patch.object(server, "fetch_metadata", return_value={"versions": ["1"]}), \
                unittest.mock.patch.object(server, "check_relocation", return_value=None), \
                unittest.mock.patch.object(server, "_now", lambda: clock[0]), \
                unittest.mock.patch.object(server, "TOOL_DEADLINE", 0.25), \
                unittest.mock.patch.object(server, "OSV_QUERYBATCH_MAX", 2), \
                unittest.mock.patch("urllib.request.urlopen", side_effect=post):
            out = server.handle_audit_project_dependencies({})
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0], "POST")
        self.assertGreater(sent[0][1], 0)
        self.assertLessEqual(sent[0][1], 0.25)
        rows = out["dependencies"]
        self.assertEqual([row["artifactId"] for row in rows], [f"a{i}" for i in range(5)])
        self.assertEqual([r.get("capabilityUnavailable") for r in rows],
                         [None, None, "deadline", "deadline", "deadline"])
        finding = rows[0]["vulnerabilities"][0]
        self.assertEqual(finding["id"], "MAL-a")
        self.assertTrue(finding["malicious"])
        self.assertEqual(finding["detailsUnavailable"], "deadline")
        self.assertEqual(rows[0]["incompleteChecks"], ["vulnerabilities"])
        self.assertNotIn("incompleteChecks", rows[1])
        self.assertEqual(out["summary"]["vulnerable"], 1)
        self.assertEqual(out["summary"]["advisoriesWithoutDetails"], 1)
        self.assertEqual(out["summary"]["incomplete"], 4)
        self.assertEqual(out["summary"]["incompleteChecks"], 4)
        self.assertTrue(out["partial"])
        self.assertIn("deadline", out["notes"][0])

    def test_cap_provider_and_complete_unfixed_are_distinct(self):
        first = {"vulns": [{"id": "CVE-A"}, {"id": "CVE-B"}, {"id": "MAL-C"}]}
        second = {"vulns": [{"id": "CVE-B"}]}
        with unittest.mock.patch.object(server, "MAX_OSV_VULN_HYDRATIONS", 2):
            out = self._audit(_deps(2), [
                _json({"results": [first, second]}), _json({"id": "CVE-A", "affected": []}), (404, b""),
            ], onlyIssues=True)
        a, b = out["dependencies"]
        self.assertEqual([v.get("detailsUnavailable") for v in a["vulnerabilities"]],
                         [None, "provider", "cap"])
        self.assertIsNone(a["vulnerabilities"][0]["fixedVersion"])
        self.assertTrue(a["vulnerabilities"][2]["malicious"])
        self.assertEqual(b["vulnerabilities"][0]["detailsUnavailable"], "provider")
        self.assertEqual(out["summary"]["advisoriesWithoutDetails"], 3)
        self.assertEqual(out["summary"]["vulnerable"], 2)
        self.assertEqual(out["summary"]["incomplete"], 2)
        self.assertEqual(out["summary"]["incompleteChecks"], 2)
        self.assertEqual(out["summary"]["withIssues"], 2)
        self.assertEqual(out["summary"]["clean"], 0)
        self.assertTrue(out["partial"])
        self.assertNotIn("capabilityUnavailable", out)

    def test_fully_hydrated_finding_without_a_fix_is_complete(self):
        out = self._audit(_deps(1), [
            _json({"results": [{"vulns": [{"id": "CVE-A"}]}]}),
            _json({"id": "CVE-A", "affected": [], "summary": "Investigating"}),
        ])
        self.assertNotIn("partial", out)
        self.assertEqual(out["summary"]["incomplete"], 0)
        self.assertEqual(out["summary"]["advisoriesWithoutDetails"], 0)
        self.assertEqual(out["summary"]["vulnerable"], 1)
        self.assertNotIn("detailsUnavailable", out["dependencies"][0]["vulnerabilities"][0])


class AdvisoryDetailCoverageTest(unittest.TestCase):
    def test_deadline_before_first_post(self):
        with unittest.mock.patch.object(server, "_now", return_value=2.0), \
                unittest.mock.patch("urllib.request.urlopen") as request:
            rows = server.query_osv_batch(_deps(2), deadline=2.0)
        request.assert_not_called()
        self.assertEqual([row["capabilityUnavailable"] for row in rows], ["deadline", "deadline"])

    def test_budget_is_recomputed_before_each_get_and_no_late_get_starts(self):
        clock = [5.0]
        sent = []
        responses = mock_urlopen([
            _json({"results": [{"vulns": [{"id": "CVE-A"}, {"id": "CVE-B"}]}]}),
            _json({"id": "CVE-A", "summary": "Known"}),
        ])

        def request(req, *args, **kwargs):
            sent.append((req.get_method(), kwargs["timeout"]))
            clock[0] += 0.5
            return responses(req)

        with unittest.mock.patch.object(server, "_now", lambda: clock[0]), \
                unittest.mock.patch("urllib.request.urlopen", side_effect=request):
            row = server.query_osv_batch(_deps(1), deadline=6.0)[0]
        self.assertEqual([item[0] for item in sent], ["POST", "GET"])
        self.assertLessEqual(sent[0][1], 1)
        self.assertLessEqual(sent[1][1], 0.5)
        first, second = row["vulnerabilities"]
        self.assertEqual(first["summary"], "Known")
        self.assertNotIn("detailsUnavailable", first)
        self.assertEqual(second["detailsUnavailable"], "deadline")

    def test_retry_delay_larger_than_budget_is_skipped(self):
        with unittest.mock.patch.object(server, "_now", return_value=40.0), \
                unittest.mock.patch.object(server, "_backoff_delay", return_value=1.0), \
                unittest.mock.patch.object(server, "_sleep") as pause, \
                unittest.mock.patch("urllib.request.urlopen", side_effect=mock_urlopen([(503, b"")])) as req:
            row = server.query_osv_batch(_deps(1), deadline=40.5)[0]
        self.assertEqual(req.call_count, 1)
        pause.assert_not_called()
        self.assertEqual(row["capabilityUnavailable"], "unreachable")

    def test_failed_or_malformed_advisory_get_keeps_bare_id(self):
        for response in (
            (404, b""), (200, b"bad"), _json({}), _json({"id": "MAL-A"}),
            _json({"id": "other", "withdrawn": "yesterday"}),
            _json({"id": "MAL-A", "severity": [None]}),
            _json({"id": "MAL-A", "database_specific": {"severity": 42}}),
            _json({"id": "MAL-A", "affected": [{}], "references": [None]}),
        ):
            with self.subTest(response=response), unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen([
                    _json({"results": [{"vulns": [{"id": "MAL-A"}]}]}), response,
                ]),
            ):
                out = server.handle_get_dependency_vulnerabilities({"dependencies": _deps(1)})
                row = out["results"][0]
                self.assertEqual(row["vulnerabilityCount"], 1)
                self.assertEqual(row["vulnerabilities"][0]["detailsUnavailable"], "provider")
                self.assertTrue(row["vulnerabilities"][0]["malicious"])
                self.assertFalse(row["safeUpgrade"]["fixesAllKnown"])
                self.assertIn("details unavailable", row["safeUpgrade"]["reason"])
                self.assertTrue(out["partial"])

    def test_missing_details_reach_paths_and_closure(self):
        def graph(g, a, v, ctx=None, **kwargs):
            node = {"groupId": g, "artifactId": a, "version": v, "relation": "SELF"}
            return {"ok": True, "nodes": [node], "edges": [], "partial": False, "truncated": False}

        def findings(deps, deadline=None):
            vuln = {"id": "CVE-A", "detailsUnavailable": "cap", "summary": "", "malicious": False}
            return [{**dep, "vulnerabilities": [vuln]} for dep in deps]

        with unittest.mock.patch.object(server, "resolve_pom_graph", graph), \
                unittest.mock.patch.object(server, "query_osv_batch", findings):
            paths = server.get_vulnerability_paths("g", "a0", "1")
            closure = server.compare_upgrade_closure({
                "upgrades": [{"groupId": "g", "artifactId": "a0", "fromVersion": "1", "toVersion": "2"}],
                "includeLicenses": False,
            })
        self.assertTrue(paths["partial"])
        self.assertTrue(closure["partial"])
        self.assertEqual(closure["advisory"], "review")
        for hit in (paths["vulnerabilityPaths"][0], closure["targets"][0]):
            self.assertEqual(hit["vulnerabilities"][0]["detailsUnavailable"], "cap")
