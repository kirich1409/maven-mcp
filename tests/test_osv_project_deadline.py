"""One OSV request budget from repository discovery through the final check."""

import unittest
from unittest.mock import patch

from _helpers import mock_urlopen, server, temp_project
from test_output_schemas import validate_against_schema
from test_safe_upgrade_verification import DEP, _initial, _json


MARKER = {"groupId": "example.plugin", "artifactId": "example.plugin.gradle.plugin", "version": "1"}
PARENT = """<parent><groupId>corp</groupId><artifactId>base</artifactId>
<version>1</version><relativePath/></parent>"""
PROXY = "https://proxy.example/maven"
DEPENDENCIES = """<dependencies><dependency><groupId>example</groupId><artifactId>lib</artifactId>
<version>1</version></dependency></dependencies>"""
PROJECT = f"""<project>{PARENT}
<repositories><repository><id>proxy</id><url>{PROXY}</url></repository></repositories>
{DEPENDENCIES}</project>"""


def _upgrade(dep):
    return {"groupId": dep["groupId"], "artifactId": dep["artifactId"], "fromVersion": "1", "toVersion": "2"}


class ProjectDeadlineTest(unittest.TestCase):
    def setUp(self):
        self.clock = 10.0
        self.requests = []
        self.sleeps = []
        for hook in (
            patch.object(server, "TOOL_DEADLINE", 1.0),
            patch.object(server, "_now", lambda: self.clock),
            patch.object(server.time, "monotonic", lambda: 100.0 + self.clock),
            patch.object(server, "_backoff_delay", return_value=0.25),
            patch.object(server, "_sleep", side_effect=self._sleep),
        ):
            hook.start()
            self.addCleanup(hook.stop)

    def _sleep(self, seconds):
        self.sleeps.append(seconds)
        self.clock += seconds

    def _call(self, tool, args, responses, elapsed, project=PROJECT):
        self.requests = []
        delays = iter(elapsed)
        reply = mock_urlopen(responses)

        def request(req, *args, **kwargs):
            self.requests.append((req.full_url, kwargs["timeout"]))
            self.clock += next(delays)
            return reply(req)

        with temp_project({"pom.xml": project}) as root, patch("urllib.request.urlopen", side_effect=request):
            out = server.TOOL_HANDLERS[tool]({**args, "projectPath": root})
        schema = next(t["outputSchema"] for t in server.TOOLS if t["name"] == tool)
        validate_against_schema(out, schema)
        self.assertEqual(len(self.requests), len(responses), self.requests)
        return out

    def test_expired_parent_stops_each_osv_tool_before_the_next_host(self):
        for tool, args in (
            ("get_dependency_vulnerabilities", {"dependencies": [DEP], "verifySafeUpgrade": True}),
            ("get_dependency_vulnerabilities", {"dependencies": [MARKER]}),
            ("get_vulnerability_paths", DEP),
            ("compare_upgrade_closure", {"upgrades": [_upgrade(DEP)]}),
            ("compare_upgrade_closure", {"upgrades": [_upgrade(MARKER)]}),
            ("audit_project_dependencies", {"includeLicenses": True}),
        ):
            with self.subTest(tool=tool, args=args):
                out = self._call(tool, args, [(404, b"")], [1.0])
                self.assertEqual(self.requests, [(f"{PROXY}/corp/base/1/base-1.pom", 1.0)])
                self.assertTrue(out["partial"], out)
                if tool == "get_vulnerability_paths":
                    self.assertIn("deadline", " ".join(out["notes"]))
                else:
                    self.assertEqual(out["capabilityUnavailable"], "deadline", out)

    def test_parent_retry_and_next_host_spend_the_remaining_time(self):
        out = self._call(
            "get_dependency_vulnerabilities", {"dependencies": [DEP], "verifySafeUpgrade": True},
            [(503, b""), (404, b""), (404, b"")], [0.25, 0.25, 0.25],
        )
        self.assertEqual(self.sleeps, [0.25])
        self.assertEqual(self.requests, [
            (f"{PROXY}/corp/base/1/base-1.pom", 1.0),
            (f"{PROXY}/corp/base/1/base-1.pom", 0.5),
            (f"{server.MAVEN_CENTRAL_URL}/corp/base/1/base-1.pom", 0.25),
        ])
        self.assertEqual(out["results"][0]["capabilityUnavailable"], "deadline")

    def test_parent_then_pin_check_can_leave_no_time_for_verification(self):
        out = self._call(
            "get_dependency_vulnerabilities", {"dependencies": [DEP], "verifySafeUpgrade": True},
            [(200, b"<project/>"), *_initial()], [0.25] * 4,
        )
        self.assertEqual([timeout for _, timeout in self.requests], [1.0, 0.75, 0.5, 0.25])
        row = out["results"][0]
        self.assertEqual(row["vulnerabilityCount"], 2)
        self.assertEqual(row["safeUpgrade"]["verification"], "incomplete")
        self.assertIn("deadline", row["safeUpgrade"]["reason"])

    def test_plain_osv_call_stops_between_batches_without_project_discovery(self):
        deps = [DEP, {**DEP, "artifactId": "other"}]
        with patch.object(server, "OSV_QUERYBATCH_MAX", 1):
            out = self._call(
                "get_dependency_vulnerabilities", {"dependencies": deps},
                [_json({"results": [{}]})], [1.0],
            )
        self.assertEqual(self.requests, [(server._osv_querybatch_url(), 1.0)])
        self.assertNotIn("capabilityUnavailable", out["results"][0])
        self.assertEqual(out["results"][1]["capabilityUnavailable"], "deadline")

    def test_expired_osv_does_not_start_single_license_worker(self):
        with patch.object(server, "resolve_dependency_license") as license_check:
            out = self._call(
                "audit_project_dependencies", {"includeLicenses": True, "onlyIssues": True},
                [(200, b"<metadata/>"), (404, b""), _json({"results": [{}]})],
                [0.25, 0.25, 0.5], f"<project>{DEPENDENCIES}</project>",
            )
        license_check.assert_not_called()
        self.assertEqual(out["dependencies"][0]["vulnerabilities"], [])
        self.assertIn("licenses", out["dependencies"][0]["incompleteChecks"])
        self.assertTrue(out["licenses"]["summary"]["hasUnknown"])
        self.assertIn("deadline", " ".join(out["notes"]))

    def test_audit_license_pom_and_github_share_the_remainder_after_osv(self):
        stub = (200, b"<project><scm><url>https://github.com/example/lib</url></scm></project>")
        metadata = (200, b"<metadata/>")
        out = self._call(
            "audit_project_dependencies", {"includeLicenses": True},
            [metadata, stub, _json({"results": [{}]}), metadata, stub, _json({"license": {"spdx_id": "MIT"}})],
            [0.125] * 6, f"<project>{DEPENDENCIES}</project>",
        )
        self.assertEqual(self.requests[2], (server._osv_querybatch_url(), 0.75))
        self.assertEqual(self.requests[4][1], 0.5)
        self.assertEqual(self.requests[5][1], 0.375)
        self.assertEqual(out["licenses"]["dependencies"][0]["spdxId"], "MIT")

    def test_maven_management_does_not_restart_the_budget(self):
        bounds = []

        def locate(*args, deadline_monotonic=None):
            bounds.append(deadline_monotonic)
            self.clock += 0.25
            return None

        with patch.object(server, "locate_pom", side_effect=locate):
            out = self._call("audit_project_dependencies", {}, [(200, b"<project/>")], [0.75])
        self.assertEqual(bounds, [111.0])
        self.assertEqual(out["dependencies"][0]["capabilityUnavailable"], "deadline")
        self.assertTrue(out["partial"])

    def test_gradle_wrapper_time_is_separate_from_enrichment(self):
        def scan(*args, **kwargs):
            self.clock += 40
            return {
                "buildSystem": "gradle", "resolvedBy": "gradle", "managedPins": [],
                "dependencies": [{**DEP, "source": {"kind": "catalog-library"}}],
            }

        with patch.object(server, "scan_project", side_effect=scan):
            out = self._call(
                "audit_project_dependencies", {},
                [(200, b"<metadata/>"), (404, b""), _json({"results": [{}]})],
                [0.25, 0.25, 0.25], "<project/>",
            )
        self.assertEqual(self.requests[2], (server._osv_querybatch_url(), 0.5))
        self.assertNotIn("partial", out)

    def test_pom_graphs_and_closure_osv_keep_the_pre_discovery_deadline(self):
        deadlines = []

        def graph(group, artifact, version, ctx, *, deadline=None, node_limit=None):
            deadlines.append(deadline)
            return {
                "ok": True, "partial": False, "truncated": False, "edges": [],
                "nodes": [{"groupId": group, "artifactId": artifact, "version": version, "relation": "SELF"}],
            }

        with patch.object(server, "resolve_pom_graph", side_effect=graph):
            out = self._call(
                "compare_upgrade_closure", {"upgrades": [_upgrade(DEP)]},
                [(200, b"<project/>"), _json({"results": [{}, {}]})], [0.75, 0.125],
            )
        self.assertEqual(deadlines, [11.0, 11.0])
        self.assertEqual(self.requests[1], (server._osv_querybatch_url(), 0.25))
        self.assertFalse(out["partial"])
