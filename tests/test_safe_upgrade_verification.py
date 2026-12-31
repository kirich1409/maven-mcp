"""safeUpgrade boundaries and opt-in exact publication and OSV checks."""

import json
import os
import unittest
from unittest.mock import patch

from _helpers import mock_urlopen, server
from test_output_schemas import validate_against_schema


DEP = {"groupId": "example", "artifactId": "lib", "version": "1"}
REPO = {
    "name": "internal", "url": "https://repo.example/maven",
    "scope": "dependency", "is_public_fallback": False,
}


def _json(data):
    return 200, json.dumps(data).encode()


def _hit(*ids):
    return {"vulns": [{"id": vid} for vid in ids]}


def _advisory(vid, fixed, later=False):
    events = [{"introduced": "0"}, {"fixed": fixed}]
    if later:
        events.extend([{"introduced": "3"}, {"fixed": "5"}])
    return _json({
        "id": vid, "summary": "example",
        "affected": [{
            "package": {"ecosystem": "Maven", "name": "example:lib"},
            "ranges": [{"type": "ECOSYSTEM", "events": events}],
        }],
    })


def _metadata(version):
    return 200, (
        f"<metadata><versioning><versions><version>{version}</version>"
        "</versions></versioning></metadata>"
    ).encode()


def _initial(later=False, count=1):
    return [
        _json({"results": [_hit("GHSA-first", "GHSA-second")] * count}),
        _advisory("GHSA-first", "2", later),
        _advisory("GHSA-second", "4"),
    ]


def _check(deps=None, **args):
    out = server.handle_get_dependency_vulnerabilities({
        "dependencies": deps or [DEP], "verifySafeUpgrade": True, **args,
    })
    tool = next(t for t in server.TOOLS if t["name"] == "get_dependency_vulnerabilities")
    validate_against_schema(out, tool["outputSchema"])
    return out


class SafeUpgradeVerificationTest(unittest.TestCase):
    def _run(self, responses, deps=None, *, repo=REPO, **args):
        with patch.object(server, "_repos_for", return_value=[repo]), \
                patch("urllib.request.urlopen", side_effect=mock_urlopen(responses)) as request:
            out = _check(deps, **args)
        self.assertEqual(request.call_count, len(responses))
        return out, [call.args[0] for call in request.call_args_list]

    def test_inference_uses_disjoint_intervals_and_does_not_read_repository_context(self):
        with patch.object(server, "build_resolution_context") as context:
            out, _ = self._run(_initial(later=True), verifySafeUpgrade=False)
        context.assert_not_called()
        row = out["results"][0]
        self.assertEqual([v["fixedVersion"] for v in row["vulnerabilities"]], ["2", "4"])
        self.assertNotIn("_lineMatch", row["vulnerabilities"][0])
        candidate = row["safeUpgrade"]
        self.assertEqual(candidate["version"], "4")
        self.assertEqual(candidate["verification"], "inferred")
        self.assertEqual(candidate["remainingAdvisories"], ["GHSA-first"])
        self.assertFalse(candidate["fixesAllKnown"])

    def test_checked_exact_published_version_for_duplicate_gavs(self):
        responses = [*_initial(count=2), _metadata("4"), _json({"results": [{}]})]
        out, requests = self._run(responses, [DEP, DEP])
        self.assertNotIn("partial", out)
        self.assertTrue(requests[-2].full_url.endswith("/example/lib/maven-metadata.xml"))
        self.assertEqual(json.loads(requests[-1].data), {"queries": [
            {"package": {"name": "example:lib", "ecosystem": "Maven"}, "version": "4"},
        ]})
        self.assertEqual(len(out["results"]), 2)
        for row in out["results"]:
            self.assertEqual(row["version"], "1")
            self.assertEqual(row["vulnerabilityCount"], 2)
            self.assertEqual(row["safeUpgrade"], {
                "version": "4", "verification": "checked", "fixesAllKnown": True,
                "remainingAdvisories": [], "newAdvisories": [], "connectable": True,
                "source": {"repository": REPO["url"], "alsoFoundIn": []},
                "connectsThrough": REPO["url"],
            })

    def test_public_candidate_keeps_the_declared_route_from_stale_metadata(self):
        public = {**REPO, "is_public_fallback": True, "url": server.MAVEN_CENTRAL_URL}
        responses = [*_initial(), _metadata("3"), _metadata("4"), _json({"results": [{}]})]
        with patch.object(server, "_repos_for", return_value=[REPO, public]), \
                patch("urllib.request.urlopen", side_effect=mock_urlopen(responses)):
            out = _check()
        candidate = out["results"][0]["safeUpgrade"]
        self.assertTrue(candidate["fixesAllKnown"])
        self.assertTrue(candidate["connectable"])
        self.assertEqual(candidate["connectsThrough"], REPO["url"])
        self.assertEqual(candidate["source"]["repository"], server.MAVEN_CENTRAL_URL)

    def test_caller_cannot_attach_verification_to_an_empty_or_failed_result(self):
        dep = {
            **DEP, "resolvedImplementation": {"groupId": "other", "artifactId": "lib", "version": "8"},
            "safeUpgrade": {"version": "4", "verification": "checked", "fixesAllKnown": True},
        }
        for results in ([{}], []):
            with self.subTest(results=results):
                out, _ = self._run([_json({"results": results})], [dep])
                row = out["results"][0]
                self.assertNotIn("safeUpgrade", row)
                self.assertNotIn("resolvedImplementation", row)

    def test_incomplete_candidate_does_not_discard_checked_sibling(self):
        responses = [
            _json({"results": [_hit("GHSA-first"), _hit("GHSA-second")]}),
            _advisory("GHSA-first", "2"), _advisory("GHSA-second", "4"),
            _json({"results": [{}, {"next_page_token": "more"}]}),
        ]
        with patch.object(server, "check_version_in_repos", return_value=server._VersionInRepos(REPO, None)):
            out, requests = self._run(responses, [DEP, {**DEP, "version": "2"}])
        self.assertEqual([q["version"] for q in json.loads(requests[-1].data)["queries"]], ["2", "4"])
        first, second = out["results"]
        self.assertTrue(first["safeUpgrade"]["fixesAllKnown"])
        self.assertEqual(second["safeUpgrade"]["verification"], "incomplete")
        self.assertTrue(out["partial"])

    def test_public_only_listing_cannot_establish_build_access(self):
        out, _ = self._run([*_initial(), _metadata("4"), _json({"results": [{}]})],
                           repo={**REPO, "is_public_fallback": True})
        candidate = out["results"][0]["safeUpgrade"]
        self.assertEqual(candidate["verification"], "checked")
        self.assertFalse(candidate["connectable"])

    def test_separates_remaining_from_new_findings_and_never_approves_either(self):
        for later, old in [(True, ["GHSA-first"]), (False, [])]:
            with self.subTest(later=later):
                target = _hit("MAL-new", *old, "GHSA-new", "GHSA-new")
                out, _ = self._run([*_initial(later), _metadata("4"), _json({"results": [target]})])
                candidate = out["results"][0]["safeUpgrade"]
                self.assertEqual(candidate["verification"], "checked")
                self.assertFalse(candidate["fixesAllKnown"])
                self.assertEqual(candidate["remainingAdvisories"], old)
                self.assertEqual(candidate["newAdvisories"], ["GHSA-new", "MAL-new"])
                self.assertNotIn("partial", out)

    def test_no_clearance_on_contradictory_evidence(self):
        out, _ = self._run([*_initial(later=True), _metadata("4"), _json({"results": [{}]})])
        candidate = out["results"][0]["safeUpgrade"]
        self.assertEqual(candidate["verification"], "incomplete")
        self.assertFalse(candidate["fixesAllKnown"])
        self.assertEqual(candidate["remainingAdvisories"], ["GHSA-first"])
        self.assertIn("conflicts", candidate["reason"])
        self.assertTrue(out["partial"])

    def test_publication_miss_and_failure_are_distinct_and_skip_candidate_osv(self):
        for response, status in (
            (_metadata("4.1"), "unpublished"), ((404, b""), "unpublished"),
            ((403, b"secret"), "incomplete"),
            ((200, b"<metadata><groupId>other</groupId><artifactId>lib</artifactId>"
                   b"<versioning><versions><version>4</version></versions></versioning></metadata>"),
             "incomplete"),
        ):
            with self.subTest(response=response):
                out, _ = self._run([*_initial(), response])
                candidate = out["results"][0]["safeUpgrade"]
                self.assertEqual(candidate["verification"], status)
                self.assertFalse(candidate["fixesAllKnown"])
                self.assertNotIn("newAdvisories", candidate)
                self.assertNotIn("secret", str(candidate))
                self.assertEqual(out.get("partial", False), status == "incomplete")

    def test_malformed_and_paginated_target_responses_stay_incomplete(self):
        for result, status in (
            ([], "invalid_response"),
            ([{**_hit("GHSA-first", "MAL-new"), "next_page_token": "another"}], "truncated"),
        ):
            with self.subTest(status=status):
                out, _ = self._run([*_initial(), _metadata("4"), _json({"results": result})])
                candidate = out["results"][0]["safeUpgrade"]
                self.assertEqual(candidate["verification"], "incomplete")
                self.assertFalse(candidate["fixesAllKnown"])
                self.assertIn(status, candidate["reason"])
                self.assertTrue(out["partial"])
                if result:
                    self.assertEqual(candidate["remainingAdvisories"], ["GHSA-first"])
                    self.assertEqual(candidate["newAdvisories"], ["MAL-new"])
                else:
                    self.assertNotIn("remainingAdvisories", candidate)
                    self.assertNotIn("newAdvisories", candidate)

    def test_offline_never_probes_public_endpoints(self):
        with patch.dict(os.environ, {"MAVEN_MCP_OFFLINE": "1", "MAVEN_MCP_OSV_BASE": ""}), \
                patch("urllib.request.urlopen") as request:
            out = _check()
        request.assert_not_called()
        self.assertEqual(out["capabilityUnavailable"], "offline")
        self.assertNotIn("safeUpgrade", out["results"][0])

    def test_offline_osv_mirror_still_requires_a_repository(self):
        with patch.dict(os.environ, {
            "MAVEN_MCP_OFFLINE": "1", "MAVEN_MCP_OSV_BASE": "https://osv.example",
        }), patch.object(server, "discover_repositories", return_value={"dependency": [], "plugin": []}), \
                patch("urllib.request.urlopen", side_effect=mock_urlopen(_initial())) as request:
            out = _check()
        self.assertEqual(request.call_count, 3)
        self.assertTrue(all(call.args[0].host == "osv.example" for call in request.call_args_list))
        candidate = out["results"][0]["safeUpgrade"]
        self.assertEqual(candidate["verification"], "incomplete")
        self.assertFalse(candidate["fixesAllKnown"])

    def test_expiry_before_metadata_or_target_query_preserves_pin_findings(self):
        for before_metadata in (True, False):
            with self.subTest(before_metadata=before_metadata):
                self._assert_deadline(before_metadata)

    def _assert_deadline(self, before_metadata):
        clock = [0.0]
        timeouts = []
        responses = mock_urlopen([*_initial(), _metadata("4")])

        def request(req, *args, **kwargs):
            timeouts.append(kwargs["timeout"])
            clock[0] += 0.25
            return responses(req)

        with patch.object(server, "TOOL_DEADLINE", 0.75 if before_metadata else 1.0), \
                patch.object(server, "_now", lambda: clock[0]), \
                patch.object(server, "_repos_for", return_value=[REPO]), \
                patch("urllib.request.urlopen", side_effect=request):
            out = _check()
        self.assertEqual(len(timeouts), 3 if before_metadata else 4)
        self.assertLessEqual(timeouts[-1], 0.25)
        row = out["results"][0]
        self.assertEqual(row["vulnerabilityCount"], 2)
        self.assertEqual(row["safeUpgrade"]["verification"], "incomplete")
        self.assertIn("deadline", row["safeUpgrade"]["reason"])
        self.assertTrue(out["partial"])

    def test_marker_verification_uses_implementation_gav(self):
        marker = {"groupId": "p", "artifactId": "p.gradle.plugin", "version": "8"}
        with patch.object(server, "resolve_plugin_marker_implementation", return_value=DEP):
            out, requests = self._run([*_initial(), _metadata("4"), _json({"results": [{}]})], [marker])
        row = out["results"][0]
        self.assertEqual({key: row[key] for key in marker}, marker)
        self.assertEqual(row["resolvedImplementation"], DEP)
        self.assertEqual(row["safeUpgrade"]["version"], "4")
        self.assertTrue(requests[-2].full_url.endswith("/example/lib/maven-metadata.xml"))
        self.assertEqual(json.loads(requests[-1].data)["queries"][0]["package"]["name"], "example:lib")
