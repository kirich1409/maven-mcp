"""One observation per metadata document, regardless of the candidate policy."""

import json
import unittest
import unittest.mock

from _helpers import http_error, mock_urlopen, server, temp_cache_dir, temp_project
from test_output_schemas import validate_against_schema


PRIVATE = "https://private.example/m2"
BLOCKED = "https://blocked.example/m2"
CENTRAL = server.MAVEN_CENTRAL_URL
GA = {"groupId": "org.example", "artifactId": "widget"}
DEPENDENCY = {**GA, "currentVersion": "1.0"}
PROJECT = {
    "pom.xml": f"""<project><repositories>
      <repository><id>private</id><url>{PRIVATE}</url></repository>
      <repository><id>blocked</id><url>{BLOCKED}</url></repository>
      <repository><id>central</id><url>{CENTRAL}</url></repository>
    </repositories><dependencies><dependency>
      <groupId>org.example</groupId><artifactId>widget</artifactId><version>1.0</version>
    </dependency></dependencies></project>""",
}
PRIVATE_DOCUMENT = b"""<metadata><versioning>
  <latest>1.2-SNAPSHOT</latest><release>1.0</release>
  <versions><version>1.0</version><version>1.1</version><version>1.2-SNAPSHOT</version></versions>
</versioning></metadata>"""
CENTRAL_DOCUMENT = b"""<metadata><versioning>
  <latest>20030203.000550</latest><release>1.1</release>
  <versions><version>2.0</version><version>1.1</version><version>20030203.000550</version></versions>
</versioning></metadata>"""


class PublishedMetadataTest(unittest.TestCase):
    def _call(self, tool, args):
        # Both documents disagree with local sorting. The failed host must
        # stay visible even though its siblings contributed usable versions.
        responses = [
            (200, PRIVATE_DOCUMENT),
            http_error(BLOCKED, 401),
            (200, CENTRAL_DOCUMENT),
        ]
        with temp_project(PROJECT) as root, unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses),
        ) as opened, unittest.mock.patch.object(server, "check_relocation", return_value=None):
            out = server.TOOL_HANDLERS[tool]({**args, "projectPath": root})
        self.assertEqual(opened.call_count, 3)
        schema = next(t["outputSchema"] for t in server.TOOLS if t["name"] == tool)
        validate_against_schema(out, schema)
        row = out
        if tool == "audit_project_dependencies":
            row = out["dependencies"][0]
        elif "results" in out:
            row = out["results"][0]
        self.assertEqual(row["published"], [
            {"authority": "published", "repository": PRIVATE,
             "latest": "1.2-SNAPSHOT", "release": "1.0"},
            {"authority": "published", "repository": CENTRAL,
             "latest": "20030203.000550", "release": "1.1"},
        ])
        self.assertEqual(len(row["repositoryErrors"]), 1)
        self.assertEqual(row["repositoryErrors"][0]["url"], BLOCKED)
        self.assertEqual(row["repositoryErrors"][0]["status"], 401)
        self.assertIn("401", row["warnings"][0])
        self.assertNotIn("recommended", json.dumps(row))
        self.assertNotIn("authority", row)
        return row

    def test_candidate_set_uses_both_listings_in_compare_and_audit(self):
        comparison = self._call("compare_dependency_versions", {"dependencies": [DEPENDENCY]})
        audit = self._call("audit_project_dependencies", {"includeVulnerabilities": False})
        self.assertEqual(comparison["candidates"], audit["candidates"])
        self.assertCountEqual(
            [row["version"] for row in comparison["candidates"]],
            ["1.1", "1.2-SNAPSHOT", "2.0"],
        )
        for row in (comparison, audit):
            self.assertNotIn("latestVersion", row)
            self.assertNotIn("upgradeType", row)

    def test_selected_line_and_bulk_do_not_copy_either_latest_tag(self):
        latest = self._call("get_latest_version", GA)
        self.assertEqual(latest["allVersionsCount"], 5)
        self.assertEqual(latest["latestVersion"], "2.0")
        missing = self._call("get_latest_version", {**GA, "line": "android"})
        self.assertNotIn("latestVersion", missing)
        bulk = self._call("check_multiple_dependencies", {"dependencies": [GA]})
        self.assertEqual(bulk["latestVersion"], "2.0")

    def test_no_listed_version_and_no_release_tag(self):
        xml = b"""<metadata><version>77</version><versioning>
          <!-- <release>not published</release><version>123</version> -->
          <latest> 9.0-RC1 </latest><release>  </release><versions/>
        </versioning></metadata>"""
        with temp_project({}) as root, unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen((200, xml)),
        ):
            result = server.handle_get_latest_version({**GA, "projectPath": root})
        self.assertEqual(result["published"], [
            {"authority": "published", "repository": CENTRAL, "latest": "9.0-RC1"},
        ])
        self.assertNotIn("latestVersion", result)
        self.assertEqual(result["allVersionsCount"], 0)

    def test_a_repeated_partial_lookup_still_identifies_the_failed_host(self):
        # Audits remember 5xx responses in memory and cache successful
        # documents on disk. A warm cache must preserve the same uncertainty.
        failures = [http_error(BLOCKED, 503) for _ in range(server.HTTP_MAX_ATTEMPTS)]
        responses = [(200, PRIVATE_DOCUMENT), *failures, (200, CENTRAL_DOCUMENT)]
        with temp_project(PROJECT) as root, temp_cache_dir(), unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses),
        ) as opened, unittest.mock.patch.object(
            server, "check_relocation", return_value=None,
        ), unittest.mock.patch.object(server, "_sleep"), unittest.mock.patch.object(
            server, "_repo_failure_cache", {},
        ):
            for _ in range(2):
                result = server.handle_audit_project_dependencies({
                    "projectPath": root, "includeVulnerabilities": False,
                })["dependencies"][0]
                self.assertEqual(len(result["published"]), 2)
                self.assertEqual(result["repositoryErrors"][0]["status"], 503)
                self.assertIn(BLOCKED, result["warnings"][0])
            self.assertEqual(opened.call_count, len(responses))

    def test_repository_url_is_redacted_before_publication(self):
        raw = "https://user:secret@private.example/m2"
        ctx = server.ResolutionContext(".", {
            "dependency": [{"name": raw, "url": raw}, {"name": "central", "url": CENTRAL}],
        }, False)
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, PRIVATE_DOCUMENT), http_error(CENTRAL, 404)]),
        ):
            metadata = server.fetch_metadata("org.example", "widget", ctx)
        self.assertEqual(metadata["published"][0]["repository"], "https://***@private.example/m2")
        self.assertNotIn("secret", json.dumps(metadata))
