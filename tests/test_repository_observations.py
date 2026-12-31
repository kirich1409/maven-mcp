"""One observation per metadata document, regardless of the candidate policy."""

import json
import os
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
            candidates = {c["version"]: c for c in row["candidates"]}
            self.assertEqual(candidates["1.1"]["source"], {
                "repository": PRIVATE, "alsoFoundIn": [CENTRAL],
            })
            self.assertEqual(candidates["1.2-SNAPSHOT"]["source"], {
                "repository": PRIVATE, "alsoFoundIn": [],
            })
            self.assertEqual(candidates["2.0"]["connectsThrough"], CENTRAL)
            self.assertTrue(candidates["2.0"]["connectable"])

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


class InquiryAndBuildRouteTest(unittest.TestCase):
    def _project(self, body):
        return {"settings.gradle.kts": "dependencyResolutionManagement { repositories { " + body + " } }"}

    def _lookup(self, project, responses, tool="get_latest_version", **args):
        with temp_project(project) as root, unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses),
        ) as opened, unittest.mock.patch.object(
            server, "check_relocation", return_value=None,
        ):
            result = server.TOOL_HANDLERS[tool]({**GA, **args, "projectPath": root})
        self.assertEqual(opened.call_count, len(responses))
        schema = next(t["outputSchema"] for t in server.TOOLS if t["name"] == tool)
        validate_against_schema(result, schema)
        return result

    def test_exact_listing_beats_earlier_stale_route_and_preserves_query_order(self):
        project = self._project(f"""
            // mavenCentral()
            maven {{ url = uri("{PRIVATE}") }}
            maven("https://first.example/m2")
            google()
            maven("https://later.example/m2")
        """)
        responses = [(200, PRIVATE_DOCUMENT)] + [(200, CENTRAL_DOCUMENT)] * 4
        out = self._lookup(project, responses)
        self.assertEqual([o["repository"] for o in out["published"]], [
            PRIVATE, "https://first.example/m2", server.GOOGLE_MAVEN_URL,
            "https://later.example/m2", CENTRAL,
        ])
        self.assertEqual(out["source"], {
            "repository": "https://first.example/m2",
            "alsoFoundIn": [server.GOOGLE_MAVEN_URL, "https://later.example/m2", CENTRAL],
        })
        self.assertEqual(out["connectsThrough"], "https://first.example/m2")
        self.assertTrue(out["connectable"])
        self.assertFalse(out["resolvedFrom"]["viaPublicFallback"])
        self.assertEqual(out["availableLines"][0]["source"], out["source"])

    def test_stale_declared_listing_is_a_route_but_not_an_exact_source(self):
        project = self._project(f'maven("{PRIVATE}")')
        out = self._lookup(project, [(200, PRIVATE_DOCUMENT), (200, CENTRAL_DOCUMENT)])
        self.assertEqual(out["latestVersion"], "2.0")
        self.assertEqual(out["source"], {"repository": CENTRAL, "alsoFoundIn": []})
        self.assertEqual(out["resolvedFrom"]["url"], CENTRAL)
        self.assertTrue(out["resolvedFrom"]["viaPublicFallback"])
        self.assertTrue(out["connectable"])
        self.assertEqual(out["connectsThrough"], PRIVATE)

    def test_conflicting_declarations_cannot_supply_a_version_or_build_route(self):
        project = self._project(f'maven("{PRIVATE}")')
        good = CENTRAL_DOCUMENT.replace(
            b"<metadata>",
            b'<metadata modelVersion="1.1.0"><!-- <artifactId>other</artifactId> -->'
            b"<groupId> org.example </groupId><artifactId>widget</artifactId>",
        )
        for declaration in (
            b"<groupId>wrong.group</groupId>",
            b"<artifactId>wrong-artifact</artifactId>",
            b"<artifactId>widget</artifactId><artifactId>other</artifactId>",
            b"<groupId/>",
        ):
            with self.subTest(declaration=declaration):
                wrong = PRIVATE_DOCUMENT.replace(b"<metadata>", b"<metadata>" + declaration)
                out = self._lookup(project, [(200, wrong), (200, good)])
                self.assertEqual(out["allVersionsCount"], 3)
                self.assertEqual([p["repository"] for p in out["published"]], [CENTRAL])
                self.assertEqual(out["source"], {"repository": CENTRAL, "alsoFoundIn": []})
                self.assertFalse(out["connectable"])
                self.assertNotIn("connectsThrough", out)
                self.assertEqual(out["repositoryErrors"][0]["url"], PRIVATE)
                self.assertEqual(out["repositoryErrors"][0]["status"], 200)

    def test_invalid_metadata_cannot_establish_presence_or_absence(self):
        project = self._project(f'maven("{PRIVATE}")')
        for body in (
            b"<groupId>other</groupId><versions><version>1.0</version></versions>",
            b"<artifactId>other</artifactId><versions/>",
            b"<versions><version>1.0</version><version>2.0</versions>",
            b"<versions><version/></versions>",
            b"<versions/><versions><version>1.0</version></versions>",
        ):
            with self.subTest(body=body):
                out = self._lookup(
                    project, [(200, b"<metadata>" + body + b"</metadata>"), http_error(CENTRAL, 404)],
                    "check_version_exists", version="1.0",
                )
                self.assertEqual(out["existenceStatus"], "unknown")
                self.assertNotIn("exists", out)
                self.assertNotIn("source", out)
                self.assertEqual(out["repositoryErrors"][0]["url"], PRIVATE)

    def test_public_hit_survives_declared_miss_or_failure_without_inventing_a_route(self):
        for code in (404, 401):
            with self.subTest(code=code):
                out = self._lookup(
                    self._project(f'maven("{PRIVATE}")'),
                    [http_error(PRIVATE, code), (200, CENTRAL_DOCUMENT)],
                    "check_version_exists", version="2.0",
                )
                self.assertEqual(out["existenceStatus"], "exists")
                self.assertTrue(out["exists"])
                self.assertFalse(out["connectable"])
                self.assertNotIn("connectsThrough", out)
                self.assertEqual(out["source"]["repository"], CENTRAL)
                self.assertEqual("repositoryErrors" in out, code == 401)

    def test_no_project_and_filtered_declarations_do_not_authorize_public_credentials(self):
        for project in (
            {},
            self._project('mavenCentral { content { includeGroup("other") } }'),
            self._project('mavenCentral() { content { includeGroup("other") } }'),
            self._project(f'maven("{CENTRAL}/") {{ content {{ includeGroup("other") }} }}'),
            self._project('/* mavenCentral() */ mavenLocal()'),
            {"pom.xml": f"<project><!-- <repositories><repository><url>{CENTRAL}</url>"
                        "</repository></repositories> --></project>"},
        ):
            with self.subTest(project=project), unittest.mock.patch.object(
                server, "resolve_repo_credentials", return_value={"type": "bearer", "token": "private"},
            ) as resolve:
                out = self._lookup(project, [(200, CENTRAL_DOCUMENT)])
                resolve.assert_not_called()
                self.assertFalse(out["connectable"])
                self.assertNotIn("connectsThrough", out)
                self.assertEqual(out["source"], {"repository": CENTRAL, "alsoFoundIn": []})

    def test_deduplicate_declarations_and_rewrites_before_http(self):
        project = self._project(f'maven("{CENTRAL}/"); mavenCentral()')
        out = self._lookup(project, [(200, CENTRAL_DOCUMENT)])
        self.assertEqual(out["connectsThrough"], CENTRAL + "/")
        self.assertEqual(out["source"]["alsoFoundIn"], [])
        with unittest.mock.patch.dict(os.environ, {"MAVEN_MCP_REPOSITORY_BASE": PRIVATE}):
            out = self._lookup(self._project(f'maven("{PRIVATE}")'), [(200, PRIVATE_DOCUMENT)])
        self.assertEqual(out["source"], {"repository": PRIVATE, "alsoFoundIn": []})
        self.assertEqual(out["connectsThrough"], PRIVATE)

    def test_absence_and_failed_lookup_do_not_look_like_empty_lines(self):
        for response, status in (
            (http_error(CENTRAL, 404), "absent"),
            (http_error(CENTRAL, 403), "unknown"),
            ((200, b"<html><!-- <metadata/> -->Sign in</html>"), "unknown"),
            ((200, b"<metadata><versioning>"), "unknown"),
        ):
            with self.subTest(status=status):
                out = self._lookup({}, [response])
                self.assertEqual(out["status"], status)
                self.assertEqual("repositoryErrors" in out, status == "unknown")
                for field in ("availableLines", "allVersionsCount", "latestVersion", "source", "connectable"):
                    self.assertNotIn(field, out)
        success = self._lookup({}, [(200, b"<metadata/>")])
        self.assertEqual(success["status"], "exists")
        self.assertEqual(success["availableLines"], [])
        self.assertEqual(success["allVersionsCount"], 0)

    def test_offline_also_protects_parent_discovery_and_optional_public_search(self):
        project = {"pom.xml": """<project><parent><groupId>corp</groupId>
            <artifactId>base</artifactId><version>1</version><relativePath/></parent>
            <repositories><repository><url>https://repo1.maven.org/alternate</url></repository>
            </repositories></project>"""}
        with temp_project(project) as root, unittest.mock.patch.dict(
            os.environ, {"MAVEN_MCP_OFFLINE": "1"},
        ), unittest.mock.patch("urllib.request.urlopen") as opened:
            out = server.handle_get_latest_version({**GA, "projectPath": root})
            self.assertEqual(out["status"], "unknown")
            opened.assert_not_called()
        with temp_project(self._project(f'maven("{PRIVATE}")')) as root, unittest.mock.patch.dict(
            os.environ, {"MAVEN_MCP_OFFLINE": "1"},
        ), unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen([http_error(PRIVATE, 404)]),
        ) as opened:
            out = server.handle_verify_coordinates({"dependencies": [GA], "projectPath": root})
        self.assertEqual(out["results"][0]["existenceStatus"], "absent")
        self.assertEqual(opened.call_count, 1)

    def test_expired_exact_probe_uses_later_cached_success_without_network(self):
        ctx = server.ResolutionContext(".", {
            "dependency": [{"name": "private", "url": PRIVATE}],
        }, tool_deadline=0)
        with unittest.mock.patch.object(
            server, "_peek_metadata_cache", side_effect=[None, (200, CENTRAL_DOCUMENT)],
        ), unittest.mock.patch("urllib.request.urlopen") as opened:
            result = server.check_version_in_repos("org.example", "widget", "2.0", ctx)
        opened.assert_not_called()
        self.assertIsNone(result.error)
        self.assertEqual(result.entry["url"], CENTRAL)
        self.assertIn("deadline", result.metadata["_repositoryErrors"][0]["message"])
