"""Retrieval evidence belongs to the range. Upgrade judgment belongs to the skill."""

import base64
import json
from pathlib import Path
import unittest
from unittest import mock
import urllib.error

from _helpers import http_error, mock_urlopen, server, temp_project
from test_output_schemas import validate_against_schema


REPO = "https://github.com/acme/widget"
POM = f"<project><scm><url>{REPO}</url></scm></project>".encode()
MIGRATION = "Breaking change: package com.example.lib moved to com.example.lib2."
ADAPTATION = "Breaking change: replace oldName() with newName() in the same package."
BRANCH = (200, b'{"default_branch":"develop"}')
NO_FILE = http_error("https://api.github.com/repos/acme/widget/contents/CHANGELOG.md", 404)


def _json(data):
    return 200, json.dumps(data).encode()


def _markdown(text):
    return _json({
        "content": base64.encodebytes(text.encode()).decode("ascii"),
        "encoding": "base64",
        "html_url": f"{REPO}/blob/develop/CHANGELOG.md",
    })


class RangeEvidenceTest(unittest.TestCase):
    def _changes(self, responses, versions=("1.0", "2.0"), group="org.example"):
        with temp_project({}) as root, mock.patch.object(
            server, "fetch_metadata", return_value={"versions": list(versions)},
        ), mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses),
        ) as opened, mock.patch.object(server, "_sleep"):
            result = server.handle_get_dependency_changes({
                "projectPath": root, "groupId": group, "artifactId": "widget",
                "fromVersion": "1.0", "toVersion": "2.0",
            })
        self.assertEqual(opened.call_count, len(responses))
        tool = next(t for t in server.TOOLS if t["name"] == "get_dependency_changes")
        validate_against_schema(result, tool["outputSchema"])
        for field in ("upgradeEffect", "notesStatus", "upgradeTo"):
            self.assertNotIn(field, json.dumps(result))
        return result

    def test_explicit_breaks_stay_verbatim_with_source_for_each_version(self):
        releases = [
            {"tag_name": "v1.0", "body": "before the range"},
            {"tag_name": "v1.5", "body": ADAPTATION},
            {"tag_name": "v2.0", "body": "  "},
            {"tag_name": "v3.0", "body": "after the range"},
        ]
        markdown = (
            "## [2.0] - 2025-03-31\n" + MIGRATION + "\n"
            "## Unreleased\noutside these notes\n"
            "## 2024-12-01\nan unrelated date\n"
            "## 1.5\nmust not replace direct release evidence\n"
        )
        result = self._changes(
            [(200, POM), _json(releases), BRANCH, _markdown(markdown)],
            versions=("1.0", "1.5", "2.0", "3.0"),
        )
        self.assertEqual(result["retrievalStatus"], "complete")
        self.assertNotIn("providerErrors", result)
        self.assertEqual(result["changes"], [
            {"version": "1.5", "provider": "github-releases", "body": ADAPTATION,
             "releaseUrl": f"{REPO}/releases/tag/v1.5"},
            {"version": "2.0", "provider": "github-changelog", "body": MIGRATION,
             "releaseUrl": f"{REPO}/blob/develop/CHANGELOG.md"},
        ])

    def test_off_range_releases_and_unrelated_sections_supply_no_notes(self):
        releases = [
            {"tag_name": "v1.0", "body": "pin"},
            {"tag_name": "v2.0", "body": "draft", "draft": True},
            {"tag_name": "other-module-2.0", "body": "unrelated module"},
            {"tag_name": "v3.0", "body": MIGRATION},
        ]
        markdown = (
            "## 2.0.0.1\nnewer version\n"
            "## 2.0.Final\nalias\n"
            "## 2.0-beta\nprerelease\n"
            "## [Unreleased]\n```markdown\n## 2.0\nexample\n```\n"
        )
        result = self._changes([(200, POM), _json(releases), BRANCH, _markdown(markdown)])
        self.assertEqual(result["retrievalStatus"], "missing")
        self.assertEqual(result["changes"], [{"version": "2.0"}])
        self.assertNotIn("providerErrors", result)
        self.assertNotIn("changelogUrl", result)

    def test_a_full_release_page_does_not_prove_older_notes_are_missing(self):
        releases = [{"tag_name": f"v3.{i}", "body": "newer"} for i in range(100)]
        result = self._changes([(200, POM), _json(releases), BRANCH, NO_FILE])
        self.assertEqual(result["retrievalStatus"], "unavailable")
        self.assertEqual(result["providerErrors"], [
            {"provider": "github-releases", "reason": "pageLimit"},
        ])

    def test_partial_text_survives_file_failure(self):
        releases = [{"tag_name": "v1.5", "body": "Resolved ticket 123."}]
        result = self._changes([
            (200, POM), _json(releases), BRANCH, http_error("file", 403),
        ], versions=("1.0", "1.5", "2.0"))
        self.assertEqual(result["retrievalStatus"], "partial")
        self.assertEqual(result["providerErrors"], [{
            "provider": "github-changelog", "reason": "http", "status": 403,
        }])
        self.assertEqual(result["changes"][0]["body"], "Resolved ticket 123.")
        self.assertEqual(result["changes"][1], {"version": "2.0"})

    def test_release_provider_failure_is_not_missing_even_after_file_404(self):
        result = self._changes([(200, POM), http_error("releases", 403), BRANCH, NO_FILE])
        self.assertEqual(result["retrievalStatus"], "unavailable")
        self.assertEqual(result["changes"], [{"version": "2.0"}])
        self.assertEqual(result["providerErrors"], [{
            "provider": "github-releases", "reason": "http", "status": 403,
        }])

    def test_unreachable_pom_is_not_an_empty_release_list(self):
        failures = [
            urllib.error.URLError("private-secret") for _ in range(server.HTTP_MAX_ATTEMPTS)
        ]
        result = self._changes(failures)
        self.assertEqual(result["retrievalStatus"], "unavailable")
        self.assertEqual(result["capabilityUnavailable"], "unreachable")
        self.assertEqual(result["providerErrors"], [{"provider": "pom", "reason": "unreachable"}])
        self.assertNotIn("private-secret", json.dumps(result))

    def test_invalid_pom_is_a_provider_failure(self):
        for pom in (
            b"<html>Sign in</html>", b"", POM[:-10],
            b"<project><artifactId>other</artifactId><url>https://github.com/acme/widget</url></project>",
        ):
            result = self._changes([(200, pom)])
            self.assertEqual(result["retrievalStatus"], "unavailable")
            self.assertEqual(result["providerErrors"], [{"provider": "pom", "reason": "invalidResponse", "status": 200}])

    def test_only_the_project_can_identify_a_source_repository(self):
        nested = "<url>https://github.com/spdx/license-list-data/blob/main/text/MIT.txt</url>"
        for section in (
            f"<licenses><license>{nested}</license></licenses>",
            f"<profiles><profile><scm>{nested}</scm></profile></profiles>",
            f"<build><plugin><configuration>{nested}</configuration></plugin></build>",
            f"<description><![CDATA[<scm>{nested}</scm>]]></description>",
        ):
            pom = f"<project>{section}</project>"
            self.assertIsNone(server.extract_scm_url_from_pom(pom))
            result = self._changes([(200, pom.encode())])
            self.assertEqual(result["retrievalStatus"], "missing")
            self.assertNotIn("repositoryUrl", result)
            self.assertEqual(result["changes"], [{"version": "2.0"}])
        self.assertIsNone(server.extract_github_repo_from_pom(
            "<project><url>https://unrelated.example/github.com/acme/widget</url></project>"
        ))
        for field in (
            f"<url>{REPO}</url>",
            "<scm><connection>scm:git:git@github.com:acme/widget.git</connection></scm>",
        ):
            pom = f"<project><licenses><license>{nested}</license></licenses>{field}</project>"
            result = self._changes([(200, pom.encode()), _json([{"tag_name": "v2.0", "body": "Fixed."}])])
            self.assertEqual(result["repositoryUrl"], REPO)
            self.assertEqual(result["retrievalStatus"], "complete")

    def test_empty_provider_sections_yield_to_actual_release_text(self):
        for group, html in (
            ("com.android.tools.build", '<h3 data-text="Android Gradle plugin 2.0">Android Gradle plugin 2.0</h3>'),
            ("androidx.core", '<article><h3>Version 2.0</h3></article><footer>Last updated 2026</footer>'),
            ("androidx.core", '<h3>Version 2.0</h3><script>tracker()</script><h2>More links</h2>Other text'),
        ):
            result = self._changes([
                (200, html.encode()), (200, POM), _json([{"tag_name": "2.0", "body": MIGRATION}]),
            ], group=group)
            self.assertEqual(result["changes"][0]["body"], MIGRATION)
            self.assertEqual(result["changes"][0]["provider"], "github-releases")
            self.assertEqual(result["retrievalStatus"], "complete")

    def test_unreadable_provider_payloads_are_failures(self):
        result = self._changes([
            (200, POM), (200, b"<html>not JSON</html>"), BRANCH,
            _json({"encoding": "base64", "content": "not valid!"}),
        ])
        self.assertEqual(result["retrievalStatus"], "unavailable")
        self.assertEqual(result["providerErrors"], [
            {"provider": "github-releases", "reason": "invalidResponse", "status": 200},
            {"provider": "github-changelog", "reason": "invalidResponse", "status": 200},
        ])

    def test_android_provider_failure_keeps_fallback_evidence_visible(self):
        releases = [{"tag_name": "v2.0", "body": "Fixed the crash."}]
        result = self._changes([
            http_error("docs", 403), (200, POM), _json(releases),
        ], group="androidx.core")
        self.assertEqual(result["retrievalStatus"], "partial")
        self.assertEqual(result["providerErrors"][0]["provider"], "androidx")
        self.assertEqual(result["changes"][0]["provider"], "github-releases")
        self.assertEqual(result["changes"][0]["body"], "Fixed the crash.")

    def test_release_evidence_redacts_private_url_components(self):
        releases = [{
            "tag_name": "v2.0", "body": "No caller edits required.",
            "html_url": "https://user:secret@github.com/acme/widget/releases/tag/v2.0?token=private",
        }]
        result = self._changes([(200, POM), _json(releases)])
        self.assertNotIn("secret", json.dumps(result))
        self.assertNotIn("token=private", json.dumps(result))
        self.assertIn("/releases/tag/v2.0", result["changes"][0]["releaseUrl"])


class ChangelogSkillTest(unittest.TestCase):
    def test_skill_requires_evidence_and_approval_for_wider_search(self):
        skill = Path(__file__).resolve().parents[1] / "plugin" / "skills" / "dependency-changes" / "SKILL.md"
        text = skill.read_text(encoding="utf-8")
        for field in (
            "retrievalStatus", "providerErrors", "releaseUrl", "upgradeEffect",
            "source-adaptation", "migration", "bump", "com.example.lib2", "newName()",
        ):
            self.assertIn(field, text)
        self.assertIn("only after the user agrees", text)
