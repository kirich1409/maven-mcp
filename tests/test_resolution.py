"""Project-first scoped resolution + cross-repo metadata merge (T-4 / T-5).

These tests are NET-NEW (no retired TS counterpart): they exercise the
project-aware resolution layer added for #310 (custom/private repos) and #311
(cross-repo version merge).

Network is mocked by patching ``urllib.request.urlopen``; build files are written
into a real ``TemporaryDirectory`` (via ``temp_project``) and a
``ResolutionContext`` is built from that path with ``build_resolution_context``,
so the discovery and routing path is exercised end-to-end. Assertions cover
query order, the merged version set, and diagnostics when no repository answers.
"""

import http.client
import json
import os
import unittest
import unittest.mock

from _helpers import server, mock_urlopen, http_error, temp_project, write_fake_gradlew, mock_gradle_resolve


CUSTOM_URL = "https://nexus.example.com/m2"
REPO_A = "https://repo-a.example/m2"
REPO_B = "https://repo-b.example/m2"
PLUGIN_URL = "https://plugins.example.com/m2"


def _meta(versions, last_updated=None):
    """maven-metadata.xml bytes with the given version list (+ optional
    lastUpdated). The parser only reads <version> / <lastUpdated>."""
    vers = "".join(f"<version>{v}</version>" for v in versions)
    lu = f"<lastUpdated>{last_updated}</lastUpdated>" if last_updated else ""
    xml = f"<metadata><versioning>{lu}<versions>{vers}</versions></versioning></metadata>"
    return xml.encode("utf-8")


def _settings(repos_body, container="dependencyResolutionManagement"):
    """A settings.gradle.kts whose <container> declares the given repositories."""
    return "%s { repositories { %s } }" % (container, repos_body)


def _urls(mock):
    return [c.args[0].full_url for c in mock.call_args_list]


# ---------------------------------------------------------------------------
# T-4 — project-first routing & fallback policy
# ---------------------------------------------------------------------------
class TestProjectFirstRouting(unittest.TestCase):
    def test_custom_repo_queried_before_central(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        with unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen([(200, _meta(["1.0.0"])), http_error(server.MAVEN_CENTRAL_URL, 404)])
        ) as m:
            result = server.fetch_metadata("com.acme", "lib", ctx)
        self.assertEqual(result["versions"], ["1.0.0"])
        urls = _urls(m)
        self.assertEqual(len(urls), 2)
        self.assertTrue(urls[0].startswith(CUSTOM_URL))
        self.assertTrue(urls[1].startswith(server.MAVEN_CENTRAL_URL))

    def test_no_regression_mavenCentral_declared_resolves(self):
        # A project declaring mavenCentral() still resolves via Central.
        files = {"settings.gradle.kts": _settings("mavenCentral()")}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _meta(["1.0.0", "2.0.0"]))]),
        ) as m:
            result = server.fetch_metadata("com.acme", "lib", ctx)
        self.assertEqual(result["versions"], ["1.0.0", "2.0.0"])
        self.assertTrue(any(u.startswith(server.MAVEN_CENTRAL_URL) for u in _urls(m)))

    def test_no_build_file_falls_back_to_public(self):
        # No build file -> empty scopes -> public fallback (Maven Central).
        with temp_project({"README.md": "no build files"}) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        repos = server._repos_for("com.acme", "lib", ctx)
        self.assertEqual([r["url"] for r in repos], [server.MAVEN_CENTRAL_URL])
        self.assertTrue(all(r["is_public_fallback"] for r in repos))

    def test_google_group_no_declaration_routes_to_google(self):
        # No declaration + a Google-group coordinate -> the Google-Maven prefix
        # heuristic is preserved in the public fallback.
        with temp_project({"README.md": "x"}) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        repos = server._repos_for("androidx.core", "core-ktx", ctx)
        self.assertEqual(repos[0]["url"], server.GOOGLE_MAVEN_URL)
        self.assertTrue(all(r["is_public_fallback"] for r in repos))

    def test_toggle_on_appends_public_despite_declaration(self):
        # MAVEN_MCP_PUBLIC_FALLBACK=on appends the public repos even when the
        # project declares its own. A non-Central custom URL is used so the
        # appended Central is a distinct entry (no dedup collapse).
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch.dict(
                os.environ, {"MAVEN_MCP_PUBLIC_FALLBACK": "on"}
            ):
                ctx = server.build_resolution_context({"projectPath": root})
        repos = server._repos_for("com.acme", "lib", ctx)
        urls = [r["url"] for r in repos]
        self.assertIn(CUSTOM_URL, urls)
        self.assertIn(server.MAVEN_CENTRAL_URL, urls)
        by_url = {r["url"]: r for r in repos}
        self.assertFalse(by_url[CUSTOM_URL]["is_public_fallback"])
        self.assertTrue(by_url[server.MAVEN_CENTRAL_URL]["is_public_fallback"])

    def test_plugin_coord_routes_to_plugin_scope(self):
        # A .gradle.plugin marker coord resolves against the pluginManagement repo.
        files = {"settings.gradle.kts": _settings(
            'maven { url = uri("%s") }' % PLUGIN_URL, container="pluginManagement"
        )}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        repos = server._repos_for("com.acme", "com.acme.gradle.plugin", ctx)
        self.assertEqual([r["url"] for r in repos], [PLUGIN_URL, server.GRADLE_PLUGIN_PORTAL_URL])
        self.assertEqual(repos[0]["scope"], "plugin")
        self.assertFalse(repos[0]["is_public_fallback"])

    def test_library_coord_ignores_plugin_only_repo_and_falls_back(self):
        # A pluginManagement-only project has an EMPTY dependency scope, so a
        # library coord falls back to public rather than using the plugin repo.
        files = {"settings.gradle.kts": _settings(
            'maven { url = uri("%s") }' % PLUGIN_URL, container="pluginManagement"
        )}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        repos = server._repos_for("com.acme", "lib", ctx)
        self.assertEqual([r["url"] for r in repos], [server.MAVEN_CENTRAL_URL])
        self.assertTrue(repos[0]["is_public_fallback"])

    def test_build_file_present_but_scope_empty_falls_back(self):
        # A build file with no repositories block -> empty scope -> public fallback.
        with temp_project({"build.gradle.kts": 'plugins { id("x") }'}) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        repos = server._repos_for("com.acme", "lib", ctx)
        self.assertEqual([r["url"] for r in repos], [server.MAVEN_CENTRAL_URL])
        self.assertTrue(repos[0]["is_public_fallback"])

    def test_maven_local_only_does_not_count_and_falls_back(self):
        # mavenLocal() is recorded with a file:// marker that is NOT HTTP-queryable,
        # so a mavenLocal-only scope still falls back to public.
        files = {"settings.gradle.kts": _settings("mavenLocal()")}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        repos = server._repos_for("com.acme", "lib", ctx)
        self.assertEqual([r["url"] for r in repos], [server.MAVEN_CENTRAL_URL])
        self.assertTrue(repos[0]["is_public_fallback"])

    def test_uppercase_file_scheme_is_non_queryable(self):
        # #348: startswith("file://") was case-sensitive; FILE:// must still
        # be treated as non-queryable so it falls back to public rather than
        # being passed to http_get (which would open a local path).
        ctx = server.ResolutionContext(
            "/tmp",
            {
                "dependency": [
                    {
                        "name": "x",
                        "url": "FILE:///etc",
                        "scope": "dependency",
                    }
                ],
                "plugin": [],
            },
            False,
        )
        repos = server._repos_for("com.example", "artifact", ctx)
        self.assertEqual([r["url"] for r in repos], [server.MAVEN_CENTRAL_URL])
        self.assertTrue(repos[0]["is_public_fallback"])

    def test_mixed_case_file_scheme_is_non_queryable(self):
        ctx = server.ResolutionContext(
            "/tmp",
            {
                "dependency": [
                    {
                        "name": "x",
                        "url": "File:///var/maven",
                        "scope": "dependency",
                    }
                ],
                "plugin": [],
            },
            False,
        )
        repos = server._repos_for("com.example", "artifact", ctx)
        self.assertEqual([r["url"] for r in repos], [server.MAVEN_CENTRAL_URL])
        self.assertTrue(repos[0]["is_public_fallback"])


# ---------------------------------------------------------------------------
# #320 — repository content / group filtering
# ---------------------------------------------------------------------------
class TestContentGroupFiltering(unittest.TestCase):
    JITPACK_URL = "https://jitpack.io"

    def test_matching_group_includes_the_filtered_repo(self):
        files = {"settings.gradle.kts": _settings(
            'maven { url = uri("%s"); content { includeGroup("com.github.foo") } }' % self.JITPACK_URL
        )}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        repos = server._repos_for("com.github.foo", "somelib", ctx)
        self.assertEqual([r["url"] for r in repos], [self.JITPACK_URL, server.MAVEN_CENTRAL_URL])

    def test_non_matching_group_excludes_the_filtered_repo(self):
        # Core false-availability fix: a repo scoped to com.github.foo must NOT
        # be consulted for an unrelated group, even though it is the only
        # declared repo in scope.
        files = {"settings.gradle.kts": _settings(
            'maven { url = uri("%s"); content { includeGroup("com.github.foo") } }' % self.JITPACK_URL
        )}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        repos = server._repos_for("com.google.guava", "guava", ctx)
        self.assertEqual([r["url"] for r in repos], [server.MAVEN_CENTRAL_URL])

    def test_non_matching_group_fetch_metadata_never_queries_filtered_repo(self):
        files = {"settings.gradle.kts": _settings(
            'maven { url = uri("%s"); content { includeGroup("com.github.foo") } }' % self.JITPACK_URL
        )}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        with unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen([(200, _meta(["1.0.0"]))]),
        ) as m:
            metadata = server.fetch_metadata("com.google.guava", "guava", ctx)
        self.assertEqual(metadata["versions"], ["1.0.0"])
        self.assertEqual(m.call_count, 1)
        self.assertTrue(_urls(m)[0].startswith(server.MAVEN_CENTRAL_URL))

    def test_include_group_by_regex_matches_prefix_family(self):
        files = {"settings.gradle.kts": _settings(
            r'maven { url = uri("%s"); content { includeGroupByRegex("com\.github\..*") } }'
            % self.JITPACK_URL
        )}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        matching = server._repos_for("com.github.anyuser", "anylib", ctx)
        self.assertEqual([r["url"] for r in matching], [self.JITPACK_URL, server.MAVEN_CENTRAL_URL])
        non_matching = server._repos_for("com.other", "lib", ctx)
        self.assertEqual([r["url"] for r in non_matching], [server.MAVEN_CENTRAL_URL])

    def test_include_group_by_regex_kotlin_double_backslash_form_matches(self):
        # Regression for the idiomatic on-disk Kotlin/Groovy form (doubled
        # backslash), matching Gradle's own JitPack docs example end-to-end
        # through _repos_for, not just the parser unit test.
        files = {"settings.gradle.kts": _settings(
            r'maven { url = uri("%s"); content { includeGroupByRegex("com\\.github\\..*") } }'
            % self.JITPACK_URL
        )}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        matching = server._repos_for("com.github.anyuser", "anylib", ctx)
        self.assertEqual([r["url"] for r in matching], [self.JITPACK_URL, server.MAVEN_CENTRAL_URL])

    def test_exclusive_content_shorthand_behaves_like_content_filter(self):
        body = (
            'exclusiveContent {\n'
            '  forRepository { maven { url = uri("%s") } }\n'
            '  filter { includeGroup("com.github.foo") }\n'
            '}' % self.JITPACK_URL
        )
        with temp_project({"settings.gradle.kts": _settings(body)}) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        self.assertEqual(
            [r["url"] for r in server._repos_for("com.github.foo", "lib", ctx)],
            [self.JITPACK_URL, server.MAVEN_CENTRAL_URL],
        )
        public = server._repos_for("com.google.guava", "guava", ctx)
        self.assertEqual([r["url"] for r in public], [server.MAVEN_CENTRAL_URL])

    def test_unfiltered_repo_still_included_for_every_group(self):
        # Regression guard: a maven{} repo with no content{} block is queried
        # for every group, unchanged from pre-#320 behavior.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        self.assertEqual(
            [r["url"] for r in server._repos_for("com.acme", "lib", ctx)], [CUSTOM_URL, server.MAVEN_CENTRAL_URL]
        )
        self.assertEqual(
            [r["url"] for r in server._repos_for("com.other", "lib2", ctx)], [CUSTOM_URL, server.MAVEN_CENTRAL_URL]
        )

    def test_multiple_include_group_calls_or_matched(self):
        files = {"settings.gradle.kts": _settings(
            'maven { url = uri("%s"); content { '
            'includeGroup("com.github.foo"); includeGroup("com.github.bar") } }' % self.JITPACK_URL
        )}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        self.assertEqual(
            [r["url"] for r in server._repos_for("com.github.foo", "lib", ctx)],
            [self.JITPACK_URL, server.MAVEN_CENTRAL_URL],
        )
        self.assertEqual(
            [r["url"] for r in server._repos_for("com.github.bar", "lib", ctx)],
            [self.JITPACK_URL, server.MAVEN_CENTRAL_URL],
        )
        public = server._repos_for("com.github.baz", "lib", ctx)
        self.assertEqual([r["url"] for r in public], [server.MAVEN_CENTRAL_URL])

    def test_filtered_out_falls_back_to_public_when_toggle_on(self):
        # The retired switch has no effect on a filtered declaration.
        files = {"settings.gradle.kts": _settings(
            'maven { url = uri("%s"); content { includeGroup("com.github.foo") } }' % self.JITPACK_URL
        )}
        with temp_project(files) as root:
            with unittest.mock.patch.dict(os.environ, {"MAVEN_MCP_PUBLIC_FALLBACK": "on"}):
                ctx = server.build_resolution_context({"projectPath": root})
        repos = server._repos_for("com.google.guava", "guava", ctx)
        self.assertEqual([r["url"] for r in repos], [server.MAVEN_CENTRAL_URL])
        self.assertTrue(repos[0]["is_public_fallback"])


# ---------------------------------------------------------------------------
# T-5 — cross-repo metadata merge (#311), raise-contract preserved
# ---------------------------------------------------------------------------
class TestMetadataMerge(unittest.TestCase):
    def _two_repo_ctx(self):
        body = ('maven { url = uri("%s") }; maven { url = uri("%s") }' % (REPO_A, REPO_B))
        with temp_project({"settings.gradle.kts": _settings(body)}) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        ctx.offline = True  # Restrict these merge fixtures to two private hosts.
        return ctx

    def test_merges_listings_without_making_up_publication_tags(self):
        ctx = self._two_repo_ctx()
        responses = [(200, _meta(["1.0.0", "2.0.0"])), (200, _meta(["3.0.0"]))]
        with unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses)
        ) as m:
            result = server.fetch_metadata("com.acme", "lib", ctx)
        self.assertEqual(result["versions"], ["1.0.0", "2.0.0", "3.0.0"])
        self.assertEqual(result["published"], [
            {"authority": "published", "repository": REPO_A},
            {"authority": "published", "repository": REPO_B},
        ])
        self.assertNotIn("latest", result)
        self.assertNotIn("release", result)
        self.assertEqual(m.call_count, 2)

    def test_single_repo_versions_and_lastupdated_unchanged(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _meta(["1.0.0", "2.0.0"], "20240101000000"))]),
        ):
            result = server.fetch_metadata("com.acme", "lib", ctx)
        self.assertEqual(result["versions"], ["1.0.0", "2.0.0"])
        self.assertEqual(result["lastUpdated"], "20240101000000")

    def test_one_repo_404_other_200_no_raise(self):
        # A 404 + B 200 -> B's versions, no raise.
        ctx = self._two_repo_ctx()
        responses = [http_error(REPO_A, 404, "Not Found"), (200, _meta(["3.0.0"]))]
        with unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses)
        ) as m:
            result = server.fetch_metadata("com.acme", "lib", ctx)
        self.assertEqual(result["versions"], ["3.0.0"])
        self.assertEqual(m.call_count, 2)

    def test_overlapping_versions_deduped(self):
        ctx = self._two_repo_ctx()
        responses = [(200, _meta(["1.0.0", "2.0.0"])), (200, _meta(["2.0.0", "3.0.0"]))]
        with unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses)
        ):
            result = server.fetch_metadata("com.acme", "lib", ctx)
        self.assertEqual(result["versions"], ["1.0.0", "2.0.0", "3.0.0"])

    def test_snapshot_listing_does_not_change_the_other_repository_tags(self):
        ctx = self._two_repo_ctx()
        responses = [
            (200, b"<metadata><versioning><latest>2.0.0-SNAPSHOT</latest>"
             b"<versions><version>2.0.0-SNAPSHOT</version></versions></versioning></metadata>"),
            (200, b"<metadata><versioning><release>1.5.0</release>"
             b"<versions><version>1.5.0</version></versions></versioning></metadata>"),
        ]
        with unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses)
        ):
            result = server.fetch_metadata("com.acme", "lib", ctx)
        self.assertEqual(result["published"], [
            {"authority": "published", "repository": REPO_A, "latest": "2.0.0-SNAPSHOT"},
            {"authority": "published", "repository": REPO_B, "release": "1.5.0"},
        ])

    def test_merged_lastupdated_is_most_recent(self):
        # Both timestamps use the full yyyyMMddHHmmss form so MAX is unambiguous.
        ctx = self._two_repo_ctx()
        responses = [
            (200, _meta(["1.0.0"], "20240101000000")),
            (200, _meta(["3.0.0"], "20250601000000")),
        ]
        with unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses)
        ):
            result = server.fetch_metadata("com.acme", "lib", ctx)
        self.assertEqual(result["lastUpdated"], "20250601000000")

    def test_all_repos_404_raises_same_message(self):
        # All-404 path -> ValueError with the same message string as legacy code
        # (distinct from #263, which is the all-200-no-newer guard in the handler).
        ctx = self._two_repo_ctx()
        responses = [http_error(REPO_A, 404, "x"), http_error(REPO_B, 404, "x")]
        with unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses)
        ):
            with self.assertRaises(ValueError) as cm:
                server.fetch_metadata("com.acme", "lib", ctx)
        self.assertTrue(str(cm.exception).startswith("Could not fetch metadata for com.acme:lib"))

    def test_all_repos_404_names_every_queried_repo(self):
        # A multi-repo miss must name every queried repo, not only the last
        # last_err. A single queried repo stays byte-identical (covered by
        # the prefix assertion above and the one-repo auth tests).
        ctx = self._two_repo_ctx()
        responses = [http_error(REPO_A, 404, "x"), http_error(REPO_B, 404, "x")]
        with unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses)
        ):
            with self.assertRaises(ValueError) as cm:
                server.fetch_metadata("com.acme", "lib", ctx)
        msg = str(cm.exception)
        self.assertTrue(msg.startswith("Could not fetch metadata for com.acme:lib:"))
        self.assertIn(REPO_A, msg)
        self.assertIn(REPO_B, msg)
        self.assertIn("; ", msg)
        self.assertNotEqual(
            msg,
            f"Could not fetch metadata for com.acme:lib: HTTP 404 from {REPO_B}",
        )


class TestMetadataMissNamesQueriedRepos(unittest.TestCase):
    def test_compare_names_google_block_and_maven_central(self):
        # Now in Android settings shape: google { content { } } plus
        # mavenCentral(). A mocked multi-404 must name both, not only Central.
        settings = (
            "dependencyResolutionManagement {\n"
            "  repositories {\n"
            "    google {\n"
            "      content {\n"
            '        includeGroupByRegex("com\\\\.android.*")\n'
            '        includeGroupByRegex("com\\\\.google.*")\n'
            '        includeGroupByRegex("androidx.*")\n'
            "      }\n"
            "    }\n"
            "    mavenCentral()\n"
            "  }\n"
            "}\n"
        )
        files = {"settings.gradle.kts": settings}
        responses = [
            http_error(server.GOOGLE_MAVEN_URL, 404, "Not Found"),
            http_error(server.MAVEN_CENTRAL_URL, 404, "Not Found"),
        ]
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen(responses)
            ):
                out = server.handle_compare_dependency_versions({
                    "projectPath": root,
                    "dependencies": [{
                        "groupId": "androidx.navigation3",
                        "artifactId": "navigation3-ui",
                        "currentVersion": "1.0.0",
                    }],
                })
        error = out["results"][0]["error"]
        self.assertTrue(
            error.startswith(
                "Could not fetch metadata for androidx.navigation3:navigation3-ui:"
            )
        )
        self.assertIn("Google Maven", error)
        self.assertIn("Maven Central", error)
        self.assertNotEqual(
            error,
            "Could not fetch metadata for androidx.navigation3:navigation3-ui: "
            "HTTP 404 from Maven Central",
        )


# ---------------------------------------------------------------------------
# T-6 — handlers build ctx from projectPath and thread it down
# ---------------------------------------------------------------------------
class TestHandlerThreading(unittest.TestCase):
    def test_check_version_exists_prefers_declared_repo_and_checks_central(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([(200, _meta(["1.0.0", "2.0.0"])), http_error(server.MAVEN_CENTRAL_URL, 404)]),
            ) as m:
                out = server.handle_check_version_exists({
                    "groupId": "com.acme", "artifactId": "lib", "version": "2.0.0",
                    "projectPath": root,
                })
        self.assertTrue(out["exists"])
        self.assertEqual(out["repository"], CUSTOM_URL)
        self.assertEqual(out["resolvedFrom"]["url"], CUSTOM_URL)
        self.assertIs(out["resolvedFrom"]["viaPublicFallback"], False)
        self.assertTrue(_urls(m)[1].startswith(server.MAVEN_CENTRAL_URL))

    def test_get_dependency_health_single_repo_preserves_last_published(self):
        # get_dependency_health single-repo -> lastPublishedToMaven carries the
        # merged metadata's lastUpdated. POM 404 (com.acme is not guessable), so
        # the chain stops after metadata + pom with no further network.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [
            (200, _meta(["1.0.0"], "20240515000000")),
            http_error(server.MAVEN_CENTRAL_URL, 404),
            http_error(CUSTOM_URL, 404, "Not Found"),  # POM
            http_error(server.MAVEN_CENTRAL_URL, 404),
        ]
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen(responses)
            ):
                out = server.handle_get_dependency_health({
                    "dependencies": [{"groupId": "com.acme", "artifactId": "lib"}],
                    "projectPath": root,
                })
        result = out["results"][0]
        self.assertEqual(result["lastPublishedToMaven"], "20240515000000")


# ---------------------------------------------------------------------------
# T-7 — #317 provenance reporting (resolvedFrom / viaPublicFallback)
# ---------------------------------------------------------------------------
class TestProvenanceReporting(unittest.TestCase):
    def test_public_fallback_answers_reports_via_public_fallback(self):
        # #317 AC: a Central-only coordinate in an internal-repo-only project,
        # with MAVEN_MCP_PUBLIC_FALLBACK=on, must report viaPublicFallback=true
        # (a project-first false-negative made visible) rather than a plain
        # not-found. CUSTOM_URL 404s first; the appended public Central 200s.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [
            http_error(CUSTOM_URL, 404, "Not Found"),
            (200, _meta(["1.0.0", "2.0.0"])),
        ]
        with temp_project(files) as root:
            with unittest.mock.patch.dict(
                os.environ, {"MAVEN_MCP_PUBLIC_FALLBACK": "on"}
            ), unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen(responses)
            ):
                out = server.handle_get_latest_version({
                    "groupId": "com.acme", "artifactId": "lib", "projectPath": root,
                })
        self.assertEqual(out["resolvedFrom"]["url"], server.MAVEN_CENTRAL_URL)
        self.assertIs(out["resolvedFrom"]["viaPublicFallback"], True)
        # 404 is absence, not a repositoryError. The selected version still
        # came only from the public fallback, so the result warns.
        self.assertNotIn("repositoryErrors", out)
        self.assertTrue(any("public fallback" in w for w in out["warnings"]))
        self.assertTrue(any("2.0.0" in w for w in out["warnings"]))

    def test_declared_repo_answers_reports_no_public_fallback(self):
        # Normal case: the project's own declared repo answers directly, no
        # fallback involved -> viaPublicFallback=false.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([(200, _meta(["1.0.0"])), http_error(server.MAVEN_CENTRAL_URL, 404)]),
            ):
                out = server.handle_get_latest_version({
                    "groupId": "com.acme", "artifactId": "lib", "projectPath": root,
                })
        self.assertEqual(out["resolvedFrom"]["url"], CUSTOM_URL)
        self.assertIs(out["resolvedFrom"]["viaPublicFallback"], False)

    # --- resolvedFrom on the handlers that still select one version ---------
    # get_latest_version above pins viaPublicFallback. check_multiple and
    # health still name one bare stable and keep resolvedFrom. compare and
    # audit return a candidate list and omit resolvedFrom.
    def _assert_declared(self, rf):
        self.assertIsNotNone(rf)
        self.assertEqual(rf["url"], CUSTOM_URL)
        self.assertEqual(rf["scope"], "dependency")
        self.assertIs(rf["viaPublicFallback"], False)

    def test_check_multiple_dependencies_includes_resolved_from(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([(200, _meta(["1.0.0", "2.0.0"])), http_error(server.MAVEN_CENTRAL_URL, 404)]),
            ):
                out = server.handle_check_multiple_dependencies({
                    "dependencies": [{"groupId": "com.acme", "artifactId": "lib"}],
                    "projectPath": root,
                })
        self._assert_declared(out["results"][0]["resolvedFrom"])

    def test_compare_dependency_versions_omits_resolved_from(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [
            (200, _meta(["1.0.0", "2.0.0"])),
            http_error(CUSTOM_URL, 404, "Not Found"),
        ]
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen(responses),
            ):
                out = server.handle_compare_dependency_versions({
                    "dependencies": [{
                        "groupId": "com.acme", "artifactId": "lib",
                        "currentVersion": "1.0.0",
                    }],
                    "projectPath": root,
                })
        item = out["results"][0]
        self.assertEqual([row["version"] for row in item["candidates"]], ["2.0.0"])
        self.assertNotIn("resolvedFrom", item)
        self.assertNotIn("latestVersion", item)

    def test_get_dependency_health_includes_resolved_from(self):
        # resolvedFrom is attached for the evaluated version before the POM
        # probe; com.acme is not GitHub-guessable so the chain stops after
        # metadata + POM-404 with no further network.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [
            (200, _meta(["1.0.0"], "20240515000000")),
            http_error(server.MAVEN_CENTRAL_URL, 404),
            http_error(CUSTOM_URL, 404, "Not Found"),  # POM
            http_error(server.MAVEN_CENTRAL_URL, 404),
        ]
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen(responses)
            ):
                out = server.handle_get_dependency_health({
                    "dependencies": [{"groupId": "com.acme", "artifactId": "lib"}],
                    "projectPath": root,
                })
        self._assert_declared(out["results"][0]["resolvedFrom"])

    def test_audit_project_dependencies_omits_resolved_from(self):
        # Gradle project with a declared dependency; vulnerabilities disabled so
        # the network calls are the metadata fetch and the relocation POM.
        files = {
            "settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL),
            "build.gradle.kts": 'dependencies { implementation("com.acme:lib:1.0.0") }',
        }
        with temp_project(files) as root:
            write_fake_gradlew(root)
            resolved = [{
                "groupId": "com.acme",
                "artifactId": "lib",
                "version": "1.0.0",
                "resolvedBy": "gradle",
                "usages": [{"module": None, "configuration": "releaseRuntimeClasspath"}],
            }]
            with mock_gradle_resolve(resolved):
                with unittest.mock.patch(
                    "urllib.request.urlopen",
                    side_effect=mock_urlopen([
                        (200, _meta(["1.0.0", "2.0.0"])),
                        http_error(CUSTOM_URL, 404, "Not Found"),
                    ]),
                ):
                    out = server.handle_audit_project_dependencies({
                        "projectPath": root, "includeVulnerabilities": False,
                    })
        dep = out["dependencies"][0]
        self.assertEqual([row["version"] for row in dep["candidates"]], ["2.0.0"])
        self.assertNotIn("resolvedFrom", dep)
        self.assertNotIn("defaultResolvedFrom", out)
        self.assertNotIn("latestVersion", dep)

    def test_get_dependency_changes_impl_includes_resolved_from(self):
        # Unlisted toVersion omits resolvedFrom. A 200 with no failures also
        # omits warnings and repositoryErrors. This used to pin first-answerer
        # provenance even though no repo listed 3.0.0.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            ctx = server.build_resolution_context({"projectPath": root})
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([(200, _meta(["1.0.0", "2.0.0"])), http_error(server.MAVEN_CENTRAL_URL, 404)]),
            ):
                out = server._get_dependency_changes_impl(
                    "com.acme", "lib", "2.0.0", "3.0.0", ctx,
                )
        self.assertIn("error", out)  # no versions in (2.0.0, 3.0.0]
        self.assertNotIn("resolvedFrom", out)
        self.assertNotIn("warnings", out)
        self.assertNotIn("repositoryErrors", out)

    # An empty published list is not an error and does not invent a version.
    # A real fetch failure still omits resolvedFrom.
    def test_check_multiple_dependencies_empty_versions_omit_latest(self):
        # The repo answers 200 with an empty version list. There is no bare
        # stable, so latestVersion and resolvedFrom are omitted. That is not
        # an error. No failures, so warnings and repositoryErrors are omitted.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([(200, _meta([])), http_error(server.MAVEN_CENTRAL_URL, 404)]),
            ):
                out = server.handle_check_multiple_dependencies({
                    "dependencies": [{"groupId": "com.acme", "artifactId": "lib"}],
                    "projectPath": root,
                })
        entry = out["results"][0]
        self.assertNotIn("error", entry)
        self.assertNotIn("latestVersion", entry)
        self.assertNotIn("stability", entry)
        self.assertNotIn("resolvedFrom", entry)
        self.assertNotIn("warnings", entry)
        self.assertNotIn("repositoryErrors", entry)

    def test_compare_dependency_versions_empty_versions_are_not_an_error(self):
        # An empty published list has nothing newer than the pin. The row is
        # candidates: [] and is not an error, so resolvedFrom stays omitted.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [
            (200, _meta([])),
            http_error(CUSTOM_URL, 404, "Not Found"),
        ]
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen(responses),
            ):
                out = server.handle_compare_dependency_versions({
                    "dependencies": [{
                        "groupId": "com.acme", "artifactId": "lib",
                        "currentVersion": "1.0.0",
                    }],
                    "projectPath": root,
                })
        entry = out["results"][0]
        self.assertEqual(entry["candidates"], [])
        self.assertEqual(entry["currentVersion"], "1.0.0")
        self.assertNotIn("error", entry)
        self.assertNotIn("resolvedFrom", entry)
        self.assertNotIn("warnings", entry)
        self.assertNotIn("repositoryErrors", entry)

    def test_check_multiple_dependencies_fetch_failure_omits_resolved_from(self):
        # Mirror image of the downstream-error test above: when fetch_metadata
        # itself raises (every repo in scope 404s), there is genuinely no
        # provenance to report, so resolvedFrom must be ABSENT from the error
        # entry (not present-as-None).
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([http_error(CUSTOM_URL, 404, "Not Found")]),
            ):
                out = server.handle_check_multiple_dependencies({
                    "dependencies": [{"groupId": "com.acme", "artifactId": "lib"}],
                    "projectPath": root,
                })
        entry = out["results"][0]
        self.assertIn("error", entry)
        self.assertNotIn("resolvedFrom", entry)


# ---------------------------------------------------------------------------
# #284 — relocation detection wired onto handle_get_latest_version /
# handle_check_version_exists. Both handlers now do ONE extra cached POM fetch
# (TTL_POM, 7 days) after resolving the version, on top of the metadata fetch
# they already made — so each test configures a project with a single declared
# repo (no public-fallback append) and exactly two urlopen responses in order:
# metadata, then POM.
# ---------------------------------------------------------------------------
def _pom(relocation_gav=None):
    """A minimal POM, optionally carrying a <distributionManagement><relocation>
    block. ``relocation_gav`` is a dict with any of groupId/artifactId/version."""
    if relocation_gav is None:
        return b"<project><groupId>g</groupId><artifactId>a</artifactId></project>"
    fields = "".join(f"<{k}>{v}</{k}>" for k, v in relocation_gav.items())
    return (
        f"<project><distributionManagement><relocation>{fields}"
        "</relocation></distributionManagement></project>"
    ).encode("utf-8")


class TestRelocationDetection(unittest.TestCase):
    def test_get_latest_version_reports_relocated_to(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [
            (200, _meta(["1.0.0"])),
            http_error(server.MAVEN_CENTRAL_URL, 404),
            (200, _pom({"groupId": "new.group", "artifactId": "new-artifact", "version": "9.0.0"})),
        ]
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen(responses)
            ):
                out = server.handle_get_latest_version({
                    "groupId": "old.group", "artifactId": "old-artifact", "projectPath": root,
                })
        self.assertEqual(
            out["relocatedTo"],
            {"groupId": "new.group", "artifactId": "new-artifact", "version": "9.0.0"},
        )

    def test_get_latest_version_no_relocation_block_omits_field(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [(200, _meta(["1.0.0"])), http_error(server.MAVEN_CENTRAL_URL, 404), (200, _pom())]
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen(responses)
            ):
                out = server.handle_get_latest_version({
                    "groupId": "com.acme", "artifactId": "lib", "projectPath": root,
                })
        self.assertNotIn("relocatedTo", out)

    def test_check_version_exists_reports_relocated_to(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [
            (200, _meta(["1.0.0"])),
            http_error(server.MAVEN_CENTRAL_URL, 404),
            (200, _pom({"artifactId": "new-artifact"})),  # partial: groupId/version carry over
        ]
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen(responses)
            ):
                out = server.handle_check_version_exists({
                    "groupId": "old.group", "artifactId": "old-artifact", "version": "1.0.0",
                    "projectPath": root,
                })
        self.assertEqual(
            out["relocatedTo"],
            {"groupId": "old.group", "artifactId": "new-artifact", "version": "1.0.0"},
        )

    def test_check_version_exists_no_relocation_block_omits_field(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [(200, _meta(["1.0.0"])), http_error(server.MAVEN_CENTRAL_URL, 404), (200, _pom())]
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen(responses)
            ):
                out = server.handle_check_version_exists({
                    "groupId": "com.acme", "artifactId": "lib", "version": "1.0.0",
                    "projectPath": root,
                })
        self.assertTrue(out["exists"])
        self.assertNotIn("relocatedTo", out)


# ---------------------------------------------------------------------------
# Security review (#317 finding 2) — userinfo redaction
# ---------------------------------------------------------------------------
# A hardcoded `url = "https://user:pass@host/repo"` is a discouraged but real
# pattern; repo URLs are captured verbatim from build files (no expansion), so
# without redaction the literal credential would flow into MCP tool-facing
# JSON (resolvedFrom.url, the check_version_exists/verify_coordinates
# "repository" field). _strip_userinfo is applied at the output boundary only
# — the raw, credentialed URL is still what is actually HTTP-fetched.
CREDENTIALED_URL = "https://repouser:repopass@nexus.example.com/m2"
REDACTED_URL = "https://***@nexus.example.com/m2"


class TestUserinfoRedaction(unittest.TestCase):
    def test_strip_userinfo_redacts_credentials(self):
        self.assertEqual(server._strip_userinfo(CREDENTIALED_URL), REDACTED_URL)

    def test_strip_userinfo_no_op_when_no_credentials(self):
        self.assertEqual(server._strip_userinfo(CUSTOM_URL), CUSTOM_URL)

    def test_get_latest_version_resolved_from_url_redacted(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CREDENTIALED_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([(200, _meta(["1.0.0"]))]),
            ):
                out = server.handle_get_latest_version({
                    "groupId": "com.acme", "artifactId": "lib", "projectPath": root,
                })
        self.assertEqual(out["resolvedFrom"]["url"], REDACTED_URL)
        self.assertNotIn("repopass", json.dumps(out))

    def test_check_version_exists_repository_field_redacted(self):
        # maven("url")/maven { url = ... } declarations set name == url (see
        # discover_repositories), so the "repository" field carries the same
        # credentialed string and needs the same redaction as resolvedFrom.url.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CREDENTIALED_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([(200, _meta(["1.0.0"]))]),
            ):
                out = server.handle_check_version_exists({
                    "groupId": "com.acme", "artifactId": "lib", "version": "1.0.0",
                    "projectPath": root,
                })
        self.assertEqual(out["repository"], REDACTED_URL)
        self.assertEqual(out["resolvedFrom"]["url"], REDACTED_URL)
        self.assertNotIn("repopass", json.dumps(out))

    def test_verify_coordinates_repository_field_redacted(self):
        # versionCount must be > LOW_VERSION_COUNT_THRESHOLD (#322 Layer 2):
        # a single-version response would gate in the group_mismatch /
        # recent_first_publish Solr calls, which this test's single queued
        # response does not account for (this test only exercises the
        # existence-probe redaction path, not #322 heuristics).
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CREDENTIALED_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([(200, _meta(["1.0.0", "1.1.0", "1.2.0"]))]),
            ):
                out = server.handle_verify_coordinates({
                    "dependencies": [{"groupId": "com.acme", "artifactId": "lib"}],
                    "projectPath": root,
                })
        result = out["results"][0]
        self.assertEqual(result["repository"], REDACTED_URL)
        self.assertNotIn("repopass", json.dumps(out))

    def test_verify_coordinates_transport_exception_with_credentials_does_not_leak_password(self):
        # /finalize Phase D (security-expert, follow-up to the fetch_metadata
        # fix below): _verify_one runs its OWN per-repo probe (not
        # fetch_metadata), with the same urlopen-raises-InvalidURL-on-userinfo-
        # URL hazard. Without an explicit catch it escapes to
        # handle_verify_coordinates's outer `except Exception as e: str(e)` and
        # leaks the password. Must degrade to "unknown" (an ordinary
        # unverifiable-repo outcome), never an error entry with a raw message.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CREDENTIALED_URL)}
        leak = http.client.InvalidURL("nonnumeric port: 'repopass@nexus.example.com'")
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen([leak]),
            ):
                out = server.handle_verify_coordinates({
                    "dependencies": [{"groupId": "com.acme", "artifactId": "lib"}],
                    "projectPath": root,
                })
        result = out["results"][0]
        self.assertEqual(result["existenceStatus"], "unknown")
        self.assertNotIn("repopass", json.dumps(out))

    def test_fetch_metadata_failure_message_does_not_leak_credentials(self):
        # /finalize Phase 0 (cross-file tracer) + advisor finding: fetch_metadata's
        # non-200 last_err embeds entry["name"], which can be the literal
        # credentialed URL (maven("url") declarations set name == url). That
        # message flows into handle_check_multiple_dependencies's "error" field —
        # confirm the credential does not leak there either.
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CREDENTIALED_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([http_error(CREDENTIALED_URL, 404, "Not Found")]),
            ):
                out = server.handle_check_multiple_dependencies({
                    "dependencies": [{"groupId": "com.acme", "artifactId": "lib"}],
                    "projectPath": root,
                })
        entry = out["results"][0]
        self.assertIn("error", entry)
        self.assertIn(REDACTED_URL, entry["error"])
        self.assertNotIn("repopass", json.dumps(out))

    def test_strip_userinfo_redacts_on_parse_failure(self):
        # Copilot review finding on #335: urlsplit raises ValueError on a
        # malformed bracketed-IPv6 host, and _strip_userinfo used to fail
        # open (return the input unchanged), which would leak a literal
        # password if such a URL ever reached a tool-facing error message.
        # _strip_userinfo now falls back to a scheme/authority split on this
        # path instead of returning the raw string.
        malformed = "https://user:pass@[::1"
        redacted = server._strip_userinfo(malformed)
        self.assertNotEqual(redacted, malformed)
        self.assertNotIn("pass", redacted)

    def test_strip_userinfo_parse_failure_multi_at_fully_redacted(self):
        # Follow-up Copilot review finding on #335: a first-`@`-only regex
        # (`(://)[^/@]*@`) only strips up to the FIRST `@` in the authority.
        # When the userinfo itself contains an unescaped `@` (e.g. a
        # malformed URL with `pa@ss` as part of the password — exactly the
        # kind of input that triggers this fallback), the remainder after
        # the first `@` (`ss@host/path`) was left in place, still leaking a
        # password fragment. The fix drops everything up to and including
        # the LAST `@` in the authority instead.
        malformed = "https://user:pa@ss@[::1/path"
        redacted = server._strip_userinfo(malformed)
        self.assertEqual(redacted, "https://[::1/path")
        self.assertNotIn("user:pa", redacted)
        self.assertNotIn("ss@", redacted)

    def test_strip_userinfo_parse_failure_no_at_is_passthrough(self):
        # No `@` anywhere in a malformed URL means there is no userinfo to
        # redact — the fallback must return the input unchanged rather than
        # mangling a credential-free malformed URL.
        malformed = "https://[::1"
        self.assertEqual(server._strip_userinfo(malformed), malformed)

    def test_fetch_metadata_transport_exception_with_credentials_does_not_leak_password(self):
        # /finalize Phase C (comment-analyzer + advisor): a userinfo URL
        # (https://user:pass@host) makes urlopen raise http.client.InvalidURL,
        # NOT urllib.error.URLError — it lands in fetch_metadata's generic
        # `except Exception` branch, whose message historically embedded the
        # raw password (e.g. "nonnumeric port: 'repopass@host'"), a shape
        # _strip_userinfo's bare-URL check cannot redact. The fix builds the
        # message from known-safe components (exception type name + the
        # already-redacted repo name) instead of interpolating str(e).
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CREDENTIALED_URL)}
        leak = http.client.InvalidURL("nonnumeric port: 'repopass@nexus.example.com'")
        with temp_project(files) as root:
            with unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen([leak]),
            ):
                out = server.handle_check_multiple_dependencies({
                    "dependencies": [{"groupId": "com.acme", "artifactId": "lib"}],
                    "projectPath": root,
                })
        entry = out["results"][0]
        self.assertIn("error", entry)
        self.assertIn("InvalidURL", entry["error"])
        self.assertNotIn("repopass", json.dumps(out))


class TestAuditDownstreamErrorResolvedFrom(unittest.TestCase):
    # A failure after metadata was fetched still marks the row unchecked.
    # Audit does not name one version, so the error row omits resolvedFrom.
    def test_downstream_exception_after_successful_fetch_omits_resolved_from(self):
        files = {
            "settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL),
            "build.gradle.kts": 'dependencies { implementation("com.acme:lib:1.0.0") }',
        }
        with temp_project(files) as root:
            write_fake_gradlew(root)
            resolved = [{
                "groupId": "com.acme",
                "artifactId": "lib",
                "version": "1.0.0",
                "resolvedBy": "gradle",
                "usages": [{"module": None, "configuration": "releaseRuntimeClasspath"}],
            }]
            with mock_gradle_resolve(resolved):
                with unittest.mock.patch(
                    "urllib.request.urlopen",
                    side_effect=mock_urlopen([(200, _meta(["1.0.0", "2.0.0"]))]),
                ):
                    with unittest.mock.patch(
                        "server.select_candidates", side_effect=RuntimeError("boom")
                    ):
                        out = server.handle_audit_project_dependencies({
                            "projectPath": root, "includeVulnerabilities": False,
                        })
        entry = out["dependencies"][0]
        self.assertEqual(entry.get("error"), "boom")
        self.assertNotIn("candidates", entry)
        self.assertNotIn("latestVersion", entry)
        self.assertNotIn("resolvedFrom", entry)


_PRIVATE_VERSIONS = ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0"]
_CENTRAL_NEWER = [*_PRIVATE_VERSIONS, "1.5.0"]


class TestPerVersionFallbackProvenance(unittest.TestCase):
    """MAVEN_MCP_PUBLIC_FALLBACK on must not attribute a Central-only version
    to the first declared HTTP 200, and must not drop a declared 401."""

    def _latest(self, root, responses):
        with unittest.mock.patch.dict(
            os.environ, {"MAVEN_MCP_PUBLIC_FALLBACK": "on"}
        ), unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses)
        ) as opened:
            out = server.handle_get_latest_version({
                "groupId": "com.acme", "artifactId": "lib", "projectPath": root,
            })
        return out, opened

    def test_split_versions_attribute_latest_to_central(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [
            (200, _meta(_PRIVATE_VERSIONS)),
            (200, _meta(_CENTRAL_NEWER)),
        ]
        with temp_project(files) as root:
            out, _opened = self._latest(root, responses)
        self.assertEqual(out["latestVersion"], "1.5.0")
        self.assertEqual(out["resolvedFrom"]["url"], server.MAVEN_CENTRAL_URL)
        self.assertIs(out["resolvedFrom"]["viaPublicFallback"], True)
        warning = out["warnings"][0]
        self.assertIn("1.5", warning)
        self.assertIn("public fallback", warning)
        self.assertNotIn(CUSTOM_URL, warning)
        self.assertNotIn(CUSTOM_URL, out["resolvedFrom"]["url"])
        self.assertNotIn("_versionSources", json.dumps(out))

    def test_compare_attributes_latest_not_current_to_central(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [
            (200, _meta(_PRIVATE_VERSIONS)),
            (200, _meta(_CENTRAL_NEWER)),
        ]
        with temp_project(files) as root:
            with unittest.mock.patch.dict(
                os.environ, {"MAVEN_MCP_PUBLIC_FALLBACK": "on"}
            ), unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen(responses)
            ):
                out = server.handle_compare_dependency_versions({
                    "dependencies": [{
                        "groupId": "com.acme", "artifactId": "lib",
                        "currentVersion": "1.4.0",
                    }],
                    "projectPath": root,
                })
        item = out["results"][0]
        versions = [row["version"] for row in item["candidates"]]
        self.assertIn("1.5.0", versions)
        self.assertNotIn("resolvedFrom", item)
        self.assertNotIn("warnings", item)
        self.assertNotIn("latestVersion", item)

    def test_audit_attributes_gradle_upgrade_to_central(self):
        files = {
            "settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL),
            "build.gradle.kts": 'dependencies { implementation("com.acme:lib:1.4.0") }',
        }
        responses = [
            (200, _meta(_PRIVATE_VERSIONS)),
            (200, _meta(_CENTRAL_NEWER)),
        ]
        resolved = [{
            "groupId": "com.acme",
            "artifactId": "lib",
            "version": "1.4.0",
            "resolvedBy": "gradle",
            "usages": [{"module": None, "configuration": "releaseRuntimeClasspath"}],
        }]
        with temp_project(files) as root:
            write_fake_gradlew(root)
            with mock_gradle_resolve(resolved), unittest.mock.patch.dict(
                os.environ, {"MAVEN_MCP_PUBLIC_FALLBACK": "on"}
            ), unittest.mock.patch(
                "urllib.request.urlopen", side_effect=mock_urlopen(responses)
            ):
                out = server.handle_audit_project_dependencies({
                    "projectPath": root, "includeVulnerabilities": False,
                })
        dep = out["dependencies"][0]
        versions = [row["version"] for row in dep["candidates"]]
        self.assertIn("1.5.0", versions)
        self.assertNotIn("resolvedFrom", dep)
        self.assertNotIn("warnings", dep)
        self.assertNotIn("latestVersion", dep)
        self.assertNotIn("warnings", out)

    def test_declared_401_is_kept_and_redacted_when_central_answers(self):
        files = {
            "settings.gradle.kts": _settings(
                'maven { url = uri("%s") }' % CREDENTIALED_URL
            )
        }
        responses = [
            http_error(CREDENTIALED_URL, 401, "Unauthorized"),
            (200, _meta(["1.5.0"])),
        ]
        with temp_project(files) as root:
            out, _opened = self._latest(root, responses)
        blob = json.dumps(out)
        self.assertNotIn("repopass", blob)
        self.assertNotIn("_versionSources", blob)
        err = out["repositoryErrors"][0]
        self.assertEqual(err["status"], 401)
        self.assertIn("***@", err["url"])
        self.assertEqual(set(err), {"url", "status", "message"})
        warning = out["warnings"][0]
        self.assertEqual(
            warning,
            "1.5.0 found only on Maven Central (public fallback); "
            "declared repo https://***@nexus.example.com/m2 returned 401",
        )
        self.assertEqual(out["resolvedFrom"]["url"], server.MAVEN_CENTRAL_URL)
        self.assertIs(out["resolvedFrom"]["viaPublicFallback"], True)
        self.assertEqual(out["latestVersion"], "1.5.0")

    def test_retired_fallback_off_does_not_disable_public_inquiry(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        with temp_project(files) as root:
            with unittest.mock.patch.dict(
                os.environ, {"MAVEN_MCP_PUBLIC_FALLBACK": "0"}, clear=False
            ), unittest.mock.patch(
                "urllib.request.urlopen",
                side_effect=mock_urlopen([(200, _meta(["1.4.0"])), (200, _meta(["1.3.0"]))]),
            ) as opened:
                out = server.handle_get_latest_version({
                    "groupId": "com.acme", "artifactId": "lib", "projectPath": root,
                })
        self.assertEqual(out["latestVersion"], "1.4.0")
        self.assertEqual(out["resolvedFrom"]["url"], CUSTOM_URL)
        self.assertIs(out["resolvedFrom"]["viaPublicFallback"], False)
        urls = [c.args[0].full_url for c in opened.call_args_list]
        self.assertTrue(urls[1].startswith(server.MAVEN_CENTRAL_URL))
        self.assertNotIn("warnings", out)
        self.assertNotIn("repositoryErrors", out)

    def test_shared_version_stays_on_the_declared_repo(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        shared = ["1.0.0", "1.5.0"]
        responses = [(200, _meta(shared)), (200, _meta(shared))]
        with temp_project(files) as root:
            out, _opened = self._latest(root, responses)
        self.assertEqual(out["latestVersion"], "1.5.0")
        self.assertEqual(out["resolvedFrom"]["url"], CUSTOM_URL)
        self.assertIs(out["resolvedFrom"]["viaPublicFallback"], False)
        self.assertNotIn("warnings", out)

    def test_empty_declared_200_does_not_claim_later_central_version(self):
        files = {"settings.gradle.kts": _settings('maven { url = uri("%s") }' % CUSTOM_URL)}
        responses = [(200, _meta([])), (200, _meta(["1.5.0"]))]
        with temp_project(files) as root:
            out, _opened = self._latest(root, responses)
        self.assertEqual(out["latestVersion"], "1.5.0")
        self.assertEqual(out["resolvedFrom"]["url"], server.MAVEN_CENTRAL_URL)
        self.assertIs(out["resolvedFrom"]["viaPublicFallback"], True)
        self.assertNotIn("repositoryErrors", out)
        self.assertIn("public fallback", out["warnings"][0])

    def test_configuration_docs_describe_per_version_provenance(self):
        path = os.path.join(
            os.path.dirname(__file__), "..", "docs", "configuration.md"
        )
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("per-version", text)
        self.assertIn("repositoryErrors", text)
        self.assertIn("warnings", text)
        self.assertNotIn(
            "`resolvedFrom.viaPublicFallback` is true when only a public fallback answered",
            text,
        )


if __name__ == "__main__":
    unittest.main()
