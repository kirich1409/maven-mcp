"""Repo-manager search backends for search_artifacts (#295).

Mocks Nexus 3 REST and Artifactory GAVC/AQL responses; covers detection,
limit handling, closed-mode routing, and non-fatal unavailable results.
"""

import json
import unittest
import unittest.mock
import urllib.error
import urllib.parse

from _helpers import empty_ctx, http_error, mock_urlopen, server


NEXUS_BASE = "https://nexus.example.com/repository/maven-public"
ARTIFACTORY_BASE = "https://artifactory.example.com/artifactory/libs-release"


def _json(obj):
    return json.dumps(obj).encode()


def _closed_ctx(base=NEXUS_BASE, offline=True):
    return server.ResolutionContext(
        "/__no_project__",
        {"dependency": [], "plugin": []},
        False,
        offline=offline,
        repository_base=base,
        mirrors=[],
    )


class DetectManagerTest(unittest.TestCase):
    def test_url_detects_nexus_repository_path(self):
        self.assertEqual(server._detect_manager_from_url(NEXUS_BASE), "nexus")

    def test_url_detects_artifactory_path(self):
        self.assertEqual(
            server._detect_manager_from_url(ARTIFACTORY_BASE), "artifactory"
        )

    def test_url_detects_jfrog_host(self):
        self.assertEqual(
            server._detect_manager_from_url("https://my.jfrog.io/my-repo"),
            "artifactory",
        )

    def test_url_unknown_returns_none(self):
        self.assertIsNone(
            server._detect_manager_from_url("https://repo.corp.example/maven")
        )

    def test_headers_detect_nexus(self):
        self.assertEqual(
            server._detect_manager_from_headers({"Server": "Nexus/3.68.0"}),
            "nexus",
        )
        self.assertEqual(
            server._detect_manager_from_headers({"X-Nexus-Reason": "ok"}),
            "nexus",
        )

    def test_headers_detect_artifactory(self):
        self.assertEqual(
            server._detect_manager_from_headers({"Server": "Artifactory/7.0"}),
            "artifactory",
        )
        self.assertEqual(
            server._detect_manager_from_headers({"X-JFrog-Version": "7"}),
            "artifactory",
        )

    def test_preferred_override_wins(self):
        self.assertEqual(
            server.detect_repository_manager(
                ARTIFACTORY_BASE, preferred="nexus", probe=False
            ),
            "nexus",
        )

    def test_probe_nexus_status(self):
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, b'{"version":"3.68"}')]),
        ):
            kind = server.detect_repository_manager(
                "https://repo.corp.example/maven", probe=True
            )
        self.assertEqual(kind, "nexus")


class ApiRootTest(unittest.TestCase):
    def test_nexus_api_root_is_origin(self):
        self.assertEqual(
            server._nexus_api_root(NEXUS_BASE),
            "https://nexus.example.com",
        )

    def test_artifactory_api_root_keeps_context_path(self):
        self.assertEqual(
            server._artifactory_api_root(ARTIFACTORY_BASE),
            "https://artifactory.example.com/artifactory",
        )

    def test_artifactory_api_root_appends_when_missing(self):
        self.assertEqual(
            server._artifactory_api_root("https://af.example.com/libs"),
            "https://af.example.com/artifactory",
        )


class ParseGavQueryTest(unittest.TestCase):
    def test_coordinate_split(self):
        self.assertEqual(
            server._parse_gav_query("com.example:lib"),
            ("com.example", "lib"),
        )
        self.assertEqual(
            server._parse_gav_query("com.example:lib:1.0.0"),
            ("com.example", "lib"),
        )

    def test_keyword_and_solr_field_not_gav(self):
        self.assertEqual(server._parse_gav_query("ktor"), (None, None))
        self.assertEqual(server._parse_gav_query("g:io.ktor"), (None, None))
        self.assertEqual(server._parse_gav_query("g:a:1"), ("g", "a"))


class NexusSearchTest(unittest.TestCase):
    def test_first_component_keeps_its_index_version(self):
        body = {
            "items": [
                {"group": "io.ktor", "name": "ktor-client-core", "version": "2.0.0"},
                {"group": "io.ktor", "name": "ktor-client-core", "version": "3.1.1"},
                {"group": "io.ktor", "name": "ktor-server-core", "version": "3.1.1"},
            ]
        }
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json(body))]),
        ) as m:
            results = server.search_nexus(NEXUS_BASE, "ktor", limit=10)["results"]
        url = m.call_args_list[0].args[0].full_url
        self.assertIn("/service/rest/v1/search?", url)
        self.assertIn("format=maven2", url)
        self.assertIn("q=ktor", url)
        self.assertEqual(len(results), 2)
        by_a = {r["artifactId"]: r for r in results}
        self.assertNotIn("versionCount", by_a["ktor-client-core"])
        self.assertEqual(by_a["ktor-client-core"]["indexLatest"], "2.0.0")
        self.assertEqual(by_a["ktor-client-core"]["groupId"], "io.ktor")

    def test_coordinate_query_uses_maven_filters(self):
        body = {"items": [{"group": "com.example", "name": "lib", "version": "1.0"}]}
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json(body))]),
        ) as m:
            server.search_nexus(NEXUS_BASE, "com.example:lib", limit=5)
        url = m.call_args_list[0].args[0].full_url
        self.assertIn("maven.groupId=com.example", url)
        self.assertIn("maven.artifactId=lib", url)

    def test_respects_limit(self):
        items = [
            {"group": "g", "name": f"a{i}", "version": "1.0"} for i in range(20)
        ]
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json({"items": items}))]),
        ):
            results = server.search_nexus(NEXUS_BASE, "a", limit=3)["results"]
        self.assertEqual(len(results), 3)

    def test_non_200_and_transport_are_unavailable(self):
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(503, b"")] * server.HTTP_MAX_ATTEMPTS),
        ):
            self.assertEqual(server.search_nexus(NEXUS_BASE, "x")["capabilityUnavailable"], "unreachable")
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([urllib.error.URLError("down")] * server.HTTP_MAX_ATTEMPTS),
        ):
            self.assertEqual(server.search_nexus(NEXUS_BASE, "x")["capabilityUnavailable"], "unreachable")


class ArtifactorySearchTest(unittest.TestCase):
    def test_storage_paths_require_an_artifact_file_and_allow_deployed_snapshots(self):
        root = ARTIFACTORY_BASE + "/com/acme/lib/"
        for path in (
            "maven-metadata.xml", "maven-metadata.xml.sha256", "1.0/README.txt",
            "1.0/lib-1.0.jar.sha1", "1.0/lib-1.0.pom.asc", "1.0/lib-2.0.jar",
            "1.0/other-1.0.jar", "1%2F2/lib-1%2F2.jar",
        ):
            with self.subTest(path=path):
                self.assertIsNone(server._parse_artifactory_storage_uri(root + path))
        for path, version in (
            ("1.0/lib-1.0-sources.jar", "1.0"),
            ("1.0%2B2/lib-1.0%2B2.pom", "1.0+2"),
            ("1.0-SNAPSHOT/lib-1.0-20260101.123456-3-tests.jar", "1.0-SNAPSHOT"),
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    server._parse_artifactory_storage_uri(root + path), ("com.acme", "lib", version),
                )

    def test_gavc_maps_storage_uris(self):
        body = {
            "results": [
                {
                    "uri": (
                        "https://artifactory.example.com/artifactory/api/storage/"
                        "libs-release/org/acme/artifact/1.0.0/artifact-1.0.0.jar"
                    )
                },
                {
                    "uri": (
                        "https://artifactory.example.com/artifactory/api/storage/"
                        "libs-release/org/acme/artifact/2.0.0/artifact-2.0.0.jar"
                    )
                },
            ]
        }
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json(body))]),
        ) as m:
            results = server.search_artifactory(
                ARTIFACTORY_BASE, "org.acme:artifact", limit=10
            )["results"]
        url = m.call_args_list[0].args[0].full_url
        self.assertIn("/api/search/gavc?", url)
        self.assertIn("g=org.acme", url)
        self.assertIn("a=artifact", url)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["groupId"], "org.acme")
        self.assertEqual(results[0]["artifactId"], "artifact")
        self.assertNotIn("versionCount", results[0])
        self.assertEqual(results[0]["indexLatest"], "1.0.0")

    def test_keyword_uses_aql_post(self):
        body = {
            "results": [
                {
                    "repo": "libs-release",
                    "path": "io/ktor/ktor-client-core/3.1.1",
                    "name": "ktor-client-core-3.1.1.jar",
                }
            ]
        }
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json(body))]),
        ) as m:
            results = server.search_artifactory(ARTIFACTORY_BASE, "ktor", limit=10)["results"]
        req = m.call_args_list[0].args[0]
        self.assertIn("/api/search/aql", req.full_url)
        self.assertEqual(req.get_method(), "POST")
        self.assertIn(b"items.find", req.data)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["artifactId"], "ktor-client-core")
        self.assertEqual(results[0]["groupId"], "io.ktor")
        self.assertEqual(results[0]["indexLatest"], "3.1.1")

    def test_aql_limit_bounded(self):
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json({"results": []}))]),
        ) as m:
            server.search_artifactory(ARTIFACTORY_BASE, "lib", limit=2)
        self.assertIn(b".limit(10)", m.call_args_list[0].args[0].data)


class IndexPageTest(unittest.TestCase):
    def _search(self, backend, pages, *, limit=10, query="okhttp"):
        ctx = empty_ctx() if backend == "central" else _closed_ctx(
            NEXUS_BASE if backend == "nexus" else ARTIFACTORY_BASE
        )
        with unittest.mock.patch.object(server, "_sleep"), unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(pages),
        ) as opened:
            out = server.search_artifacts_with_backend(query, limit, ctx, backend)
        self.assertEqual(out["searchBackend"], backend)
        self.assertLessEqual(len(out["results"]), limit)
        for hit in out["results"]:
            self.assertFalse({"latestVersion", "latest", "release", "published"} & hit.keys())
        return out, [call.args[0] for call in opened.call_args_list]

    @staticmethod
    def _params(request):
        return urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)

    def test_central_pages_follow_num_found_without_reranking(self):
        first = {"g": "org.wso2.orbit.com.squareup.okhttp", "a": "okhttp",
                 "latestVersion": "4.12.0.wso2v5"}
        second = {"g": "com.squareup.okhttp3", "a": "okhttp",
                  "latestVersion": "5.0-RC1", "versionCount": 97}
        pages = [(200, _json({"response": {"docs": [d], "numFound": 2}}))
                 for d in (first, second)]
        out, calls = self._search("central", pages, limit=2)
        self.assertFalse(out["truncated"])
        self.assertEqual(out["results"], [
            {"groupId": first["g"], "artifactId": "okhttp", "indexLatest": "4.12.0.wso2v5"},
            {"groupId": second["g"], "artifactId": "okhttp", "indexLatest": "5.0-RC1",
             "versionCount": 97},
        ])
        self.assertEqual(self._params(calls[1])["start"], ["1"])
        limited, calls = self._search("central", pages[:1], limit=1)
        self.assertTrue(limited["truncated"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(limited["results"], out["results"][:1])

    def test_central_zero_progress_with_more_hits_is_truncated(self):
        page = {"response": {"docs": [], "numFound": 2}}
        out, calls = self._search("central", [(200, _json(page))])
        self.assertEqual(len(calls), 1)
        self.assertEqual(out["results"], [])
        self.assertTrue(out["truncated"])
        self.assertNotIn("capabilityUnavailable", out)

    def test_central_page_bound_counts_the_initial_page_exactly_once(self):
        for total in (2, 3):
            pages = [(200, _json({"response": {
                "docs": [{"g": "example", "a": name}], "numFound": total,
            }})) for name in ("a", "b")]
            with self.subTest(total=total), unittest.mock.patch.object(server, "_MAX_SEARCH_PAGES", 2):
                out, calls = self._search("central", pages, limit=3)
                self.assertEqual(len(calls), 2)
                self.assertEqual([row["artifactId"] for row in out["results"]], ["a", "b"])
                self.assertEqual(out["truncated"], total == 3)

    def test_zero_is_an_opaque_nexus_token(self):
        pages = [(200, _json({"items": [], "continuationToken": "0"})),
                 (200, _json({"items": [{"group": "g", "name": "a"}]}))]
        out, calls = self._search("nexus", pages)
        self.assertEqual(self._params(calls[1])["continuationToken"], ["0"])
        self.assertFalse(out["truncated"])

    def test_nexus_continuation_is_opaque_and_counts_unique_coordinates(self):
        first = {"group": "g", "name": "a", "version": "0.9-RC1", "versionCount": 12}
        token = "x+/=&?z"
        pages = [
            (200, _json({"items": [first], "continuationToken": token})),
            (200, _json({"items": [{**first, "version": "2"}], "continuationToken": "more"})),
            (200, _json({"items": [{"group": "g", "name": "b", "version": "1"}],
                         "continuationToken": None})),
        ]
        out, calls = self._search("nexus", pages, limit=2)
        self.assertEqual([self._params(c).get("continuationToken") for c in calls],
                         [None, [token], ["more"]])
        self.assertEqual(out["results"], [
            {"groupId": "g", "artifactId": "a", "indexLatest": "0.9-RC1", "versionCount": 12},
            {"groupId": "g", "artifactId": "b", "indexLatest": "1"},
        ])
        self.assertFalse(out["truncated"])
        limited, calls = self._search("nexus", pages[:1], limit=1)
        self.assertEqual(len(calls), 1)
        self.assertTrue(limited["truncated"])

    def test_cyclic_and_unproductive_continuations_are_bounded(self):
        page = (200, _json({"items": [], "continuationToken": "repeat"}))
        out, calls = self._search("nexus", [page, page])
        self.assertEqual(len(calls), 2)
        self.assertTrue(out["truncated"])
        self.assertNotIn("capabilityUnavailable", out)
        with unittest.mock.patch.object(server, "_MAX_SEARCH_PAGES", 1):
            limited, calls = self._search("nexus", [page])
        self.assertTrue(limited["truncated"])
        self.assertEqual(len(calls), 1)

    def test_aql_uses_raw_offsets_and_index_order(self):
        items = [{"repo": "libs", "path": "com/acme/a/2", "name": "a-2.jar"},
                 {"repo": "libs", "path": "com/acme/a/5", "name": "a-5.pom"}]
        tail = [{"repo": "libs", "path": "com/acme/b/3", "name": "b-3.jar"}]
        pages = [(200, _json({"results": part, "range": {"total": 3}}))
                 for part in (items, tail)]
        out, calls = self._search("artifactory", pages, limit=2)
        self.assertIn(b".offset(0)", calls[0].data)
        self.assertIn(b".offset(2)", calls[1].data)
        self.assertFalse(out["truncated"])
        self.assertEqual([row["indexLatest"] for row in out["results"]], ["2", "3"])
        self.assertTrue(all("versionCount" not in row for row in out["results"]))
        limited, calls = self._search("artifactory", pages[:1], limit=1)
        self.assertTrue(limited["truncated"])
        self.assertEqual(len(calls), 1)

    def test_aql_metadata_never_displaces_the_first_artifact(self):
        metadata = {"repo": "libs", "path": "com/squareup/okhttp3/okhttp", "name": "maven-metadata.xml"}
        jar = {"repo": "libs", "path": "com/squareup/okhttp3/okhttp/4.12.0", "name": "okhttp-4.12.0.jar"}
        for parts in (([metadata, jar],), ([metadata], [jar])):
            pages = [(200, _json({"results": part, "range": {"total": 2}})) for part in parts]
            with self.subTest(pages=len(parts)):
                out, calls = self._search("artifactory", pages, limit=1)
                self.assertEqual(len(calls), len(parts))
                if len(parts) == 2:
                    self.assertIn(b".offset(1)", calls[1].data)
                self.assertEqual(out["results"], [{
                    "groupId": "com.squareup.okhttp3", "artifactId": "okhttp", "indexLatest": "4.12.0",
                }])
                self.assertFalse(out["truncated"])

    def test_aql_empty_page_before_total_keeps_seen_rows_and_marks_truncation(self):
        first = {"results": [{"path": "org/example/lib/1", "name": "lib-1.jar"}], "range": {"total": 4}}
        empty = {"results": [], "range": {"total": 4}}
        for parts in ((empty,), (first, empty)):
            with self.subTest(pages=len(parts)):
                out, calls = self._search("artifactory", [(200, _json(p)) for p in parts])
                self.assertEqual(len(calls), len(parts))
                self.assertEqual(len(out["results"]), len(parts) - 1)
                self.assertTrue(out["truncated"])
                self.assertNotIn("capabilityUnavailable", out)

    def test_repeated_numeric_page_is_incomplete_even_when_total_would_be_reached(self):
        for backend, page in (
            ("central", {"response": {"docs": [{"g": "g", "a": "a"}], "start": 0, "numFound": 2}}),
            ("artifactory", {"results": [{"path": "g/a/1", "name": "a-1.jar"}],
                             "range": {"start_pos": 0, "total": 2}}),
        ):
            with self.subTest(backend=backend):
                out, calls = self._search(backend, [(200, _json(page))] * 2)
                self.assertEqual(len(calls), 2)
                self.assertEqual(len(out["results"]), 1)
                self.assertTrue(out["truncated"])

    def test_solr_expressions_stay_intact_and_simple_conjunctions_map_to_manager_fields(self):
        for query in ('g:"io.ktor" AND a:"ktor-core"', 'a:ktor-core AND g:io.ktor', 'g:one OR g:two'):
            with self.subTest(query=query):
                self.assertEqual(server._parse_gav_query(query), (None, None))
                _, calls = self._search("central", [(200, _json({"response": {"docs": []}}))], query=query)
                self.assertEqual(self._params(calls[0])["q"], [query])
                if " OR " in query:
                    self.assertEqual(server._search_filters(query), {})
                    continue
                _, nexus = self._search("nexus", [(200, _json({"items": []}))], query=query)
                self.assertEqual(self._params(nexus[0])["maven.groupId"], ["io.ktor"])
                self.assertEqual(self._params(nexus[0])["maven.artifactId"], ["ktor-core"])
                _, art = self._search("artifactory", [(200, _json({"results": []}))], query=query)
                self.assertEqual(self._params(art[0]), {"g": ["io.ktor"], "a": ["ktor-core"]})

    def test_managers_and_central_parse_ga_gav_and_group_fields_consistently(self):
        for backend, page in (
            ("central", {"response": {"docs": []}}), ("nexus", {"items": []}),
            ("artifactory", {"results": []}),
        ):
            for query in ("io.ktor:ktor", "io.ktor:ktor:2.99", "g:io.ktor"):
                with self.subTest(backend=backend, query=query):
                    out, calls = self._search(backend, [(200, _json(page))], query=query)
                    self.assertEqual(out["results"], [])
                    self.assertNotIn("capabilityUnavailable", out)
                    self.assertFalse(out["truncated"])
                    q = self._params(calls[0])
                    self.assertNotIn("2.99", calls[0].full_url)
                    field_only = query.startswith("g:")
                    if backend == "central":
                        self.assertEqual(q["q"], ['g:io.ktor' if field_only else 'g:"io.ktor" AND a:"ktor"'])
                    elif backend == "nexus":
                        self.assertEqual(q["maven.groupId"], ["io.ktor"])
                        self.assertEqual(q.get("maven.artifactId"), None if field_only else ["ktor"])
                    else:
                        self.assertEqual(q["g"], ["io.ktor"])
                        self.assertEqual(q.get("a"), None if field_only else ["ktor"])

    def test_provider_failures_are_distinct_from_misses_even_on_later_pages(self):
        for backend, page in (
            ("central", {"response": {"numFound": 3, "docs": [{"g": "g", "a": "a"}]}}),
            ("nexus", {"items": [{"group": "g", "name": "a"}], "continuationToken": "t"}),
            ("artifactory", {"range": {"total": 3},
                             "results": [{"path": "g/a/1", "name": "a-1.jar"}]}),
        ):
            for response, capability in (
                ((403, b""), "blocked"), ((429, b""), "rate_limited"),
                ((503, b""), "unreachable"), (urllib.error.URLError("lost"), "unreachable"),
            ):
                with self.subTest(backend=backend, capability=capability):
                    failures = [response] * server.HTTP_MAX_ATTEMPTS
                    missing, _ = self._search(backend, failures)
                    self.assertEqual(missing["results"], [])
                    self.assertEqual(missing["capabilityUnavailable"], capability)
                    partial, _ = self._search(backend, [(200, _json(page)), *failures])
                    self.assertEqual(partial["results"][0]["artifactId"], "a")
                    self.assertEqual(partial["capabilityUnavailable"], capability)
                    self.assertTrue(partial["truncated"])

    def test_malformed_success_never_means_rate_limiting(self):
        for backend in ("central", "nexus", "artifactory"):
            with self.subTest(backend=backend), unittest.mock.patch.object(server._logger, "warning"):
                out, _ = self._search(backend, [(200, b"not-json")])
                self.assertEqual(out["results"], [])
                self.assertNotIn("capabilityUnavailable", out)


class SearchRoutingTest(unittest.TestCase):
    def test_public_mode_uses_solr(self):
        solr = {
            "response": {
                "docs": [
                    {
                        "g": "com.example",
                        "a": "lib",
                        "latestVersion": "1.0",
                        "versionCount": 1,
                    }
                ]
            }
        }
        ctx = empty_ctx()
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json(solr))]),
        ) as m:
            out = server.search_artifacts_with_backend("lib", 10, ctx, "auto")
        self.assertEqual(out["searchBackend"], "central")
        self.assertEqual(out["results"][0]["artifactId"], "lib")
        self.assertIn("search.maven.org", m.call_args_list[0].args[0].full_url)

    def test_closed_nexus_auto(self):
        body = {
            "items": [
                {"group": "com.example", "name": "lib", "version": "1.2.3"},
            ]
        }
        ctx = _closed_ctx(NEXUS_BASE)
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json(body))]),
        ) as m:
            out = server.search_artifacts_with_backend("lib", 10, ctx, "auto")
        self.assertEqual(out["searchBackend"], "nexus")
        self.assertEqual(out["results"][0]["indexLatest"], "1.2.3")
        self.assertIn("nexus.example.com/service/rest/v1/search", m.call_args_list[0].args[0].full_url)

    def test_closed_artifactory_auto(self):
        body = {
            "results": [
                {
                    "uri": (
                        "https://artifactory.example.com/artifactory/api/storage/"
                        "libs-release/com/example/lib/9.0/lib-9.0.jar"
                    )
                }
            ]
        }
        ctx = _closed_ctx(ARTIFACTORY_BASE)
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json(body))]),
        ):
            out = server.search_artifacts_with_backend(
                "com.example:lib", 10, ctx, "auto"
            )
        self.assertEqual(out["searchBackend"], "artifactory")
        self.assertEqual(out["results"][0]["indexLatest"], "9.0")

    def test_explicit_override(self):
        # Force artifactory against a nexus-shaped URL — override wins.
        body = {"results": []}
        ctx = _closed_ctx(NEXUS_BASE)
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json(body))]),
        ) as m:
            out = server.search_artifacts_with_backend(
                "com.example:lib", 5, ctx, "artifactory"
            )
        self.assertEqual(out["searchBackend"], "artifactory")
        self.assertIn("/artifactory/api/search/gavc", m.call_args_list[0].args[0].full_url)

    def test_unavailable_when_closed_without_base(self):
        ctx = server.ResolutionContext(
            "/__no_project__",
            {"dependency": [], "plugin": []},
            False,
            offline=True,
            repository_base=None,
            mirrors=[],
        )
        out = server.search_artifacts_with_backend("lib", 10, ctx, "auto")
        self.assertEqual(out["results"], [])
        self.assertIn("searchBackendUnavailable", out)
        self.assertIn("not available", out["searchBackendUnavailable"])

    def test_unavailable_unknown_manager(self):
        ctx = _closed_ctx("https://repo.corp.example/maven")
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen(
                [
                    urllib.error.URLError("no nexus"),
                    urllib.error.URLError("no artifactory"),
                ]
            ),
        ):
            out = server.search_artifacts_with_backend("lib", 10, ctx, "auto")
        self.assertEqual(out["results"], [])
        self.assertIn("could not detect", out["searchBackendUnavailable"])

    def test_central_override_offline_unavailable(self):
        ctx = _closed_ctx(NEXUS_BASE)
        out = server.search_artifacts_with_backend("lib", 10, ctx, "central")
        self.assertEqual(out["results"], [])
        self.assertIn("offline", out["searchBackendUnavailable"])

    # ---- #416: rate-limited/blocked/unreachable Central search must not
    # read as [] — each status maps to its OWN precise capability reason.

    def test_central_explicit_persistent_429_surfaces_rate_limited(self):
        ctx = empty_ctx()
        url = "https://search.maven.org/solrsearch/select"
        errs = [http_error(url, 429) for _ in range(server.HTTP_MAX_ATTEMPTS)]
        with unittest.mock.patch.object(server, "_sleep"), \
                unittest.mock.patch(
                    "urllib.request.urlopen", side_effect=mock_urlopen(errs),
                ):
            out = server.search_artifacts_with_backend("lib", 10, ctx, "central")
        self.assertEqual(out["results"], [])
        self.assertEqual(out["searchBackend"], "central")
        self.assertEqual(out["capabilityUnavailable"], "rate_limited")

    def test_central_explicit_403_surfaces_blocked(self):
        # 403 is search.maven.org's documented bulk-load LOCKOUT — a
        # definitive block, not a transient throttle — must surface
        # "blocked", never "rate_limited" (which would mislead a caller into
        # retrying aggressively against an endpoint that is refusing them).
        ctx = empty_ctx()
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([http_error("u", 403, "Forbidden")]),
        ):
            out = server.search_artifacts_with_backend("lib", 10, ctx, "central")
        self.assertEqual(out["results"], [])
        self.assertEqual(out["searchBackend"], "central")
        self.assertEqual(out["capabilityUnavailable"], "blocked")

    def test_central_auto_persistent_5xx_surfaces_unreachable(self):
        # Same "auto: public mode -> Solr" branch as test_public_mode_uses_solr,
        # but the search backend is persistently failing rather than answering.
        ctx = empty_ctx()
        url = "https://search.maven.org/solrsearch/select"
        errs = [http_error(url, 503) for _ in range(server.HTTP_MAX_ATTEMPTS)]
        with unittest.mock.patch.object(server, "_sleep"), \
                unittest.mock.patch(
                    "urllib.request.urlopen", side_effect=mock_urlopen(errs),
                ):
            out = server.search_artifacts_with_backend("lib", 10, ctx, "auto")
        self.assertEqual(out["results"], [])
        self.assertEqual(out["searchBackend"], "central")
        self.assertEqual(out["capabilityUnavailable"], "unreachable")

    def test_central_genuine_zero_results_no_capability_flag(self):
        # A clean 200 with zero docs is a real "nothing found" — must NOT
        # carry capabilityUnavailable (never confused with a blocked search).
        solr = {"response": {"docs": []}}
        ctx = empty_ctx()
        with unittest.mock.patch(
            "urllib.request.urlopen",
            side_effect=mock_urlopen([(200, _json(solr))]),
        ):
            out = server.search_artifacts_with_backend("nonexistent-lib", 10, ctx, "central")
        self.assertEqual(out["results"], [])
        self.assertEqual(out["searchBackend"], "central")
        self.assertNotIn("capabilityUnavailable", out)


class HandleSearchArtifactsBackendTest(unittest.TestCase):
    def test_handler_routes_closed_mode(self):
        body = {
            "items": [
                {"group": "com.example", "name": "lib", "version": "1.0.0"},
            ]
        }
        env = {
            "MAVEN_MCP_OFFLINE": "1",
            "MAVEN_MCP_REPOSITORY_BASE": NEXUS_BASE,
        }
        with unittest.mock.patch.dict("os.environ", env, clear=False):
            with unittest.mock.patch.object(
                server, "discover_repositories", return_value={"dependency": [], "plugin": []}
            ):
                with unittest.mock.patch.object(server, "_load_mirrors", return_value=[]):
                    with unittest.mock.patch(
                        "urllib.request.urlopen",
                        side_effect=mock_urlopen([(200, _json(body))]),
                    ):
                        out = server.handle_search_artifacts({"query": "lib", "limit": 5})
        self.assertEqual(out["searchBackend"], "nexus")
        self.assertEqual(out["results"][0]["groupId"], "com.example")

    def test_handler_repository_type_arg(self):
        body = {"results": []}
        env = {
            "MAVEN_MCP_REPOSITORY_BASE": ARTIFACTORY_BASE,
        }
        with unittest.mock.patch.dict("os.environ", env, clear=False):
            server.os.environ.pop("MAVEN_MCP_OFFLINE", None)
            with unittest.mock.patch.object(
                server, "discover_repositories", return_value={"dependency": [], "plugin": []}
            ):
                with unittest.mock.patch.object(server, "_load_mirrors", return_value=[]):
                    with unittest.mock.patch(
                        "urllib.request.urlopen",
                        side_effect=mock_urlopen([(200, _json(body))]),
                    ) as m:
                        out = server.handle_search_artifacts(
                            {
                                "query": "com.example:lib",
                                "repositoryType": "artifactory",
                            }
                        )
        self.assertEqual(out["searchBackend"], "artifactory")
        self.assertIn("/api/search/gavc", m.call_args_list[0].args[0].full_url)


if __name__ == "__main__":
    unittest.main()
