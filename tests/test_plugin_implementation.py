"""Gradle plugin markers declare versions. Their implementations supply facts."""

import json
import unittest
from unittest.mock import patch

from _helpers import empty_ctx, mock_urlopen, server
from test_output_schemas import validate_against_schema


def _gav(group, artifact, version):
    return {"groupId": group, "artifactId": artifact, "version": version}


def _marker(plugin, version="1"):
    return _gav(plugin, f"{plugin}.gradle.plugin", version)


def _upgrade(dep, to_version="2"):
    return {
        "groupId": dep["groupId"], "artifactId": dep["artifactId"],
        "fromVersion": dep["version"], "toVersion": to_version,
    }


def _dependency(gav):
    return "<dependency>" + "".join(f"<{k}>{v}</{k}>" for k, v in gav.items()) + "</dependency>"


def _pom(*deps, extra=""):
    declarations = "".join(_dependency(dep) for dep in deps)
    return f"<project>{extra}<dependencies>{declarations}</dependencies></project>"


def _checked(name, **args):
    out = server.TOOL_HANDLERS[name](args)
    tool = next(t for t in server.TOOLS if t["name"] == name)
    validate_against_schema(out, tool["outputSchema"])
    return out


def _clean(deps, deadline=None):
    return [{**dep, "vulnerabilities": []} for dep in deps]


PIN = _marker("example.plugin")
PIN_GAV = (PIN["groupId"], PIN["artifactId"], PIN["version"])
OLD = _gav("old.group", "plugin", "7")
NEW = _gav("new.group", "runtime", "9")
LIB = _gav("other", "lib", "1")


def _marker_pom(group, artifact, version, ctx, **kwargs):
    if (group, artifact) == (PIN["groupId"], PIN["artifactId"]):
        return _pom(OLD if version == "1" else NEW)
    return None


class PluginMarkerTest(unittest.TestCase):
    def test_published_marker_checks_its_own_fields_and_resolves_direct_properties(self):
        extra = (
            "<parent><groupId>other</groupId><artifactId>base</artifactId><version>5</version></parent>"
            "<groupId> example.plugin </groupId><artifactId>${project.groupId}.gradle.plugin</artifactId>"
            "<version>${revision}</version>"
            "<properties><revision>1</revision><required>false</required><impl>9</impl></properties>"
            "<description><![CDATA[<dependencies>" + _dependency(OLD) + "</dependencies>]]></description>"
            "<!-- <version>100</version> --><scm><url>https://github.com/example/plugin</url></scm>"
        )
        dep = {**NEW, "version": "${impl}", "optional": "${required}", "scope": "runtime"}
        pom = '\ufeff<?xml version="1.0"?>\n' + _pom(dep, extra=extra).replace(
            "<project>", '<project xmlns="http://maven.apache.org/POM/4.0.0">',
        )
        sections = server._published_pom_sections(pom, *PIN_GAV)
        self.assertEqual(sections["scm"], "<url>https://github.com/example/plugin</url>")
        self.assertEqual(sections["dependencies"], _dependency(dep))
        with patch.object(server, "fetch_pom", return_value=pom):
            self.assertEqual(server.resolve_plugin_marker_implementation(*PIN_GAV, empty_ctx()), NEW)

    def test_bad_marker_evidence_is_never_an_osv_query(self):
        decl = _dependency(NEW)
        deps = "<dependencies>" + decl + "</dependencies>"
        for pom in (
            "<project>" + deps,
            "<project>" + deps + "</project/>",
            "<project>" + deps + "<build></project>",
            _pom(NEW) + "<other/>",
            "<html>" + _pom(NEW) + "</html>",
            "<project><description><![CDATA[" + deps + "]]></description></project>",
            "<project><description>" + deps + "</description></project>",
            _pom(NEW, extra="<groupId>other</groupId>"),
            _pom(NEW, extra="<artifactId>other</artifactId>"),
            _pom(NEW, extra="<version>2</version>"),
            _pom(NEW, extra="<version>${rev}</version><properties><rev>2</rev></properties>"),
            _pom(NEW, extra="<version>${unknown}</version>"),
            _pom(NEW, extra="<version>2</version><version>1</version>"),
            _pom({**NEW, "optional": "true"}),
            _pom({**NEW, "optional": "${unknown}"}),
            _pom({**NEW, "optional": "<![CDATA[true]]>"}),
            _pom({**NEW, "optional": "${opt}"}, extra="<properties><opt>true</opt></properties>"),
            _pom(NEW).replace("<version>9", "<version>1</version><version>9"),
            _pom(NEW).replace("<groupId>new.group</groupId>", "<exclusions><exclusion>"
                              "<groupId>nested</groupId></exclusion></exclusions>"),
        ):
            with self.subTest(pom=pom), patch.object(server, "fetch_pom", return_value=pom), \
                    patch.object(server, "query_osv_batch", side_effect=_clean) as osv:
                out = _checked("get_dependency_vulnerabilities", dependencies=[PIN], verifySafeUpgrade=True)
                osv.assert_not_called()
                row = out["results"][0]
                self.assertEqual(row["implementationStatus"], "unknown")
                self.assertEqual(row["capabilityUnavailable"], "plugin_marker_unresolved")
                self.assertNotIn("resolvedImplementation", row)
                self.assertNotIn("safeUpgrade", row)
                self.assertTrue(out["partial"])

    def test_wrong_document_cannot_supply_health_or_closure_evidence(self):
        pom = _pom(NEW, extra="<artifactId>unrelated</artifactId>")
        with patch.object(server, "fetch_pom", return_value=pom), \
                patch.object(server, "fetch_metadata", return_value={"versions": ["1", "2"]}), \
                patch.object(server, "fetch_depsdev_scorecard") as scorecard, \
                patch.object(server, "resolve_pom_graph") as graph, \
                patch.object(server, "query_osv_batch") as osv:
            health = _checked("get_dependency_health", dependencies=[PIN])["results"][0]
            preview = _checked("compare_upgrade_closure", upgrades=[_upgrade(PIN)])
        scorecard.assert_not_called()
        graph.assert_not_called()
        osv.assert_not_called()
        self.assertEqual(health["latestVersion"], "2")
        self.assertEqual(health["implementationStatus"], "unknown")
        self.assertEqual(preview["advisory"], "unknown")
        self.assertTrue(preview["partial"])

    def test_only_direct_concrete_implementation_dependency_counts(self):
        ignored = f"<dependencies>{_dependency(OLD)}</dependencies>"
        extra = (
            f"<build><plugins><plugin>{ignored}</plugin></plugins></build>"
            f"<profiles><profile>{ignored}</profile></profiles>"
            f"<dependencyManagement>{ignored}</dependencyManagement>"
            f"<!-- {ignored} -->"
            "<properties><impl.version>9</impl.version></properties>"
        )
        with patch.object(server, "fetch_pom", return_value=_pom({**NEW, "version": "${impl.version}"}, extra=extra)):
            actual = server.resolve_plugin_marker_implementation(
                PIN["groupId"], PIN["artifactId"], "1", empty_ctx(),
            )
        self.assertEqual(actual, NEW)
        for pom in (
            _pom(OLD, NEW), _pom(extra=extra), _pom(PIN),
            _pom({**NEW, "scope": "test"}), _pom({**NEW, "version": "[1,2)"}),
            _pom({**NEW, "groupId": "${unknown}"}), _pom({**NEW, "version": "1.${unknown}"}),
            _pom({**NEW, "artifactId": "../bad"}), _pom({**NEW, "version": "1.+"}),
        ):
            with self.subTest(pom=pom), patch.object(server, "fetch_pom", return_value=pom):
                self.assertIsNone(server.resolve_plugin_marker_implementation(
                    PIN["groupId"], PIN["artifactId"], "1", empty_ctx(),
                ))

    def test_only_known_gavs_go_to_osv_and_rows_keep_their_order(self):
        unknown = _marker("missing")
        response = {"results": [{"vulns": [{"id": "MAL-impl"}]}, {}]}
        with patch.object(server, "fetch_pom", side_effect=_marker_pom) as pom, patch(
            "urllib.request.urlopen", side_effect=mock_urlopen([
                (200, json.dumps(response).encode()),
                (200, b'{"id":"MAL-impl","summary":"malicious implementation"}'),
            ]),
        ) as request:
            out = _checked("get_dependency_vulnerabilities", dependencies=[unknown, PIN, LIB, unknown])
        self.assertEqual(pom.call_count, 2)
        self.assertEqual(json.loads(request.call_args_list[0].args[0].data)["queries"], [
            {"package": {"name": "old.group:plugin", "ecosystem": "Maven"}, "version": "7"},
            {"package": {"name": "other:lib", "ecosystem": "Maven"}, "version": "1"},
        ])
        first, resolved, ordinary, last = out["results"]
        self.assertEqual(first, last)
        self.assertEqual(first["implementationStatus"], "unknown")
        self.assertEqual(first["capabilityUnavailable"], "plugin_marker_unresolved")
        self.assertNotIn("safeUpgrade", first)
        self.assertEqual({key: resolved[key] for key in PIN}, PIN)
        self.assertEqual(resolved["resolvedImplementation"], OLD)
        self.assertTrue(resolved["vulnerabilities"][0]["malicious"])
        self.assertNotIn("implementationStatus", ordinary)
        self.assertNotIn("capabilityUnavailable", ordinary)
        self.assertTrue(out["partial"])

    def test_unresolved_marker_stays_in_filtered_audit_with_no_osv_post(self):
        row = {
            **PIN, "source": {"kind": "plugins-dsl", "file": "build.gradle"},
            "usages": [{"module": "app", "configuration": "plugin-dsl"}],
        }
        scan = {"buildSystem": "gradle", "resolvedBy": "gradle", "dependencies": [row]}
        with patch.object(server, "scan_project", return_value=scan), \
                patch.object(server, "fetch_metadata", return_value={"versions": ["1"]}), \
                patch.object(server, "check_relocation", return_value=None), \
                patch.object(server, "fetch_pom", return_value=None), \
                patch.object(server, "query_osv_batch") as osv:
            out = _checked("audit_project_dependencies", onlyIssues=True)
        osv.assert_not_called()
        self.assertTrue(out["partial"])
        self.assertEqual(out["summary"]["clean"], 0)
        self.assertEqual(out["summary"]["incomplete"], 1)
        self.assertEqual(out["summary"]["vulnerable"], 0)
        audited = out["dependencies"][0]
        self.assertEqual(audited["currentVersion"], "1")
        self.assertEqual(audited["implementationStatus"], "unknown")
        self.assertEqual(audited["capabilityUnavailable"], "plugin_marker_unresolved")
        self.assertEqual(audited["incompleteChecks"], ["vulnerabilities"])

    def test_resolved_marker_survives_osv_failure(self):
        with patch.object(server, "fetch_pom", side_effect=_marker_pom), \
                patch("urllib.request.urlopen", side_effect=mock_urlopen((403, b""))):
            out = _checked("get_dependency_vulnerabilities", dependencies=[PIN])
        row = out["results"][0]
        self.assertEqual(row["implementationStatus"], "resolved")
        self.assertEqual(row["resolvedImplementation"], OLD)
        self.assertEqual(row["capabilityUnavailable"], "unreachable")
        self.assertTrue(out["partial"])


class PluginHealthTest(unittest.TestCase):
    def test_marker_latest_and_implementation_scm_are_independent(self):
        def pom(group, artifact, version, ctx):
            if group == PIN["groupId"]:
                return _marker_pom(group, artifact, version, ctx)
            return _pom(extra=f"<scm><url>https://github.com/acme/{artifact}</url></scm>")

        unpinned = {"groupId": PIN["groupId"], "artifactId": PIN["artifactId"]}
        with patch.object(server, "fetch_metadata", return_value={"versions": ["1", "2"]}) as metadata, \
                patch.object(server, "fetch_pom", side_effect=pom) as poms, \
                patch.object(server, "fetch_depsdev_scorecard", return_value={"scorecard": {"overallScore": 7}}), \
                patch.object(server, "gh_fetch_repo", return_value={"archived": True}), \
                patch.object(server, "gh_fetch_issue_stats", return_value=None), \
                patch.object(server, "gh_fetch_releases", return_value=[]), \
                patch.object(server, "gh_fetch_user", return_value={}):
            out = _checked("get_dependency_health", dependencies=[PIN, unpinned])
        self.assertEqual(len(metadata.call_args_list), 2)
        self.assertTrue(all(call.args[:2] == ("example.plugin", "example.plugin.gradle.plugin")
                            for call in metadata.call_args_list))
        self.assertCountEqual([c.args[:3] for c in poms.call_args_list], [
            ("example.plugin", "example.plugin.gradle.plugin", "1"),
            ("example.plugin", "example.plugin.gradle.plugin", "2"),
            ("old.group", "plugin", "7"), ("new.group", "runtime", "9"),
        ])
        for row, version, impl in zip(out["results"], ("1", "2"), (OLD, NEW)):
            self.assertEqual(row["artifactId"], PIN["artifactId"])
            self.assertEqual(row["version"], version)
            self.assertEqual(row["latestVersion"], "2")
            self.assertEqual(row["resolvedImplementation"], impl)
            self.assertEqual(row["repository"]["repo"], impl["artifactId"])
            self.assertEqual(row["scorecard"]["overallScore"], 7)
            self.assertIn("repository archived", row["signals"])

    def test_missing_marker_never_guesses_a_github_repository(self):
        with patch.object(server, "fetch_metadata", return_value={"versions": ["1", "2"]}), \
                patch.object(server, "fetch_pom", side_effect=OSError("private URL")), \
                patch.object(server, "guess_github_repo") as guess, \
                patch.object(server, "fetch_depsdev_scorecard") as scorecard:
            row = _checked("get_dependency_health", dependencies=[PIN])["results"][0]
        guess.assert_not_called()
        scorecard.assert_not_called()
        self.assertNotIn("private URL", str(row))
        self.assertEqual(row["latestVersion"], "2")
        self.assertEqual(row["implementationStatus"], "unknown")
        self.assertEqual(row["capabilityUnavailable"], "plugin_marker_unresolved")
        self.assertNotIn("resolvedImplementation", row)
        self.assertEqual(row["signals"], [])

    def test_pin_still_resolves_when_marker_metadata_is_unavailable(self):
        with patch.object(server, "fetch_metadata", side_effect=OSError("private URL")), \
                patch.object(server, "fetch_pom", side_effect=_marker_pom):
            row = _checked("get_dependency_health", dependencies=[PIN])["results"][0]
        self.assertEqual(row["resolvedImplementation"], OLD)
        self.assertNotIn("private URL", str(row))
        self.assertNotIn("latestVersion", row)
        self.assertTrue(row["warnings"])


def _graph_side(root, *children):
    nodes = [{**root, "relation": "SELF"}, *children]
    edges = [{"from": 0, "to": i} for i in range(1, len(nodes))]
    return server._side_from_pom_graph({"ok": True, "nodes": nodes, "edges": edges})


def _implementation_pom(group, artifact, version, ctx, **kwargs):
    if group == "old.group":
        return _pom(_gav("transitive", "common", "1"))
    if group == "new.group":
        return _pom(_gav("transitive", "common", "2"))
    if group == "transitive":
        return _pom(extra="<licenses><license><name>MIT</name></license></licenses>")
    raise AssertionError(f"Unexpected graph root {group}:{artifact}:{version}")


def _findings(deps, deadline=None):
    advisories = {
        ("old.group", "7"): ["GHSA-removed", "GHSA-shared"],
        ("new.group", "9"): ["GHSA-shared", "GHSA-added"],
        ("transitive", "2"): ["MAL-transitive"],
    }
    out = _clean(deps)
    for row in out:
        for vid in advisories.get((row["groupId"], row["version"]), []):
            row["vulnerabilities"].append({"id": vid, "severity": "HIGH", "fixedVersion": "10"})
    return out


class PluginClosureTest(unittest.TestCase):
    def test_change_of_implementation_ga_keeps_marker_and_uses_actual_graph_and_osv_pins(self):
        with patch.object(server, "fetch_pom", side_effect=_marker_pom), \
                patch.object(server, "locate_pom", side_effect=_implementation_pom) as read, \
                patch.object(server, "query_osv_batch", side_effect=_findings) as osv, \
                patch.object(server, "_gradle_closure_trees") as gradle, \
                patch("urllib.request.urlopen") as network:
            out = _checked("compare_upgrade_closure", upgrades=[_upgrade(PIN)], graphSource="gradle")
        gradle.assert_not_called()
        network.assert_not_called()
        self.assertEqual(out["graphSource"], "pom")
        self.assertEqual(out["advisory"], "stop")
        self.assertFalse(out["partial"])
        self.assertTrue(out["diffReliable"])
        self.assertCountEqual([c.args[:3] for c in read.call_args_list], [
            ("old.group", "plugin", "7"), ("new.group", "runtime", "9"),
            ("transitive", "common", "1"), ("transitive", "common", "2"),
        ])
        self.assertTrue(all(c.kwargs["deadline_monotonic"] for c in read.call_args_list))
        osv.assert_called_once()
        self.assertEqual(osv.call_args.args[0], [
            NEW, OLD, _gav("transitive", "common", "2"), _gav("transitive", "common", "1"),
        ])
        target = out["targets"][0]
        for row in (out["upgrades"][0], target):
            self.assertEqual({key: row[key] for key in _upgrade(PIN)}, _upgrade(PIN))
            self.assertEqual(row["fromResolvedImplementation"], OLD)
            self.assertEqual(row["resolvedImplementation"], NEW)
            self.assertEqual(row["implementationStatus"], "resolved")
            self.assertEqual(row["graphSource"], "pom")
        self.assertTrue(all(v["vulnerableNode"] == NEW for v in target["vulnerabilities"]))
        self.assertEqual(target["safeUpgrade"]["verification"], "inferred")
        delta = {v["id"]: v for v in target["vulnerabilityDelta"]}
        self.assertEqual(delta["GHSA-shared"]["relation"], "remaining")
        self.assertEqual(delta["GHSA-added"]["relation"], "introduced")
        self.assertEqual(delta["GHSA-removed"]["relation"], "fixed")
        self.assertEqual(delta["GHSA-removed"]["vulnerableNode"], OLD)
        self.assertEqual(out["summary"], {"added": 0, "changed": 1, "removed": 0, "unchanged": 0})
        change = out["dependencies"]["changed"][0]
        self.assertEqual(change["artifactId"], "common")
        self.assertEqual(change["pluginMarker"], PIN["groupId"])
        self.assertEqual(change["path"][0]["artifactId"], NEW["artifactId"])
        self.assertEqual(out["vulnerabilities"]["introduced"][0]["pluginMarker"], PIN["groupId"])
        self.assertEqual(out["license"]["appeared"][0]["spdxId"], "MIT")

    def test_same_implementation_for_different_marker_pins_is_still_checked(self):
        with patch.object(server, "fetch_pom", return_value=_pom(OLD)) as marker, \
                patch.object(server, "locate_pom", return_value=_pom()) as read, \
                patch.object(server, "query_osv_batch", side_effect=_clean) as osv:
            out = _checked("compare_upgrade_closure", upgrades=[_upgrade(PIN)])
        self.assertEqual(marker.call_count, 2)
        read.assert_called_once()
        self.assertEqual(osv.call_args.args[0], [OLD])
        self.assertEqual(out["targets"][0]["vulnerabilities"], [])
        self.assertTrue(out["diffReliable"])

    def test_marker_identity_resolves_once_without_closure_claims(self):
        with patch.object(server, "fetch_pom", return_value=_pom(OLD)) as marker, \
                patch.object(server, "resolve_pom_graph") as graph, patch.object(server, "query_osv_batch") as osv:
            out = _checked("compare_upgrade_closure", upgrades=[_upgrade(PIN, "1")])
        marker.assert_called_once()
        graph.assert_not_called()
        osv.assert_not_called()
        self.assertEqual(out["targets"][0]["resolvedImplementation"], OLD)
        self.assertNotIn("vulnerabilities", out["targets"][0])

    def test_one_missing_marker_pin_keeps_the_other_pin_and_never_uses_marker_as_a_library(self):
        def read(group, artifact, version, ctx, **kwargs):
            return _pom(NEW) if version == "2" else None

        with patch.object(server, "fetch_pom", side_effect=read), \
                patch.object(server, "resolve_pom_graph") as graph, patch.object(server, "query_osv_batch") as osv:
            out = _checked("compare_upgrade_closure", upgrades=[_upgrade(PIN)])
        graph.assert_not_called()
        osv.assert_not_called()
        self.assertEqual(out["advisory"], "unknown")
        self.assertTrue(out["partial"])
        self.assertEqual(out["capabilityUnavailable"], "plugin_marker_unresolved")
        row = out["targets"][0]
        self.assertEqual(row["resolvedImplementation"], NEW)
        self.assertEqual(row["implementationStatus"], "unknown")
        self.assertNotIn("fromResolvedImplementation", row)
        self.assertNotIn("vulnerabilities", row)

    def test_mixed_closures_do_not_cancel_opposite_changes_on_distinct_classpaths(self):
        runtime = {
            "launched": True,
            "before": _graph_side(LIB, _gav("transitive", "common", "2")),
            "after": _graph_side({**LIB, "version": "2"}, _gav("transitive", "common", "1")),
        }
        with patch.object(server, "_gradle_closure_trees", return_value=runtime) as gradle, \
                patch.object(server, "fetch_pom", side_effect=_marker_pom), \
                patch.object(server, "locate_pom", side_effect=_implementation_pom), \
                patch.object(server, "query_osv_batch", side_effect=_findings) as osv:
            out = _checked("compare_upgrade_closure", upgrades=[_upgrade(PIN), _upgrade(LIB)],
                           graphSource="gradle", includeLicenses=False)
        self.assertEqual(gradle.call_args.args[1], [_upgrade(LIB)])
        self.assertEqual(out["graphSource"], "gradle")
        self.assertEqual(out["targets"][0]["graphSource"], "pom")
        self.assertTrue(out["targets"][1]["landed"])
        self.assertEqual(out["summary"]["changed"], 2)
        first, second = out["dependencies"]["changed"]
        self.assertEqual(first["fromVersions"], ["2"])
        self.assertEqual(second["fromVersions"], ["1"])
        self.assertNotIn("pluginMarker", first)
        self.assertEqual(second["pluginMarker"], PIN["groupId"])
        self.assertNotIn("pluginMarker", out["vulnerabilities"]["fixed"][0])
        self.assertEqual(out["vulnerabilities"]["introduced"][0]["pluginMarker"], PIN["groupId"])
        self.assertEqual(out["advisory"], "stop")
        osv.assert_called_once()
        self.assertEqual(len(osv.call_args.args[0]), 6)  # 4 distinct roots and 2 shared transitive versions

    def test_failed_runtime_does_not_hide_impl_findings_or_run_library_pom_fallback(self):
        failure = server._failed_gradle_side("Gradle failed")
        runtime = {"launched": True, "before": failure, "after": failure}
        with patch.object(server, "_gradle_closure_trees", return_value=runtime), \
                patch.object(server, "fetch_pom", side_effect=_marker_pom), \
                patch.object(server, "locate_pom", side_effect=_implementation_pom), \
                patch.object(server, "query_osv_batch", side_effect=_findings) as osv:
            out = _checked("compare_upgrade_closure", upgrades=[_upgrade(LIB), _upgrade(PIN)],
                           graphSource="gradle", includeLicenses=False)
        self.assertTrue(out["partial"])
        self.assertFalse(out["diffReliable"])
        self.assertIn("error", out["targets"][0])
        self.assertEqual(out["advisory"], "stop")
        self.assertNotIn(LIB, osv.call_args.args[0])

    def test_one_shared_deadline_prevents_late_graph_queries(self):
        clock = [1.0]

        def read(group, artifact, version, ctx, **kwargs):
            clock[0] = 2.0
            return _pom(OLD)

        with patch.object(server, "_now", lambda: clock[0]), patch.object(server, "TOOL_DEADLINE", 1.0), \
                patch.object(server, "fetch_pom", side_effect=read), \
                patch.object(server, "resolve_pom_graph") as graph, patch.object(server, "query_osv_batch") as osv:
            out = _checked("compare_upgrade_closure", upgrades=[_upgrade(PIN)])
        graph.assert_not_called()
        osv.assert_not_called()
        self.assertEqual(out["advisory"], "unknown")
        self.assertEqual(out["capabilityUnavailable"], "deadline")
        self.assertTrue(out["partial"])

    def test_graph_error_preserves_both_implementation_pins(self):
        with patch.object(server, "fetch_pom", side_effect=_marker_pom), \
                patch.object(server, "locate_pom", return_value=None), \
                patch.object(server, "query_osv_batch") as osv:
            out = _checked("compare_upgrade_closure", upgrades=[_upgrade(PIN)])
        osv.assert_not_called()
        self.assertEqual(out["advisory"], "unknown")
        target = out["targets"][0]
        self.assertEqual(target["implementationStatus"], "resolved")
        self.assertEqual(target["fromResolvedImplementation"], OLD)
        self.assertEqual(target["resolvedImplementation"], NEW)
        self.assertIn("error", target)
        self.assertNotIn("vulnerabilities", target)

    def test_missing_repository_context_does_not_guess_implementation_facts(self):
        with patch.object(server, "build_resolution_context", side_effect=OSError("private URL")), \
                patch.object(server, "query_osv_batch") as osv, patch("urllib.request.urlopen") as network:
            closure = _checked("compare_upgrade_closure", upgrades=[_upgrade(PIN)])
            health = _checked("get_dependency_health", dependencies=[PIN])
        network.assert_not_called()
        osv.assert_not_called()
        self.assertEqual(closure["advisory"], "unknown")
        self.assertEqual(health["results"][0]["version"], "1")
        self.assertEqual(health["results"][0]["implementationStatus"], "unknown")
        self.assertNotIn("private URL", str((closure, health)))

    def _two_markers(self):
        def marker(group, artifact, version, ctx, **kwargs):
            return _pom(_gav("implementation", group, version))

        def locate(group, artifact, version, ctx, **kwargs):
            if group == "implementation":
                return _pom(_gav("shared", artifact, version))
            return _pom()

        with patch.object(server, "fetch_pom", side_effect=marker), \
                patch.object(server, "locate_pom", side_effect=locate), \
                patch.object(server, "query_osv_batch", side_effect=_clean) as osv, \
                patch("urllib.request.urlopen") as network:
            out = _checked("compare_upgrade_closure", graphSource="gradle",
                           upgrades=[_upgrade(PIN), _upgrade(_marker("second"))])
        network.assert_not_called()
        osv.assert_called_once()
        return out, osv.call_args.args[0]

    def test_one_graph_node_budget_across_plugin_comparisons(self):
        with patch.object(server, "MAX_TRANSITIVE_GRAPH_NODES", 2):
            out, selected = self._two_markers()
        self.assertEqual(len(selected), 4)  # One node per graph, all implementation roots.
        self.assertTrue(all(gav["groupId"] == "implementation" for gav in selected))
        self.assertTrue(out["truncated"])
        self.assertTrue(out["partial"])
        self.assertFalse(out["diffReliable"])

    def test_one_diff_and_license_budget_across_plugin_comparisons(self):
        with patch.object(server, "MAX_UPGRADE_DIFF_ROWS", 1), patch.object(server, "MAX_UPGRADE_LICENSE_NODES", 1):
            out, selected = self._two_markers()
        self.assertEqual(len(selected), 6)
        self.assertEqual(out["summary"]["changed"], 2)
        self.assertEqual(len(out["dependencies"]["changed"]), 1)
        self.assertTrue(out["dependenciesTruncated"])
        self.assertTrue(out["license"]["truncated"])
        self.assertTrue(out["partial"])
        self.assertEqual(out["advisory"], "review")

    def test_mixed_runtime_license_fetch_uses_remaining_deadline(self):
        runtime = {
            "launched": True,
            "before": _graph_side(LIB),
            "after": _graph_side({**LIB, "version": "2"}, _gav("lib", "added", "1")),
        }
        with patch.object(server, "_gradle_closure_trees", return_value=runtime), \
                patch.object(server, "fetch_pom", return_value=_pom(OLD)), \
                patch.object(server, "locate_pom", return_value=_pom()), \
                patch.object(server, "query_osv_batch", side_effect=_clean), \
                patch.object(server, "_now", return_value=1.0), patch.object(server, "TOOL_DEADLINE", 0.5), \
                patch("urllib.request.urlopen", side_effect=mock_urlopen((200, b'{"licenses":["MIT"]}'))) as request:
            out = _checked("compare_upgrade_closure", upgrades=[_upgrade(PIN), _upgrade(LIB)],
                           graphSource="gradle")
        request.assert_called_once()
        self.assertLessEqual(request.call_args.kwargs["timeout"], 0.5)
        self.assertEqual(out["license"]["appeared"][0]["spdxId"], "MIT")
