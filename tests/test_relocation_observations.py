"""Maven relocation is an observation about one POM. Only the skill follows it."""

import json
import os
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from _helpers import http_error, mock_urlopen, server, temp_project
from test_output_schemas import _metadata_xml, validate_against_schema
from test_pom_graph import _dep, _deps, _dm, _license, _pom, _pom_import
from test_verify_coordinates import _no_gated_solr_calls


GROUP = "com.example"
CENTRAL = server.MAVEN_CENTRAL_URL
PORTAL = server.GRADLE_PLUGIN_PORTAL_URL


def gav(artifact, version="1", group=GROUP):
    return {"groupId": group, "artifactId": artifact, "version": version}


def moved(artifact):
    return (
        "<distributionManagement><relocation>"
        f"<artifactId>{artifact}</artifactId>"
        "</relocation></distributionManagement>"
    )


class RelocationObservationsTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = stack.enter_context(temp_project({}))
        self.home = Path(self.root) / "home"
        stack.enter_context(patch.object(server.Path, "home", return_value=self.home))
        stack.enter_context(patch.dict(os.environ, {"GRADLE_USER_HOME": str(self.home / ".gradle")}))
        self.documents = {}
        self.urls = []
        self.unexpected = []

        def request(req, *args, **kwargs):
            url = req.full_url
            self.urls.append(url)
            if url not in self.documents:
                self.unexpected.append(url)
            return mock_urlopen(self.documents.get(url, http_error(url, 404)))(req)

        stack.enter_context(patch("urllib.request.urlopen", side_effect=request))
        self.addCleanup(self.assertEqual, self.unexpected, [])

    def metadata(self, artifact, versions, group=GROUP, base=CENTRAL):
        url = server._metadata_url(base, group, artifact)
        self.documents[url] = (200, _metadata_xml(versions))
        return url

    def pom(self, artifact, body, version="1", group=GROUP, base=CENTRAL):
        url = server._pom_url(base, group, artifact, version)
        self.documents[url] = (200, _pom(artifact, version, body, group).encode())
        return url

    def local(self, artifact, body, version="1"):
        path = self.home / ".m2" / "repository" / server.group_path(GROUP) / artifact / version
        path.mkdir(parents=True, exist_ok=True)
        (path / f"{artifact}-{version}.pom").write_text(_pom(artifact, version, body))

    def call(self, name, **args):
        result = server.TOOL_HANDLERS[name]({"projectPath": self.root, **args})
        schema = next(tool["outputSchema"] for tool in server.TOOLS if tool["name"] == name)
        validate_against_schema(result, schema)
        return result

    def latest(self, artifact, line="release", prereleases=False):
        return self.call(
            "get_latest_version", groupId=GROUP, artifactId=artifact,
            line=line, includePrereleases=prereleases,
        )

    def test_relocation_uses_only_project_properties_and_the_original_pin(self):
        self.metadata("lib", ["1"])
        self.pom("lib", """
            <profiles><profile><properties><to>other</to></properties></profile></profiles>
            <properties><suffix>core</suffix><to>${project.artifactId}-${suffix}</to></properties>
            <distributionManagement><relocation><groupId>${project.groupId}</groupId>
            <artifactId>${to}</artifactId><version>${pom.version}</version>
            </relocation></distributionManagement>""")
        self.assertEqual(self.latest("lib")["relocatedTo"], gav("lib-core"))
        self.assertEqual(len(self.urls), 2)

    def test_unknown_or_cyclic_properties_do_not_guess_a_new_name(self):
        self.metadata("lib", ["1"])
        for name in ("${unknown}", "${loop}"):
            with self.subTest(name=name):
                self.pom("lib", "<properties><loop>" + "${loop}" * 4 + "</loop></properties>" + moved(name))
                self.assertEqual(self.latest("lib")["relocatedTo"], gav(name))

    def test_skill_chain_repeats_the_requested_policy_in_separate_calls(self):
        # Replay the skill's calls. Each server response ends on the queried
        # coordinate, even when the target has a different newest version.
        for line, prereleases, suffix in (("jre", False, "-jre"), ("release", True, "-RC1")):
            with self.subTest(line=line):
                self.urls.clear()
                paths = []
                for i, (artifact, target) in enumerate((("a", "b"), ("b", "c"), ("c", None)), 1):
                    version = f"{i}.0{suffix}"
                    body = moved(target) if target else ""
                    paths.append(self.metadata(artifact, ["0.9", version]))
                    paths.append(self.pom(artifact, body, version))
                next_artifact = "a"
                for i, original in enumerate(("a", "b", "c"), 1):
                    row = self.latest(next_artifact, line, prereleases)
                    self.assertEqual(self.urls, paths[:2 * i])
                    self.assertEqual(row["status"], "exists")
                    self.assertEqual(row["artifactId"], original)
                    self.assertEqual(row["line"], line)
                    self.assertEqual(row["latestVersion"], f"{i}.0{suffix}")
                    self.assertEqual(row["published"][0]["latest"], row["latestVersion"])
                    self.assertEqual(row["source"]["repository"], CENTRAL)
                    if original != "c":
                        next_artifact = row["relocatedTo"]["artifactId"]
                        self.assertEqual(row["relocatedTo"], gav(next_artifact, row["latestVersion"]))
                    else:
                        self.assertNotIn("relocatedTo", row)

    def test_cycle_is_visible_before_the_skill_would_repeat_a_lookup(self):
        for old, new in (("a", "b"), ("b", "a")):
            self.metadata(old, ["1"])
            self.pom(old, moved(new))
        first = self.latest("a")
        second = self.latest(first["relocatedTo"]["artifactId"])
        self.assertEqual(second["relocatedTo"], gav("a"))
        self.assertEqual(len(self.urls), 4)

    def test_missing_or_unverifiable_target_never_changes_the_original(self):
        self.metadata("a", ["1"])
        self.pom("a", moved("missing"))
        url = server._metadata_url(CENTRAL, GROUP, "missing")
        for code, status in ((404, "absent"), (401, "unknown")):
            self.documents[url] = http_error(url, code)
            original = self.call("check_version_exists", **gav("a"))
            self.assertTrue(original["exists"])
            self.assertEqual(original["existenceStatus"], "exists")
            self.assertEqual(original["relocatedTo"], gav("missing"))
            target = self.latest(original["relocatedTo"]["artifactId"])
            self.assertEqual(target["status"], status)
            self.assertNotIn("latestVersion", target)
        self.metadata("missing", ["1"])
        no_line = self.latest("missing", "android", True)
        self.assertEqual(no_line["status"], "exists")
        self.assertNotIn("latestVersion", no_line)

    def test_skill_stops_on_a_cycle_or_unavailable_target(self):
        skill = Path(server.__file__).resolve().parents[1] / "skills" / "latest-version" / "SKILL.md"
        procedure = skill.read_text().split("## Relocation", 1)[1].split("\n## ", 1)[0]
        for word in ("chain", "cycle", "stop", "unavailable", "get_latest_version",
                     "line", "includePrereleases", "projectPath", "old coordinate"):
            self.assertIn(word, procedure)

    def test_comparison_and_audit_keep_the_original_candidates_and_license_row(self):
        self.metadata("lib", ["1", "2"])
        self.pom("lib", moved("new") + _license("MIT"))
        Path(self.root, "pom.xml").write_text(_pom("app", "1", _deps(_dep(GROUP, "lib", "1"))))
        comparison = self.call("compare_dependency_versions", dependencies=[
            {"groupId": GROUP, "artifactId": "lib", "currentVersion": "1"},
        ])["results"][0]
        audit = self.call("audit_project_dependencies", includeVulnerabilities=False, includeLicenses=True)
        for row in (comparison, audit["dependencies"][0]):
            self.assertEqual(row["artifactId"], "lib")
            self.assertEqual(row["relocatedTo"], gav("new"))
            self.assertEqual([v["version"] for v in row["candidates"]], ["2"])
            self.assertEqual(row["candidates"][0]["source"]["repository"], CENTRAL)
        self.assertEqual(audit["licenses"]["dependencies"][0]["relocatedTo"], gav("new"))

    def test_filtered_audit_does_not_disclose_a_hidden_relocation(self):
        self.metadata("lib", ["1", "2"])
        self.metadata("hidden", ["1"])
        self.pom("lib", _license("MIT"))
        self.pom("hidden", _license("MIT") + moved("hidden-target"))
        direct = _deps(_dep(GROUP, "hidden", "1"), _dep(GROUP, "lib", "1"))
        Path(self.root, "pom.xml").write_text(_pom("app", "1", direct))
        audit = self.call("audit_project_dependencies", onlyIssues=True,
                          includeVulnerabilities=False, includeLicenses=True)
        self.assertEqual([dep["artifactId"] for dep in audit["dependencies"]], ["lib"])
        self.assertNotIn("hidden-target", json.dumps(audit))

    def test_missing_scm_or_license_and_non_aar_packaging_preserve_the_fact(self):
        self.metadata("lib", ["1", "2"])
        self.pom("lib", "<packaging>pom</packaging>" + moved("new"))
        dep = gav("lib")
        aar = self.call("get_aar_sdk_requirements", **dep)
        self.assertIn("packaging", aar["note"])
        health = self.call("get_dependency_health", dependencies=[dep])["results"][0]
        self.assertIn("healthError", health)
        self.assertEqual((health["version"], health["latestVersion"]), ("1", "2"))
        license_row = self.call("get_dependency_license", dependencies=[dep])["results"][0]
        self.assertEqual(license_row["category"], "unknown")
        changes = self.call("get_dependency_changes", groupId=GROUP, artifactId="lib", fromVersion="0", toVersion="1")
        self.assertEqual(changes["retrievalStatus"], "missing")
        self.assertTrue(changes["repositoryNotFound"])
        for answer in (aar, health, license_row, changes):
            self.assertEqual(answer["relocatedTo"], gav("new"))

    def test_changelog_provider_failure_preserves_the_original_scm_observation(self):
        self.metadata("lib", ["1", "2"])
        self.pom("lib", moved("new") + "<scm><url>https://github.com/acme/lib</url></scm>", "2")
        for path in ("", "/releases?per_page=100", "/contents/CHANGELOG.md"):
            url = f"https://api.github.com/repos/acme/lib{path}"
            self.documents[url] = http_error(url, 401)
        row = self.call("get_dependency_changes", groupId=GROUP, artifactId="lib", fromVersion="1", toVersion="2")
        self.assertEqual(row["retrievalStatus"], "unavailable")
        self.assertEqual(row["relocatedTo"], gav("new", "2"))

    def test_same_ga_isolated_by_version_then_by_request(self):
        self.metadata("lib", ["1", "2"])
        self.pom("lib", moved("new"))
        fake = moved("irrelevant")
        self.pom("lib", f"<!--{fake}--><profiles><profile>{fake}</profile></profiles>", "2")
        one, two = self.call("get_dependency_license", dependencies=[
            gav("lib"), gav("lib", "2"),
        ])["results"]
        self.assertEqual(one["relocatedTo"], gav("new"))
        self.assertNotIn("relocatedTo", two)
        self.pom("lib", "")
        fresh = self.call("get_dependency_license", dependencies=[gav("lib")])
        self.assertNotIn("relocatedTo", fresh["results"][0])

    def test_metadata_only_probes_do_not_guess_a_redirect(self):
        url = self.metadata("lib", ["1"])
        self.pom("lib", moved("new"))
        with _no_gated_solr_calls():
            result = self.call("verify_coordinates", dependencies=[gav("lib")])
        self.assertEqual(result["results"][0]["existenceStatus"], "exists")
        self.assertNotIn("relocatedTo", result["results"][0])
        latest = self.call("check_multiple_dependencies", dependencies=[{"groupId": GROUP, "artifactId": "lib"}])
        self.assertNotIn("relocatedTo", latest["results"][0])
        self.assertEqual(self.urls, [url, url])

    def test_marker_and_implementation_observations_are_separate(self):
        marker = gav("p.gradle.plugin", group="p")
        self.metadata("p.gradle.plugin", ["1"], "p", PORTAL)
        self.pom("p.gradle.plugin", moved("new-marker") + _deps(_dep(GROUP, "impl", "8")), "1", "p", PORTAL)
        self.pom("impl", moved("new-impl"), "8")
        health = self.call("get_dependency_health", dependencies=[marker])["results"][0]
        self.assertEqual(health["version"], "1")
        self.assertEqual(health["relocatedTo"], gav("new-marker", group="p"))
        self.assertEqual(health["resolvedImplementation"]["relocatedTo"], gav("new-impl", "8"))
        with patch.object(server, "query_osv_batch", return_value=[{**gav("impl", "8"), "vulnerabilities": []}]):
            row = self.call("get_dependency_vulnerabilities", dependencies=[marker])["results"][0]
        self.assertEqual(row["relocatedTo"], gav("new-marker", group="p"))
        self.assertEqual(row["resolvedImplementation"], gav("impl", "8"))
        self.pom("p.gradle.plugin", moved("new-marker"), "1", "p", PORTAL)
        row = self.call("get_dependency_vulnerabilities", dependencies=[marker])["results"][0]
        self.assertEqual(row["implementationStatus"], "unknown")
        self.assertEqual(row["relocatedTo"], gav("new-marker", group="p"))

    def test_graph_paths_and_licenses_attribute_relocations_to_their_own_poms(self):
        self.local("root", moved("root-new") + _license("MIT") + _deps(_dep(GROUP, "child", "1")))
        self.local("child", moved("child-new") + _license("MIT"))
        root = gav("root")
        graph = self.call("get_transitive_graph", **root)
        self.assertEqual(graph["relocatedTo"], gav("root-new"))
        self.assertEqual(graph["nodes"][1]["relocatedTo"], gav("child-new"))
        licenses = self.call("check_license_compliance", dependencies=[root])
        child = licenses["results"][1]
        self.assertEqual(child["relocatedTo"], gav("child-new"))
        self.assertEqual(child["root"]["relocatedTo"], gav("root-new"))

        def osv(deps, *args, **kwargs):
            finding = {"id": "test", "summary": "Sample finding", "malicious": False}
            return [
                {**dep, "vulnerabilities": [finding] if dep["artifactId"] == "child" else []}
                for dep in deps
            ]

        with patch.object(server, "query_osv_batch", side_effect=osv):
            paths = self.call("get_vulnerability_paths", **root)
        self.assertEqual(paths["relocatedTo"], gav("root-new"))
        hit = paths["vulnerabilityPaths"][0]
        self.assertEqual(hit["vulnerableNode"]["relocatedTo"], gav("child-new"))
        self.assertEqual(hit["path"], graph["nodes"])

    def test_marker_preview_attributes_before_and_after_poms_to_their_own_versions(self):
        marker = "p.gradle.plugin"
        self.pom(marker, moved("new-marker") + _deps(_dep(GROUP, "impl", "8")), "1", "p", PORTAL)
        self.pom(marker, _deps(_dep(GROUP, "impl", "9")), "2", "p", PORTAL)
        self.local("impl", "", "8")
        self.local("impl", moved("new-impl"), "9")
        upgrade = {"groupId": "p", "artifactId": marker, "fromVersion": "1", "toVersion": "2"}
        with patch.object(server, "query_osv_batch", return_value=[{"vulnerabilities": []}] * 2):
            preview = self.call("compare_upgrade_closure", graphSource="pom", upgrades=[upgrade])
        self.assertEqual(preview["upgrades"][0]["resolvedImplementation"], gav("impl", "9"))
        self.assertEqual(preview["relocations"], [
            {**gav("impl", "9"), "relocatedTo": gav("new-impl", "9")},
            {**gav(marker, group="p"), "relocatedTo": gav("new-marker", group="p")},
        ])

    def test_closure_and_conflicts_name_each_source_version(self):
        self.local("lib", moved("new"))
        self.local("lib", "", "2")
        upgrade = {"groupId": GROUP, "artifactId": "lib", "fromVersion": "1", "toVersion": "2"}
        expected = [{**gav("lib"), "relocatedTo": gav("new")}]
        with patch.object(server, "query_osv_batch", return_value=[{"vulnerabilities": []}] * 2):
            closure = self.call("compare_upgrade_closure", graphSource="pom", upgrades=[upgrade])
        self.assertEqual(closure["relocations"], expected)
        self.assertNotIn("relocatedTo", closure)
        missing = server._pom_url(CENTRAL, GROUP, "lib", "3")
        self.documents[missing] = http_error(missing, 404)
        failed = self.call("compare_upgrade_closure", graphSource="pom", upgrades=[{**upgrade, "toVersion": "3"}])
        self.assertIn("error", failed)
        self.assertEqual(failed["relocations"], expected)
        self.local("other", _deps(_dep(GROUP, "lib", "2")))
        project = _pom("app", "1", _deps(_dep(GROUP, "lib", "1"), _dep(GROUP, "other", "1")))
        Path(self.root, "pom.xml").write_text(project)
        conflicts = self.call("detect_dependency_conflicts")
        self.assertEqual(conflicts["relocations"], expected)
        sources = conflicts["conflicts"][0]["sources"]
        self.assertEqual(sources[0]["relocatedTo"], gav("new"))
        self.assertNotIn("relocatedTo", sources[1])

    def test_management_poms_do_not_relocate_the_managed_artifact(self):
        self.pom("bom", moved("new-bom") + _dm(_pom_import(GROUP, "nested", "1")))
        self.pom("nested", moved("new-nested") + _dm(_dep(GROUP, "lib", "1")))
        expected = [{**gav("nested"), "relocatedTo": gav("new-nested")}]
        expanded = self.call("expand_bom", **gav("bom"))
        self.assertEqual(expanded["relocatedTo"], gav("new-bom"))
        self.assertEqual(expanded["relocations"], expected)
        self.assertNotIn("relocatedTo", expanded["managed"][0])
        body = _dm(_pom_import(GROUP, "bom", "1")) + _deps(_dep(GROUP, "lib"))
        Path(self.root, "pom.xml").write_text(_pom("app", "1", body))
        scan = self.call("scan_project_dependencies")
        rows = {r["artifactId"]: r for r in scan["dependencies"]}
        self.assertEqual(rows["bom"]["relocatedTo"], gav("new-bom"))
        self.assertEqual(rows["lib"]["managedBy"]["relocatedTo"], gav("new-bom"))
        self.assertNotIn("relocatedTo", rows["lib"])
        self.assertEqual(scan["relocations"], expected)
        self.metadata("bom", ["1"])
        self.metadata("lib", ["1"])
        self.pom("lib", "")
        audit = self.call("audit_project_dependencies", includeVulnerabilities=False)
        self.assertEqual(audit["relocations"], expected)
        issues = self.call("audit_project_dependencies", onlyIssues=True, includeVulnerabilities=False)
        self.assertNotIn("relocations", issues)
        self.local("root", body)
        self.local("lib", "")
        graph = self.call("get_transitive_graph", **gav("root"))
        self.assertNotIn("relocatedTo", graph)
        self.assertIn(expected[0], graph["relocations"])
        self.assertNotIn("relocatedTo", graph["nodes"][1])

    def test_spring_boot_compatibility_reports_the_bom_as_source(self):
        group = server.SPRING_BOOT_BOM_GROUP
        artifact = server.SPRING_BOOT_BOM_ARTIFACT
        self.pom(artifact, moved("new") + _dm(_dep(GROUP, "lib", "1")), "3.1.0", group)
        result = self.call("check_version_compatibility", springBoot="3.1.0", dependencies=[gav("lib")])
        self.assertEqual(result["relocations"], [{
            **gav(artifact, "3.1.0", group), "relocatedTo": gav("new", "3.1.0", group),
        }])
