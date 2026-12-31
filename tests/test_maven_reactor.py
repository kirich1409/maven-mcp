"""Maven reactor coverage and module-local dependency declarations."""

import unittest
import unittest.mock
from pathlib import Path

from _helpers import server, temp_project
from test_output_schemas import validate_against_schema


def _dependency(version=None, *, artifact="lib", extra=""):
    version_tag = f"<version>{version}</version>" if version else ""
    return (
        f"<dependency><groupId>g</groupId><artifactId>{artifact}</artifactId>"
        f"{version_tag}{extra}</dependency>"
    )


def _dependencies(*deps):
    return "<dependencies>" + "".join(deps) + "</dependencies>"


def _management(*deps):
    return "<dependencyManagement>" + _dependencies(*deps) + "</dependencyManagement>"


def _modules(*names):
    return "<modules>" + "".join(f"<module>{n}</module>" for n in names) + "</modules>"


def _project(*parts):
    return "<project>" + "".join(parts) + "</project>"


def _scan_and_audit(root, *, only_issues=False):
    scan = server.handle_scan_project_dependencies({"projectPath": root})
    with unittest.mock.patch.object(
        server, "fetch_metadata", return_value={"versions": ["1.0"]}
    ), unittest.mock.patch.object(server, "check_relocation", return_value=None):
        audit = server.handle_audit_project_dependencies({
            "projectPath": root, "includeVulnerabilities": False, "onlyIssues": only_issues,
        })
    for kind, out in (("scan", scan), ("audit", audit)):
        name = f"{kind}_project_dependencies"
        tool = next(t for t in server.TOOLS if t["name"] == name)
        validate_against_schema(out, tool["outputSchema"])
    return scan, audit


class MavenScopeTest(unittest.TestCase):
    def test_project_scope_excludes_plugins_and_arbitrary_nested_configuration(self):
        plugin = "<plugins><plugin>" + _dependencies(_dependency("2")) + "</plugin></plugins>"
        nested = (
            "<build><pluginManagement>" + plugin + "</pluginManagement>"
            + plugin + "</build><reporting>" + plugin + "</reporting>"
            "<other>" + _dependencies(_dependency("3")) + "</other>"
            "<description><![CDATA[" + _dependencies(_dependency("4")) + "]]></description>"
        )
        self.assertEqual(server._parse_maven_deps(f"<project>{nested}</project>"), [])
        pom = (
            '<?xml version="1.0"?><project xmlns="http://maven.apache.org/POM/4.0.0">'
            + nested + _dependencies(_dependency("1.0")) + "</project>"
        )
        expected = [{
            "groupId": "g", "artifactId": "lib", "version": "1.0",
            "configuration": "implementation",
        }]
        self.assertEqual(server._parse_maven_deps(pom), expected)
        with temp_project({"pom.xml": pom}) as root:
            scan, audit = _scan_and_audit(root)
        self.assertNotIn("partial", scan)
        self.assertEqual([d["version"] for d in scan["dependencies"]], ["1.0"])
        self.assertEqual([d["currentVersion"] for d in audit["dependencies"]], ["1.0"])

    def test_profile_declarations_and_management_are_skipped_with_diagnostic(self):
        pom = (
            "<project><profiles><profile><id>extra</id>"
            "<activation><property><name>extra</name></property></activation>"
            + _dependencies(_dependency("2"))
            + _management(_dependency("3", artifact="managed"))
            + "<modules><module>extra</module></modules>"
            "</profile></profiles>"
            + _dependencies(_dependency("1.0"), _dependency(artifact="managed"))
            + "</project>"
        )
        with temp_project({
            "pom.xml": pom,
            "extra/pom.xml": "<project>" + _dependencies(_dependency("4")) + "</project>",
        }) as root:
            scan, audit = _scan_and_audit(root)
            _, filtered = _scan_and_audit(root, only_issues=True)
        for result in (scan, audit, filtered):
            self.assertTrue(result["partial"])
            self.assertEqual(len(result["mavenIssues"]), 1)
            issue = result["mavenIssues"][0]
            self.assertEqual(issue["path"], "pom.xml")
            self.assertIn("Profile activation", issue["reason"])
        self.assertEqual([d["version"] for d in scan["dependencies"]], ["1.0", None])
        self.assertNotIn("effectiveVersion", scan["dependencies"][1])
        self.assertEqual([d.get("currentVersion") for d in audit["dependencies"]], ["1.0", None])

    def test_snippets_keep_all_direct_entries(self):
        pair = _dependency("1") + _dependency("2")
        for content in (pair, _dependencies(pair)):
            self.assertEqual([d["version"] for d in server._parse_maven_deps(content)], ["1", "2"])


class MavenReactorTest(unittest.TestCase):
    def test_commented_and_duplicate_modules_are_not_skipped_work(self):
        body = "<!-- <module>old</module> --><module>app</module>"
        self.assertEqual(server._parse_maven_modules(body), ["app"])
        pom = _project(
            "<modules>" + body + "<module>./app</module>"
            "<module>app/../app</module><module>app/pom.xml</module></modules>"
        )
        files = {
            "pom.xml": pom,
            "app/pom.xml": _project(_dependencies(_dependency("1.0"))),
            "old/pom.xml": _project(_dependencies(_dependency("2.0"))),
        }
        with temp_project(files) as root, unittest.mock.patch.object(
            server, "_read_pom_file", wraps=server._read_pom_file
        ) as read:
            scan = server.handle_scan_project_dependencies({"projectPath": root})
        self.assertNotIn("partial", scan)
        self.assertNotIn("mavenIssues", scan)
        self.assertEqual([d["module"] for d in scan["dependencies"]], ["app"])
        self.assertEqual(read.call_count, 2)

    def test_missing_pom_cycle_and_malformed_sibling_preserve_successful_rows(self):
        files = {
            "pom.xml": _project(_modules("missing", "a", "empty", "broken", "app")),
            "a/pom.xml": _project(_modules("..")),
            "empty/pom.xml": "",
            "broken/pom.xml": "<project><modules>",
            "app/pom.xml": _project(_dependencies(_dependency("1.0"))),
        }
        with temp_project(files) as root:
            scan, audit = _scan_and_audit(root)
            _, filtered = _scan_and_audit(root, only_issues=True)
        for result in (scan, audit, filtered):
            self.assertTrue(result["partial"])
            issues = {i["path"]: i["reason"] for i in result["mavenIssues"]}
            self.assertEqual(len(issues), 4)
            self.assertIn("Missing", issues["missing/pom.xml"])
            self.assertIn("Cycle", issues["pom.xml"])
            self.assertIn("Empty", issues["empty/pom.xml"])
            self.assertIn("parse", issues["broken/pom.xml"])
        for result in (scan, audit):
            self.assertEqual([d["module"] for d in result["dependencies"]], ["app"])
        self.assertEqual(filtered["summary"]["total"], 1)

    def test_depth_limit_only_reports_omitted_children(self):
        files = {
            "pom.xml": _project(_modules("leaf")),
            "leaf/pom.xml": _project(_dependencies(_dependency("1.0"))),
        }
        with unittest.mock.patch.object(server, "MAX_MODULE_DEPTH", 1):
            with temp_project(files) as root:
                for out in _scan_and_audit(root):
                    self.assertNotIn("partial", out)
                    self.assertEqual(len(out["dependencies"]), 1)
            files["leaf/pom.xml"] = _project(_modules("child"))
            files["leaf/child/pom.xml"] = _project(_dependencies(_dependency("1.0")))
            with temp_project(files) as root:
                for out in _scan_and_audit(root):
                    self.assertTrue(out["partial"])
                    self.assertEqual(out["mavenIssues"][0]["path"], "leaf/child/pom.xml")
                    self.assertIn("depth limit", out["mavenIssues"][0]["reason"])
                    self.assertFalse(out["dependencies"])

    def test_shorter_route_can_reach_an_earlier_depth_cutoff(self):
        files = {
            "pom.xml": _project(_modules("top", "shared")),
            "top/pom.xml": _project(_modules("../shared")),
            "shared/pom.xml": _project(_modules("child")),
            "shared/child/pom.xml": _project(_dependencies(_dependency("1.0"))),
        }
        with temp_project(files) as root, unittest.mock.patch.object(
            server, "MAX_MODULE_DEPTH", 2
        ), unittest.mock.patch.object(server, "_read_pom_file", wraps=server._read_pom_file) as read:
            scan = server.handle_scan_project_dependencies({"projectPath": root})
        self.assertNotIn("partial", scan)
        self.assertEqual([d["module"] for d in scan["dependencies"]], ["shared/child"])
        self.assertEqual(read.call_count, 4)

    def test_directory_aliases_are_canonical_and_external_targets_are_not_read(self):
        files = {
            "repo/pom.xml": _project(_modules("app", "alias", "linked", "../outside")),
            "repo/app/pom.xml": _project(_dependencies(_dependency("1.0"))),
            "outside/pom.xml": _project(_dependencies(_dependency("2.0"))),
        }
        with temp_project(files) as root:
            project = Path(root) / "repo"
            try:
                (project / "alias").symlink_to("app", target_is_directory=True)
                (project / "linked").symlink_to("../outside", target_is_directory=True)
            except OSError as exc:
                self.skipTest(f"Symlinks unavailable ({exc})")
            with unittest.mock.patch.object(server, "_read_pom_file", wraps=server._read_pom_file) as read:
                scan = server.handle_scan_project_dependencies({"projectPath": str(project)})
        self.assertEqual(read.call_count, 2)
        self.assertEqual([d["module"] for d in scan["dependencies"]], ["app"])
        self.assertTrue(scan["partial"])
        self.assertEqual({i["path"] for i in scan["mavenIssues"]}, {
            "linked/pom.xml", "../outside/pom.xml",
        })
