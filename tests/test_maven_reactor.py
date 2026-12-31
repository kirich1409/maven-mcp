"""Maven reactor coverage and module-local dependency declarations."""

import unittest
import unittest.mock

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
