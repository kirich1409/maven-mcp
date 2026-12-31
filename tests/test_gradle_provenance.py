"""Module/configuration attribution of Gradle-selected versions (#76)."""

import unittest
from unittest.mock import patch

from _helpers import server, temp_project, write_fake_gradlew


def _module(name, version="2.0", configuration="runtimeClasspath", inputs=("implementation",)):
    return (
        f"===MAVEN_MCP_MODULE=== {name}\n"
        f"===MAVEN_MCP_CONFIG=== {configuration}\n"
        + "".join(f"===MAVEN_MCP_CONFIG_INPUT=== {item}\n" for item in inputs)
        + f"g:a:{version}\n"
        "===MAVEN_MCP_CONFIG_END===\n"
        "===MAVEN_MCP_MODULE_END===\n"
    )


class GradleProvenanceTest(unittest.TestCase):
    def _scan_and_audit(self, files, dump, *, fail_metadata=False):
        error = ValueError("metadata unavailable") if fail_metadata else None
        with temp_project(files) as root, patch.object(
            server, "_run_gradle_command", return_value=(0, dump, ""),
        ), patch.object(
            server, "fetch_metadata", return_value={"versions": ["3.0"]}, side_effect=error,
        ), patch.object(server, "check_relocation", return_value=None):
            write_fake_gradlew(root)
            scan = server.handle_scan_project_dependencies({"projectPath": root})
            audit = server.handle_audit_project_dependencies({
                "projectPath": root, "includeVulnerabilities": False,
            })
        return scan["dependencies"], audit["dependencies"]

    def test_scoped_pins_substitution_and_unused_alias_in_either_order(self):
        files = {
            "app/build.gradle.kts": 'dependencies { implementation("g:a:1.0") }',
            "lib/core/build.gradle": "dependencies { implementation 'g:a:2.0' }",
            "gradle/libs.versions.toml": '[libraries]\nunused = { module = "g:a", version = "3.0" }\n',
        }
        # The selected version in :lib:core happens to match :app's request.
        first = _module(":app", "2.0")
        second = _module(":lib:core", "1.0")
        files["settings.gradle.kts"] = 'include("app", ":lib:core")'
        scan, audit = self._scan_and_audit(files, first + second)
        files["settings.gradle.kts"] = 'include(":lib:core", "app")'
        self.assertEqual(self._scan_and_audit(files, second + first), (scan, audit))
        self.assertEqual(len(scan), 3)
        self.assertEqual(len(audit), 3)
        for module, file, requested, selected in (
            (":app", "app/build.gradle.kts", "1.0", "2.0"),
            (":lib:core", "lib/core/build.gradle", "2.0", "1.0"),
        ):
            row = next(item for item in scan if item["module"] == module)
            self.assertEqual((row["source"], row["version"]), (file, selected))
            self.assertFalse(row["sourceAmbiguous"])
            self.assertEqual(row["sources"][0]["requestedVersion"], requested)
            self.assertEqual(row["sources"][0]["configuration"], "implementation")
            audited = next(item for item in audit if item["module"] == module)
            self.assertEqual(audited["currentVersion"], selected)
            self.assertEqual(audited["source"]["file"], file)
            self.assertEqual(audited["sources"], row["sources"])
        unused = next(row for row in audit if row["resolvedBy"] == "provenance")
        self.assertEqual(unused["source"]["alias"], "unused")
        self.assertEqual(unused["usages"], [])

    def test_shared_selected_gav_keeps_both_files_even_on_metadata_error(self):
        files = {
            "settings.gradle": 'include ":b", ":a"',
            "a/build.gradle": "dependencies { implementation 'g:a:2.0' }",
            "b/build.gradle": "dependencies { implementation 'g:a:2.0' }",
        }
        first, second = _module(":a"), _module(":b")
        scan, audit = self._scan_and_audit(files, second + first)
        self.assertEqual((scan, audit), self._scan_and_audit(files, first + second))
        self.assertEqual(len(scan), 2)
        self.assertEqual(len(audit), 1)
        combined = audit[0]
        self.assertTrue(combined["sourceAmbiguous"])
        self.assertEqual(combined["source"], {"kind": "gradle-resolved"})
        self.assertIsNone(combined["module"])
        self.assertEqual([s["file"] for s in combined["sources"]], ["a/build.gradle", "b/build.gradle"])
        for row, usage in zip(scan, combined["usages"]):
            self.assertEqual(row["module"], usage["module"])
            self.assertEqual(row["source"], row["module"][1:] + "/build.gradle")
            self.assertFalse(row["sourceAmbiguous"])
            self.assertEqual(row["sources"], usage["sources"])
        _, failed = self._scan_and_audit(files, second + first, fail_metadata=True)
        self.assertIn("metadata unavailable", failed[0]["error"])
        self.assertEqual(failed[0]["sources"], combined["sources"])
        self.assertTrue(failed[0]["sourceAmbiguous"])

    def test_hierarchy_scopes_custom_configuration_and_is_committed_with_module(self):
        files = {
            "build.gradle.kts": (
                'dependencies {\n  implementation("g:a:1.0")\n'
                '  experimentalImplementation("g:a:2.0")\n'
                '  // experimentalImplementation("g:a:4.0")\n}'
            ),
        }
        main = _module(":").split("===MAVEN_MCP_MODULE_END===")[0]
        custom = _module(":", configuration="qaRuntimeClasspath", inputs=("experimentalImplementation",))
        truncated = _module(":", inputs=("compileOnly",)).split("===MAVEN_MCP_MODULE_END===")[0]
        scan, audit = self._scan_and_audit(files, main + custom.split("\n", 1)[1] + truncated)
        self.assertEqual(len(audit), 1)
        self.assertTrue(audit[0]["sourceAmbiguous"])
        self.assertIsNone(audit[0]["configuration"])
        self.assertEqual(len(scan), 2)
        self.assertEqual(
            {row["configuration"]: row["sources"][0]["requestedVersion"] for row in scan},
            {"runtimeClasspath": "1.0", "qaRuntimeClasspath": "2.0"},
        )
        self.assertFalse(any(row["sourceAmbiguous"] for row in scan))

    def test_competing_alias_and_literal_stay_ambiguous_even_with_exact_version_match(self):
        files = {
            "settings.gradle.kts": 'include(":app")',
            "app/build.gradle.kts": (
                'dependencies {\n  implementation(libs.lib)\n  implementation("g:a:2.0")\n}'
            ),
            "gradle/libs.versions.toml": '[libraries]\nlib = { module = "g:a", version = "1.0" }\n',
        }
        scan, audit = self._scan_and_audit(files, _module(":app"))
        self.assertEqual(len(scan), 1)
        self.assertEqual(len(audit), 1)
        row = scan[0]
        self.assertEqual(row["source"], "")
        self.assertTrue(row["sourceAmbiguous"])
        self.assertEqual(row["sourceKind"], "gradle-resolved")
        self.assertEqual({s["kind"] for s in row["sources"]}, {"module-direct", "catalog-library"})
        self.assertEqual(row["sources"], audit[0]["sources"])
        self.assertTrue(audit[0]["sourceAmbiguous"])

    def test_shared_alias_is_one_target_but_platform_wrappers_belong_to_each_usage(self):
        files = {
            "settings.gradle.kts": 'include(":app", ":lib")',
            "app/build.gradle.kts": "dependencies { implementation(libs.lib) }",
            "lib/build.gradle.kts": "dependencies { implementation(enforcedPlatform(libs.lib)) }",
            "gradle/libs.versions.toml": '[libraries]\nlib = { module = "g:a", version = "1.0" }\n',
        }
        dump = _module(":lib") + _module(":app")
        scan, audit = self._scan_and_audit(files, dump)
        self.assertEqual(audit[0]["source"]["alias"], "lib")
        self.assertFalse(audit[0]["sourceAmbiguous"])
        self.assertNotIn("isPlatform", audit[0])
        self.assertEqual(len(audit[0]["sources"]), 2)
        app, lib = scan
        self.assertNotIn("isPlatform", app)
        self.assertEqual(lib["platformKind"], "enforcedPlatform")
        self.assertEqual(lib["source"], "gradle/libs.versions.toml")
        with temp_project(files) as root, patch.object(
            server, "_run_gradle_command", return_value=(0, dump, ""),
        ):
            write_fake_gradlew(root)
            self.assertEqual(server.scan_project(root)["managedPins"], [{
                "groupId": "g", "artifactId": "a", "module": ":lib", "version": "1.0",
            }])

    def test_no_match_does_not_inherit_the_other_modules_source(self):
        files = {
            "settings.gradle.kts": 'include(":app", ":lib")',
            "app/build.gradle.kts": 'dependencies { testImplementation("g:a:1.0") }',
            "lib/build.gradle.kts": 'dependencies { implementation("g:a:2.0") }',
        }
        scan, audit = self._scan_and_audit(files, _module(":app") + _module(":lib"))
        resolved = next(r for r in scan if r["module"] == ":app" and r["resolvedBy"] == "gradle")
        self.assertTrue(resolved["sourceAmbiguous"])
        self.assertEqual(resolved["sources"], [])
        self.assertEqual(resolved["source"], "")
        self.assertEqual(len(audit), 1)
        self.assertTrue(audit[0]["sourceAmbiguous"])
        self.assertEqual([s["module"] for s in audit[0]["sources"]], [":lib"])

    def test_legacy_dump_filters_variants_and_ignores_unused_declarations_in_conflicts(self):
        files = {
            "build.gradle.kts": (
                'dependencies {\n  releaseApi("g:a:1.0")\n  debugImplementation("g:a:2.0")\n'
                '  compileOnly("g:a:3.0")\n  testImplementation("g:a:4.0")\n}'
            ),
        }
        dump = _module(":", configuration="releaseRuntimeClasspath", inputs=())
        with temp_project(files) as root, patch.object(
            server, "_run_gradle_command", return_value=(0, dump, ""),
        ):
            write_fake_gradlew(root)
            scan = server.scan_project(root)
        selected = next(row for row in scan["dependencies"] if row["resolvedBy"] == "gradle")
        self.assertEqual([s["configuration"] for s in selected["sources"]], ["releaseApi"])
        self.assertEqual(server._detect_conflicts_from_gradle_scan(scan)["conflicts"], [])
