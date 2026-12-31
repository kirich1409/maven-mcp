"""Maven reactor coverage and module-local dependency declarations."""

import unittest
import unittest.mock
from pathlib import Path

from _helpers import empty_ctx, server, temp_project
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


def _gav(artifact, version="1"):
    return f"<groupId>g</groupId><artifactId>{artifact}</artifactId><version>{version}</version>"


def _parent(artifact, relative=None):
    path = "" if relative is None else f"<relativePath>{relative}</relativePath>"
    return f"<parent>{_gav(artifact)}{path}</parent>"


def _bom(artifact, version="1"):
    return _dependency(version, artifact=artifact, extra="<type>pom</type><scope>import</scope>")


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

    def test_parent_outside_the_reactor_reports_profile_activation_on_the_consumer(self):
        profile = (
            "<profiles><profile><id>std</id><activation><activeByDefault>true</activeByDefault></activation>"
            + _management(_dependency("1.5")) + "</profile></profiles>"
        )
        files = {
            "pom.xml": _project(_gav("root"), _modules("app")),
            "app/pom.xml": _project(
                _parent("base", "../base/pom.xml"), _gav("app"), _dependencies(_dependency()),
            ),
            "base/pom.xml": _project(_gav("base"), profile),
        }
        with temp_project(files) as root:
            scan, audit = _scan_and_audit(root)
        for out in (scan, audit):
            self.assertTrue(out["partial"])
            self.assertEqual(len(out["mavenIssues"]), 1)
            issue = out["mavenIssues"][0]
            self.assertEqual(issue["path"], "app/pom.xml")
            self.assertIn("Profile activation in base/pom.xml", issue["reason"])
            self.assertNotIn("effectiveVersion", out["dependencies"][0])
            self.assertNotIn("currentVersion", out["dependencies"][0])

    def test_imported_bom_profiles_are_reported_without_evaluating_them(self):
        pom = _project(_management(_bom("bom")), _dependencies(_dependency()))
        bom = _project(
            _gav("bom"), _management(_dependency("1.0")),
            "<profiles><profile><id>other</id>", _management(_dependency("2.0")), "</profile></profiles>",
        )
        with temp_project({"pom.xml": pom}) as root, unittest.mock.patch.object(
            server, "locate_pom", return_value=bom
        ):
            scan, audit = _scan_and_audit(root)
            _, filtered = _scan_and_audit(root, only_issues=True)
        for out in (scan, audit, filtered):
            self.assertTrue(out["partial"])
            self.assertEqual(out["mavenIssues"][0]["path"], "pom.xml")
            self.assertIn("Profile activation in g:bom:1", out["mavenIssues"][0]["reason"])
        for out in (scan, audit):
            row = next(r for r in out["dependencies"] if r["artifactId"] == "lib")
            self.assertEqual(row["effectiveVersion"], "1.0")

    def test_profile_in_a_rejected_relative_parent_is_not_a_coverage_gap(self):
        files = {
            "pom.xml": _project(_gav("root"), _modules("app")),
            "app/pom.xml": _project(_parent("actual", "../wrong.xml"), _gav("app"), _dependencies(_dependency())),
            "wrong.xml": _project(_gav("unrelated"), "<profiles><profile><id>unused</id></profile></profiles>"),
        }
        with temp_project(files) as root, unittest.mock.patch.object(
            server, "locate_pom", return_value=_project(_gav("actual"), _management(_dependency("1.0"))),
        ):
            for out in _scan_and_audit(root):
                self.assertNotIn("partial", out)
                self.assertEqual(out["dependencies"][0]["effectiveVersion"], "1.0")

    def test_snippets_keep_all_direct_entries(self):
        pair = _dependency("1") + _dependency("2")
        for content in (pair, _dependencies(pair)):
            self.assertEqual([d["version"] for d in server._parse_maven_deps(content)], ["1", "2"])


class MavenReactorTest(unittest.TestCase):
    def test_explicit_module_pom_files_have_separate_source_paths_and_management(self):
        # Maven 3.9.9 accepts both custom files in this directory as
        # independent projects, even without shared/pom.xml.
        files = {
            "pom.xml": _project(_gav("root"), _modules(
                "shared/a.xml", "shared/b.xml", "app/special.xml", "app/../shared/a.xml",
            )),
            "app/special.xml": _project(_gav("app"), _dependencies(_dependency("1.2"))),
            "shared/a.xml": _project(_gav("a"), _management(_dependency("1.0")), _dependencies(_dependency())),
            "shared/b.xml": _project(_gav("b"), _management(_dependency("2.0")), _dependencies(_dependency())),
        }
        with temp_project(files) as root, unittest.mock.patch.object(
            server, "_read_pom_file", wraps=server._read_pom_file
        ) as read:
            scan, audit = _scan_and_audit(root)
        self.assertEqual(read.call_count, 2 * len(files))
        for result in (scan, audit):
            self.assertNotIn("partial", result)
            rows = {r["module"]: r for r in result["dependencies"]}
            self.assertEqual(len(result["dependencies"]), 3)
            for path, version in (("shared/a.xml", "1.0"), ("shared/b.xml", "2.0"), ("app/special.xml", "1.2")):
                row = rows[path]
                if result is scan:
                    self.assertEqual(row["source"], path)
                    self.assertEqual(row["version"] or row["effectiveVersion"], version)
                else:
                    self.assertEqual(row["source"]["file"], path)
                    self.assertEqual(row["currentVersion"], version)
                if path.startswith("shared/"):
                    self.assertEqual(row["managedBy"]["file"], path)

    def test_explicit_file_can_declare_submodules_and_report_its_own_import_error(self):
        files = {
            "pom.xml": _project(_gav("root"), _modules("app/special.xml")),
            "app/special.xml": _project(_gav("app"), _modules("child"), _management(_bom("unavailable"))),
            "app/child/pom.xml": _project(_gav("child"), _dependencies(_dependency("7"))),
        }
        with temp_project(files) as root, unittest.mock.patch.object(server, "locate_pom", return_value=None):
            for result in _scan_and_audit(root):
                self.assertTrue(result["partial"])
                self.assertEqual({i["path"] for i in result["mavenIssues"]}, {"app/special.xml"})
                rows = {r["module"]: r for r in result["dependencies"]}
                self.assertEqual(rows["app/child"]["artifactId"], "lib")
                self.assertEqual(rows["app/special.xml"]["artifactId"], "unavailable")

    def test_missing_named_file_preserves_path_and_directory_with_xml_suffix_still_works(self):
        files = {
            "pom.xml": _project(_modules("app/missing.xml", "lib.xml")),
            "lib.xml/pom.xml": _project(_dependencies(_dependency("7"))),
        }
        with temp_project(files) as root:
            for result in _scan_and_audit(root):
                self.assertTrue(result["partial"])
                self.assertEqual([i["path"] for i in result["mavenIssues"]], ["app/missing.xml"])
                self.assertEqual(result["dependencies"][0]["module"], "lib.xml")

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


class MavenManagementTest(unittest.TestCase):
    def test_scoped_pins_without_parent_information(self):
        scan = {
            "buildSystem": "maven",
            "dependencies": [
                {"groupId": "g", "artifactId": "lib", "version": None, "source": {"module": "app"}},
                {"groupId": "g", "artifactId": "lib", "version": None, "usages": [{"module": "lib"}]},
                {"groupId": "g", "artifactId": "lib", "version": None, "module": "other"},
            ],
            "managedPins": [
                {"groupId": "g", "artifactId": "lib", "version": "1", "module": "app"},
                {"groupId": "g", "artifactId": "lib", "version": "2", "module": "lib"},
            ],
        }
        server.apply_bom_managed_versions(scan, empty_ctx())
        self.assertEqual([d.get("effectiveVersion") for d in scan["dependencies"]], ["1", "2", None])

    def test_sibling_order_local_override_distinct_imports_and_parent_chain(self):
        # Maven builds inherited dependency management before processing
        # imports. A direct parent pin wins even over a child import.
        files = {
            "base/pom.xml": _project(
                _gav("base"), _management(_dependency("7", artifact="base-lib")),
            ),
            "parent/pom.xml": _project(
                _parent("base", "../base/pom.xml"), _gav("parent"),
                "<properties><x.version>5</x.version></properties>",
                _management(
                    _dependency("1.0", artifact="a"), _bom("bom-a"),
                    _dependency("${x.version}", artifact="x"),
                    _dependency("9", artifact="explicit"),
                ),
            ),
            "bom-a/pom.xml": _project(
                _gav("bom-a"), _management(
                    _dependency("1.1", artifact="a"), _dependency("1.2", artifact="b"),
                    _dependency("1.3", artifact="inherited"),
                ),
            ),
            "bom-b/pom.xml": _project(
                _gav("bom-b"), _management(
                    _dependency("2.1", artifact="a"), _dependency("2.2", artifact="b"),
                ),
            ),
            "standalone/pom.xml": _project(
                _gav("standalone"), _dependencies(_dependency(artifact="a"), _dependency()),
            ),
        }
        for module, bom, version in (("app", "bom-b", "1"), ("lib", "bom-a", "2")):
            files[f"{module}/pom.xml"] = _project(
                _parent("parent", "../parent"), _gav(module),
                f"<properties><x.version>{version}.5</x.version></properties>",
                _management(_bom(bom), _dependency(version), _dependency("3", artifact="base-lib"))
                if module == "app" else _management(_bom(bom), _dependency(version)),
                _dependencies(
                    _dependency(), _dependency(artifact="a"), _dependency(artifact="b"),
                    _dependency(artifact="x"), _dependency(artifact="inherited"),
                    _dependency(artifact="base-lib"), _dependency("6", artifact="explicit"),
                    _dependency("${x.version}", artifact="property"),
                ),
            )
        modules = [path.split("/")[0] for path in files]
        for order in (modules, list(reversed(modules))):
            files["pom.xml"] = _project(
                _gav("aggregate"), _modules(*order),
                _management(_dependency("99"), _dependency("99", artifact="a")),
            )
            with self.subTest(order=order), temp_project(files) as root, unittest.mock.patch.object(
                server, "locate_pom", side_effect=AssertionError("all models are in this reactor")
            ):
                scan, audit = _scan_and_audit(root)
            for result, field in ((scan, "version"), (audit, "currentVersion")):
                self.assertNotIn("partial", result)
                rows = {(d["module"], d["artifactId"]): d for d in result["dependencies"]}
                self.assertEqual(len(result["dependencies"]), len(rows))
                for module, pin, imported, owner, base_version in (
                    ("app", "1", "2.2", "bom-b", "3"), ("lib", "2", "1.2", "bom-a", "7"),
                ):
                    expected = {
                        "lib": pin, "a": "1.0", "b": imported, "x": f"{pin}.5",
                        "inherited": "1.3", "base-lib": base_version,
                        "explicit": "6", "property": f"{pin}.5",
                    }
                    for artifact, version in expected.items():
                        row = rows[module, artifact]
                        actual = row.get(field) if result is audit else row.get(field) or row.get("effectiveVersion")
                        self.assertEqual(actual, version, (module, artifact))
                    self.assertEqual(rows[module, "lib"]["managedBy"]["file"], f"{module}/pom.xml")
                    self.assertEqual(rows[module, "a"]["managedBy"]["file"], "parent/pom.xml")
                    self.assertEqual(rows[module, "b"]["managedBy"], {
                        "kind": "bom", "groupId": "g", "artifactId": owner, "version": "1",
                    })
                    self.assertEqual(rows[module, "inherited"]["managedBy"]["artifactId"], "bom-a")
                    self.assertNotIn("managedBy", rows[module, "explicit"])
                    self.assertNotIn("managedBy", rows[module, "property"])
                self.assertEqual(rows["lib", "base-lib"]["managedBy"]["file"], "base/pom.xml")
                for artifact in ("a", "lib"):
                    standalone = rows["standalone", artifact]
                    self.assertIsNone(standalone.get(field))
                    self.assertNotIn("effectiveVersion", standalone)
                    self.assertNotIn("managedBy", standalone)

    def test_import_uses_effective_bom_parent_and_local_pins_before_nested_imports(self):
        # Expected versions verified with Maven 3.9.9's model builder.
        files = {
            "pom.xml": _project(_gav("root"), _modules("app", "outer", "inner", "parent")),
            "app/pom.xml": _project(
                _gav("app"), "<properties><base.version>99</base.version></properties>",
                _management(_bom("outer")), _dependencies(_dependency(), _dependency(artifact="api")),
            ),
            "outer/pom.xml": _project(
                _parent("parent", "../parent"), _gav("outer"),
                "<properties><base.version>1.2</base.version></properties>",
                _management(_bom("inner"), _dependency("4.5", artifact="api")),
            ),
            "inner/pom.xml": _project(
                _gav("inner"), _management(_dependency("3.4", artifact="api"), _dependency("8")),
            ),
            "parent/pom.xml": _project(
                _gav("parent"), "<properties><base.version>1.0</base.version></properties>",
                _management(_dependency("${base.version}")),
            ),
        }
        with temp_project(files) as root, unittest.mock.patch.object(
            server, "locate_pom", side_effect=AssertionError("all models are in the reactor")
        ):
            scan, audit = _scan_and_audit(root)
        for out in (scan, audit):
            self.assertNotIn("partial", out)
            rows = {r["artifactId"]: r for r in out["dependencies"] if r["module"] == "app"}
            for artifact, pin in (("lib", "1.2"), ("api", "4.5")):
                row = rows[artifact]
                self.assertEqual(row["effectiveVersion"], pin)
                if out is audit:
                    self.assertEqual(row["currentVersion"], pin)
                else:
                    self.assertIsNone(row["version"])
                self.assertEqual(row["managedBy"], {
                    "kind": "bom", "groupId": "g", "artifactId": "outer", "version": "1",
                })

    def test_type_and_classifier_match_independently_for_local_parent_and_import(self):
        test = "<type>test-jar</type>"
        linux = "<classifier>linux</classifier>"
        fixtures = test + "<classifier>fixtures</classifier>"
        pins = _management(
            _dependency("4", extra=fixtures), _dependency("3", extra=linux),
            _dependency("2", extra=test), _dependency("1"),
        )
        deps = _dependencies(
            _dependency(), _dependency(extra=test), _dependency(extra=linux),
            _dependency(extra=fixtures), _dependency("9", extra="<classifier>other</classifier>"),
        )
        files = {
            "pom.xml": _project(_gav("root"), _modules("parent", "local", "child", "imported")),
            "parent/pom.xml": _project(_gav("parent"), pins),
            "local/pom.xml": _project(_gav("local"), pins, deps),
            "child/pom.xml": _project(_parent("parent", "../parent"), _gav("child"), deps),
            "imported/pom.xml": _project(_gav("imported"), _management(_bom("parent")), deps),
        }
        with temp_project(files) as root:
            scan, audit = _scan_and_audit(root)
        for out in (scan, audit):
            self.assertNotIn("partial", out)
            for module in ("local", "child", "imported"):
                rows = {
                    (r.get("type", "jar"), r.get("classifier")): r for r in out["dependencies"]
                    if r["module"] == module and r["artifactId"] == "lib"
                }
                self.assertEqual(len(rows), 5)
                for variant, pin in (
                    (("jar", None), "1"), (("test-jar", None), "2"),
                    (("jar", "linux"), "3"), (("test-jar", "fixtures"), "4"),
                ):
                    self.assertEqual(rows[variant]["effectiveVersion"], pin)
                    if out is audit:
                        self.assertEqual(rows[variant]["currentVersion"], pin)
                    self.assertEqual(rows[variant]["managedBy"]["kind"], "bom" if module == "imported" else "pom")
                explicit = rows["jar", "other"]
                self.assertNotIn("managedBy", explicit)
                self.assertEqual(explicit["currentVersion" if out is audit else "version"], "9")

    def test_bom_cycle_and_unresolved_override_are_incomplete(self):
        pom = _project(_management(_bom("outer")), _dependencies(_dependency()))
        models = {
            "outer": _project(_gav("outer"), _management(_bom("inner"), _dependency("${missing}"))),
            "inner": _project(_gav("inner"), _management(_bom("outer"), _dependency("8"))),
        }
        with temp_project({"pom.xml": pom}) as root, unittest.mock.patch.object(
            server, "locate_pom", side_effect=lambda g, a, *args, **kwargs: models[a],
        ):
            scan, audit = _scan_and_audit(root)
        for out in (scan, audit):
            self.assertTrue(out["partial"])
            self.assertTrue(any("Cycle in BOM imports" in i["reason"] for i in out["mavenIssues"]))
            self.assertTrue(any("Unresolved managed version" in i["reason"] for i in out["mavenIssues"]))
            row = next(r for r in out["dependencies"] if r["artifactId"] == "lib")
            self.assertNotIn("effectiveVersion", row)
            self.assertNotIn("currentVersion", row)

    def test_unresolved_bom_coordinates_are_never_requested(self):
        pom = _project(_management(_bom("${missing}")), _dependencies(_dependency()))
        with temp_project({"pom.xml": pom}) as root, unittest.mock.patch.object(
            server, "locate_pom", side_effect=AssertionError("unresolved coordinate")
        ) as fetch:
            scan, audit = _scan_and_audit(root)
        fetch.assert_not_called()
        for out in (scan, audit):
            self.assertTrue(out["partial"])
            self.assertIn("managed dependency coordinates", out["mavenIssues"][0]["reason"])
            self.assertEqual(len(out["dependencies"]), 1)

    def test_mismatched_local_parent_does_not_override_published_parent(self):
        files = {
            "pom.xml": _project(_gav("aggregator"), _modules("a", "b"), _management(_dependency("99"))),
            "a/pom.xml": _project(_parent("published"), _gav("a"), _dependencies(_dependency())),
            "b/pom.xml": _project(_parent("published", ""), _gav("b"), _dependencies(_dependency())),
        }
        parent = _project(_gav("published"), _management(_dependency("2")))
        with temp_project(files) as root, unittest.mock.patch.object(
            server, "locate_pom", return_value=parent
        ) as fetch:
            scan, audit = _scan_and_audit(root)
        # One parent read per tool call, shared between both modules.
        self.assertEqual(fetch.call_count, 2)
        for result in (scan, audit):
            self.assertEqual([d["effectiveVersion"] for d in result["dependencies"]], ["2", "2"])
            for row in result["dependencies"]:
                self.assertEqual(row["managedBy"], {
                    "kind": "pom", "groupId": "g", "artifactId": "published", "version": "1",
                })

    def test_parent_cycle_and_missing_parent_leave_no_guessed_pin(self):
        files = {
            "pom.xml": _project(_gav("aggregate"), _modules("a", "b", "c"), _management(_dependency("9"))),
            "a/pom.xml": _project(_parent("b", "../b"), _gav("a"), _dependencies(_dependency())),
            "b/pom.xml": _project(_parent("a", "../a"), _gav("b")),
            "c/pom.xml": _project(_parent("missing"), _gav("c"), _dependencies(_dependency())),
        }
        with temp_project(files) as root, unittest.mock.patch.object(server, "locate_pom", return_value=None):
            scan, audit = _scan_and_audit(root)
        for out in (scan, audit):
            self.assertTrue(out["partial"])
            self.assertEqual({i["path"] for i in out["mavenIssues"]}, {"a/pom.xml", "b/pom.xml", "c/pom.xml"})
            self.assertTrue(all("effectiveVersion" not in d for d in out["dependencies"]))

    def test_unresolved_explicit_property_does_not_inherit_a_pin(self):
        pom = _project(_management(_dependency("1")), _dependencies(_dependency("${unknown}")))
        with temp_project({"pom.xml": pom}) as root:
            scan, audit = _scan_and_audit(root)
        for out in (scan, audit):
            self.assertTrue(out["partial"])
            self.assertIn("Unresolved explicit version", out["mavenIssues"][0]["reason"])
            row = out["dependencies"][0]
            self.assertNotIn("effectiveVersion", row)
            self.assertNotIn("currentVersion", row)
            self.assertNotIn("_unresolvedVersion", row)

    def test_missing_import_and_unresolved_managed_override_are_partial(self):
        files = {
            "pom.xml": _project(_gav("root"), _modules("child"), _management(_dependency("1"))),
            "child/pom.xml": _project(
                _parent("root"), _gav("child"),
                _management(_bom("missing-bom"), _dependency("${unknown}")),
                _dependencies(_dependency()),
            ),
        }
        with temp_project(files) as root, unittest.mock.patch.object(server, "locate_pom", return_value=None):
            scan, audit = _scan_and_audit(root)
        for out in (scan, audit):
            self.assertTrue(out["partial"])
            reasons = [i["reason"] for i in out["mavenIssues"]]
            self.assertTrue(any("missing-bom" in reason for reason in reasons))
            self.assertTrue(any("Unresolved managed version" in reason for reason in reasons))
            dep = next(d for d in out["dependencies"] if d["artifactId"] == "lib")
            self.assertNotIn("effectiveVersion", dep)
            self.assertNotIn("currentVersion", dep)

    def test_explicit_parent_path_outside_reactor_is_not_scanned_as_a_module(self):
        files = {
            "pom.xml": _project(_gav("root"), _modules("child")),
            "base/pom.xml": _project(
                _gav("base"), _management(_dependency("8")),
                _dependencies(_dependency("9", artifact="parent-only")),
            ),
            "child/pom.xml": _project(
                _parent("base", "../base/pom.xml"), _gav("child"), _dependencies(_dependency()),
            ),
        }
        with temp_project(files) as root, unittest.mock.patch.object(
            server, "locate_pom", side_effect=AssertionError("parent available locally")
        ):
            scan, audit = _scan_and_audit(root)
        for out in (scan, audit):
            self.assertEqual(len(out["dependencies"]), 1)
            dep = out["dependencies"][0]
            self.assertEqual(dep["effectiveVersion"], "8")
            self.assertEqual(dep["managedBy"]["file"], "base/pom.xml")
