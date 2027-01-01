"""Client migration gate. Use the same project and repository answers on both tags."""

import json
import re
import threading
import unittest
import urllib.error
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from _helpers import server, temp_project
from test_dispatch import _run_main
from test_http_transport import _post
from test_output_schemas import validate_against_schema


DOCS = Path(__file__).resolve().parents[1] / "docs" / "examples"
COORD = {"groupId": "example", "artifactId": "widget"}
COMPARE = "compare_dependency_versions"
AUDIT = "audit_project_dependencies"
LATEST = "get_latest_version"
CATALOG = ["1.0.0", "1.0.1", "2.0.0"]
SCENARIOS = ("upgrades", "current", "partial", "partial-current", "transport-error")
CENTRAL = "https://repo1.maven.org/maven2"
INTERNAL = "https://packages.example.org/maven"


def _call(name, arguments):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}


def _request(name, root):
    args = {"projectPath": root}
    if name == COMPARE:
        args["dependencies"] = [{**COORD, "currentVersion": "1.0.0"}]
    elif name == AUDIT:
        args["includeVulnerabilities"] = False
    return _call(name, args)


@contextmanager
def _project(scenario="upgrades", *, versions=None, module=server):
    repos = [("central", CENTRAL)]
    if scenario.startswith("partial"):
        repos.insert(0, ("internal", INTERNAL))
    declarations = "".join(f"<repository><id>{name}</id><url>{url}</url></repository>" for name, url in repos)
    pom = f"""<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId>
      <artifactId>app</artifactId><version>1</version><repositories>{declarations}</repositories>
      <dependencies><dependency><groupId>example</groupId><artifactId>widget</artifactId>
      <version>1.0.0</version></dependency></dependencies></project>"""
    if versions is None:
        versions = CATALOG[:1] if scenario.endswith("current") else CATALOG
    rows = "".join(f"<version>{v}</version>" for v in versions)
    xml = f"<metadata><versioning><versions>{rows}</versions></versioning></metadata>".encode()

    def fetch(entry, url, *args, **kwargs):
        if scenario == "transport-error":
            raise urllib.error.URLError("repository unavailable")
        if url.startswith(INTERNAL + "/"):
            return 401, b""
        if url.endswith("/maven-metadata.xml"):
            return 200, xml
        if url.endswith(".pom"):
            return 200, b"<project/>"
        raise AssertionError(url)

    # Host settings and Gradle init scripts must not rewrite either test
    # repository. Both the attribution and the deterministic size depend on it.
    with temp_project({"pom.xml": pom}) as root, patch.object(
        module, "_load_mirrors", return_value=[],
    ), patch.object(module, "_repo_http_get", side_effect=fetch):
        yield root


def _fixture(version):
    return json.loads((DOCS / f"migration-{version}.json").read_text(encoding="utf-8"))


def _validate(response, tool):
    result = response["result"]
    payload = result["structuredContent"]
    validate_against_schema(payload, tool["outputSchema"])
    return payload


class MigrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        listing = server._dispatch_message({"jsonrpc": "2.0", "id": 0, "method": "tools/list"})
        cls.tools = {item["name"]: item for item in listing["result"]["tools"]}

    def test_examples_over_both_transports(self):
        old, current = _fixture("1.1.0"), _fixture("2.0.0")
        httpd = server._make_http_server("127.0.0.1", 0)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        url = f"http://127.0.0.1:{httpd.server_port}{server.HTTP_TRANSPORT_PATH}"
        for scenario in SCENARIOS:
            with _project(scenario) as root:
                for name, key in ((COMPARE, "results"), (AUDIT, "dependencies")):
                    with self.subTest(scenario=scenario, name=name):
                        request = _request(name, root)
                        stdio, = _run_main([json.dumps(request)])
                        status, body = _post(url, request)
                        self.assertEqual(status, 200)
                        self.assertEqual(json.loads(body), stdio)
                        payload = _validate(stdio, self.tools[name])
                        self.assertEqual(payload, json.loads(stdio["result"]["content"][0]["text"]))
                        self.assertEqual(payload, current[scenario][name])
                        row, = payload[key]
                        properties = self.tools[name]["outputSchema"]["properties"]
                        self.assertFalse(payload.keys() - properties.keys())
                        self.assertFalse(row.keys() - properties[key]["items"]["properties"].keys())
                        previous, = old[scenario][name][key]
                        self.assertEqual(row["currentVersion"], previous["currentVersion"])
                        self.assertTrue({"latestVersion", "upgradeType", "upgradeAvailable",
                                         "latestStability", "resolvedFrom"}.isdisjoint(row))
                        if scenario == "transport-error":
                            self.assertIn("error", previous)
                            self.assertIn("error", row)
                            self.assertNotIn("candidates", row)
                        elif scenario.endswith("current"):
                            self.assertEqual(previous["latestVersion"], "1.0.0")
                            self.assertEqual(row["candidates"], [])
                            self.assertNotIn("error", row)
                        else:
                            self.assertEqual(previous["latestVersion"], "2.0.0")
                            self.assertEqual([x["version"] for x in row["candidates"]], ["1.0.1", "2.0.0"])
                        if scenario.startswith("partial"):
                            self.assertEqual(row["repositoryErrors"][0]["status"], 401)
                            if name == AUDIT:
                                self.assertIn("versions", row["incompleteChecks"])

    def test_guide_requests_and_projections(self):
        guide = (DOCS.parent / "migration-2.0.md").read_text(encoding="utf-8")
        blocks = [json.loads(text) for text in re.findall(r"```json\n(.*?)\n```", guide, re.S)]
        old, explicit, projection, before, after = blocks
        properties = self.tools[LATEST]["inputSchema"]["properties"]
        self.assertNotIn("stabilityFilter", properties)
        self.assertIn("line", properties)
        self.assertIn("includePrereleases", properties)
        request = _call(LATEST, old)
        with patch.object(server, "build_resolution_context") as context:
            rejected, = _run_main([json.dumps(request)])
            self.assertEqual(rejected["error"]["code"], -32602)
            self.assertIn("stabilityFilter", rejected["error"]["message"])
            context.assert_not_called()

        def latest(root, args):
            reply = server._dispatch_message(_call(LATEST, {**args, "projectPath": root}))
            return _validate(reply, self.tools[LATEST])

        with _project(versions=["33.0-jre", "33.0-android"]) as root:
            implicit = latest(root, {k: v for k, v in explicit.items() if k != "line"})
            self.assertEqual(implicit["status"], "exists")
            self.assertNotIn("latestVersion", implicit)
            self.assertNotIn("latestVersion", latest(root, {**explicit, "line": "unlisted"}))
            selected = latest(root, explicit)
            self.assertNotIn("stability", selected)
            self._assert_projection(projection, selected)
        with _project(versions=["1.0.0", "1.1.0-rc1"]) as root:
            self.assertEqual(latest(root, COORD)["latestVersion"], "1.0.0")
            preview = latest(root, {**COORD, "includePrereleases": True})
            self.assertEqual(preview["latestVersion"], "1.1.0-rc1")
            self.assertEqual(preview["stability"], "rc")
        for version, example in (("1.1.0", before), ("2.0.0", after)):
            fixtures = _fixture(version)["upgrades"]
            for name, key in ((COMPARE, "results"), (AUDIT, "dependencies")):
                self._assert_projection(example, fixtures[name][key][0])

    def _assert_projection(self, example, actual):
        if isinstance(example, dict):
            for key, value in example.items():
                self._assert_projection(value, actual[key])
        elif isinstance(example, list):
            self.assertEqual(len(example), len(actual))
            for expected, value in zip(example, actual):
                self._assert_projection(expected, value)
        else:
            self.assertEqual(example, actual)

    def test_client_fields_and_bundled_skills(self):
        root = DOCS.parents[1]
        skills = {path.parent.name: path.read_text(encoding="utf-8")
                  for path in (root / "plugin" / "skills").glob("*/SKILL.md")}
        for text in [*skills.values(), (root / "README.md").read_text(encoding="utf-8")]:
            for removed in ("stabilityFilter", "upgradeAvailable", "upgradeType", "latestStability"):
                self.assertNotIn(removed, text)
        for skill, name, key in (
            ("audit-project-dependencies", AUDIT, "dependencies"),
            ("check-deps", AUDIT, "dependencies"),
            ("compare-dependency-versions", COMPARE, "results"),
        ):
            schema = self.tools[name]["outputSchema"]["properties"][key]["items"]["properties"]
            self.assertNotIn("latestVersion", schema)
            self.assertNotIn("latestVersion", skills[skill])
            for field in ("currentVersion", "currentLine", "candidates", "repositoryErrors", "relocatedTo"):
                self.assertIn(field, schema)
                self.assertIn(field, skills[skill])
        self.assertIn("indexLatest", skills["search-artifacts"])
        self.assertIn("retrievalStatus", skills["dependency-changes"])
        self.assertIn("includePrereleases", skills["latest-version"])

    def test_catalog_sizes_in_guide(self):
        guide = (DOCS.parent / "migration-2.0.md").read_text(encoding="utf-8")
        for suffix, count in (("", 19), ("-RC1", 999)):
            versions = [f"{i}.{j}.{k}{suffix}" for i in range(1, 11) for j in range(10) for k in range(10)]
            selected = server.select_candidates(versions, "1.0.0")
            self.assertEqual(len(selected), count)
            sizes = [len(json.dumps(selected).encode())]
            with _project(versions=versions) as root:
                for name, key in ((COMPARE, "results"), (AUDIT, "dependencies")):
                    response = server._dispatch_message(_request(name, root))
                    data = _validate(response, self.tools[name])
                    self.assertEqual(len(data[key][0]["candidates"]), count)
                    sizes.append(len(json.dumps(response).encode()))
            self.assertIn("| " + " | ".join(f"{n:,}" for n in [count, *sizes]) + " |", guide)
