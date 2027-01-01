"""Tool annotations + outputSchema/structuredContent tests (#398).

Covers three things the MCP protocol-revision bump added to every shipped
tool's ``tools/list`` entry and to ``tools/call`` results:

1. Every tool carries ``annotations`` with the correct ``readOnlyHint`` /
   ``openWorldHint`` (see AnnotationsTest) — this server's tools are all
   read-only queries, so this is uniform except ``openWorldHint`` for the one
   purely-local tool (``catalog_entry``).
2. Every tool declares an ``outputSchema`` describing its structured result
   (see OutputSchemaWellFormedTest). Properties are a subset of a real
   handler return; ``additionalProperties`` stays open.
3. For every tool that DID declare an outputSchema, a representative
   ``structuredContent`` result — round-tripped through the real dispatcher,
   not just checked in isolation — validates against that schema (see
   StructuredContentRoundTripTest). This is the correctness gate a wrong
   schema would fail even though the code "looks right": a schema that
   rejects the shape its own handler actually returns is worse than no
   schema at all (a strict client would treat every call as protocol-invalid).

The validator below is a minimal, stdlib-only JSON Schema SUBSET (type /
properties / required / items / enum) — exactly what this project's
outputSchema declarations use, not a general-purpose implementation. Adding a
real `jsonschema` dependency for this would violate the project's zero-pip-
dependency ethos for a check this narrow in scope.
"""

import base64
import json
import os
import unittest
import unittest.mock

from _helpers import server, mock_urlopen, http_error, temp_project, temp_cache_dir, empty_ctx, mock_gradle_resolve, write_fake_gradlew

# Empty: every tool declares an outputSchema. The accounted-for test still
# fails if a new tool is added without one (or with one that the set misses).
_TOOLS_WITHOUT_OUTPUT_SCHEMA: frozenset[str] = frozenset()


def _type_matches(instance, expected_type):
    if expected_type == "object":
        return isinstance(instance, dict)
    if expected_type == "array":
        return isinstance(instance, list)
    if expected_type == "string":
        return isinstance(instance, str)
    if expected_type == "integer":
        return isinstance(instance, int) and not isinstance(instance, bool)
    if expected_type == "number":
        return isinstance(instance, (int, float)) and not isinstance(instance, bool)
    if expected_type == "boolean":
        return isinstance(instance, bool)
    if expected_type == "null":
        return instance is None
    raise AssertionError(f"validator does not know type {expected_type!r}")


def validate_against_schema(instance, schema, path="$"):
    """Minimal JSON Schema subset validator; raises AssertionError on mismatch.

    Supports exactly what this project's outputSchema dicts use: ``type``
    (single or a list for a union, e.g. ``["string", "null"]``), ``enum``,
    ``properties`` + ``required`` (object), and ``items`` (array). Unknown
    instance keys are always allowed — outputSchema is deliberately left open
    (no ``additionalProperties: False``), so this validator does not enforce
    closure either; see the comment on _GAV_SCHEMA in server.py for why.
    """
    if not isinstance(schema, dict):
        return
    schema_type = schema.get("type")
    if schema_type is not None:
        types = schema_type if isinstance(schema_type, list) else [schema_type]
        if not any(_type_matches(instance, t) for t in types):
            raise AssertionError(
                f"{path}: expected type {schema_type!r}, got {type(instance).__name__} ({instance!r})"
            )
    if "enum" in schema and instance not in schema["enum"]:
        raise AssertionError(f"{path}: value {instance!r} not in enum {schema['enum']!r}")
    if isinstance(instance, dict):
        for key in schema.get("required") or []:
            if key not in instance:
                raise AssertionError(f"{path}: missing required key {key!r} (instance={instance!r})")
        properties = schema.get("properties") or {}
        for key, sub_schema in properties.items():
            if key in instance:
                validate_against_schema(instance[key], sub_schema, f"{path}.{key}")
    elif isinstance(instance, list):
        items_schema = schema.get("items")
        if items_schema:
            for i, item in enumerate(instance):
                validate_against_schema(item, items_schema, f"{path}[{i}]")


def _assert_schema_properties_subset(instance, schema, path="$"):
    """Every outputSchema property name is a key of this real handler return."""
    if not isinstance(schema, dict):
        return
    if isinstance(instance, dict):
        for key, sub in (schema.get("properties") or {}).items():
            if key not in instance:
                raise AssertionError(f"{path}: schema property {key!r} missing from handler return")
            _assert_schema_properties_subset(instance[key], sub, f"{path}.{key}")
    elif isinstance(instance, list) and schema.get("items"):
        for i, item in enumerate(instance):
            _assert_schema_properties_subset(item, schema["items"], f"{path}[{i}]")


def _observed_shape(samples):
    """Combine property names only, after validating each real response."""
    objects = [sample for sample in samples if isinstance(sample, dict)]
    if objects:
        return {
            key: _observed_shape([obj[key] for obj in objects if key in obj])
            for key in set().union(*objects)
        }
    items = [item for sample in samples if isinstance(sample, list) for item in sample]
    return [_observed_shape(items)] if items else samples[0]


def _minimal_valid_arguments(tool_name):
    """Satisfy the real dispatcher before the fixture handler takes over."""
    schema = server.TOOL_SCHEMAS[tool_name]
    args = {}
    for key in schema.get("required", []):
        field = schema["properties"][key]
        args[key] = [] if field["type"] == "array" else field.get("enum", ["placeholder"])[0]
    return args


class SelfTestValidator(unittest.TestCase):
    """The validator itself must actually reject wrong shapes, not just accept everything."""

    def test_rejects_wrong_type(self):
        with self.assertRaises(AssertionError):
            validate_against_schema("not an int", {"type": "integer"})

    def test_rejects_missing_required_key(self):
        with self.assertRaises(AssertionError):
            validate_against_schema({"a": 1}, {"type": "object", "required": ["b"]})

    def test_rejects_bad_enum_value(self):
        with self.assertRaises(AssertionError):
            validate_against_schema("maybe", {"type": "string", "enum": ["yes", "no"]})

    def test_accepts_union_type(self):
        validate_against_schema(None, {"type": ["string", "null"]})
        validate_against_schema("x", {"type": ["string", "null"]})

    def test_extra_instance_keys_are_allowed(self):
        # outputSchema is deliberately open (no additionalProperties: False).
        validate_against_schema(
            {"known": 1, "extraFutureField": "x"},
            {"type": "object", "properties": {"known": {"type": "integer"}}},
        )


class AnnotationsTest(unittest.TestCase):
    """Every tool must carry read-only-query annotations (#398)."""

    def test_every_tool_has_annotations(self):
        for tool in server.TOOLS:
            with self.subTest(tool=tool["name"]):
                self.assertIn("annotations", tool)
                self.assertIsInstance(tool["annotations"], dict)

    def test_every_tool_is_read_only(self):
        # Every maven-mcp tool queries — none mutates the user's project or
        # any remote — so readOnlyHint is uniformly True.
        for tool in server.TOOLS:
            with self.subTest(tool=tool["name"]):
                self.assertIs(tool["annotations"].get("readOnlyHint"), True)

    def test_catalog_entry_is_the_only_closed_world_tool(self):
        # catalog_entry does pure local TOML generation/validation — no
        # network call anywhere in generate_catalog_entry/validate_catalog.
        # Every other tool reaches an external repo/registry/API.
        for tool in server.TOOLS:
            with self.subTest(tool=tool["name"]):
                expected_open_world = tool["name"] != "catalog_entry"
                self.assertIs(tool["annotations"].get("openWorldHint"), expected_open_world)

    def test_no_tool_sets_destructive_or_idempotent_hint(self):
        # Both are documented (ToolAnnotations, MCP schema) as "meaningful
        # only when readOnlyHint == false" — since every tool here is
        # readOnlyHint: true, setting either would be noise, not signal.
        for tool in server.TOOLS:
            with self.subTest(tool=tool["name"]):
                self.assertNotIn("destructiveHint", tool["annotations"])
                self.assertNotIn("idempotentHint", tool["annotations"])


class OutputSchemaWellFormedTest(unittest.TestCase):
    """Presence/shape of outputSchema, and the TOOLS_WITH_OUTPUT_SCHEMA index."""

    def test_every_tool_is_accounted_for(self):
        # Every tool is EITHER in the with-schema set XOR the deliberate
        # omission list above -- catches an accidental silent addition or
        # removal on either side as this list evolves.
        all_names = {t["name"] for t in server.TOOLS}
        self.assertEqual(_TOOLS_WITHOUT_OUTPUT_SCHEMA | server.TOOLS_WITH_OUTPUT_SCHEMA, all_names)
        self.assertEqual(_TOOLS_WITHOUT_OUTPUT_SCHEMA & server.TOOLS_WITH_OUTPUT_SCHEMA, set())

    def test_tools_with_output_schema_matches_declared_set(self):
        declared = {t["name"] for t in server.TOOLS if "outputSchema" in t}
        self.assertEqual(declared, server.TOOLS_WITH_OUTPUT_SCHEMA)

    def test_each_output_schema_is_a_well_formed_object_schema(self):
        for tool in server.TOOLS:
            if tool["name"] not in server.TOOLS_WITH_OUTPUT_SCHEMA:
                continue
            with self.subTest(tool=tool["name"]):
                schema = tool["outputSchema"]
                self.assertIsInstance(schema, dict)
                self.assertEqual(schema.get("type"), "object")
                self.assertIsInstance(schema.get("properties"), dict)
                self.assertTrue(schema["properties"], "outputSchema.properties must not be empty")

    def test_no_schema_tools_have_no_output_schema_key(self):
        for tool in server.TOOLS:
            if tool["name"] in _TOOLS_WITHOUT_OUTPUT_SCHEMA:
                with self.subTest(tool=tool["name"]):
                    self.assertNotIn("outputSchema", tool)


# One realistic success-path fixture per outputSchema tool -- each is checked
# both directly against the schema (below) and round-tripped through the real
# tools/call dispatcher (StructuredContentRoundTripTest) so the wiring itself
# (structuredContent === content[0].text JSON) is exercised too, not just the
# schema shape in isolation.
_FIXTURES = {
    "get_latest_version": {
        "groupId": "com.squareup.okhttp3",
        "artifactId": "okhttp",
        "latestVersion": "4.12.0",
        "stability": "stable",
        "allVersionsCount": 42,
        "line": "release",
        "status": "exists",
        "availableLines": [{"line": "release", "version": "4.12.0"}],
        "resolvedFrom": {"url": "https://repo1.maven.org/maven2/", "scope": "dependency", "viaPublicFallback": False},
    },
    "check_version_exists": {
        "groupId": "com.squareup.okhttp3",
        "artifactId": "okhttp",
        "version": "4.12.0",
        "exists": True,
        "existenceStatus": "exists",
        "stability": "STABLE",
        "repository": "central",
        "resolvedFrom": {"url": "https://repo1.maven.org/maven2/", "scope": "dependency", "viaPublicFallback": False},
    },
    "check_multiple_dependencies": {
        "results": [
            {
                "groupId": "com.squareup.okhttp3", "artifactId": "okhttp",
                "latestVersion": "4.12.0", "stability": "stable",
                "resolvedFrom": {"url": "https://repo1.maven.org/maven2/", "scope": "dependency", "viaPublicFallback": False},
            },
            {"groupId": "com.example", "artifactId": "nope", "error": "No version found"},
        ],
    },
    "compare_dependency_versions": {
        "results": [
            {
                "groupId": "com.squareup.okhttp3", "artifactId": "okhttp",
                "currentVersion": "3.0.0",
                "currentLine": "release",
                "currentStability": "stable",
                "candidates": [{
                    "version": "4.12.0",
                    "line": "release",
                    "stability": "stable",
                    "distance": "major",
                }],
            },
        ],
        "summary": {"total": 1},
    },
    "expand_bom": {
        "groupId": "org.springframework.boot", "artifactId": "spring-boot-dependencies", "version": "3.2.0",
        "managed": [{"groupId": "com.fasterxml.jackson.core", "artifactId": "jackson-databind", "version": "2.15.3"}],
    },
    "get_transitive_graph": {
        "groupId": "com.example", "artifactId": "app", "version": "1.0",
        "nodes": [{"groupId": "com.example", "artifactId": "app", "version": "1.0"}],
        "edges": [{"from": 0, "to": 0}],
        "partial": False, "truncated": False,
    },
    "get_vulnerability_paths": {
        "groupId": "com.example", "artifactId": "app", "version": "1.0",
        "vulnerabilityPaths": [
            {
                "vulnerableNode": {"groupId": "com.example", "artifactId": "vulnerable-lib", "version": "1.0"},
                "path": [
                    {"groupId": "com.example", "artifactId": "app", "version": "1.0"},
                    {"groupId": "com.example", "artifactId": "vulnerable-lib", "version": "1.0"},
                ],
                "vulnerabilities": [
                    {"id": "GHSA-xxxx-yyyy-zzzz", "summary": "desc", "url": "https://example.com", "malicious": False, "severity": "HIGH", "fixedVersion": "1.1"},
                ],
            },
        ],
        "partial": False, "truncated": False,
    },
    "detect_dependency_conflicts": {
        "buildSystem": "gradle", "strategy": "highest-wins",
        "conflicts": [
            {
                "groupId": "com.example", "artifactId": "shared-lib", "versions": ["1.0", "1.1"],
                "resolvedTo": "1.1", "strategy": "highest-wins", "risk": "low",
                "sources": [{"version": "1.0", "via": ["root"], "minDepth": 1}],
            },
        ],
        "scannedRoots": 1, "graphsFetched": 1, "graphsFailed": 0, "partial": False, "errors": [], "notes": [],
    },
    "check_version_compatibility": {
        "compatible": False,
        "conflicts": [
            {
                "kind": "agp_gradle",
                "requested": {"agp": "8.0", "gradle": "7.0"},
                "expected": {"minGradle": "8.0"},
                "suggestion": {"agp": "8.0", "gradle": "8.0", "jdk": 17},
                "reference": "https://developer.android.com/build/releases/about-agp",
            },
        ],
        "notes": [],
    },
    "get_dependency_vulnerabilities": {
        "results": [
            {
                "groupId": "com.example", "artifactId": "vulnerable-lib", "version": "1.0",
                "vulnerabilities": [
                    {"id": "GHSA-xxxx-yyyy-zzzz", "summary": "desc", "url": None, "malicious": False},
                ],
                "vulnerabilityCount": 1,
                "safeUpgrade": {
                    "version": "1.1", "fixesAllKnown": True, "verification": "checked",
                    "connectable": True, "remainingAdvisories": [], "newAdvisories": [],
                },
            },
        ],
    },
    "get_dependency_license": {
        "results": [
            {
                "groupId": "com.squareup.okhttp3", "artifactId": "okhttp", "version": "4.12.0",
                "spdxId": "Apache-2.0", "name": "Apache-2.0", "url": "https://www.apache.org/licenses/LICENSE-2.0",
                "category": "permissive", "notes": "Permissive license.", "source": "pom",
            },
        ],
    },
    "check_license_compliance": {
        "policy": {"disallow": ["strong-copyleft", "network-copyleft", "proprietary"]},
        "summary": {
            "total": 1,
            "byVerdict": {"ok": 1, "review": 0, "violation": 0},
            "byCategory": {"permissive": 1},
            "violationCount": 0,
            "reviewCount": 0,
        },
        "results": [
            {
                "groupId": "com.example", "artifactId": "app", "version": "1.0",
                "license": "Apache-2.0", "licenses": ["Apache-2.0"], "category": "permissive",
                "viaTransitive": False, "relation": "SELF", "verdict": "ok", "reason": "permissive license",
                "root": {"groupId": "com.example", "artifactId": "app", "version": "1.0"}, "source": "pom",
            },
        ],
        "partial": False, "notes": [],
    },
    "verify_coordinates": {
        "results": [
            {
                "groupId": "com.squareup.okhttp3", "artifactId": "okhttp", "version": "4.12.0",
                "existenceStatus": "exists", "gaExists": True, "gavExists": True, "stability": "STABLE",
                "repository": "central", "likelyHallucination": False,
                "typosquatRisk": {"signal": False, "reasons": [], "versionCount": 60},
            },
            {
                "groupId": "com.example", "artifactId": "totally-made-up-lib",
                "existenceStatus": "absent", "gaExists": False, "likelyHallucination": True,
                "suggestions": [{"groupId": "com.example", "artifactId": "real-lib", "score": 0.9, "versionCount": 10}],
            },
        ],
    },
    "get_dependency_changes": {
        "groupId": "io.ktor",
        "artifactId": "ktor-core",
        "fromVersion": "1.0.0",
        "toVersion": "2.0.0",
        "retrievalStatus": "complete",
        "changes": [{
            "version": "2.0.0",
            "body": "Shipped",
            "provider": "github-changelog",
            "releaseUrl": "https://github.com/ktorio/ktor/blob/main/CHANGELOG.md",
        }],
        "repositoryUrl": "https://github.com/ktorio/ktor",
        "resolvedFrom": {"url": "https://repo1.maven.org/maven2/", "scope": "dependency", "viaPublicFallback": True},
        "changelogUrl": "https://github.com/ktorio/ktor/blob/main/CHANGELOG.md",
    },
    "scan_project_dependencies": {
        "buildSystem": "maven",
        "dependencies": [{
            "groupId": "com.example",
            "artifactId": "lib",
            "version": "1.2.3",
            "configuration": "implementation",
            "module": None,
            "source": "pom.xml",
            "sourceKind": "module-direct",
        }],
        "deadRepositoryHints": [],
    },
    "get_dependency_health": {
        "results": [{
            "groupId": "com.squareup.okhttp3",
            "artifactId": "okhttp",
            "versionCount": 40,
            "repository": {"owner": "square", "repo": "okhttp", "url": "https://github.com/square/okhttp"},
            "scm": {"url": "https://github.com/square/okhttp", "host": "github"},
            "github": {
                "stars": 10,
                "forks": 2,
                "openIssues": 1,
                "archived": False,
                "ownerType": "Organization",
                "lastCommit": "2024-01-01T00:00:00Z",
                "lastRelease": "2024-01-01T00:00:00Z",
                "releaseCount": 1,
                "releaseCadenceDays": None,
                "license": "Apache-2.0",
                "createdAt": "2012-01-01T00:00:00Z",
                "issues": {"open": 1, "closed": 2},
            },
            "signals": [],
            "latestVersion": "4.12.0",
            "stability": "STABLE",
            "lastPublishedToMaven": "20240101",
            "resolvedFrom": {"url": "https://repo1.maven.org/maven2/", "scope": "dependency", "viaPublicFallback": True},
            "scorecard": {"overallScore": 8.1, "date": "2024-01-01", "checks": [], "generatedBy": "OpenSSF"},
        }],
    },
    "search_artifacts": {
        "results": [{
            "groupId": "com.squareup.okhttp3",
            "artifactId": "okhttp",
            "indexLatest": "4.12.0",
            "versionCount": 40,
        }],
        "searchBackend": "central",
        "truncated": False,
    },
    "audit_project_dependencies": {
        "buildSystem": "maven",
        "dependencies": [{
            "groupId": "com.example",
            "artifactId": "lib",
            "currentVersion": "1.2.3",
            "currentLine": "release",
            "currentStability": "stable",
            "candidates": [{
                "version": "1.3.0",
                "line": "release",
                "stability": "stable",
                "distance": "minor",
            }],
            "source": {"kind": "module-direct", "file": "pom.xml", "module": None},
            "usages": [{"module": None, "configuration": "implementation"}],
            "module": None,
            "configuration": "implementation",
            "repositoryErrors": [{
                "url": "https://nexus.example.com/m2",
                "message": "auth required for https://nexus.example.com/m2 (HTTP 401)",
                "status": 401,
            }],
            "warnings": ["declared repo https://nexus.example.com/m2 returned 401"],
            "vulnerabilities": [],
            "incompleteChecks": ["versions", "vulnerabilities"],
            "capabilityUnavailable": "invalid_response",
        }],
        "partial": True,
        "capabilityUnavailable": "invalid_response",
        "summary": {
            "total": 1, "upgradeable": 1, "vulnerable": 0,
            "incomplete": 1, "incompleteChecks": 2, "advisoriesWithoutDetails": 0, "disabledChecks": ["licenses"],
        },
    },
    "catalog_entry": {
        "alias": "okhttp",
        "accessor": "libs.okhttp",
        "entry": {"section": "libraries", "alias": "okhttp"},
        "suggestedDiff": "[libraries]\n",
        "violations": [],
        "catalogPath": "gradle/libs.versions.toml",
        "notes": ["apply manually"],
    },
    "get_eol_status": {
        "results": [
            {
                "product": "gradle", "requestedVersion": "8.5", "cycle": "8",
                "isEol": False, "eolDate": None, "isMaintained": True, "isLts": False, "latestInCycle": "8.10",
            },
            {"product": "kotlin", "requestedVersion": "9.9.9", "error": "no matching release cycle found for version '9.9.9'"},
        ],
    },
    "compare_upgrade_closure": {
        "graphSource": "pom",
        "advisory": "info",
        "partial": False,
        "diffReliable": True,
        "upgrades": [{
            "groupId": "com.squareup.okhttp3",
            "artifactId": "okhttp",
            "fromVersion": "4.9.3",
            "toVersion": "4.12.0",
        }],
        "summary": {"added": 1, "changed": 0, "removed": 0, "unchanged": 0},
        "dependencies": {
            "added": [{
                "groupId": "com.example",
                "artifactId": "extra",
                "versions": ["1.0.0"],
            }],
            "changed": [],
            "removed": [],
        },
        "vulnerabilities": {
            "introduced": [],
            "remaining": [],
            "fixed": [],
            "uncompared": [],
        },
        "targets": [{
            "groupId": "com.squareup.okhttp3",
            "artifactId": "okhttp",
            "fromVersion": "4.9.3",
            "toVersion": "4.12.0",
            "vulnerabilities": [],
        }],
        "notes": [
            "The closure added, changed, or removed coordinates.",
            "Graphs are resolved per root in isolation from published POMs — not a full Maven/Gradle project resolve.",
        ],
    },
    "get_aar_sdk_requirements": {
        "groupId": "androidx.core",
        "artifactId": "core-ktx",
        "version": "1.19.1",
        "requiresCompileSdk": 37,
        "requiresMinSdk": 24,
        "projectCompileSdk": 36,
        "projectMinSdk": 23,
        "note": "project SDK is not a literal integer",
    },
}


class StructuredContentRoundTripTest(unittest.TestCase):
    """Fixtures both validate directly AND round-trip through the real dispatcher."""

    def test_fixtures_cover_every_output_schema_tool(self):
        self.assertEqual(set(_FIXTURES.keys()), server.TOOLS_WITH_OUTPUT_SCHEMA)

    def test_fixture_validates_directly_against_its_schema(self):
        tools_by_name = {t["name"]: t for t in server.TOOLS}
        for tool_name, fixture in _FIXTURES.items():
            with self.subTest(tool=tool_name):
                schema = tools_by_name[tool_name]["outputSchema"]
                validate_against_schema(fixture, schema)

    def test_structured_content_round_trips_through_dispatch(self):
        for tool_name, fixture in _FIXTURES.items():
            with self.subTest(tool=tool_name):

                def _fake_handler(_arguments, _fixture=fixture):
                    return dict(_fixture)

                with unittest.mock.patch.dict(server.TOOL_HANDLERS, {tool_name: _fake_handler}):
                    msg = {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        # Real dispatch runs a required-argument PRE-CHECK against
                        # the tool's own inputSchema before the (fake) handler is
                        # ever invoked -- placeholder args must satisfy it, or
                        # this only tests the -32602 path, not the real one.
                        "params": {"name": tool_name, "arguments": _minimal_valid_arguments(tool_name)},
                    }
                    response = server._dispatch_message(msg)
                result = response["result"]
                self.assertNotIn("isError", result)
                self.assertEqual(result["structuredContent"], fixture)
                # The text content must be exactly the same object, serialized —
                # never a second, independently-built representation.
                self.assertEqual(json.loads(result["content"][0]["text"]), fixture)
                # And it must independently validate against the declared schema
                # too, not just equal the fixture (guards against a schema that
                # would have rejected its own tool's real output).
                tool = next(t for t in server.TOOLS if t["name"] == tool_name)
                validate_against_schema(result["structuredContent"], tool["outputSchema"])

    def test_check_version_exists_false_branch_validates_too(self):
        # Every branch identifies the status. Unknown omits the boolean.
        fixture = {
            "groupId": "com.example", "artifactId": "nope", "version": "9.9.9",
            "exists": False, "existenceStatus": "absent",
        }
        tool = next(t for t in server.TOOLS if t["name"] == "check_version_exists")
        schema = tool["outputSchema"]
        self.assertNotIn("exists", schema["required"])
        self.assertIn("existenceStatus", schema["required"])
        self.assertNotIn("error", schema["required"])
        validate_against_schema(fixture, schema)

    def test_check_version_exists_unknown_branch_validates_without_exists(self):
        fixture = {
            "groupId": "com.example",
            "artifactId": "lib",
            "version": "1.2.3",
            "existenceStatus": "unknown",
            "error": "HTTP 500 from Maven Central",
        }
        tool = next(t for t in server.TOOLS if t["name"] == "check_version_exists")
        schema = tool["outputSchema"]
        self.assertEqual(schema["properties"]["existenceStatus"]["enum"], ["exists", "absent", "unknown"])
        self.assertNotIn("additionalProperties", schema)
        validate_against_schema(fixture, schema)
        self.assertIn("existenceStatus unknown plus error", tool["description"])


def _metadata_xml(versions):
    body = "".join(f"<version>{v}</version>" for v in versions)
    return (
        f"<metadata><versioning><latest>{versions[-1]}</latest><release>{versions[-1]}</release>"
        f"<versions>{body}</versions>"
        f"<lastUpdated>20240101000000</lastUpdated></versioning></metadata>"
    ).encode()


_RELOCATION = (
    "<distributionManagement><relocation><groupId>new.group</groupId>"
    "</relocation></distributionManagement>"
)


class RealHandlerOutputSchemaTest(unittest.TestCase):
    """Schema properties are a subset of the dict the shipped handler returns,
    and tools/call copies that dict into structuredContent."""

    def setUp(self):
        cache = temp_cache_dir()
        cache.__enter__()
        self.addCleanup(cache.__exit__, None, None, None)

    def _dispatch(self, name, arguments, *, other_responses=()):
        response = server._dispatch_message({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
        self.assertNotIn("error", response)
        result = response["result"]
        self.assertNotIn("isError", result)
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(result["structuredContent"], payload)
        tool = next(t for t in server.TOOLS if t["name"] == name)
        # Maven management and Gradle provenance are mutually exclusive,
        # including inside dependencies and usages.
        responses = [payload, *other_responses]
        for sample in responses:
            validate_against_schema(sample, tool["outputSchema"])
        observed = _observed_shape(responses)
        _assert_schema_properties_subset(observed, tool["outputSchema"])
        return payload

    def _gradle_response(self, handler):
        files = {
            "gradle/libs.versions.toml": '[libraries]\nbom = { module = "g:bom", version = "1" }\n',
            "build.gradle.kts": (
                'dependencies {\n  implementation(platform(libs.bom))\n  implementation("g:lib")\n}'
            ),
        }
        deps = [{
            "groupId": "g", "artifactId": artifact, "version": "1.0",
            "usages": [{"module": None, "configuration": "runtimeClasspath"}],
        } for artifact in ("bom", "lib")]
        with temp_project(files) as root, mock_gradle_resolve(deps), unittest.mock.patch.object(
            server, "fetch_metadata", return_value={"versions": ["1.0"]},
        ), unittest.mock.patch.object(server, "check_relocation", return_value=None):
            write_fake_gradlew(root)
            args = {"projectPath": root}
            if handler is server.handle_audit_project_dependencies:
                args["includeVulnerabilities"] = False
            return handler(args)

    def _failed_gradle_response(self, handler):
        files = {
            "gradle/libs.versions.toml": '[libraries]\nlib = { module = "g:lib", version = "1" }\n',
            "build.gradle.kts": "",
        }
        with temp_project(files) as root, mock_gradle_resolve(
            [], errors=["Gradle init-script invocation exited with code 1"],
            notes=["All Gradle dependency tasks failed."],
        ), unittest.mock.patch.object(server, "fetch_metadata", side_effect=ValueError("lookup failed")):
            write_fake_gradlew(root)
            args = {"projectPath": root}
            if handler is server.handle_audit_project_dependencies:
                args["includeVulnerabilities"] = False
            return handler(args)

    def _managed_response(self, handler):
        def managed(artifact, kind=""):
            return (
                "<dependencyManagement><dependencies><dependency>"
                f"<groupId>com.example</groupId><artifactId>{artifact}</artifactId>"
                f"<version>1.2.3</version>{kind}</dependency></dependencies></dependencyManagement>"
            )

        imported = "<type>pom</type><scope>import</scope>"
        variant = "<type>test-jar</type><classifier>fixtures</classifier>"
        pom = (
            f"<project>{managed('lib', imported)}"
            "<dependencies><dependency><groupId>com.example</groupId><artifactId>app</artifactId>"
            f"{variant}</dependency></dependencies></project>"
        )
        responses = [
            f"<project>{_RELOCATION}{managed('nested', imported)}</project>",
            f"<project>{_RELOCATION}{managed('app', variant)}</project>",
        ]
        with temp_project({"pom.xml": pom}) as root, unittest.mock.patch.object(
            server, "locate_pom", side_effect=responses,
        ), unittest.mock.patch.object(
            server, "fetch_metadata", return_value={"versions": ["1.2.3"]},
        ), unittest.mock.patch.object(server, "check_relocation", return_value=None):
            args = {"projectPath": root}
            if handler is server.handle_audit_project_dependencies:
                args["includeVulnerabilities"] = False
            return handler(args)

    def test_get_dependency_changes(self):
        markdown = "## [2.0.0]\n\nShipped the thing\n"
        payload = {
            "encoding": "base64",
            "content": base64.b64encode(markdown.encode()).decode("ascii"),
            "html_url": "https://github.com/ktorio/ktor/blob/main/CHANGELOG.md",
        }
        pom = (
            '<?xml version="1.0"?><project><scm>'
            f"<url>https://github.com/ktorio/ktor</url></scm>{_RELOCATION}</project>"
        )
        nexus = "https://nexus.example.com/m2"
        # Declared 401 then Central 200, so the real return carries both
        # repositoryErrors and warnings. 401 is not retried.
        responses = [
            http_error(nexus, 401, "Unauthorized"),
            http_error(nexus, 401, "Unauthorized"),
            (200, pom.encode()),
            (200, b"[]"),
            (200, json.dumps({"default_branch": "main"}).encode()),
            (200, json.dumps(payload).encode()),
        ]
        files = {
            "settings.gradle.kts": (
                "dependencyResolutionManagement { repositories { "
                'maven { url = uri("%s") }; mavenCentral() } }' % nexus
            ),
        }
        with temp_project(files) as root, unittest.mock.patch.dict(
            os.environ, {"MAVEN_MCP_PUBLIC_FALLBACK": "on"}
        ), unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen(responses)
        ):
            server._file_cache.set(
                server._metadata_url(server.MAVEN_CENTRAL_URL, "io.ktor", "ktor-core"),
                200, _metadata_xml(["1.0.0", "2.0.0"]),
            )
            args = {
                "groupId": "io.ktor",
                "artifactId": "ktor-core",
                "fromVersion": "1.0.0",
                "toVersion": "2.0.0",
                "projectPath": root,
            }
            with unittest.mock.patch.object(
                server, "fetch_metadata", return_value={"versions": ["2.0.0"]},
            ), unittest.mock.patch.object(server, "_external_capability", return_value="offline"):
                offline = server.handle_get_dependency_changes(args)
                empty = server.handle_get_dependency_changes({**args, "fromVersion": "2.0.0"})
            out = self._dispatch("get_dependency_changes", args, other_responses=[empty, offline])
        self.assertEqual(out["retrievalStatus"], "partial")
        self.assertEqual(out["changes"][0]["provider"], "github-changelog")
        self.assertEqual(out["changes"][0]["body"], "Shipped the thing")
        self.assertIn("changelogUrl", out)

    def test_scan_project_dependencies(self):
        gradle = self._gradle_response(server.handle_scan_project_dependencies)
        failed = self._failed_gradle_response(server.handle_scan_project_dependencies)
        managed = self._managed_response(server.handle_scan_project_dependencies)
        pom = (
            "<project><profiles><profile><id>ci</id></profile></profiles>"
            "<parent><groupId>com.example</groupId><artifactId>base</artifactId>"
            "<version>1</version><relativePath/></parent>"
            "<groupId>com.example</groupId><artifactId>app</artifactId><version>1</version>"
            "<dependencyManagement><dependencies><dependency>"
            "<groupId>com.example</groupId><artifactId>lib</artifactId>"
            "<version>1.2.3</version></dependency></dependencies></dependencyManagement>"
            "<dependencies><dependency><groupId>com.example</groupId><artifactId>lib</artifactId>"
            "</dependency></dependencies></project>"
        )
        server._file_cache.set(
            server._pom_url(server.MAVEN_CENTRAL_URL, "com.example", "base", "1"),
            200, b"<project><groupId>com.example</groupId><artifactId>base</artifactId>"
                 b"<version>1</version></project>",
        )
        with temp_project({"pom.xml": pom}) as root, unittest.mock.patch.object(
            server, "build_resolution_context", return_value=empty_ctx()
        ), unittest.mock.patch.object(server, "locate_pom", side_effect=server.fetch_pom):
            out = self._dispatch("scan_project_dependencies", {"projectPath": root}, other_responses=[gradle, managed, failed])
        self.assertEqual(out["buildSystem"], "maven")
        self.assertEqual(out["dependencies"][0]["artifactId"], "lib")

    def test_check_version_compatibility_cached_spring_boot_bom(self):
        pom = b"""<project><groupId>org.springframework.boot</groupId>
          <artifactId>spring-boot-dependencies</artifactId><version>3.2.0</version>
          <distributionManagement><relocation><artifactId>new-bom</artifactId>
          </relocation></distributionManagement>
          <dependencyManagement><dependencies><dependency><groupId>test</groupId>
          <artifactId>library</artifactId><version>1.0</version></dependency>
          </dependencies></dependencyManagement></project>"""
        args = {
            "springBoot": "3.2.0",
            "dependencies": [{"groupId": "test", "artifactId": "library", "version": "2.0"}],
        }
        with unittest.mock.patch.object(server, "build_resolution_context", return_value=empty_ctx()), \
                unittest.mock.patch.object(server, "http_get", return_value=(200, pom)) as request:
            live = server.handle_check_version_compatibility(args)
            warm = self._dispatch("check_version_compatibility", args, other_responses=[live])
        request.assert_called_once()
        self.assertNotIn("observedAt", live)
        self.assertFalse(warm["compatible"])
        self.assertEqual(warm["relocations"][0]["relocatedTo"]["artifactId"], "new-bom")
        self.assertTrue(warm.pop("observedAt").endswith("Z"))
        self.assertEqual(warm, live)
        local = server.handle_check_version_compatibility({"android": {"agp": "8.0", "gradle": "7.0"}})
        self.assertNotIn("observedAt", local)

    def test_search_artifacts(self):
        solr = {
            "response": {"docs": [{
                "g": "com.squareup.okhttp3",
                "a": "okhttp",
                "latestVersion": "4.12.0",
                "versionCount": 40,
            }]},
        }
        with temp_project({}) as root, unittest.mock.patch(
            "urllib.request.urlopen", side_effect=mock_urlopen([(200, json.dumps(solr).encode())])
        ):
            args = {"query": "okhttp", "projectPath": root}
            with unittest.mock.patch.object(server, "http_get_cached", return_value=(403, b"")):
                blocked = server.handle_search_artifacts(args)
            with unittest.mock.patch.dict(os.environ, {"MAVEN_MCP_OFFLINE": "1"}):
                offline = server.handle_search_artifacts({**args, "repositoryType": "central"})
            live = server.handle_search_artifacts(args)
            self.assertNotIn("observedAt", live)
            out = self._dispatch("search_artifacts", args, other_responses=[blocked, offline, live])
        self.assertEqual(out["searchBackend"], "central")
        self.assertEqual(out["results"][0]["artifactId"], "okhttp")

    def test_get_dependency_health(self):
        pom = (
            '<?xml version="1.0"?><project>'
            f"{_RELOCATION}<scm><url>https://github.com/square/okhttp</url></scm>"
            "<licenses><license><name>Apache-2.0</name></license></licenses>"
            "</project>"
        )
        metadata = {
            "versions": ["4.12.0"],
            "lastUpdated": "20240101",
            "published": [{
                "authority": "published", "repository": server.MAVEN_CENTRAL_URL,
                "latest": "4.12.0", "release": "4.12.0",
            }],
            "_versionSources": {
                "4.12.0": [{
                    "url": server.MAVEN_CENTRAL_URL,
                    "scope": "dependency",
                    "is_public_fallback": False,
                    "name": "Maven Central",
                }],
            },
            "_repositoryErrors": [{
                "url": "https://nexus.example.com/m2",
                "message": "auth required for https://nexus.example.com/m2 (HTTP 401)",
                "status": 401,
                "is_public_fallback": False,
            }],
        }
        repo = {
            "stargazers_count": 10,
            "forks_count": 2,
            "open_issues_count": 1,
            "archived": False,
            "owner": {"login": "square", "type": "Organization"},
            "pushed_at": "2024-06-01T00:00:00Z",
            "created_at": "2012-01-01T00:00:00Z",
            "license": {"spdx_id": "Apache-2.0"},
        }
        marker_pom = (
            b"<project><dependencies><dependency>"
            b"<groupId>com.squareup.okhttp3</groupId><artifactId>okhttp</artifactId>"
            b"<version>4.12.0</version></dependency></dependencies></project>"
        )
        for plugin, status in (("example", 200), ("missing", 404)):
            server._file_cache.set(
                server._pom_url(server.GRADLE_PLUGIN_PORTAL_URL, plugin, plugin + ".gradle.plugin", "1"),
                status, marker_pom if status == 200 else b"",
            )

        with temp_project({}) as root, unittest.mock.patch.object(
            server, "fetch_metadata", return_value=metadata
        ), unittest.mock.patch.object(
            server, "fetch_depsdev_scorecard",
            return_value={"ok": True, "scorecard": {
                "overallScore": 8.1, "date": "2024-01-01", "checks": [], "generatedBy": "OpenSSF",
            }},
        ), unittest.mock.patch.object(
            server, "gh_fetch_repo", return_value=repo
        ), unittest.mock.patch.object(
            server, "gh_fetch_releases",
            return_value=[{"published_at": "2024-01-01T00:00:00Z", "tag_name": "4.12.0"}],
        ), unittest.mock.patch.object(
            server, "gh_fetch_issue_stats",
            return_value={"open": 1, "closed": 2, "closeRatio": 0.6, "medianDaysToClose": 4},
        ), unittest.mock.patch.object(
            server, "gh_fetch_user", return_value={"public_repos": 3, "created_at": "2011-01-01T00:00:00Z"}
        ):
            server._file_cache.set(
                server._pom_url(server.MAVEN_CENTRAL_URL, "com.squareup.okhttp3", "okhttp", "4.12.0"),
                200, pom.encode(),
            )
            out = self._dispatch("get_dependency_health", {
                "dependencies": [
                    {"groupId": "com.squareup.okhttp3", "artifactId": "okhttp", "version": "4.12.0"},
                    {"groupId": "example", "artifactId": "example.gradle.plugin", "version": "1"},
                    {"groupId": "missing", "artifactId": "missing.gradle.plugin", "version": "1"},
                ],
                "projectPath": root,
            })
        self.assertEqual(out["results"][0]["github"]["stars"], 10)
        self.assertEqual(out["results"][0]["scorecard"]["generatedBy"], "OpenSSF")
        self.assertEqual(out["results"][1]["resolvedImplementation"]["version"], "4.12.0")
        self.assertEqual(out["results"][2]["implementationStatus"], "unknown")

    def test_audit_project_dependencies(self):
        gradle = self._gradle_response(server.handle_audit_project_dependencies)
        failed = self._failed_gradle_response(server.handle_audit_project_dependencies)
        self.assertEqual(failed["dependencies"][0]["error"], "lookup failed")
        managed = self._managed_response(server.handle_audit_project_dependencies)
        pom = (
            "<project>"
            "<profiles><profile><id>ci</id></profile></profiles>"
            "<groupId>com.example</groupId><artifactId>app</artifactId><version>1</version>"
            "<repositories><repository><id>nexus</id>"
            "<url>https://nexus.example.com/m2</url></repository>"
            f"<repository><id>central</id><url>{server.MAVEN_CENTRAL_URL}</url></repository></repositories>"
            "<dependencyManagement><dependencies><dependency>"
            "<groupId>com.example</groupId><artifactId>lib</artifactId>"
            "<version>1.2.3</version></dependency></dependencies></dependencyManagement>"
            "<dependencies><dependency><groupId>com.example</groupId><artifactId>lib</artifactId>"
            "</dependency>"
            "<dependency><groupId>example</groupId><artifactId>example.gradle.plugin</artifactId>"
            "<version>1.2.3</version></dependency></dependencies></project>"
        )
        osv = [{
            "capabilityUnavailable": "truncated",
            "vulnerabilities": [{
                "id": "GHSA-test",
                "detailsUnavailable": "cap",
                "malicious": False,
            }],
        }, {"vulnerabilities": []}]
        # Declared 401 plus a Central-only newer version. Relocation is read
        # from the Central POM. There is no single selected version, so the
        # item carries repositoryErrors, warnings, and relocatedTo.
        relocation = (
            "<project><distributionManagement><relocation>"
            "<groupId>com.example</groupId><artifactId>lib-new</artifactId>"
            "<version>1.2.3</version>"
            "</relocation></distributionManagement>"
            "<licenses><license><name>Apache-2.0</name></license></licenses></project>"
        ).encode()
        responses = [
            http_error("https://nexus.example.com/m2", 401, "Unauthorized"),
            http_error("https://nexus.example.com/m2", 401, "Unauthorized"),
            (200, relocation),
        ] * 2  # Metadata and POM are also read for the license report.
        library_request = mock_urlopen(responses)

        def audit_request(request, *args, **kwargs):
            if ".gradle.plugin/" not in request.full_url:
                return library_request(request, *args, **kwargs)
            if request.full_url.endswith("maven-metadata.xml"):
                return mock_urlopen((200, _metadata_xml(["1.2.3", "1.3.0"])))(request)
            marker = (
                b"<project><licenses><license><name>Apache-2.0</name></license></licenses>"
                b"<dependencies><dependency><groupId>example</groupId>"
                b"<artifactId>impl</artifactId><version>8</version></dependency></dependencies></project>"
            )
            return mock_urlopen((200, marker))(request)

        with temp_project({"pom.xml": pom}) as root, unittest.mock.patch.dict(
            os.environ, {"MAVEN_MCP_PUBLIC_FALLBACK": "on"}
        ), unittest.mock.patch(
            "urllib.request.urlopen", side_effect=audit_request,
        ), unittest.mock.patch.object(
            server, "query_osv_batch", return_value=osv
        ):
            server._file_cache.set(
                server._metadata_url(server.MAVEN_CENTRAL_URL, "com.example", "lib"),
                200, _metadata_xml(["1.2.3", "1.3.0"]),
            )
            out = self._dispatch("audit_project_dependencies", {
                "projectPath": root, "onlyIssues": True, "includeLicenses": True,
            }, other_responses=[gradle, managed, failed])
        self.assertEqual(out["summary"]["total"], 2)
        self.assertEqual(out["dependencies"][1]["resolvedImplementation"]["version"], "8")
        self.assertEqual(out["summary"]["incompleteChecks"], 2)
        self.assertEqual(out["summary"]["advisoriesWithoutDetails"], 1)
        self.assertEqual(out["dependencies"][0]["vulnerabilities"][0]["id"], "GHSA-test")

    def test_catalog_entry(self):
        out = self._dispatch("catalog_entry", {
            "mode": "generate",
            "coordinate": {
                "groupId": "com.squareup.okhttp3",
                "artifactId": "okhttp",
                "version": "4.12.0",
            },
        })
        self.assertEqual(out["alias"], "okhttp")
        self.assertIn("violations", out)


if __name__ == "__main__":
    unittest.main()
