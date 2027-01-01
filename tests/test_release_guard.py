"""Release classification, promote refusals, and wheel checks. No network."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import release_guard as rg  # noqa: E402

SHA = "a" * 40
OTHER = "b" * 40
FROZEN_V110 = "1ae5ca62417826ac1af1e40e26fdbf11348a3ed4"
FROZEN_V100 = "02fa8f5a936b85151041de0f0a524db484c6d2a0"
PYPROJECT = """\
[build-system]
requires = ["hatchling>=1.26.3"]
build-backend = "hatchling.build"

[project]
name = "maven-mcp"
version = "1.2.0"
dependencies = []
"""


def _facts(**overrides: object) -> rg.ClassifyFacts:
    values = {
        "sha": SHA,
        "version": "1.2.0",
        "version_on_main": "1.1.0",
        "main_is_ancestor_of_sha": True,
        "sha_is_ancestor_of_main": False,
        "pypi_status": 404,
        "pypi_body": None,
        "tag_object_sha": None,
        "release_exists": False,
    }
    values.update(overrides)
    return rg.ClassifyFacts(**values)  # type: ignore[arg-type]


def _pypi(
    version: str = "1.2.0",
    *,
    license_expression: str = "MIT",
    license_value: object = None,
    requires_python: str = ">=3.9",
    yanked: bool = False,
    files: tuple = ("bdist_wheel", "sdist"),
    omit_license: bool = False,
) -> dict:
    urls = []
    for kind in files:
        filename = "pkg.whl" if kind == "bdist_wheel" else "pkg.tar.gz"
        urls.append(
            {
                "packagetype": kind,
                "filename": filename,
                "yanked": False,
            }
        )
    info = {
        "version": version,
        "license_expression": license_expression,
        "requires_python": requires_python,
        "yanked": yanked,
    }
    if not omit_license:
        info["license"] = license_value
    return {"info": info, "urls": urls}


def _class(facts: rg.ClassifyFacts) -> str:
    try:
        return rg.classify(facts)
    except rg.GuardError as exc:
        if exc.reason != "conflict":
            raise
        return "conflict"


def _green_checks() -> list:
    runs = []
    for index, name in enumerate(rg.REQUIRED_CHECK_NAMES):
        runs.append(
            {
                "name": name,
                "status": "completed",
                "conclusion": "success",
                "started_at": "2024-06-01T00:00:00Z",
                "id": 10 + index,
                "html_url": f"https://example.invalid/checks/{index}",
            }
        )
    return runs


def _spec(facts: rg.ClassifyFacts, **overrides: object) -> rg.GuardSpec:
    values = {
        "github_ref": "refs/heads/main",
        "github_repository": rg.REPO,
        "sha": facts.sha,
        "version": facts.version,
        "object_type": "commit",
        "main_ref_exists": True,
        "develop_ref_exists": True,
        "sha_is_ancestor_of_develop": True,
        "check_versions_sha_ok": True,
        "check_versions_main_ok": True,
        "pyproject_text": PYPROJECT.replace("1.2.0", facts.version.replace("-RC", "rc")),
        "check_runs": _green_checks(),
        "facts": facts,
    }
    values.update(overrides)
    return rg.GuardSpec(**values)  # type: ignore[arg-type]


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=check,
        capture_output=True,
        text=True,
    )


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "release-guard@example.com")
    _git(repo, "config", "user.name", "release-guard")
    _git(repo, "config", "commit.gpgsign", "false")


def _commit(repo: Path, message: str, filename: str = "README.md", body: str = "x\n") -> str:
    path = repo / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    _git(repo, "add", filename)
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def _make_sdist(
    path: Path,
    *,
    version: str = "1.2.3",
    server: bytes = b"print('ok')\n",
    matrix: bytes = b"matrix-bytes",
    extra: dict[str, bytes] | None = None,
    omit: str | None = None,
) -> None:
    root_name = f"maven_mcp-{version}"
    payload = {
        f"{root_name}/PKG-INFO": f"Metadata-Version: 2.1\nVersion: {version}\n".encode(),
        f"{root_name}/LICENSE": b"MIT\n",
        f"{root_name}/README.md": b"Hello release wheel.\n",
        f"{root_name}/pyproject.toml": PYPROJECT.replace("1.2.0", version).encode(),
        f"{root_name}/plugin/server/server.py": server,
        f"{root_name}/plugin/server/compat-matrices.json": matrix,
    }
    if omit:
        del payload[f"{root_name}/{omit}"]
    if extra:
        payload.update(extra)
    with tarfile.open(path, "w:gz") as archive:
        for name, data in payload.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def _make_wheel(
    path: Path,
    *,
    version: str = "1.2.3",
    extra: str = "",
    server: bool = True,
    matrix: bytes = b"matrix-bytes",
    paragraph: str = "Hello release wheel.",
) -> None:
    metadata = (
        "Metadata-Version: 2.1\n"
        "Name: maven-mcp\n"
        f"Version: {version}\n"
        "License-Expression: MIT\n"
        "Requires-Python: >=3.9\n"
        f"{extra}"
        "\n"
        f"{paragraph}\n"
    )
    with zipfile.ZipFile(path, "w") as archive:
        if server:
            archive.writestr("server.py", "print('ok')\n")
        archive.writestr("compat-matrices.json", matrix)
        archive.writestr(f"maven_mcp-{version}.dist-info/METADATA", metadata)


class ClassifyTest(unittest.TestCase):
    def test_noop_bootstrap_does_not_require_version_greater_than_main(self) -> None:
        body = _pypi("1.1.0")
        facts = _facts(
            sha=FROZEN_V110,
            version="1.1.0",
            version_on_main="1.2.0",
            main_is_ancestor_of_sha=False,
            sha_is_ancestor_of_main=True,
            pypi_status=200,
            pypi_body=body,
            tag_object_sha=FROZEN_V110,
            release_exists=True,
        )
        self.assertFalse(rg.version_greater("1.1.0", "1.2.0"))
        self.assertEqual(_class(facts), "noop")

    def test_noop_wins_over_frozen_conflict(self) -> None:
        facts = _facts(
            sha=FROZEN_V110,
            version="1.1.0",
            version_on_main="1.1.0",
            main_is_ancestor_of_sha=False,
            sha_is_ancestor_of_main=True,
            pypi_status=200,
            pypi_body=_pypi("1.1.0"),
            tag_object_sha=FROZEN_V110,
            release_exists=True,
        )
        self.assertEqual(_class(facts), "noop")
        outcome = rg.evaluate(_spec(facts))
        self.assertTrue(outcome.ok)
        self.assertEqual(outcome.klass, "noop")

    def test_frozen_shas_conflict_when_noop_does_not_match(self) -> None:
        for frozen in (FROZEN_V110, FROZEN_V100):
            facts = _facts(
                sha=frozen,
                version="1.2.0",
                pypi_status=404,
                main_is_ancestor_of_sha=True,
                tag_object_sha=None,
                release_exists=False,
            )
            self.assertEqual(_class(facts), "conflict")

    def test_publish_when_404_and_version_is_greater(self) -> None:
        self.assertEqual(_class(_facts()), "publish")

    def test_404_conflicts_when_version_is_not_greater_tag_exists_or_rule4_fails(self) -> None:
        self.assertEqual(
            _class(_facts(version="1.1.0", version_on_main="1.1.0")),
            "conflict",
        )
        self.assertEqual(_class(_facts(tag_object_sha=SHA)), "conflict")
        self.assertEqual(_class(_facts(main_is_ancestor_of_sha=False)), "conflict")
        self.assertEqual(_class(_facts(release_exists=True)), "conflict")

    def test_missing_file_uploads_only_the_absent_name_and_rule4_failure_conflicts(self) -> None:
        wheel_only = _pypi(files=("bdist_wheel",))
        sdist_only = _pypi(files=("sdist",))
        self.assertEqual(
            _class(_facts(pypi_status=200, pypi_body=wheel_only)),
            "missing-file",
        )
        self.assertEqual(
            rg.filenames_to_upload("missing-file", ["pkg.whl", "pkg.tar.gz"], 200, wheel_only),
            ["pkg.tar.gz"],
        )
        self.assertEqual(
            rg.filenames_to_upload("missing-file", ["pkg.whl", "pkg.tar.gz"], 200, sdist_only),
            ["pkg.whl"],
        )
        self.assertEqual(
            _class(_facts(pypi_status=200, pypi_body=wheel_only, main_is_ancestor_of_sha=False)),
            "conflict",
        )
        self.assertEqual(
            _class(_facts(pypi_status=200, pypi_body=wheel_only, tag_object_sha=None)),
            "missing-file",
        )
        self.assertEqual(
            _class(_facts(pypi_status=200, pypi_body=wheel_only, tag_object_sha=SHA)),
            "missing-file",
        )
        self.assertEqual(
            _class(_facts(pypi_status=200, pypi_body=wheel_only, tag_object_sha=OTHER)),
            "conflict",
        )

    def test_frozen_versions_conflict_unless_noop(self) -> None:
        for version in ("1.0.0", "1.1.0"):
            self.assertEqual(
                _class(_facts(version=version, version_on_main="0.9.0")),
                "conflict",
            )
            partial = _pypi(version, files=("bdist_wheel",))
            self.assertEqual(
                _class(_facts(version=version, version_on_main="0.9.0", pypi_status=200, pypi_body=partial)),
                "conflict",
            )
        self.assertEqual(
            _class(
                _facts(
                    sha=FROZEN_V110,
                    version="1.1.0",
                    version_on_main="1.1.0",
                    sha_is_ancestor_of_main=True,
                    pypi_status=200,
                    pypi_body=_pypi("1.1.0"),
                    tag_object_sha=FROZEN_V110,
                    release_exists=True,
                )
            ),
            "noop",
        )
        yanked = _pypi()
        yanked["urls"][0]["yanked"] = True
        self.assertIsNone(rg.file_counts(yanked))
        with self.assertRaises(rg.GuardError) as caught:
            rg.filenames_to_upload("publish", ["pkg.whl", "pkg.tar.gz"], 200, yanked)
        self.assertEqual(caught.exception.reason, "pypi-urls")
        unknown = _pypi()
        unknown["urls"].append({"packagetype": "bdist_egg", "filename": "egg", "yanked": False})
        self.assertIsNone(rg.file_counts(unknown))
        self.assertIsNone(rg.file_counts({"urls": ["nope"]}))

    def test_repair_github_tag_absent_or_equal_and_conflicts(self) -> None:
        body = _pypi()
        self.assertEqual(
            _class(_facts(pypi_status=200, pypi_body=body, tag_object_sha=None)),
            "repair-github",
        )
        self.assertEqual(
            _class(_facts(pypi_status=200, pypi_body=body, tag_object_sha=SHA)),
            "repair-github",
        )
        self.assertEqual(
            rg.filenames_to_upload("repair-github", ["pkg.whl", "pkg.tar.gz"], 200, body),
            [],
        )
        self.assertEqual(
            _class(_facts(pypi_status=200, pypi_body=body, tag_object_sha=OTHER)),
            "conflict",
        )
        self.assertEqual(
            _class(
                _facts(
                    pypi_status=200,
                    pypi_body=body,
                    tag_object_sha=None,
                    main_is_ancestor_of_sha=False,
                )
            ),
            "conflict",
        )

    def test_metadata_mismatch_on_200_is_conflict(self) -> None:
        mismatched = _pypi(license_expression="Apache-2.0")
        self.assertEqual(
            _class(
                _facts(
                    pypi_status=200,
                    pypi_body=mismatched,
                    tag_object_sha=SHA,
                    release_exists=True,
                    sha_is_ancestor_of_main=True,
                    main_is_ancestor_of_sha=True,
                )
            ),
            "conflict",
        )
        self.assertFalse(rg.metadata_matches(_pypi(license_value="MIT"), "1.2.0"))
        self.assertFalse(rg.metadata_matches(_pypi(yanked=True), "1.2.0"))
        self.assertFalse(rg.metadata_matches(_pypi(omit_license=True), "1.2.0"))

    def test_rule4_is_not_a_precondition_for_noop(self) -> None:
        facts = _facts(
            sha=FROZEN_V110,
            version="1.1.0",
            version_on_main="1.1.0",
            main_is_ancestor_of_sha=False,
            sha_is_ancestor_of_main=True,
            pypi_status=200,
            pypi_body=_pypi("1.1.0"),
            tag_object_sha=FROZEN_V110,
            release_exists=True,
        )
        outcome = rg.evaluate(_spec(facts))
        self.assertEqual(outcome.klass, "noop")
        self.assertNotEqual(outcome.reason, "not-ancestor")

    def test_failed_check_versions_stops_before_publish(self) -> None:
        outcome = rg.evaluate(_spec(_facts(), check_versions_sha_ok=False))
        self.assertFalse(outcome.ok)
        self.assertIsNone(outcome.klass)
        self.assertEqual(outcome.reason, "check-versions-sha")

    def test_build_policy_rejects_dependencies_and_other_backends(self) -> None:
        for line in ('build-backend = "local.build"', 'build-backend = "hatchling.build"\nbackend-path = ["."]'):
            changed = PYPROJECT.replace('build-backend = "hatchling.build"', line)
            self.assertEqual(rg.evaluate(_spec(_facts(), pyproject_text=changed)).reason, "build-system")
        with_dep = PYPROJECT.replace("dependencies = []", 'dependencies = ["requests"]')
        outcome = rg.evaluate(_spec(_facts(), pyproject_text=with_dep))
        self.assertEqual(outcome.reason, "dependencies")
        other = PYPROJECT.replace(
            'requires = ["hatchling>=1.26.3"]',
            'requires = ["hatchling>=1.26.3", "setuptools"]',
        )
        outcome = rg.evaluate(_spec(_facts(), pyproject_text=other))
        self.assertEqual(outcome.reason, "build-system")
        hook = PYPROJECT + '\n[tool.hatch.build.hooks.custom]\npath = "x"\n'
        outcome = rg.evaluate(_spec(_facts(), pyproject_text=hook))
        self.assertEqual(outcome.reason, "build-hook")
        target = PYPROJECT + '\n[tool.hatch.build.targets.wheel.hooks.custom]\npath = "x"\n'
        outcome = rg.evaluate(_spec(_facts(), pyproject_text=target))
        self.assertEqual(outcome.reason, "build-hook")
        spaced = PYPROJECT + "\n[ tool.hatch.build.hooks.custom ]\npath = \"x\"\n"
        self.assertEqual(rg.evaluate(_spec(_facts(), pyproject_text=spaced)).reason, "build-hook")
        indented = PYPROJECT + "\n    [tool.hatch.build.hooks.custom]\npath = \"x\"\n"
        self.assertEqual(rg.evaluate(_spec(_facts(), pyproject_text=indented)).reason, "build-hook")
        dotted = (
            PYPROJECT
            + "\n[tool.hatch.build.targets.wheel]\nhooks.custom.path = \"hatch_build.py\"\n"
        )
        self.assertEqual(rg.evaluate(_spec(_facts(), pyproject_text=dotted)).reason, "build-hook")
        spaced_dots = (
            PYPROJECT
            + "\n[tool.hatch.build.targets.wheel]\nhooks . custom . path = \"hatch_build.py\"\n"
        )
        self.assertEqual(rg.evaluate(_spec(_facts(), pyproject_text=spaced_dots)).reason, "build-hook")
        inline = (
            PYPROJECT
            + "\n[tool.hatch.build]\nhooks = { custom = { path = \"hatch_build.py\" } }\n"
        )
        self.assertEqual(rg.evaluate(_spec(_facts(), pyproject_text=inline)).reason, "build-hook")
        nested = (
            PYPROJECT
            + "\n[tool.hatch.build]\ntargets.wheel.hooks.custom.path = \"hatch_build.py\"\n"
        )
        self.assertEqual(rg.evaluate(_spec(_facts(), pyproject_text=nested)).reason, "build-hook")
        comment = PYPROJECT + "\n# [tool.hatch.build.hooks.custom]\n"
        self.assertTrue(rg.evaluate(_spec(_facts(), pyproject_text=comment)).ok)
        root_key = 'tool.hatch.build.hooks.custom.path = "x"\n' + PYPROJECT
        self.assertEqual(rg.evaluate(_spec(_facts(), pyproject_text=root_key)).reason, "build-hook")
        under_hatch = PYPROJECT + '\n[tool.hatch]\nbuild.hooks.custom.path = "x"\n'
        self.assertEqual(
            rg.evaluate(_spec(_facts(), pyproject_text=under_hatch)).reason,
            "build-hook",
        )
        under_tool = PYPROJECT + '\n[tool]\nhatch.build.hooks.custom.path = "x"\n'
        self.assertEqual(
            rg.evaluate(_spec(_facts(), pyproject_text=under_tool)).reason,
            "build-hook",
        )
        inline_root = (
            'tool = { hatch = { build = { hooks = { custom = { path = "x" } } } } }\n' + PYPROJECT
        )
        self.assertEqual(
            rg.evaluate(_spec(_facts(), pyproject_text=inline_root)).reason,
            "build-hook",
        )
        escaped = PYPROJECT + '\n[tool.hatch.build]\n"\\u0068ooks" = "x"\n'
        self.assertEqual(rg.evaluate(_spec(_facts(), pyproject_text=escaped)).reason, "build-hook")
        escaped_header = PYPROJECT + '\n[tool.hatch.build."\\u0068ooks".custom]\npath = "x"\n'
        self.assertEqual(
            rg.evaluate(_spec(_facts(), pyproject_text=escaped_header)).reason,
            "build-hook",
        )
        rg.assert_release_build((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


class CheckRunTest(unittest.TestCase):
    def test_empty_set_fails(self) -> None:
        with self.assertRaises(rg.GuardError) as caught:
            rg.require_green_checks([])
        self.assertIn("check-run-missing", caught.exception.reason)

    def test_newer_in_progress_hides_older_success(self) -> None:
        runs = _green_checks()
        for run in runs:
            if run["name"] == "ruff":
                run["started_at"] = "2020-01-01T00:00:00Z"
                run["id"] = 1
        runs.append(
            {
                "name": "ruff",
                "status": "in_progress",
                "conclusion": None,
                "started_at": "2024-01-01T00:00:00Z",
                "id": 2,
            }
        )
        with self.assertRaises(rg.GuardError) as caught:
            rg.require_green_checks(runs)
        self.assertIn("ruff", caught.exception.reason)

    def test_sorts_by_started_at_then_numeric_id(self) -> None:
        # Drop the fixture mypy run so the same-timestamp pair below is the whole set.
        runs = [run for run in _green_checks() if run["name"] != "mypy"]
        runs.append(
            {
                "name": "mypy",
                "status": "completed",
                "conclusion": "success",
                "started_at": "2024-06-01T00:00:00Z",
                "id": 9,
            }
        )
        runs.append(
            {
                "name": "mypy",
                "status": "completed",
                "conclusion": "failure",
                "started_at": "2024-06-01T00:00:00Z",
                "id": 10,
            }
        )
        with self.assertRaises(rg.GuardError):
            rg.require_green_checks(runs)
        later = _green_checks()
        later.append(
            {
                "name": "coverage",
                "status": "completed",
                "conclusion": "failure",
                "started_at": "2024-07-01T00:00:00Z",
                "id": 99,
            }
        )
        chosen = rg.require_green_checks(later)
        self.assertEqual([run["name"] for run in chosen], list(rg.REQUIRED_CHECK_NAMES))


class VersionTest(unittest.TestCase):
    def test_integer_triple_and_unknown_suffix_rejection(self) -> None:
        self.assertTrue(rg.version_greater("1.10.0", "1.9.0"))
        self.assertTrue(rg.version_greater("2.0.0", "1.9.9"))
        self.assertFalse(rg.version_greater("1.2.3", "1.2.3"))
        self.assertFalse(rg.version_greater("1.2.0", "1.2.1"))
        for text in ("1.2.3-rc1", "1.2.3rc1", "v1.2.3", "1.2"):
            self.assertIsNone(rg.parse_version(text))
            self.assertFalse(rg.version_greater(text, "1.2.0"))
        outcome = rg.evaluate(_spec(_facts(version="1.2.3-rc1")))
        self.assertEqual(outcome.reason, "version")
        self.assertIsNone(outcome.klass)


    def test_rc_spelling_and_ordering(self) -> None:
        self.assertTrue(rg.version_greater("2.0.0-RC1", "1.99.99"))
        self.assertTrue(rg.version_greater("2.0.0-RC10", "2.0.0-RC2"))
        self.assertTrue(rg.version_greater("2.0.0", "2.0.0-RC100"))
        self.assertFalse(rg.version_greater("2.0.0-RC1", "2.0.0"))
        self.assertFalse(rg.version_greater("2.0.0-RC1", "2.0.0-RC1"))
        self.assertEqual(rg.distribution_version("2.0.0-RC1"), "2.0.0rc1")
        self.assertEqual(rg.project_version(PYPROJECT.replace("1.2.0", "2.0.0rc1")), "2.0.0-RC1")
        for bad in ("2.0.0-RC0", "2.0.0-RC01", "02.0.0", "2.00.0", "2.0.0-RC1\n", "2.0.0\n1.2.0"):
            self.assertIsNone(rg.parse_version(bad), bad)
            self.assertFalse(rg.evaluate(_spec(_facts(version=bad))).ok, bad)
        with self.assertRaises(rg.GuardError):
            rg.project_version(PYPROJECT.replace("1.2.0", "2.0.0-RC1"))

    def test_candidate_checks_and_recovery(self) -> None:
        version = "2.0.0-RC1"
        fresh = _facts(version=version)
        self.assertEqual(rg.evaluate(_spec(fresh)).klass, "publish")
        self.assertEqual(rg.evaluate(_spec(fresh, pyproject_text=PYPROJECT)).reason, "pyproject-version")
        self.assertFalse(rg.evaluate(_spec(fresh, github_ref="refs/heads/feature/example")).ok)
        self.assertFalse(rg.evaluate(_spec(fresh, sha_is_ancestor_of_develop=False)).ok)
        self.assertFalse(rg.evaluate(_spec(fresh, check_runs=[])).ok)
        self.assertEqual(_class(_facts(version=version, main_is_ancestor_of_sha=False)), "conflict")
        self.assertTrue(rg.json_gate_matches(200, _pypi("2.0.0rc1"), version))
        for wrong in ("2.0.0", "2.0.0rc2", "2.0.0-RC1"):
            self.assertFalse(rg.json_gate_matches(200, _pypi(wrong), version))
        published = _facts(
            version=version, pypi_status=200, pypi_body=_pypi("2.0.0rc1"),
            tag_object_sha=SHA, release_exists=True, sha_is_ancestor_of_main=False,
        )
        self.assertEqual(_class(published), "repair-github")
        published.version_on_main = version
        self.assertEqual(_class(published), "conflict")
        published.sha_is_ancestor_of_main = True
        self.assertEqual(_class(published), "noop")
        published.main_is_ancestor_of_sha = False
        published.version_on_main = "2.0.0"
        self.assertEqual(_class(published), "noop")
        published.sha_is_ancestor_of_main = False
        self.assertEqual(_class(published), "conflict")
        self.assertEqual(_class(_facts(
            version=version, pypi_status=200, pypi_body=_pypi("2.0.0rc1"),
            tag_object_sha=OTHER, release_exists=True,
        )), "conflict")
        self.assertEqual(_class(_facts(
            version=version, pypi_status=200, pypi_body=_pypi("2.0.0rc1"),
        )), "repair-github")

    def test_repair_and_poll_require_the_exact_inspected_files(self) -> None:
        version = "2.0.0-RC1"
        body = _pypi("2.0.0rc1")
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()):
            dist = Path(tmp)
            for row, suffix in zip(body["urls"], ("-py3-none-any.whl", ".tar.gz")):
                row["filename"] = "maven_mcp-2.0.0rc1" + suffix
                data = row["filename"].encode()
                (dist / row["filename"]).write_bytes(data)
                row["digests"] = {"sha256": hashlib.sha256(data).hexdigest()}
            args = argparse.Namespace(
                klass="repair-github", dist=tmp, pypi_status=200,
                pypi_body=str(dist / "pypi.json"), version=version,
            )
            Path(args.pypi_body).write_text(json.dumps(body), encoding="utf-8")
            self.assertEqual(rg.cmd_upload_files(args), 0)
            self.assertTrue(rg.poll_until_match(lambda: (200, body), version, lambda _: None, dist))
            partial = {**body, "urls": body["urls"][:1]}
            self.assertTrue(rg.published_files_match(partial, dist, version))
            row = body["urls"][0]
            row["filename"] = "other.whl"
            self.assertFalse(rg.published_files_match(partial, dist, version))
            row["filename"] = "maven_mcp-2.0.0rc1-py3-none-any.whl"
            row["digests"]["sha256"] = "0" * 64
            Path(args.pypi_body).write_text(json.dumps(body), encoding="utf-8")
            self.assertEqual(rg.cmd_upload_files(args), 1)
            self.assertFalse(rg.poll_until_match(lambda: (200, body), version, lambda _: None, dist))
            args.klass = "missing-file"
            Path(args.pypi_body).write_text(json.dumps(partial), encoding="utf-8")
            self.assertEqual(rg.cmd_upload_files(args), 1)
            args.pypi_status = 503
            self.assertEqual(rg.cmd_upload_files(args), 1)

    def test_candidate_tags_sort_before_stable(self) -> None:
        tags = [rg.TagRef(name, SHA) for name in ("v2.0.0-RC2", "v2.0.0-RC10", "v1.1.0")]
        tags.append(rg.TagRef("v2.0.0", SHA))
        for target, previous in (
            ("2.0.1", "v2.0.0"), ("2.0.0", "v2.0.0-RC10"),
            ("2.0.0-RC10", "v2.0.0-RC2"), ("2.0.0-RC2", "v1.1.0"),
            ("1.1.0", None),
        ):
            self.assertEqual(rg.select_vprev(tags, lambda _s: True, target), previous)

    def test_newer_candidate_blocks_publication_and_pending_promotion_on_its_line(self) -> None:
        tags = rg.parse_ls_remote_tags(
            f"{OTHER}\trefs/tags/v2.0.0-RC10\n{SHA}\trefs/tags/v2.0.0-RC10^{{}}\n"
            f"{OTHER}\trefs/tags/v2.0.0-RC50-test\n{OTHER}\trefs/tags/v3.0.0-RC99\n"
        )
        self.assertEqual(_class(_facts(version="2.0.0-RC2", candidate_tags=tags)), "conflict")
        final = rg.TagRef("v2.0.0", OTHER)
        self.assertEqual(_class(_facts(version="2.0.0-RC2", candidate_tags=[final])), "conflict")
        for version in ("2.0.0-RC11", "2.0.1-RC1", "2.0.0"):
            self.assertEqual(_class(_facts(version=version, candidate_tags=tags)), "publish")
        for name in ("v2.0.0-RC", "v2.0.0-RC09", "v2.0.0-RCstable", "v2.0.0-RC9-hotfix",
                     "v2.0.0-RC9/notes", "v2.0.0-RC9.1", "maven-mcp--v2.0.0-RC9"):
            self.assertFalse(rg.newer_candidate_exists("2.0.0-RC2", [rg.TagRef(name, OTHER)]), name)
        existing = _facts(
            version="2.0.0-RC2", candidate_tags=tags, pypi_status=200,
            pypi_body=_pypi("2.0.0rc2"), tag_object_sha=SHA,
        )
        self.assertEqual(_class(existing), "conflict")
        existing.release_exists = True
        self.assertEqual(_class(existing), "conflict")
        existing.main_is_ancestor_of_sha = False
        existing.sha_is_ancestor_of_main = True
        self.assertEqual(_class(existing), "noop")
        partial = _facts(
            version="2.0.0-RC2", pypi_status=200,
            pypi_body=_pypi("2.0.0rc2", files=("sdist",)),
        )
        self.assertEqual(_class(partial), "missing-file")
        partial.candidate_tags = tags
        self.assertEqual(_class(partial), "conflict")
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1)):
            with self.assertRaisesRegex(rg.GuardError, "ls-remote"):
                rg.remote_tags()

    def test_candidate_build_matches_the_checked_sources(self) -> None:
        # Run the real backend in a scratch tree, including a file outside
        # the allowlist. Never build an earlier published version here.
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            for name in (".gitignore", "LICENSE", "README.md", "plugin/server/server.py",
                         "plugin/server/compat-matrices.json"):
                (tree / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, tree / name)
            pyproject = re.sub(
                r'(?m)^version = "[^"]+"', 'version = "8.9.0rc4"',
                (ROOT / "pyproject.toml").read_text(encoding="utf-8"),
            ).encode()
            (tree / "pyproject.toml").write_bytes(pyproject)
            (tree / "unknown.py").write_text("unrelated", encoding="utf-8")
            subprocess.run(
                [sys.executable, "-m", "hatchling", "build"], cwd=tree,
                check=True, capture_output=True,
            )
            args = (
                tree / "dist", "8.9.0-RC4", (tree / "README.md").read_text(encoding="utf-8"),
                (tree / "plugin/server/compat-matrices.json").read_bytes(),
                (tree / "plugin/server/server.py").read_bytes(),
            )
            rg.inspect_dist(*args, pyproject=pyproject)
            with self.assertRaises(rg.GuardError) as caught:
                rg.inspect_dist(*args, pyproject=pyproject + b"# changed")
            self.assertEqual(caught.exception.reason, "sdist-pyproject-bytes")

    def test_candidate_metadata_is_canonical_in_both_archives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            _make_wheel(dist / "candidate.whl", version="2.0.0rc1")
            _make_sdist(dist / "candidate.tar.gz", version="2.0.0rc1")
            args = ("Hello release wheel.", b"matrix-bytes", b"print('ok')\n")
            rg.inspect_dist(dist, "2.0.0-RC1", *args)
            with self.assertRaises(rg.GuardError):
                rg.inspect_dist(dist, "2.0.0", *args)
            _make_sdist(dist / "candidate.tar.gz", version="2.0.0")
            with self.assertRaises(rg.GuardError):
                rg.inspect_dist(dist, "2.0.0-RC1", *args)

    def test_sdist_requires_a_complete_project_under_one_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidate.tar.gz"
            for name in ("README.md", "LICENSE", "pyproject.toml", "PKG-INFO",
                         "plugin/server/server.py", "plugin/server/compat-matrices.json"):
                with self.subTest(name=name):
                    _make_sdist(path, version="2.0.0rc1", omit=name)
                    with self.assertRaisesRegex(rg.GuardError, "sdist-member"):
                        rg.inspect_sdist(path, "2.0.0-RC1", b"matrix-bytes", b"print('ok')\n")
            _make_sdist(path, version="2.0.0rc1", omit="README.md", extra={"other/README.md": b"x"})
            with self.assertRaisesRegex(rg.GuardError, "sdist-member"):
                rg.inspect_sdist(path, "2.0.0-RC1", b"matrix-bytes", b"print('ok')\n")


class VprevTest(unittest.TestCase):
    def test_ignores_non_ancestor_and_non_version_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, "base")
            _git(repo, "tag", "v1.0.0", base)
            _git(repo, "tag", "v1.2.0", base)
            _git(repo, "tag", "maven-mcp--v9.0.0", base)
            _git(repo, "tag", "v1.2", base)
            _git(repo, "checkout", "-q", "-b", "side", base)
            side = _commit(repo, "side", body="side\n")
            _git(repo, "tag", "v9.0.0", side)
            _git(repo, "checkout", "-q", "main")
            sha = _commit(repo, "release", body="release\n")
            _git(repo, "tag", "v1.4.0", sha)

            def is_anc(commit: str) -> bool:
                return rg.is_ancestor(repo, commit, sha)

            tags = [
                rg.TagRef("v1.0.0", base),
                rg.TagRef("v1.2.0", base),
                rg.TagRef("v1.4.0", sha),
                rg.TagRef("v9.0.0", side),
                rg.TagRef("maven-mcp--v9.0.0", base),
                rg.TagRef("v1.2", base),
                rg.TagRef("not-a-release", base),
            ]
            self.assertEqual(rg.select_vprev(tags, is_anc, "10.0.0"), "v1.4.0")
            self.assertFalse(is_anc(side))
            self.assertTrue(is_anc(base))


class NotesTest(unittest.TestCase):
    def test_file_is_published_body(self) -> None:
        decision = rg.notes_decision("1.3.0", "Ship notes.\n", "v1.2.0", "abc subject")
        self.assertFalse(decision.draft)
        self.assertEqual(decision.body, "Ship notes.\n")

    def test_absent_with_vprev_is_draft_skeleton(self) -> None:
        decision = rg.notes_decision("1.3.0", None, "v1.2.0", "abc subject")
        self.assertTrue(decision.draft)
        self.assertIn(
            "https://github.com/kirich1409/maven-mcp/compare/v1.2.0...v1.3.0",
            decision.body,
        )
        self.assertIn("uvx maven-mcp", decision.body)
        self.assertIn("abc subject", decision.body)

    def test_absent_without_vprev_is_empty_draft(self) -> None:
        decision = rg.notes_decision("1.3.0", None, None, "")
        self.assertTrue(decision.draft)
        self.assertEqual(decision.body, "")
        empty = rg.notes_decision("1.3.0", " \n", None, "ignored")
        self.assertTrue(empty.draft)
        self.assertEqual(empty.body, "")


class WheelTest(unittest.TestCase):
    def test_accepts_good_wheel_and_rejects_bad_metadata(self) -> None:
        paragraph = "Hello release wheel."
        readme = f"# Title\n\n{paragraph}\n"
        matrix = b"matrix-bytes"
        server = b"print('ok')\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "good.whl"
            _make_wheel(good, matrix=matrix, paragraph=paragraph)
            rg.inspect_wheel(good, "1.2.3", readme, matrix, server)

            requires = root / "requires.whl"
            _make_wheel(requires, extra="Requires-Dist: hatchling\n", paragraph=paragraph)
            with self.assertRaises(rg.GuardError) as caught:
                rg.inspect_wheel(requires, "1.2.3", readme, matrix, server)
            self.assertEqual(caught.exception.reason, "wheel-requires-dist")

            wrong = root / "wrong.whl"
            _make_wheel(wrong, version="9.9.9", paragraph=paragraph)
            with self.assertRaises(rg.GuardError) as caught:
                rg.inspect_wheel(wrong, "1.2.3", readme, matrix, server)
            self.assertEqual(caught.exception.reason, "wheel-version")

            missing = root / "missing.whl"
            _make_wheel(missing, server=False, paragraph=paragraph)
            with self.assertRaises(rg.GuardError) as caught:
                rg.inspect_wheel(missing, "1.2.3", readme, matrix, server)
            self.assertEqual(caught.exception.reason, "wheel-server")

            changed = root / "changed.whl"
            _make_wheel(changed, paragraph=paragraph)
            with self.assertRaises(rg.GuardError) as caught:
                rg.inspect_wheel(changed, "1.2.3", readme, matrix, b"other\n")
            self.assertEqual(caught.exception.reason, "wheel-server-bytes")

            extra = root / "extra.whl"
            _make_wheel(extra, paragraph=paragraph)
            with zipfile.ZipFile(extra, "a") as archive:
                archive.writestr("server.pth", "import os\n")
            with self.assertRaises(rg.GuardError) as caught:
                rg.inspect_wheel(extra, "1.2.3", readme, matrix, server)
            self.assertEqual(caught.exception.reason, "wheel-member")

            sdist = root / "pkg.tar.gz"
            _make_sdist(sdist, server=server, matrix=matrix)
            dist = root / "dist"
            dist.mkdir()
            _make_wheel(dist / "pkg.whl", matrix=matrix, paragraph=paragraph)
            (dist / "pkg.tar.gz").write_bytes(sdist.read_bytes())
            rg.inspect_dist(dist, "1.2.3", readme, matrix, server)

            bad = root / "bad-sdist"
            bad.mkdir()
            _make_wheel(bad / "pkg.whl", matrix=matrix, paragraph=paragraph)
            _make_sdist(bad / "pkg.tar.gz", server=b"tampered\n", matrix=matrix)
            with self.assertRaises(rg.GuardError) as caught:
                rg.inspect_dist(bad, "1.2.3", readme, matrix, server)
            self.assertEqual(caught.exception.reason, "sdist-server-bytes")

            extras = {
                "setup.py": b"import os\n",
                "hatch_build.py": b"def initialize(version, build_data):\n    pass\n",
                "plugin/server/server.pth": b"import os\n",
                "../setup.py": b"import os\n",
            }
            for index, (name, body) in enumerate(extras.items()):
                extra_dir = root / f"extra-sdist-{index}"
                extra_dir.mkdir()
                member = name if name.startswith("../") else f"maven_mcp-1.2.3/{name}"
                _make_wheel(extra_dir / "pkg.whl", matrix=matrix, paragraph=paragraph)
                _make_sdist(
                    extra_dir / "pkg.tar.gz",
                    server=server,
                    matrix=matrix,
                    extra={member: body},
                )
                with self.assertRaises(rg.GuardError) as caught:
                    rg.inspect_dist(extra_dir, "1.2.3", readme, matrix, server)
                self.assertEqual(caught.exception.reason, "sdist-member", name)


class PromoteTest(unittest.TestCase):
    def test_candidate_repair_rechecks_remote_tags_before_advancing_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            _commit(repo, "stable", "pyproject.toml", PYPROJECT.replace("1.2.0", "1.1.0"))
            _git(repo, "checkout", "-q", "-b", "develop")
            previous = _commit(repo, "previous", "pyproject.toml", PYPROJECT.replace("1.2.0", "2.0.0rc1"))
            sha = _commit(repo, "release", "pyproject.toml", PYPROJECT.replace("1.2.0", "2.0.0rc2"))
            tags = [rg.TagRef("v2.0.0-RC1", previous), rg.TagRef("v2.0.0-RC2", sha)]
            args = argparse.Namespace(repo=tmp, body_out=str(repo / "notes.md"))
            env = {"SHA": sha, "VERSION": "2.0.0-RC2", "CLASS": "repair-github",
                   "TAG_OBJECT_SHA": sha, "RELEASE_EXISTS": "false"}
            with patch.dict(os.environ, env), patch.object(rg, "remote_tags", return_value=tags):
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(rg.cmd_promote(args), 0)
                self.assertEqual(output.getvalue().splitlines(), ["main=update", "tag=skip", "release=draft"])
                notes = Path(args.body_out).read_text(encoding="utf-8")
                self.assertIn("compare/v2.0.0-RC1...v2.0.0-RC2", notes)
                self.assertIn(" release\n", notes)
                tags.append(rg.TagRef("v2.0.0-RC10", OTHER))
                for klass in ("publish", "missing-file", "repair-github"):
                    with self.subTest(klass=klass), redirect_stderr(io.StringIO()) as log:
                        os.environ.update(CLASS=klass, TAG_OBJECT_SHA=sha if klass == "repair-github" else "")
                        self.assertEqual(rg.cmd_promote(args), 1)
                        self.assertIn("newer-candidate", log.getvalue())
                _git(repo, "checkout", "-q", "main")
                _git(repo, "merge", "--ff-only", "develop")
                os.environ.update(CLASS="repair-github", TAG_OBJECT_SHA=sha)
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(rg.cmd_promote(args), 0)
                self.assertEqual(output.getvalue().splitlines(), ["main=skip", "tag=skip", "release=draft"])

    def test_candidate_promotion_rechecks_main_version_even_without_new_tags(self) -> None:
        for main_version in ("2.0.0rc2", "2.0.0rc10", "2.0.0"):
            with self.subTest(main_version=main_version), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                _init_repo(repo)
                _commit(repo, "current", "pyproject.toml", PYPROJECT.replace("1.2.0", main_version))
                _git(repo, "checkout", "-q", "-b", "develop")
                candidate = PYPROJECT.replace("1.2.0", "2.0.0rc2") + "# Candidate commit\n"
                sha = _commit(repo, "release", "pyproject.toml", candidate)
                args = argparse.Namespace(repo=tmp, body_out=str(repo / "notes.md"))
                env = {"SHA": sha, "VERSION": "2.0.0-RC2", "CLASS": "repair-github",
                       "TAG_OBJECT_SHA": "", "RELEASE_EXISTS": "false"}
                with patch.dict(os.environ, env), patch.object(rg, "remote_tags", return_value=[]):
                    with redirect_stderr(io.StringIO()) as log:
                        self.assertEqual(rg.cmd_promote(args), 1)
                    self.assertIn("version-on-main", log.getvalue())
                    self.assertFalse(Path(args.body_out).exists())

    def _plan(self, **overrides: object) -> rg.PromotePlan:
        values = {
            "klass": "publish",
            "sha": SHA,
            "version": "1.2.0",
            "main_sha": OTHER,
            "main_is_ancestor_of_sha": True,
            "tag_object_sha": None,
            "release_exists": False,
            "notes_text": None,
            "vprev": None,
            "log_oneline": "",
        }
        values.update(overrides)
        return rg.promote_plan(**values)  # type: ignore[arg-type]

    def test_refuses_frozen_shas_and_published_tag_names(self) -> None:
        for frozen in (FROZEN_V110, FROZEN_V100):
            with self.assertRaises(rg.GuardError) as caught:
                self._plan(sha=frozen)
            self.assertEqual(caught.exception.reason, "frozen-sha")
        for version in ("1.0.0", "1.1.0"):
            with self.assertRaises(rg.GuardError) as caught:
                self._plan(version=version)
            self.assertEqual(caught.exception.reason, "frozen-tag")
        with self.assertRaises(rg.GuardError) as caught:
            self._plan(klass="noop")
        self.assertEqual(caught.exception.reason, "noop")

    def test_candidate_fast_forwards_main_without_recreating_existing_refs(self) -> None:
        plan = self._plan(version="2.0.0-RC1", notes_text="Preview.\n")
        self.assertEqual((plan.main, plan.tag, plan.release), ("update", "create", "published"))
        repair = self._plan(version="2.0.0-RC1", klass="repair-github", tag_object_sha=SHA, release_exists=True)
        self.assertEqual((repair.main, repair.tag, repair.release), ("update", "skip", "skip"))
        with self.assertRaises(rg.GuardError) as caught:
            self._plan(version="2.0.0-RC1", main_is_ancestor_of_sha=False)
        self.assertEqual(caught.exception.reason, "not-ancestor")
        with self.assertRaises(rg.GuardError) as caught:
            self._plan(version="2.0.0-RC1", tag_object_sha=OTHER)
        self.assertEqual(caught.exception.reason, "tag-moved")

    def test_publish_plan_does_not_force_or_delete(self) -> None:
        plan = self._plan(notes_text="Notes only.\n", vprev="v1.1.0")
        self.assertEqual(plan.main, "update")
        self.assertEqual(plan.tag, "create")
        self.assertEqual(plan.release, "published")
        self.assertEqual(plan.body, "Notes only.\n")
        skipped = self._plan(
            main_sha=SHA,
            tag_object_sha=SHA,
            release_exists=True,
        )
        self.assertEqual(skipped.main, "skip")
        self.assertEqual(skipped.tag, "skip")
        self.assertEqual(skipped.release, "skip")
        self.assertEqual(skipped.body, "")


class PollTest(unittest.TestCase):
    def test_sleep_schedule_and_early_stop(self) -> None:
        self.assertEqual(rg.POLL_SLEEPS, [0, 5, 10, 15, 20, 20, 20, 20])
        body = _pypi("1.2.3")
        seen: list = []
        calls = {"n": 0}

        def fetch() -> tuple:
            calls["n"] += 1
            if calls["n"] >= 2:
                return 200, body
            return 404, None

        err = io.StringIO()
        with redirect_stderr(err):
            self.assertTrue(rg.poll_until_match(fetch, "1.2.3", seen.append))
        self.assertEqual(seen, [0, 5])
        self.assertEqual(calls["n"], 2)
        logged = err.getvalue()
        self.assertIn("status=404", logged)
        self.assertIn("license_expression=missing", logged)
        self.assertIn("status=200", logged)
        self.assertIn("license_expression=MIT", logged)
        self.assertIn("license=null", logged)
        self.assertIn("requires_python=>=3.9", logged)

        exhausted: list = []

        def always_miss() -> tuple:
            return 404, None

        with redirect_stderr(io.StringIO()):
            self.assertFalse(rg.poll_until_match(always_miss, "1.2.3", exhausted.append))
        self.assertEqual(exhausted, rg.POLL_SLEEPS)
        self.assertTrue(rg.publish_output_is_already_exists("HTTP 400: File already exists"))
        self.assertFalse(rg.publish_output_is_already_exists("HTTP 403"))


class GitAncestorTest(unittest.TestCase):
    def test_classify_checks_remote_candidates_when_pypi_already_has_the_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            _init_repo(repo)
            _commit(repo, "version checker", "scripts/check-versions.py", "raise SystemExit(0)\n")
            _commit(repo, "stable", "pyproject.toml", PYPROJECT.replace("1.2.0", "1.1.0"))
            _git(repo, "checkout", "-q", "-b", "develop")
            sha = _commit(repo, "release", "pyproject.toml", PYPROJECT.replace("1.2.0", "2.0.0rc2"))
            checks = root / "checks.json"
            checks.write_text(json.dumps({"check_runs": _green_checks()}), encoding="utf-8")
            body = root / "pypi.json"
            body.write_text(json.dumps(_pypi("2.0.0rc2")), encoding="utf-8")
            args = argparse.Namespace(
                repo=str(repo), check_runs=str(checks), pypi_status=200,
                pypi_body=str(body), tag_object_sha=sha, release_exists=True,
            )
            env = {"SHA": sha, "VERSION": "2.0.0-RC2", "GITHUB_REF": "refs/heads/main",
                   "GITHUB_REPOSITORY": rg.REPO, "GITHUB_OUTPUT": "", "GITHUB_STEP_SUMMARY": ""}
            tags = [rg.TagRef("v2.0.0-RC2", sha)]
            with patch.dict(os.environ, env), patch.object(rg, "remote_tags", return_value=tags):
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(rg.cmd_classify(args), 0)
                self.assertEqual(output.getvalue().strip(), "repair-github")
                tags.append(rg.TagRef("v2.0.0-RC10", OTHER))
                with redirect_stderr(io.StringIO()) as log:
                    self.assertEqual(rg.cmd_classify(args), 1)
                self.assertIn("reason: conflict", log.getvalue())

    def test_main_descendant_and_main_ancestor_from_a_temp_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            parent = _commit(repo, "parent", "pyproject.toml", 'version = "1.1.0"\n')
            _git(repo, "checkout", "-q", "-b", "develop")
            child = _commit(repo, "child", "pyproject.toml", 'version = "1.2.0"\n')
            ahead = rg.read_git_state(repo, child)
            self.assertEqual(ahead.object_type, "commit")
            self.assertTrue(ahead.main_is_ancestor_of_sha)
            self.assertFalse(ahead.sha_is_ancestor_of_main)
            self.assertTrue(ahead.sha_is_ancestor_of_develop)
            self.assertEqual(ahead.main_sha, parent)
            publish = _facts(
                sha=child,
                main_is_ancestor_of_sha=ahead.main_is_ancestor_of_sha,
                sha_is_ancestor_of_main=ahead.sha_is_ancestor_of_main,
            )
            self.assertEqual(_class(publish), "publish")

            _git(repo, "checkout", "-q", "-B", "main", child)
            _git(repo, "checkout", "-q", "-B", "develop", parent)
            behind = rg.read_git_state(repo, parent)
            self.assertTrue(behind.sha_is_ancestor_of_main)
            self.assertFalse(behind.main_is_ancestor_of_sha)
            self.assertTrue(behind.sha_is_ancestor_of_develop)
            noop = _facts(
                sha=FROZEN_V110,
                version="1.1.0",
                version_on_main="1.2.0",
                main_is_ancestor_of_sha=behind.main_is_ancestor_of_sha,
                sha_is_ancestor_of_main=behind.sha_is_ancestor_of_main,
                pypi_status=200,
                pypi_body=_pypi("1.1.0"),
                tag_object_sha=FROZEN_V110,
                release_exists=True,
            )
            self.assertEqual(_class(noop), "noop")
            conflict = _facts(
                sha=child,
                main_is_ancestor_of_sha=behind.main_is_ancestor_of_sha,
                sha_is_ancestor_of_main=behind.sha_is_ancestor_of_main,
            )
            self.assertEqual(_class(conflict), "conflict")
            shown = rg.git_show(repo, "refs/heads/main:pyproject.toml")
            self.assertIn('version = "1.2.0"', shown)

    def test_git_disables_fsmonitor_and_worktree_alias(self) -> None:
        with patch("subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            rg._git(Path("."), ["worktree", "add", "tree"])
        argv = run.call_args.args[0]
        self.assertIn("core.fsmonitor=", argv)
        self.assertIn("alias.worktree=", argv)
        self.assertLess(argv.index("core.fsmonitor="), argv.index("worktree"))

    def test_main_versions_script_runs_before_the_sha_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            marker = root / "order.txt"
            _init_repo(repo)
            (repo / "scripts").mkdir()
            (repo / "scripts" / "check-versions.py").write_text(
                "import os\nfrom pathlib import Path\n"
                "Path(os.environ['MARKER']).open('a', encoding='utf-8').write(Path.cwd().name + '\\n')\n",
                encoding="utf-8",
            )
            (repo / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
            _git(repo, "add", "scripts/check-versions.py", "pyproject.toml")
            _git(repo, "commit", "-q", "-m", "release")
            _git(repo, "branch", "develop")
            sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
            checks = root / "checks.json"
            checks.write_text(
                json.dumps({"check_runs": _green_checks()}),
                encoding="utf-8",
            )
            args = argparse.Namespace(
                repo=str(repo),
                check_runs=str(checks),
                pypi_status=404,
                pypi_body=None,
                tag_object_sha="",
                release_exists=False,
            )
            env = {
                "SHA": sha,
                "VERSION": "1.2.0",
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_REPOSITORY": rg.REPO,
                "MARKER": str(marker),
            }
            with patch.dict(os.environ, env, clear=False):
                rg.cmd_classify(args)
            self.assertEqual(marker.read_text(encoding="utf-8").splitlines(), ["tree", "repo"])


class WorkflowContractTest(unittest.TestCase):
    def test_control_dispatch_is_scoped_to_one_source_and_still_requires_ci(self) -> None:
        source = _facts(sha=rg.CONTROL_TARGET, version="2.0.0")
        spec = _spec(source, github_ref=rg.CONTROL_REF, protected_dispatch=True)
        self.assertEqual(rg.evaluate(spec).klass, "publish")
        for field, value in (
            ("github_ref", "refs/heads/develop"),
            ("github_ref", "refs/tags/release-control/2.0.0"),
            ("github_repository", "other/maven-mcp"),
            ("protected_dispatch", False),
            ("sha", OTHER),
            ("version", "2.0.0-RC1"),
            ("sha_is_ancestor_of_develop", False),
            ("check_runs", []),
        ):
            with self.subTest(field=field, value=value), patch.object(spec, field, value):
                self.assertFalse(rg.evaluate(spec).ok)

    def test_control_guard_comes_from_locked_workflow_before_app_access(self) -> None:
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        guard, other = workflow.split("\n  build:\n")
        promote = other.split("\n  promote:\n")[1]
        self.assertLess(promote.index("- *stage-guard"), promote.index("actions/create-github-app-token@"))
        step = guard.split("      - &stage-guard\n")[1].split("\n      # Upload")[0].split("run: |\n")[1]
        self.assertIn(rg.CONTROL_TARGET, step)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repo"
            _init_repo(repo)
            path = "scripts/release_guard.py"
            base = _commit(repo, "main", path, "baseline")
            _git(repo, "checkout", "-qb", "develop")
            target = _commit(repo, "release", path, "source")
            controller = _commit(repo, "controller", path, "trusted")
            _git(repo, "branch", "release-control/2.0.0")
            restored = _commit(repo, "restore", path, "source")
            _git(repo, "checkout", "-q", "--detach", target)
            _git(repo, "remote", "add", "origin", str(repo))
            # Run the real step with the two pinned commits mapped into the test history.
            step = step.replace(rg.CONTROL_TARGET, target).replace("bed3b3af928de37cdeca8e2cb840f434ac4b0743", base)
            env = {
                "PATH": os.environ["PATH"], "RUNNER_TEMP": tmp, "GITHUB_STEP_SUMMARY": str(root / "summary"),
                "GITHUB_REF": rg.CONTROL_REF, "GITHUB_REPOSITORY": rg.REPO, "GITHUB_REF_PROTECTED": "true",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": controller,
                "GITHUB_WORKFLOW_SHA": controller, "SHA": target, "VERSION": "2.0.0",
            }
            staged = root / "release_guard.py"

            def stage(**changes: str) -> int:
                staged.unlink(missing_ok=True)
                return subprocess.run(
                    ["bash", "-c", step], env={**env, **changes}, cwd=repo, capture_output=True, check=False,
                ).returncode

            def refuse(**changes: str) -> None:
                self.assertNotEqual(stage(**changes), 0)
                self.assertFalse(staged.exists())

            self.assertEqual(stage(), 0)
            self.assertEqual(staged.read_text(), "trusted")
            self.assertEqual(stage(GITHUB_REF="refs/heads/main"), 0)
            self.assertEqual(staged.read_text(), "baseline")
            for name, value in (
                ("GITHUB_REF_PROTECTED", "false"), ("GITHUB_EVENT_NAME", "push"),
                ("GITHUB_WORKFLOW_SHA", target), ("GITHUB_REF", "refs/heads/develop"),
                ("VERSION", "2.0.1"), ("SHA", controller), ("GITHUB_REPOSITORY", "other/maven-mcp"),
            ):
                with self.subTest(name=name):
                    refuse(**{name: value})

            with self.subTest("stale dispatch"):
                _git(repo, "branch", "-f", "release-control/2.0.0", restored)
                refuse()
            with self.subTest("tip matches dispatch but its parent is not the release"):
                refuse(GITHUB_SHA=restored, GITHUB_WORKFLOW_SHA=restored)
            _git(repo, "branch", "-f", "release-control/2.0.0", controller)
            with self.subTest("wrong checkout"):
                _git(repo, "checkout", "-q", "--detach", base)
                refuse()
            _git(repo, "checkout", "-q", "--detach", target)
            with self.subTest("controller outside develop"):
                _git(repo, "branch", "-f", "develop", target)
                refuse()
            _git(repo, "branch", "-f", "develop", restored)
            with self.subTest("unexpected main"):
                _git(repo, "branch", "-f", "main", controller)
                refuse()
            with self.subTest("resume after main already advanced"):
                _git(repo, "branch", "-f", "main", target)
                self.assertEqual(stage(), 0)
                self.assertEqual(staged.read_text(), "trusted")

    def test_guard_authenticates_only_github_reads(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        guard = workflow.split("\n  guard:\n")[1].split("\n  build:\n")[0]
        self.assertIn("checks: read", guard.split("    steps:")[0])
        self.assertEqual(workflow.count("checks:"), 1)
        self.assertNotIn(": write", guard)
        self.assertEqual(workflow.count("GITHUB_TOKEN:"), 2)

        def step(name: str) -> str:
            block = guard.split(f"      - name: {name}\n")[1].split("\n      - ")[0]
            header, script = block.split("        run: |\n")
            self.assertIn("GITHUB_TOKEN: ${{ github.token }}", header.split("        env:\n")[1])
            return script

        checks = step("Fetch check runs")
        remote = step("Read PyPI, tag, and Release")
        api = f"https://api.github.com/repos/{rg.REPO}"
        responses: dict[str, tuple[int, dict[str, object]]] = {
            f"{api}/commits/{SHA}/check-runs?per_page=100": (200, {"check_runs": _green_checks()}),
            "https://pypi.org/pypi/maven-mcp/2.0.0/json": (404, {}),
            f"{api}/git/ref/tags/v2.0.0": (404, {}),
            f"{api}/releases/tags/v2.0.0": (404, {}),
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Only the stub is reachable as curl, even through env -u.
            for name in ("env", "grep", "mkdir"):
                (root / name).symlink_to(shutil.which(name) or f"/usr/bin/{name}")
            (root / "python3").symlink_to(sys.executable)
            (root / "release_guard.py").write_text(
                "import os, runpy\n"
                "assert 'GITHUB_TOKEN' not in os.environ and 'GH_TOKEN' not in os.environ\n"
                f"runpy.run_path({rg.__file__!r}, run_name='__main__')\n", encoding="utf-8",
            )
            curl = root / "curl"
            curl.write_text("""#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
url = args[-1]
status, body = json.loads(Path("responses.json").read_text())[url]
auth = [args[i+1] for i, a in enumerate(args) if a == "-H" and args[i+1].lower().startswith("authorization:")]
if url.startswith("https://api.github.com/"):
    assert auth == ["Authorization: Bearer fixture-token"]
else:
    assert not auth and "GITHUB_TOKEN" not in os.environ and "GH_TOKEN" not in os.environ
Path(args[args.index("-o")+1]).write_text(json.dumps(body))
if "-D" in args:
    Path(args[args.index("-D")+1]).write_text("HTTP/2 200\\r\\n\\r\\n")
if "-w" in args:
    print(status)
""", encoding="utf-8")
            curl.chmod(0o700)
            output = root / "outputs"
            env = {"PATH": tmp, "RUNNER_TEMP": tmp, "GITHUB_OUTPUT": str(output), "SHA": SHA,
                   "VERSION": "2.0.0", "GITHUB_TOKEN": "fixture-token", "GH_TOKEN": "unused"}

            def run(script: str) -> None:
                (root / "responses.json").write_text(json.dumps(responses), encoding="utf-8")
                proc = subprocess.run(
                    [shutil.which("bash") or "/bin/bash", "-c", script], cwd=tmp, env=env,
                    capture_output=True, text=True, timeout=15, check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

            run(checks)
            self.assertEqual(rg.load_check_runs_path(root / "check-pages"), _green_checks())
            run(remote)
            self.assertEqual(output.read_text().splitlines(), ["pypi_status=404", "tag_sha=", "release_exists=false"])
            responses[f"{api}/git/ref/tags/v2.0.0"] = (200, {"object": {"type": "tag", "sha": OTHER}})
            responses[f"{api}/git/tags/{OTHER}"] = (200, {"object": {"type": "commit", "sha": SHA}})
            responses[f"{api}/releases/tags/v2.0.0"] = (200, {"tag_name": "v2.0.0"})
            run(remote)
            self.assertEqual(output.read_text().splitlines()[-2:], [f"tag_sha={SHA}", "release_exists=true"])

    def test_release_workflow_shape(self) -> None:
        text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", text)
        self.assertNotIn("pull_request", text)
        self.assertNotIn("\n  push:", text)
        self.assertIn("group: release", text)
        self.assertIn("cancel-in-progress: false", text)
        self.assertIn("contents: read", text)
        self.assertEqual(text.count("id-token: write"), 1)
        self.assertIn(
            "needs.guard.outputs.class == 'publish' || "
            "needs.guard.outputs.class == 'missing-file' || "
            "needs.guard.outputs.class == 'repair-github'",
            text,
        )
        self.assertIn("needs: [guard, build]", text)
        self.assertIn("needs: [guard, publish]", text)
        self.assertIn("name: pypi", text)
        self.assertIn("url: https://pypi.org/p/maven-mcp", text)
        self.assertNotIn("UV_PUBLISH_TOKEN:", text)
        self.assertIn("unset UV_PUBLISH_TOKEN UV_PUBLISH_USERNAME UV_PUBLISH_PASSWORD", text)
        self.assertIn('uv publish --trusted-publishing always "$file" "${file}.publish.attestation"', text)
        self.assertLess(text.index("reason: missing-attestation"), text.index("uv publish --trusted-publishing"))
        self.assertIn('run_guard poll --version "$VERSION" --dist dist', text)
        self.assertIn("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", text)
        self.assertIn("astral-sh/setup-uv@c771a70e6277c0a99b617c7a806ffedaca235ff9", text)
        self.assertIn("enable-cache: false", text)
        self.assertIn("uv python install 3.13", text)
        self.assertIn("actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a", text)
        self.assertIn("actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c", text)
        self.assertIn("astral-sh/attest-action@f589a42a7efb6fe400b4f400de60b4bc90390027", text)
        self.assertIn(
            "actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1",
            text,
        )
        self.assertIn("retention-days: 5", text)
        self.assertIn("1.0.0|1.1.0", text)
        self.assertNotIn("force=true", text)
        self.assertNotIn("git push", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("fetch-depth: 0", text)
        self.assertIn("refs/heads/main:scripts/release_guard.py", text)
        self.assertIn("env -u GH_TOKEN", text)
        self.assertNotIn("cp scripts/release_guard.py", text)
        self.assertIn("guard/release_guard.py", text)
        self.assertNotIn("find guard", text)
        self.assertNotIn("assert-dispatch-env", text)
        self.assertIn('-F body=@"${RUNNER_TEMP}/release-body.md"', text)
        self.assertNotIn('-f body="@', text)
        self.assertIn("name: release-guard", text)
        self.assertIn("name: release-sources", text)
        self.assertIn("--pyproject sources/pyproject.toml", text)
        self.assertIn("release-listed", text)
        self.assertIn("--paginate", text)
        self.assertIn("--slurp", text)
        self.assertLess(text.index("name: release-guard"), text.index("name: Classify"))
        self.assertLess(text.index("name: release-sources"), text.index("uv build --sdist --wheel"))
        self.assertLess(text.index("inspect-dist"), text.index("astral-sh/attest-action@"))
        self.assertLess(
            text.index("astral-sh/attest-action@"),
            text.index("uv publish --trusted-publishing always"),
        )
        self.assertNotIn(FROZEN_V110, text)
        self.assertNotIn(FROZEN_V100, text)

    def test_only_successful_verified_publication_can_promote_main(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        before_publish, rest = workflow.split("\n  publish:\n")
        publish, promote = rest.split("\n  promote:\n")
        self.assertIn("needs: guard", before_publish)
        self.assertIn('git show "$SHA:pyproject.toml"', before_publish)
        self.assertIn("needs: [guard, build]\n    if: success() &&", publish)
        self.assertIn("environment:\n      name: pypi", publish)
        self.assertIn("id-token: write", publish)
        self.assertLess(publish.index("inspect-dist"), publish.index("run_guard upload-files"))
        self.assertLess(publish.index("run_guard upload-files"), publish.index("uv publish --trusted-publishing"))
        self.assertTrue(publish.rstrip().endswith('run_guard poll --version "$VERSION" --dist dist'))
        self.assertNotIn("continue-on-error:", workflow)
        self.assertIn("needs: [guard, publish]\n    if: success() &&", promote)
        self.assertIn("environment: release", promote)
        self.assertNotIn("actions/create-github-app-token@", before_publish + publish)
        self.assertIn("actions/create-github-app-token@", promote)
        self.assertNotIn("gh api --method PATCH", before_publish + publish)
        self.assertNotIn("reason: prerelease-main", promote)
        patch_main = 'gh api --method PATCH /repos/kirich1409/maven-mcp/git/refs/heads/main -f sha="$SHA"'
        self.assertEqual(promote.count(patch_main), 1)
        self.assertLess(promote.index('release_guard.py" promote'), promote.index(patch_main))
        self.assertLess(promote.index('if [ "$main_action" = "update" ]'), promote.index(patch_main))
        self.assertLess(promote.index(patch_main), promote.index('if [ "$tag_action" = "create" ]'))
        self.assertLess(promote.index("reason: tag-exists"), promote.index('-f ref="refs/tags/v${VERSION}"'))

    def test_workflow_candidate_checks_match_python_and_mark_prereleases(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        checks = [line.strip() for line in workflow.splitlines() if 'if ! [[ "$VERSION" =~' in line]
        self.assertEqual(len(checks), 5)
        self.assertEqual(len(set(checks)), 1)
        for version in ("2.0.0", "2.0.0-RC1", "2.1.0-RC10", "2.0.0-RC0", "2.0.0rc1", "1.1.0\n2.0.0"):
            proc = subprocess.run(
                ["bash", "-c", checks[0] + " exit 1; fi"],
                env={**os.environ, "VERSION": version}, check=False,
            )
            self.assertEqual(proc.returncode == 0, rg.parse_version(version) is not None, version)
        self.assertIn("release_flags=(-F prerelease=true -f make_latest=false)", workflow)
        self.assertIn('"${release_flags[@]}"', workflow)
        self.assertEqual(workflow.count("maven-mcp/${VERSION/-RC/rc}/json"), 2)
        self.assertEqual(workflow.count("release-listed"), 2)
        self.assertLess(workflow.index("release-listed"), workflow.index("release_exists=true"))
        self.assertLess(workflow.rindex("release-listed"), workflow.rindex("release_exists=true"))

    def test_candidate_requires_a_prerelease_in_both_github_responses(self) -> None:
        tag = "v2.0.0-RC2"
        correct = {"tag_name": tag, "prerelease": True}
        other = {"tag_name": "v1.1.0", "prerelease": False}
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()):
            path = Path(tmp) / "response.json"
            args = argparse.Namespace(tag=tag, body=str(path))

            def listed(response: object) -> int:
                path.write_text(json.dumps(response), encoding="utf-8")
                return rg.cmd_release_listed(args)

            self.assertEqual(listed(correct), 0)
            self.assertEqual(listed([[other], [{**correct, "draft": True}]]), 0)
            self.assertEqual(listed([[other]]), 1)
            for wrong in ({"tag_name": tag}, {"tag_name": tag, "prerelease": False},
                          {"tag_name": tag, "prerelease": "true"}):
                self.assertEqual(listed(wrong), 2)
                self.assertEqual(listed([[other], [wrong]]), 2)
                self.assertEqual(listed([[correct], [wrong]]), 2)

    def test_release_tag_present_includes_drafts_and_pages(self) -> None:
        tag = "v1.2.0"
        self.assertTrue(rg.release_tag_present({"tag_name": tag, "draft": True}, tag))
        self.assertFalse(rg.release_tag_present({"tag_name": "v9.9.9", "draft": False}, tag))
        pages = [[{"tag_name": "v0.1.0"}], [{"tag_name": tag, "draft": True}]]
        self.assertTrue(rg.release_tag_present(pages, tag))
        self.assertFalse(rg.release_tag_present([[{"tag_name": "v0.1.0"}]], tag))
        self.assertFalse(rg.release_tag_present("v1.2.0", tag))


if __name__ == "__main__":
    unittest.main()
