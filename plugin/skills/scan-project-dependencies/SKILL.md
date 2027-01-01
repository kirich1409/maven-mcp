---
name: scan-project-dependencies
description: >-
  Use when the user asks to "list my project's dependencies", "what dependencies does this
  project declare", "show me all the libraries in this build file", "extract dependencies
  from my Gradle/Maven project", or wants a raw inventory of declared coordinates without
  checking for updates or vulnerabilities. Does not fetch latest versions — see /check-deps
  for that.
disable-model-invocation: true
---

# Scan Project Dependencies

Extract the dependencies a project declares in its build files — Gradle
(`build.gradle[.kts]`, version catalogs) or Maven (`pom.xml`) — as a raw inventory, with no
version-freshness or vulnerability checking.

## Steps

1. Call **`scan_project_dependencies`** with `projectPath` (default: cwd).

   For a Gradle project, this resolves production `*RuntimeClasspath` configurations via the
   project's own `gradlew` and merges build-file provenance (catalog alias, source file,
   usages) onto the Gradle-resolved coordinates — `resolvedBy: "gradle"` in the result means
   versions came from actual Gradle resolution (BOM/platform/constraints applied), not
   regex-guessed. A Maven-only project (no `gradlew`) is parsed from `pom.xml` directly.

   For each Gradle usage, give its selected `version` and show a differing
   `sources[].requestedVersion` beside the declaring file, configuration or catalog alias.
   Keep rows from different modules separate. If `sourceAmbiguous` is true, list the
   possible declarations or say none matched. Keep `resolvedBy: "provenance"` rows,
   including unused aliases, separate from the versions selected by Gradle.
   Use the reported build file even when its directory differs from the module name.
   Surface `gradleErrors` and `notes` even when `partial` is absent. If the wrapper
   failed, a list of catalog entries alone cannot establish runtime coverage.
   Gradle can apply a constraint to a transitive dependency. A constraint alone
   does not put that dependency in the direct inventory.

   For Maven, state that the inventory covers project dependencies and excludes plugin
   classpaths. If `mavenIssues` is present, give each `path` and `reason`. Profile activation
   depends on the Maven invocation. Do not describe a partial scan as a complete inventory.
   Name any module that was skipped and keep the rows from modules that were read.
   When a module names a POM file such as `shared/api.xml`, use that path directly.
   When `version` is null, show `effectiveVersion` if available and name the managing
   POM or imported BOM from `managedBy`. A sibling module can use a different version.
   Keep different `type` and `classifier` values separate even within one module.

2. Present the inventory grouped by `sourceKind` (`catalog-library` / `catalog-plugin` /
   `module-direct` / `plugins-dsl` / `buildscript-classpath` / `buildsrc` /
   `convention-plugin` / `gradle-resolved`), each with
   its declared/resolved version, module, and configuration.

3. Surface `deadRepositoryHints` when present (e.g. a lingering `jcenter()` declaration —
   read-only since 2021, fully sunset).

Report a BOM or parent redirect (`relocatedTo` or `relocations[]`) on its own coordinate. A library managed by that POM keeps its own identity. Follow the relocation procedure in `/latest-version` for each target.

## Constraints and non-goals

- Not for checking whether any of these are outdated or vulnerable — use `/check-deps` or
  `/audit-project-dependencies`, which call this tool internally and add version/CVE data.
- Not for the resolved transitive closure of a single dependency — use `/transitive-graph`.

## Fallback (MCP unavailable only)

Glob/Read build files (`build.gradle*`, `settings.gradle*`, `pom.xml`,
`gradle/libs.versions.toml`) and regex-extract coordinates yourself. State that this skips
Gradle-resolved effective versions (BOM/platform/constraints) and dead-repository hints.
