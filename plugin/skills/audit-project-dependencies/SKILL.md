---
name: audit-project-dependencies
description: >-
  Use when the user asks for "a full dependency audit", "audit my project for outdated,
  vulnerable, and non-compliant licenses in one report", "comprehensive dependency report",
  "give me everything on my dependencies at once", or wants one combined report covering
  version freshness, vulnerabilities, and (optionally) license posture in a single call,
  rather than three separate checks.
---

# Audit Project Dependencies

Run one combined dependency audit: scan the project, check for available updates,
optionally query OSV.dev for vulnerabilities, and optionally add license categorization —
in a single tool call instead of chaining `/scan-project-dependencies` +
`/compare-dependency-versions` + `/dependency-vulnerabilities` + `/dependency-license` by
hand.

If `observedAt` is present, report the cached observation time. Use the row time when available. Do not describe a cached result as a fresh check.

## Steps

1. Call **`audit_project_dependencies`** with:
   - `projectPath` (default: cwd)
   - `includeVulnerabilities` — default `true`
   - `onlyIssues` — default `false`. Use `true` for a shorter report that keeps incomplete checks and findings.
   - `productionOnly` — default `true` (excludes test-scope dependencies)
   - `includeLicenses` — default `false`; set `true` when the user wants license posture
     in the same report (adds extra POM/GitHub fetches, so it's opt-in)

2. Present the report:
   - Inspect `gradleErrors` and `notes` even when `partial` is absent. Keep `resolvedBy: "provenance"` rows such as unused aliases separate from resolved runtime dependencies. A catalog-only result cannot establish full project coverage.
   - Gradle can select the same `currentVersion` for several modules. Show each usage with its matching `usages[].sources`, including the declared configuration and any differing `requestedVersion`. If `sourceAmbiguous` is true, explain which files could be involved or which usage lacks a match. Do not select an edit target from the first usage.
   - Use Gradle's reported file for remapped modules. When an alias and a literal both match, keep both visible. Check constraints separately when explaining why Gradle selected a different version.
   - For Maven, include every `mavenIssues` path and reason. The audit excludes plugin classpaths and skips profile declarations. With `partial: true`, qualify the totals as covering the rows that could be scanned. A skipped module is outside those counts. Keep its diagnostic even with `onlyIssues: true`.
   - Keep Maven rows grouped by consuming module and distinguish their `type` and `classifier` when present. For a managed dependency, show `currentVersion` and the POM or BOM identified by `managedBy`. Its version may differ in a sibling module.
   - Candidate table from `dependencies[]` (`currentVersion`, `currentLine`, `candidates`), grouped by
     `source.kind` like `/check-deps` does. Follow that skill's naming rule. The server does not choose a version. Vulnerability and license fields describe the pin.
   - Keep `relocatedTo` on the pin whose POM supplied it. Follow the relocation procedure in `/latest-version`. Call `get_latest_version` separately with the same `projectPath`, `line` and `includePrereleases`. Stop on cycles and unavailable targets. Never recommend the old coordinate.
   - Show conflicting `published` tags per `repository`. Apply the naming rule to `candidates` only. Call out `repositoryErrors` and `warnings`. Empty candidates with a failed repository leave the update check incomplete.
   - Keep candidate `source.repository` and `source.alsoFoundIn` separate from the dependency’s build-file `source`. Mention `connectsThrough` if it differs. When `connectable: false`, keep the version visible and ask before any build edit. Never add a repository.
   - Vulnerabilities section for any entry with non-empty `vulnerabilities[]`, sorted by
     severity; call out `malicious: true` findings first.
   - For a Gradle plugin, keep the marker's version candidates separate from findings on `resolvedImplementation`. Report `implementationStatus: "unknown"` as an incomplete plugin check even if the vulnerability list is empty.
   - When `includeLicenses` was set, a `licenses` section (`summary.byCategory`,
     `uniqueSpdxIds`, `hasProprietaryOrCopyleft`) plus `newLicenseCategories` — categories
     that appear exactly once in the scanned set (e.g. one AGPL dependency in an otherwise
     Apache/MIT tree).
   - Lead with `summary.total`, `upgradeable`, `vulnerable` and `incomplete`. The last number counts dependencies with at least one incomplete requested check. `summary.incompleteChecks` counts all gaps. Report `summary.disabledChecks` separately. A disabled vulnerability check provides no evidence about advisories.
   - Show each affected row's `incompleteChecks` and any `error`, `repositoryErrors` or `capabilityUnavailable`. Keep known candidates and findings even when another check failed. A deadline, outage or malformed response leaves coverage incomplete.
   - Report `summary.advisoriesWithoutDetails` even if severity or fix information is absent. Keep the advisory ID and `malicious` flag. Explain `detailsUnavailable` as a lookup cap, deadline or provider failure. Missing details leave the fix unknown.
   - With `onlyIssues`, use `summary.withIssues` and `summary.clean` as returned. A dependency can have both an upgrade and incomplete checks. Count it once and limit any clean claim to the checks the caller requested.

3. Follow the same confirm-before-edit discipline as `/check-deps` if the user wants
   updates applied — this skill's job is the combined report, not unattended edits.

## Constraints and non-goals

- Not for only checking for updates — `/check-deps` is narrower and offers to apply them.
- Not for only checking vulnerabilities against a whole project —
  `/check-deps-vulnerabilities`.
- Not for a single named dependency outside project context —
  `/check-multiple-versions`, `/compare-dependency-versions`, `/dependency-vulnerabilities`,
  or `/dependency-license`.

## Fallback (MCP unavailable only)

Compose the fallbacks of `/scan-project-dependencies`, `/compare-dependency-versions`, and
`/dependency-vulnerabilities` (plus `/dependency-license` when licenses were requested) by
hand. State clearly that this loses the single-call dedup (metadata/POM fetches are no
longer cached across the three checks).
