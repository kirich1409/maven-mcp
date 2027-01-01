---
name: check-deps-vulnerabilities
description: >-
  Use when the user asks to "check vulnerabilities",
  "scan CVEs", "check dependency vulnerabilities", "are my dependencies
  vulnerable", "security audit dependencies", "find CVEs in deps", "OSV scan",
  or wants to know which Maven/Gradle dependencies have known CVE/GHSA
  advisories. Checks Gradle and Maven projects against OSV.dev.
---

# Check Dependency Vulnerabilities

Check the project's direct production dependencies for known CVE/GHSA advisories.
Gradle projects require `gradlew`. Maven projects use the reactor POM scan.

## Step 1 — Collect coordinates via MCP (preferred)

**Option A (full audit):** call `audit_project_dependencies` with
`includeVulnerabilities: true` and `productionOnly: true` (unless the user asks to include
test scopes). Use the per-dependency `vulnerabilities` from the result. List any row whose `incompleteChecks` includes `vulnerabilities` as unverified. Keep findings that did arrive. Report `summary.incomplete` separately from the vulnerable count because the sets can overlap.

**Option B (vulns only):**

1. Call `scan_project_dependencies` with `projectPath` (default cwd).
2. Keep production-scoped coordinates. Use `effectiveVersion` for Maven rows without
   a literal version. List unresolved pins separately as unchecked.
3. Call **`get_dependency_vulnerabilities`** with batches of at most 100
   `{groupId, artifactId, version}` entries. Pass the same `projectPath` each time.
   Keep the input order when joining responses.

For both options check `partial`, `mavenIssues`, `gradleErrors` and `notes`.
Report missing modules and failed configurations. Keep findings on
`resolvedBy: "provenance"` rows such as unused catalog aliases separate from
findings on Gradle-selected dependencies. An unused alias does not establish exposure.

## Step 2 — Build the report

List dependencies with `capabilityUnavailable` separately as unverified. Keep any known findings, including first-page findings on a `truncated` row. A failed batch does not invalidate successful siblings.

Audit findings provide `id`, `malicious` and any available `severity` and `fixedVersion`.
Omit the Summary column unless `get_dependency_vulnerabilities` supplied advisory text.
Use that tool for details on the exact pins if needed. Flag malicious packages first.

Report each advisory with `detailsUnavailable` even if its severity is unknown. Say whether a cap, deadline or provider failure prevented lookup. Carry `summary.advisoriesWithoutDetails` from the audit when available. Missing details cannot show whether a fix exists.

Sort: CRITICAL → HIGH → MEDIUM → LOW → unknown, then lexicographic by
`groupId:artifactId`.

Render a markdown table (one row per dependency × finding):

| Source file | Artifact | Current | Severity | CVE/GHSA | Summary | Fixed in |
|-------------|----------|---------|----------|----------|---------|----------|

For a Gradle finding, show the selected version and the affected modules. Check
`usages[].sources` in the audit or `sources` in a scan. If `sourceAmbiguous` is true,
list the possible files or mark the source unknown. Never infer the editable pin
from the first usage.

Link advisories as `https://osv.dev/vulnerability/{id}`.

**Summary line:**
`Total: N findings across M packages (X critical, Y high, Z medium, W low).`
`Scanned: K dependencies total. Test configurations excluded.`

**If there are no findings, the project scan is complete and all requested queries completed**
> No known vulnerabilities found in production dependencies. (Scanned K dependencies. Test configurations were excluded.)

Then stop — no remediation prompt.

**Disclaimer (always print once):**
> Note: OSV does not cover shaded/uber JARs. Dependencies bundled inside a fat JAR may
> carry CVEs that this scan will not surface.

## Step 3 — Remediation

When at least one finding exists, ask the user — one question, four options:

1. **Update all** — upgrade every vulnerable package to its recommended fixed version.
2. **Update CRITICAL + HIGH only** — leave MEDIUM/LOW for later.
3. **Show details for a specific CVE/GHSA** — ask which one; prefer the hydrated fields
   already returned, or fetch `https://api.osv.dev/v1/vulns/{id}` only if more detail is needed.
4. **Report only** — make no changes.

**Evaluate fixes before editing.** Call `get_dependency_vulnerabilities` with
`verifySafeUpgrade: true`, `projectPath` and at most 100 original pins per call. The inferred
`safeUpgrade.version` comes from the queried package and the line containing the pin.
The candidate may still be affected. Use it for remediation only when `verification`
is `checked`, `fixesAllKnown` is `true`, and `connectable` is true. Check compatibility
and build constraints separately. Report `remainingAdvisories` and `newAdvisories`
separately. For other outcomes show `reason` when present and list the package under
"Manual upgrade required". Never copy an implementation fix into a plugin marker pin.

## Step 4 — Apply updates

When the user picks option 1 or 2:

1. Edit only the version value in the catalog / build file / pom.xml.
2. **MANDATORY:** run the project build (`./gradlew build` or `mvn compile`).
3. On success, report what was updated and which advisories each upgrade closes.
4. On failure, attempt a trivial fix or revert that entry; re-run the build.

**Never report "vulnerabilities patched" without a passing build.**

## Known limitations

State when relevant:

- Test / build / annotation-processor configurations excluded by default.
- Direct dependencies only. A complete transitive audit needs separate graph checks.
- Gradle plugin findings apply to `resolvedImplementation`. Show the original marker pin
  alongside the actual implementation GAV. With `implementationStatus: "unknown"`, the
  plugin was skipped. Report it as unverified, including in an issues-only audit.
- Composite builds via `includeBuild` may be incomplete.
- Only `resolvedBy: "gradle"` identifies versions selected by Gradle.

## Fallback (MCP unavailable only)

Respect offline settings and configured service endpoints. If public access is
disabled and no approved provider is available, mark the check incomplete and stop.

Glob/Read build files, extract production GAVs, POST
`https://api.osv.dev/v1/querybatch`, then **hydrate** each unique id with
`GET https://api.osv.dev/v1/vulns/{id}` before reporting severity/summary/fixedVersion.
Bare querybatch `{id, modified}` is not enough. `fixedVersion` is the `fixed` event of the
ECOSYSTEM interval that contains the queried version on the affected entry whose
`package.ecosystem` is `Maven` and whose `package.name` is `groupId:artifactId`. Do not take the first ECOSYSTEM `fixed`. `fixed` is exclusive. `last_affected` is inclusive and
is not a fix. `limit` is not a fix. If the containing interval has no `fixed`, omit
`fixedVersion`. Do not borrow a fix from another line of the same package or from a
different package. Skip plugin markers on this fallback and list them as unverified.
The fallback has no project repository awareness.

## Language

This SKILL.md is in English. Runtime output follows the user's chat language. CVE/GHSA
identifiers, package coordinates, and version numbers stay in their original form.
