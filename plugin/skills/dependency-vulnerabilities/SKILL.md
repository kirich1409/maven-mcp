---
name: dependency-vulnerabilities
description: >-
  Use when the user names one or a few specific dependencies (with version) — not a whole
  project — and asks "does io.ktor:ktor-server-core 3.1.0 have any known vulnerabilities",
  "check this library for CVEs before I add it", "is this version affected by any GHSA", or
  wants an OSV.dev vulnerability check for coordinates that may not even be in a build file
  yet. For scanning an entire Gradle/Maven project's declared dependencies use
  /check-deps-vulnerabilities instead.
disable-model-invocation: true
---

# Dependency Vulnerabilities

Check specific, already-known Maven coordinates (groupId:artifactId:version) for known
CVE/GHSA advisories via OSV.dev — for artifacts the user names directly, not a project
scan.

## Steps

1. Parse `groupId`, `artifactId`, `version` for each dependency named by the user.

2. Call **`get_dependency_vulnerabilities`** with:
   - `dependencies`: `[{groupId, artifactId, version}, ...]`. Split longer lists into batches of at most 100 for both the original check and fix verification.
   - optional `projectPath` — improves Gradle plugin-marker resolution (a marker
     coordinate like `{id}:{id}.gradle.plugin` is resolved to its real implementation GAV
     before querying OSV, since OSV indexes the implementation, not the marker)

   Keep each marker's original coordinates in the report. Show the actual
   `resolvedImplementation` beside it. With `implementationStatus: "unknown"`, the
   plugin was skipped. Never treat its empty list as evidence of no advisories.
   A truncated or mismatched marker POM and an optional dependency alone leave
   the implementation unknown. Never infer it from the plugin name.

3. Present per-dependency findings: `id`, `severity`, `summary`, `fixedVersion`. Sort
   CRITICAL → HIGH → MEDIUM → LOW → unknown. Link advisories as
   `https://osv.dev/vulnerability/{id}`.

   **`malicious: true`** on any finding is a distinct, stronger signal than a CVE severity
   (OSSF Malicious Packages convention) — call it out separately and first; recommend
   removing the dependency rather than just tracking the CVE.

   A `safeUpgrade.version` is the highest boundary for the queried package and the line
   containing the pin. A later affected interval can include it. To evaluate a fix,
   repeat the check on the original pin with `verifySafeUpgrade: true` and `projectPath`.
   Report no known advisories at the candidate only when `verification` is `checked`
   and `fixesAllKnown` is `true`. Separate `remainingAdvisories` from `newAdvisories`.
   Otherwise include `reason` when present. A public-only listing (`connectable: false`)
   leaves build access unconfirmed. An implementation fix never selects a plugin marker
   version. Always check compatibility before recommending an edit.

**Coverage**. Check each row's `capabilityUnavailable` before reporting no findings. A malformed or mismatched OSV batch leaves all its coordinates unverified. Report those coordinates separately and keep findings from successful batches. A `truncated` row may have additional advisories. Keep IDs and malicious flags when `detailsUnavailable` reports a cap, deadline or provider failure. Only say that no fix was reported when the advisory details were actually retrieved.

Repository discovery, advisory lookups and optional candidate verification share a 30-second budget. If verification reaches the deadline, report the findings for the original pin and identify the candidate as unverified.

**Disclaimer (always mention once):** OSV does not cover shaded/uber JARs — a dependency
bundled inside a fat JAR may carry CVEs this check will not surface.

Report a marker's `relocatedTo` separately from findings on its implementation. Check the new pin independently before proposing a fix. Follow the relocation procedure in `/latest-version` for each target.

## Constraints and non-goals

- Not for "are my project's dependencies vulnerable" with no specific coordinates in hand —
  use `/check-deps-vulnerabilities`, which resolves the project via `gradlew` first.

## Fallback (MCP unavailable only)

Respect offline settings and configured service endpoints. If public access is
disabled and no approved provider is available, mark the check incomplete and stop.

POST the coordinates to `https://api.osv.dev/v1/querybatch`, then **hydrate** each unique
returned id with `GET https://api.osv.dev/v1/vulns/{id}` before reporting
severity/summary/fixedVersion — the bare querybatch response (`{id, modified}` only) is not
enough to report severity. `fixedVersion` is the `fixed` event of the ECOSYSTEM interval
that contains the queried version on the affected entry whose `package.ecosystem` is `Maven`
and whose `package.name` is `groupId:artifactId`. Do not take the first ECOSYSTEM `fixed`.
`fixed` is exclusive. `last_affected` is inclusive and is not a fix. `limit` is not a fix.
If the containing interval has no `fixed`, omit `fixedVersion`. Do not borrow a fix from
another line of the same package or from a different package. Omit Gradle plugin markers
from the fallback query and report them as unverified.
