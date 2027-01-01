---
name: dependency-conflicts
description: >-
  Use when the user asks "do I have conflicting dependency versions", "is there a diamond
  dependency problem", "which libraries resolve to more than one version", "check for
  version conflicts across my project", or wants to know whether two paths in the
  dependency graph pull in incompatible versions of the same library.
disable-model-invocation: true
---

# Dependency Conflicts

Detect Maven/Gradle coordinates (`groupId:artifactId`) that appear at more than one version
across a project's dependency graph, and report which version wins.

## Steps

1. Call **`detect_dependency_conflicts`** with `projectPath` (default: cwd) and optional
   `buildSystem` (`maven` or `gradle`) to override auto-detection.

   - **Gradle projects** compare versions across Gradle-resolved scan usages
     (`resolvedBy: "gradle"`) — mediation is `highest-wins`.
   - **Maven projects** fetch a POM graph per versioned direct dependency and union
     `groupId:artifactId → {versions seen}` — mediation is `nearest-wins` (BFS depth from
     each direct root; same-depth ties break to the highest version).

2. Present each conflict: the GA, `versions` seen, `resolvedTo` (what wins), `strategy`,
   and `risk` (`high`/`medium`/`low`). Sort by risk descending.

Only report no conflicts when the scan completed and `conflicts` is empty.
Check `scannedRoots`, `partial`, `errors`, `notes` and `capabilityUnavailable`.
If no roots were examined, say so. If a root failed, report what was checked
and preserve any conflicts found elsewhere.

Match `relocatedTo` on a conflict source to that exact version. Entries under `relocations[]` may describe other POMs examined for this project. Follow the relocation procedure in `/latest-version` for each target.

## Known limitations

Each Maven root is resolved in isolation. The walk applies exclusions along the
dependency path. Version ranges, profiles and the consuming project's management
can change the actual classpath. For Gradle, only resolved scan usages contribute.
An unmatched declaration or unused alias alone cannot establish a conflict.

## Fallback (MCP unavailable only)

For Gradle, `./gradlew <module>:dependencies --configuration <name>` already prints
conflict resolution (`-> x.y.z` annotations) — read that output directly instead of
reimplementing mediation by hand. For Maven, `mvn dependency:tree -Dverbose` shows omitted
conflicting versions. Prefer the real build tool's own resolution over a hand-rolled graph
walk in both cases.
