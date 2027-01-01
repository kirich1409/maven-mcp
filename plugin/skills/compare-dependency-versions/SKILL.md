---
name: compare-dependency-versions
description: >-
  Use when the user gives one or more dependencies together with their CURRENT version and
  asks "is my version of X behind latest", "how far behind is 3.0.0", "what upgrade type
  would this be — major, minor, or patch", "classify the version jump from A to B", or wants
  upgrade-type classification for specific coordinates outside of a full project scan.
disable-model-invocation: true
---

# Compare Dependency Versions

Return the pin and the candidate versions newer than it. The server does not choose one of them.

If `observedAt` is present, report the cached observation time. Use the row time when available. Do not describe a cached result as a fresh check.

## Steps

1. Parse `groupId`, `artifactId`, `currentVersion` for each dependency from the user's
   message (or from context, e.g. a version noticed in a build file).

2. Call **`compare_dependency_versions`** with:
   - `dependencies`: `[{groupId, artifactId, currentVersion}, ...]`
   - optional `projectPath`

3. Present per-dependency: `currentVersion`, `currentLine`, and each candidate's
   `version`, `line`, `distance`, and `stability` when present. An omitted `stability`
   is not stable. `summary` is `total` only.

**A row with `error` was not compared.** Show the coordinate and the error. Do not call it "no upgrade". Say no upgrade only when every row has no `error`, no `repositoryErrors`, no `relocatedTo` and empty `candidates`. Do not propose edits in that case.

Surface `repositoryErrors` and `warnings`. When one repository failed, limit the comparison to those that answered. Report conflicting `published` tags by `repository`. Use the union of listings already represented in `candidates` for the naming rule. Never turn a `latest` or `release` tag into a recommendation.

Show each candidate’s `source.repository` and any `source.alsoFoundIn`. Report `connectsThrough` separately if it differs. When `connectable: false`, keep the version visible and ask before any build edit. Never add a repository.

Name one version only when `currentLine` is `release` and the candidates contain exactly one newer bare stable of that same major.minor and no other bare stable. Otherwise leave the list for the model to read. When `relocatedTo` is present, skip that naming rule. Keep the candidate list with the old coordinate. Follow `/latest-version` and call `get_latest_version` separately for each target with the same `projectPath`, `line` and `includePrereleases`. Stop on a cycle or an unavailable target. Do not propose adding the old coordinate.

## Constraints and non-goals

- Not for scanning a whole project's build files for outdated dependencies — use
  `/check-deps` (which also offers to apply the updates).
- Not for a version with no current baseline to compare against — use `/latest-version` or
  `/check-multiple-versions`.

## Fallback (MCP unavailable only)

Respect offline and mirror settings. Use the same repository selection as the
`/latest-version` fallback. For each pin, show the newest newer bare stable in its
minor, each newer minor and each higher major. Also keep the newest newer known
prerelease per numeric core and the newest newer version of each unclassified
line. Skip datestamp versions when ordinary versions exist. Identify the source
and any missing private repository checks. If you cannot reproduce the comparison,
report the limitation and leave the version open.
