---
name: latest-version
description: >-
  Use when the user asks to "find the latest version", "what version is",
  "current version of", "what's the latest", "check version", "find version", or provides a
  groupId:artifactId and wants version information. Finds the latest version of a Maven artifact.
---

# Latest Version

Find the latest version of a Maven artifact via the plugin MCP server (project-aware
repository resolution, cache, relocation detection).

## Arguments

The user provides `groupId:artifactId`, for example:
- `io.ktor:ktor-server-core`
- `org.jetbrains.kotlin:kotlin-stdlib`
- `com.google.dagger:hilt-android`

## Steps

1. Parse the user's input to extract `groupId` and `artifactId` (split by `:`).
   If the input has no `:`, ask the user to provide it in `groupId:artifactId` form.

2. **Call `get_latest_version`** with:
   - `groupId`, `artifactId`
   - optional `projectPath` when the user is inside a project (uses declared repos)

   - optional `line` when the user requests a variant such as `jre` or `android`
   - `includePrereleases: true` only if the user explicitly allows prereleases

   By default report the newest bare stable. If `latestVersion` is absent, show `availableLines` and ask before switching lines. If empty, report no eligible match. Never label an unclassified variant stable. A request for prereleases includes stable releases too.

3. Present the tool result:
   - `latestVersion` and `stability` when present
   - If the user asks about publication or repositories disagree, show each `published` row's `repository`, `latest` and `release` when present. Never substitute a tag for the requested line's `latestVersion`.
   - `allVersionsCount` when useful
   - `resolvedFrom` (which repo listed the selected version; note `viaPublicFallback` if true)
   - `repositoryErrors` and `warnings` when present. With failed repositories, qualify any match or missing line as limited to those that answered.
   - `relocatedTo` when present — call `get_latest_version` again for that coordinate with the same options. Do not propose adding the old coordinate.

   Example:

   ```
   ## io.ktor:ktor-client-core

   Latest: 3.1.3 (stable)
   Resolved from: https://repo1.maven.org/maven2 (dependency)
   ```

## Error handling

- If the tool reports not found / error, tell the user and suggest checking spelling.
  Do **not** invent a version from memory.
- Optional: `verify_coordinates` with the same GA if the user may have hallucinated the name.

## Fallback (MCP unavailable only)

If `get_latest_version` cannot be called, fetch `maven-metadata.xml` from public repos
(Maven Central → Google Maven for Android/Google groups → Gradle Plugin Portal for
`.gradle.plugin` markers), parse `<version>` / `<latest>` / `<release>`, and pick the
highest stable version for a default lookup. For explicit variants or prereleases report the unavailable lookup instead of silently switching policy. Note that this path **skips project-declared private repos** and
relocation detection — say so when reporting.
