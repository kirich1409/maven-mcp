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

If `observedAt` is present, report the cached observation time. Use the row time when available. Do not describe a cached result as a fresh check.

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

   Check `status` first. For `unknown`, report the error and incomplete coverage. For `absent`, report that all queried repositories returned a miss. Neither has a line list. For `exists`, report the newest bare stable by default. When `latestVersion` is absent, show `availableLines` and ask before switching lines. An empty list means no eligible version among the responding repositories. Never label an unclassified variant stable. A request for prereleases includes stable releases too.

3. Present the tool result:
   - `latestVersion` and `stability` when present
   - If the user asks about publication or repositories disagree, show each `published` row's `repository`, `latest` and `release` when present. Never substitute a tag for the requested line's `latestVersion`.
   - `allVersionsCount` when useful
   - Show `source.repository` and any `source.alsoFoundIn` for the selected version. `connectsThrough` identifies a declared build route, which can have stale metadata. When `connectable: false`, keep the version visible and ask the user before editing the build. Never add a repository.
   - `repositoryErrors` and `warnings` when present. With failed repositories, qualify any match or missing line as limited to those that answered.
   - `relocatedTo` when present. Follow the relocation procedure below before naming any version.

   Example:

   ```
   ## io.ktor:ktor-client-core

   Latest: 3.1.3 (stable)
   Resolved from: https://repo1.maven.org/maven2 (dependency)
   ```

## Relocation

1. Show the original coordinate and its `relocatedTo`. Its existence, repository,
   published tags and candidates describe the original stub. Do not propose adding
   the old coordinate. A target version in the POM may just repeat the original pin.
2. Stop if the target contains an unresolved Maven property such as `${new.name}`.
   Report the stub and the missing value. Never send an expression as a coordinate.
   Otherwise follow the chain one hop at a time. Call `get_latest_version` separately with
   the target `groupId` and `artifactId`. Keep the same `projectPath`, requested
   `line` and `includePrereleases` at every hop, including their defaults.
   Never substitute the version copied from the stub for the result of that call.
3. Keep the coordinates already queried under this policy, starting with the
   first latest lookup. Before repeating a group and artifact, stop and show the
   cycle, including a self-reference. If the target is unavailable (`absent`,
   `unknown`, a tool failure or no eligible version on the requested line),
   stop and report which check failed. Show `availableLines` if supplied.
   Leave the version open and ask before switching lines or changing the build.
4. Only a terminal answer with an eligible version identifies a usable target.
   Set `use` to that coordinate and apply the usual repository and version checks
   there. Never transfer an earlier hop's candidates, checks or conclusions.

## Error handling

- If the tool reports not found / error, tell the user and suggest checking spelling.
  Do **not** invent a version from memory.
- Optional: `verify_coordinates` with the same GA if the user may have hallucinated the name.

## Fallback (MCP unavailable only)

Respect the project's offline and mirror settings. If direct public access is allowed,
query one repository for `maven-metadata.xml`. Use the Gradle Plugin Portal for plugin
markers, Google Maven for supported Google and Android groups, and Maven Central
otherwise. Read the version list, keeping the publisher's tags separate. For a default
lookup, select the newest bare stable. If you cannot reproduce the requested line or
prerelease policy, report it as unavailable. Explain that this skips private repository
checks and POM relocation detection.
