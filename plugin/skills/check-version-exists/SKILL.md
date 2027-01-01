---
name: check-version-exists
description: >-
  Use when the user asks "does version X exist", "is version 3.2.0 released for okhttp",
  "check if this version is published", "was this version ever released", "check version
  exists", or provides a full groupId:artifactId:version and wants to confirm that exact
  version is available in a Maven repository — not what the latest is (use /latest-version
  for that).
disable-model-invocation: true
---

# Check Version Exists

Confirm whether one specific, already-known version of a Maven artifact exists in any
resolvable repository.

If `observedAt` is present, report the cached observation time. Use the row time when available. Do not describe a cached result as a fresh check.

## Steps

1. Parse `groupId`, `artifactId`, `version` from the user's input (e.g.
   `com.squareup.okhttp3:okhttp:4.12.0`, or a groupId:artifactId plus a version mentioned in
   conversation).

2. Call **`check_version_exists`** with:
   - `groupId`, `artifactId`, `version`
   - optional `projectPath` when the user is inside a project (uses declared repos)

3. Present the result:
   - `exists: true` confirms the listing. Show `stability` when present,
     `source.repository` and any `source.alsoFoundIn`. Keep `repositoryErrors`
     and `warnings` visible. Mention `connectsThrough` separately. Its listing
     can lag behind the public repository. If `connectable: false`, ask the
     user before editing the build. Never add a repository.
     If `relocatedTo` is present, report that the listing is a relocation stub.
     Follow the relocation procedure in `/latest-version` with separate
     `get_latest_version` calls, preserving `projectPath`, `line` and
     `includePrereleases`. Stop on a cycle or an unavailable target.
     Never propose adding the old coordinate.
   - `exists: false` means the version was not in the metadata. Do not guess a
     cause. Offer `/latest-version` to check what *is* available, or
     `/search-artifacts` if the artifact name itself may be wrong. Keep those
     offers on this branch only.
   - `existenceStatus` unknown means the check did not run to completion (`exists` is omitted).
     Report the `error` field. Do not say the version was not found, and do not
     offer another tool as if this check had found it missing.

## Error handling

A tools/call `isError` is a tool failure and is reported as-is. Do not invent a
version or existence status from memory. `existenceStatus` unknown is a successful
result, not that failure, and not "not found".

## Constraints and non-goals

- Not for "what's the latest version of X" — use `/latest-version`.
- Not for "is my current version behind latest" — use `/compare-dependency-versions`.
- Not for checking many artifacts at once — use `/check-multiple-versions`.

## Fallback (MCP unavailable only)

Respect offline and mirror settings. When public access is allowed, query the same
single public repository as `/latest-version` for `maven-metadata.xml`. Check for the
exact version under `versions`. A failed read leaves the check unknown. Report which
repository answered and that this skips private repositories and relocation checks.
