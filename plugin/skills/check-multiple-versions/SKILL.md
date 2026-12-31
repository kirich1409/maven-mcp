---
name: check-multiple-versions
description: >-
  Use when the user provides a list of several groupId:artifactId coordinates (with no
  current version to compare against) and asks "what are the latest versions of these
  libraries", "look up versions for this list", "batch check these dependencies", "what
  version should I use for each of these", or is considering adding a handful of new
  libraries and wants their latest versions before picking one. For updating an existing
  project's declared dependencies use /check-deps instead.
disable-model-invocation: true
---

# Check Multiple Versions

Batch-resolve the latest version for several Maven artifacts at once — for artifacts the
user is evaluating or about to add, not for auditing an existing project's declared
dependencies and not for comparing against a *current* version.

If `observedAt` is present, report the cached observation time. Use the row time when available. Do not describe a cached result as a fresh check.

## Steps

1. Parse a list of `groupId:artifactId` pairs from the user's message.

2. Call **`check_multiple_dependencies`** with:
   - `dependencies`: `[{groupId, artifactId}, ...]`
   - optional `projectPath` when the user is inside a project (uses declared repos)

   Each coordinate is the same newest bare stable as `get_latest_version`. A coordinate with no bare stable omits `latestVersion`. That omission is not an error.

3. Present a table: artifact → latest version → stability → resolved-from repo. Entries
   with an `error` are shown separately with the error message — never silently dropped.
   An omitted `latestVersion` with no `error` means the responding repositories listed no eligible stable version. Show `repositoryErrors` and `warnings` when present. Keep the tags under `published` separate for each repository. Never replace a missing `latestVersion` with a tag.

   Show each result’s `source.repository` and any `source.alsoFoundIn`. A declared `connectsThrough` route may have stale metadata. When `connectable: false`, keep the version visible and ask before any build edit. Never add a repository.

## Constraints and non-goals

- Not for a single artifact — use `/latest-version`.
- Not for comparing against versions already in the project — use
  `/compare-dependency-versions` or `/check-deps`.

## Fallback (MCP unavailable only)

Follow the fallback in `/latest-version` separately for each artifact. Keep the
newest bare stable when available and show failed lookups individually. Respect
the project's offline and mirror settings.
