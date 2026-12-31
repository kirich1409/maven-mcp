---
name: search-artifacts
description: >-
  Use when the user asks to "find a library for X", "search maven central for JSON parsing
  libraries", "what's the artifact id for Y", "look up an artifact by keyword", or doesn't
  know the exact groupId:artifactId and wants to search by keyword or partial coordinate.
disable-model-invocation: true
---

# Search Artifacts

Search for Maven artifacts by keyword or partial coordinate when the exact
`groupId:artifactId` isn't known.

If `observedAt` is present, report the cached observation time. Use the row time when available. Do not describe a cached result as a fresh check.

## Steps

1. Pass the user's keyword, field query such as `g:io.ktor`, or coordinate to
   **`search_artifacts`**. A `groupId:artifactId:version` query ignores the version.
   To check that exact version, use **`check_version_exists`**.
   Preserve Solr expressions such as `g:"io.ktor" AND a:"ktor-core"` when supplied.

2. Set `limit` between 1 and 100 (default 10). Include `projectPath` when searching
   in a project. Leave `repositoryType` on `auto` unless the user selects
   `central`, `nexus` or `artifactory`. Respect offline and mirror configuration.

3. Show hits in index order. List `groupId:artifactId` and, when provided,
   `indexLatest` and `versionCount`. An omitted count is unknown. A truncated
   search can have more matches. An index can also stop returning pages before
   its advertised total, so a larger limit may still leave gaps.

4. Report `searchBackendUnavailable` as a configuration problem. For
   `capabilityUnavailable`, distinguish throttling (`rate_limited`), a denied
   request (`blocked`) and a failed connection or service (`unreachable`).
   Keep any earlier hits and label the search incomplete. Avoid aggressive
   retries, especially after a block. Report a miss only for an empty, complete
   result without either error field.

5. If the user did not specify an exact group and artifact, ask which coordinate
   they meant. The first hit can be a repackaged fork. Treat `indexLatest` only
   as a search hint. After confirmation call **`get_latest_version`** or, for a
   pinned dependency, **`compare_dependency_versions`** for repository evidence.

## When MCP is unavailable

Use the project's configured search service. In a public setup Maven Central
supports `https://search.maven.org/solrsearch/select?q={query}&rows={limit}&wt=json`.
URL-encode the query. Keep private or offline searches inside the configured network.
