# Migrating MCP clients from 1.1.0 to 2.0.0

Refresh cached tool schemas and update client parsers and skills together. There is no compatibility switch. The MCP protocol version does not select the old tool contract.

## Calling tools

Refresh `tools/list` before sending requests. Both transports now reject malformed nested items, extra fields and out-of-range values before dispatch. For example, sending 101 dependencies to `get_dependency_vulnerabilities` returns `-32602`. Split the batch into 100 and 1, keeping input order. See [Calling a tool](tool-contract.md#calling-a-tool) for the error format.

## Search

Replace `search_artifacts.results[].latestVersion` with the optional `indexLatest` display hint. The first indexed version can be a prerelease or a vendor variant. Use repository metadata for the chosen coordinate before proposing a pin. Omit an unknown `versionCount` in displays. Check `truncated` and retain partial hits when a later page failed. See [search results](tool-contract.md#search_artifacts).

## Latest version

Remove `stabilityFilter`. The default selects the newest stable release. To include known prereleases in the ordering, pass `"includePrereleases": true`. This can select a newer preview even if an older stable exists. To prefer stable and allow a prerelease only as a fallback, retry with that flag only after a successful lookup without a stable match.

For example, replace this 1.1 request

```json
{"groupId":"com.google.guava","artifactId":"guava","stabilityFilter":"ALL"}
```

with an explicit variant request in 2.0 when the application targets the JRE.

```json
{"groupId":"com.google.guava","artifactId":"guava","line":"jre"}
```

With only two hypothetical variants the response would include

```json
{"groupId":"com.google.guava","artifactId":"guava","line":"jre","latestVersion":"33.0-jre","availableLines":[{"line":"android","version":"33.0-android"},{"line":"jre","version":"33.0-jre"}],"allVersionsCount":2}
```

Use the names in `availableLines`. A successful default lookup on this catalog omits `latestVersion`. Unknown qualifiers omit `stability`. Bulk lookup still uses stable releases only.

## Gradle plugin markers

Keep sending the marker GAV in vulnerability, health and upgrade requests. Check `implementationStatus` before interpreting empty data. An unreadable marker now reports `unknown`. Include markers in closure previews and read `fromResolvedImplementation` and `resolvedImplementation` for the endpoints. Their versions are implementation pins. Continue editing the original marker version in the build. See [the closure contract](tool-contract.md#compare_upgrade_closure) for mixed batches.

## Vulnerability fix candidates

In 1.1.0, `safeUpgrade.fixesAllKnown` could be true from fixed-version boundaries alone. In 2.0.0, an inferred boundary has `verification: "inferred"` and `fixesAllKnown: false`. For an exact check, pass `verifySafeUpgrade: true` to `get_dependency_vulnerabilities` with the original pins and project path. Require `verification: "checked"` and `fixesAllKnown: true` before reporting no known advisories at that version. See [the OSV contract](tool-contract.md#get_dependency_vulnerabilities) for remaining and new findings, publication and incomplete checks.

## Comparison and audit

Read `compare_dependency_versions.results[]` and `audit_project_dependencies.dependencies[]` as sets of candidates. Below are projections of the same dependency row in both tools.

**1.1.0**

```json
{"currentVersion":"1.0.0","latestVersion":"2.0.0","upgradeType":"major"}
```

**2.0.0**

```json
{"currentVersion":"1.0.0","currentLine":"release","currentStability":"stable","candidates":[{"version":"1.0.1","line":"release","distance":"patch","stability":"stable"},{"version":"2.0.0","line":"release","distance":"major","stability":"stable"}]}
```

No candidate is recommended by the server. Apply [the naming rule](product-behavior.md#naming-rule) before proposing a pin. When `relocatedTo` is present, look up the target separately with the same project, line and prerelease options. Stop on cycles and unavailable targets. The original observation stays on the old coordinate. Check nested rows and aggregate `relocations[]` for the exact source of each redirect. See [Maven relocation](tool-contract.md#maven-relocation).

A successful lookup with nothing newer returns `{"candidates":[]}`. A failed lookup returns an error such as `{"error":"HTTP 503"}` and omits the array. Preserve partial results and warnings. Count rows with candidates for an upgradeable count. The audit summary keeps `total`, `upgradeable` and `vulnerable` and drops major, minor and patch totals. Never infer a unique upgrade type from the last candidate.

## Release notes

`get_dependency_changes` keeps version-only rows even when no source was found. Check `retrievalStatus` before drawing conclusions. A `partial` result has usable text with gaps or failures, `missing` means no matching text was found, and `unavailable` means the lookup stopped short. Only `complete` covers every listed version through the target with no reported failure. Cite each row's `provider` and `releaseUrl`. See the [tool contract](tool-contract.md#get_dependency_changes) for diagnostics.
