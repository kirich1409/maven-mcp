# Migrating MCP clients from 1.1.0 to 2.0.0

Refresh cached tool schemas and update client parsers and skills together. There is no compatibility switch. The MCP protocol version does not select the old tool contract.

**Review repository access before upgrading.** For version lookups, 2.0 checks matching build repositories and one trusted public repository even when an internal repository responds. This can send private coordinates to a public host. The old `MAVEN_MCP_PUBLIC_FALLBACK` setting no longer controls routing. For isolated builds, configure [mirrors or offline mode](configuration.md#which-repositories-are-queried) first.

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

With two hypothetical variants, the relevant fields are shown below. This projection omits repository details.

```json
{"groupId":"com.google.guava","artifactId":"guava","line":"jre","status":"exists","latestVersion":"33.0-jre","availableLines":[{"line":"android","version":"33.0-android"},{"line":"jre","version":"33.0-jre"}],"allVersionsCount":2}
```

Use the names in `availableLines`. A successful default lookup on this catalog has `status: "exists"` and omits `latestVersion`. The same applies to a requested line with no eligible version. Unknown qualifiers omit `stability`. Bulk lookup still uses stable releases only.

Read `status` on `get_latest_version` and `existenceStatus` on `check_version_exists`. An `unknown` result cannot prove absence. Report `observedAt` when present. The timestamp dates the oldest cached evidence used for that answer.

Do not require `exists` when `existenceStatus` is `unknown`. Only assume `get_latest_version` has the coordinate, `status` and `line`. Handle missing `allVersionsCount`, `latestVersion` and `stability`. For `check_multiple_dependencies`, a row can omit both `latestVersion` and `stability` when there is no eligible stable release.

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

### Updating a client

| 1.1.0 fields to retire | 2.0.0 handling |
|---|---|
| Compare and audit row `latestVersion`, `upgradeType`, `resolvedFrom` | Read each candidate's `version`, `line`, `distance`, `source.repository` and `source.alsoFoundIn`. Check `connectable` and `connectsThrough` separately. The audit row's own `source` still identifies the build declaration. |
| Compare row `latestStability`, `upgradeAvailable` | Read each candidate's optional `stability`. A nonempty array means candidates exist. Check for an error before testing its length. |
| Both summaries' `major`, `minor`, `patch` and compare's `upgradeable` | Compare reports `summary.total` only. Count rows with candidates if needed. One pin can have several distances. |

Audit keeps `summary.total`, `upgradeable` and `vulnerable`. It counts affected dependencies in `incomplete` and individual gaps in `incompleteChecks`. Check `disabledChecks` before treating a zero as evidence. In filtered mode an incomplete check can keep a dependency visible even with no positive finding.

### Complete responses for client tests

Compare the [1.1.0 responses](examples/migration-1.1.0.json) with [2.0.0 responses](examples/migration-2.0.0.json). Each file groups the actual `result.structuredContent` by scenario and tool name. The same JSON is also in `result.content[0].text`. Both versions read a Maven project with one direct dependency, `example:widget:1.0.0`, and a declared Central repository. Comparison receives that pin explicitly. Audit runs with `includeVulnerabilities: false` and the default license setting.

| Scenario | What the repository returned | What the client can conclude in 2.0 |
|---|---|---|
| `upgrades` | 1.0.0, 1.0.1 and 2.0.0 | Two candidates. Neither is an instruction to edit the build. |
| `current` | Only 1.0.0 | A successful, complete lookup with `candidates: []`. |
| `partial` | Internal HTTP 401 and the same three Central versions | Keep the candidates, show `repositoryErrors` and `warnings`, and limit conclusions to Central. Audit records an incomplete versions check. |
| `partial-current` | Internal HTTP 401 and only 1.0.0 on Central | The empty candidate list covers Central only. The client cannot conclude that the pin is current everywhere. |
| `transport-error` | The only repository was unreachable | The row has `error` and omits `candidates`. The pin's freshness is unknown. The MCP request itself succeeded. |

The server returns the version sets and each repository's unmodified `published` tags. The skill applies the [naming rule](product-behavior.md#naming-rule) and follows relocations. The model evaluates documented changes for the project. Its recommendation and reasoning do not appear in the tool schema. Ask the user before changing the build.

### Response sizes

Measured for one pin at 1.0.0 and 1,000 versions with majors 1–10, minors 0–9 and patches 0–9. The second catalog appends `-RC1` to every version. The selector column measures only the JSON array before repository information is added. Both tool columns include the full UTF-8 JSON-RPC response with ID 1, repository evidence and both content representations. The stdio newline and HTTP headers are excluded.

| Catalog | Candidates | Selector bytes | Compare bytes | Audit bytes |
|---|---:|---:|---:|---:|
| Stable | 19 | 1,616 | 10,311 | 11,105 |
| RC only | 999 | 90,010 | 516,379 | 517,173 |

These are measurements for the [test project](../tests/test_migration_2.py). A preview can contribute one candidate per numeric core. More dependencies, variants, repositories, licenses or advisories can increase the payload further. Split large compare requests and allow space for the duplicated MCP content. Audit clients should plan for the whole project.

## Project scan coverage

Read `mavenIssues` when Maven modules, parent POMs, imported BOMs or version expressions cannot be resolved. The built-in reader handles a subset of Maven models. It does not evaluate arbitrary profile activation. Allow a null declared `version` in a scan. Use `effectiveVersion` and `managedBy` when available. For Gradle, keep the selected version separate from the requested version, inspect each usage and avoid choosing an edit location when `sourceAmbiguous` is set.

Read `gradleErrors` and `notes` on scans and audits even if `partial` is absent. A catalog lookup can succeed when Gradle did not resolve a single runtime configuration. Separate `resolvedBy: "provenance"` rows from selected dependencies. The audit's `summary.incomplete` counts checks on returned rows. It cannot count dependencies missing from a failed scan.

## Graph clients

- Pass `projectPath` to `get_transitive_graph` and `get_vulnerability_paths` when checking another project. Both tools resolve published POMs. `check_license_compliance` now reads per-node licenses from those POMs. This can change the verdict for a license previously reported by deps.dev.
- Replace `graphSource: "depsdev"` with `"pom"` in `compare_upgrade_closure`. The POM mode accepts one upgrade per call. Leave the option unset to choose the Gradle wrapper when available. The response identifies the selected graph source. A published POM graph cannot reproduce every choice made by a build.
- Stop reading `get_transitive_graph.graphError`. Check `partial`, `truncated`, `error`, `nodeErrors`, `notes` and `capabilityUnavailable` for gaps in a graph.
- Parse `get_vulnerability_paths.vulnerabilityPaths[].vulnerableNode` as a coordinate object with `groupId`, `artifactId` and `version`. The 1.1.0 schema described a string.

The 22nd tool, [`get_aar_sdk_requirements`](tool-contract.md#get_aar_sdk_requirements), checks Android SDK requirements for one named AAR version. Existing clients can ignore it. For `verify_coordinates`, set `suggestLimit` from 0 to 10. Zero hides the suggestions. The server still checks for a likely typo.

## Release notes

`get_dependency_changes` keeps version-only rows even when no source was found. Check `retrievalStatus` before drawing conclusions. A `partial` result has usable text with gaps or failures, `missing` means no matching text was found, and `unavailable` means the lookup stopped short. Only `complete` covers every listed version through the target with no reported failure. Cite each row's `provider` and `releaseUrl`. See the [tool contract](tool-contract.md#get_dependency_changes) for diagnostics.
