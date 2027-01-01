# Tool contract

What each MCP tool returns. Roles, the decision record, version parsing, the candidate set, the naming rule, and judgment are in `docs/product-behavior.md`. This file does not repeat them.

The tool fetches and parses. It does not choose a pin, call a model, classify changelog prose, or edit the project.

The words MUST, MUST NOT, SHOULD, and MAY are normative. A missing field was not computed. It does not mean the value equals some other field.

## Calling a tool

The server validates `tools/call` arguments against the input schema from `tools/list` over both stdio and HTTP. Omit unused optional fields. Sending `null`, an undeclared field, a wrong type, an unsupported enum value or an out-of-bounds limit fails before the tool runs. Split batches at the advertised `maxItems`.

An invalid call returns JSON-RPC error `-32602`. The message names the first failing field, such as `dependencies[3].version` for the fourth dependency. An unknown tool returns `-32601`. A failure inside a handler returns `result.isError: true` and a message in `result.content`.

## Reading a result

A missing field was not computed. `capabilityUnavailable`, `partial: true`, and `existenceStatus: unknown` mean the check stopped short. The model does not treat that result as clean, and does not treat an empty list beside those fields as "nothing found". `repositoryErrors` and `warnings`, when present, stay in the report. `resolvedFrom.viaPublicFallback: true` identifies the automatic inquiry described below.

### Cached answers

`observedAt` is the UTC timestamp of the oldest disk-cache entry used for this answer. A cached result keeps its original status, including `exists` or `absent`. Live-only answers omit the field. Version, comparison, health, license and audit rows can also carry individual times. The enclosing timestamp covers the entire request, including inputs to summaries. A live row in a mixed response does not inherit another row's timestamp. The live probes in `verify_coordinates` and requests with authorization bypass the disk cache.

### Maven relocation

When a tool reads a POM with a project-level `distributionManagement/relocation`,
`relocatedTo` gives the complete target. Omitted group, artifact or version fields
keep the values of the original coordinate. For example, a POM for `org.old:util:1`
that sets only `groupId` to `org.new` yields this observation.

```json
{
  "groupId": "org.old",
  "artifactId": "util",
  "version": "1",
  "relocatedTo": {"groupId": "org.new", "artifactId": "util", "version": "1"}
}
```

- The original listing stays `exists`. Its `published`, `source`, `latestVersion`
  and `candidates` describe the original artifact. Comparison and audit inspect
  the current pin. A changelog observation belongs to `toVersion`. Health uses
  the inspected `version`, which can differ from `latestVersion`.
- The server expands local POM properties and the project's own coordinates in
  relocation fields. If a target still contains a property expression such as
  `${new.name}`, report the unresolved target and stop before another lookup.
- In a batch, look on the matching row. A marker and its implementation can
  relocate independently. Health puts the latter on `resolvedImplementation`.
  A relocated BOM can appear on `managedBy` without changing the managed library.
- A graph can put the field on its root, a node or a path step. Aggregate results
  can also include `relocations[]` in the shape above, for example to distinguish
  the two versions of an upgrade or to identify an imported POM outside the graph.
  Each entry names the original coordinate whose POM contained the target.
- A missing field gives no evidence about relocation. Metadata-only checks such as
  `verify_coordinates` and `check_multiple_dependencies` do not inspect POMs.

The server never follows the redirect. The skill calls `get_latest_version`
separately for the new group and artifact with the same `projectPath`, `line` and
`includePrereleases`. Stop on a cycle or an unavailable target. Never recommend the
old coordinate or treat a copied target version as a verified release.

## Version lookup

### Source and build route

Each inquiry checks the eligible declarations in scope first, then [one trusted public repository](configuration.md#which-repositories-are-queried). The same host can be declared explicitly. Duplicate URLs are queried once. The server never adds repositories to the build.

Every version selected from a listing carries `source.repository`, the first redacted repository URL listing that exact version, and `source.alsoFoundIn`, an ordered array of all later matches. These fields also appear on individual `availableLines` and `candidates` rows. The single-version `resolvedFrom` record still gives the URL, scope and `viaPublicFallback` flag. For license rows `versionSource` holds the repository evidence because `source` already names the license provider. Audit keeps the build-file `source` on the dependency and version sources on its candidates.

`connectable: true` means a declared route is known for the coordinate. `connectsThrough` gives the first declared repository listing that version, or the first declaration returning metadata for this coordinate when only the public listing has it. A stale proxy may still need to fetch the version. A 404, a filtered declaration or a failed request alone proves no route. When no declaration returned usable metadata, including a lookup outside a project, `connectable` is false and `connectsThrough` is omitted. Keep showing the version and ask the user before any build edit.

### Repository tags and partial results

When metadata is available, `published` lists one observation per answering repository in query order. Each observation carries `authority: "published"`, its redacted `repository` URL and the original `latest` and `release` tags when present. A repository with neither tag still has an entry. A failed request contributes no tags.

For example, a private repository may have received a snapshot after a public release.

```json
{
  "published": [
    {"authority": "published", "repository": "https://packages.example/m2", "latest": "1.2-SNAPSHOT", "release": "1.0"},
    {"authority": "published", "repository": "https://repo1.maven.org/maven2", "release": "1.1"}
  ]
}
```

Version tools select lines and compute candidates from the union of the `<versions>` lists. Tags alone never add a candidate or choose a pin. Check `repositoryErrors` and `warnings` alongside the result. If one repository failed, even an empty candidate array describes only the repositories that answered.

An HTTP 200 can still appear in `repositoryErrors`. The server rejects a broken version list or metadata that names a different group or artifact. A rejected document establishes neither publication nor absence and provides no build route. A valid listing from another repository still counts. Without one, a conflicting document leaves the exact version check `unknown` and an attempted `safeUpgrade` verification `incomplete`.

### `get_latest_version`

Look up one coordinate without a current pin. Optional `line` defaults to `release`. Optional boolean `includePrereleases` defaults to false. The default selects the newest bare stable or equivalent release alias. Opting in includes known prereleases in version order on the release line. Datestamps are excluded.

The response includes `groupId`, `artifactId`, normalized `line` and a coordinate-level `status`. When every queried repository returned 404, `status` is `absent`. When none supplied usable metadata and coverage was incomplete, `status` is `unknown` with an `error`. Both omit `allVersionsCount`, `availableLines` and `latestVersion`.

With `status: exists` the response includes `allVersionsCount` before filtering and `availableLines`. This array lists one newest eligible version per line in alphabetical line order under the same prerelease policy. An empty array means the responding repositories supplied no eligible version. Only a match on the requested line sets `latestVersion`. Only known classes set `stability`. Missing lines never fall back to another line. Repository provenance and relocation refer to the selected version.

The tool rejects `stabilityFilter` and does not return `candidates`.

### `check_multiple_dependencies`

Goal: the same latest-bare-stable lookup for many coordinates. A version is not accepted.

Returns `results[]`. Each result has `groupId`, `artifactId`, `latestVersion`, and `stability`, with the same absence rule as `get_latest_version`. One result's failure is `error` on that result. The others still return.

### `compare_dependency_versions`

Goal: compare each pinned version with the versions available to the project.

Input `currentVersion` is required. Returns `results[]` and does not return a rolled-up count of one chosen upgrade. Each result has `groupId`, `artifactId`, `currentVersion`, `currentLine`, `currentStability` (omitted when the pin's qualifier is unknown), and `candidates` as defined in `docs/product-behavior.md`. There is no single `latestVersion` and no single `upgradeType`. The skill applies the naming rule there. The model applies judgment only where that document says so. A failed lookup returns `error` on that result and omits `candidates`. Successful metadata with nothing newer than the pin returns `candidates: []` and no `error`.

### `check_version_exists`

Check whether any queried repository lists the exact version, then inspect the declared build route separately.

Returns `groupId`, `artifactId`, `version`, and `existenceStatus`: `exists`, `absent`, or `unknown`. A hit sets `exists: true`. A complete miss sets `exists: false`. An incomplete miss omits `exists` and includes `error`. `unknown` means the lookup could not prove absence. The model does not treat `unknown` as a miss or as clean. `stability` describes that exact version when it was found. `relocatedTo` is present only when the POM of that version carries a relocation.

## Project facts

### `scan_project_dependencies`

Goal: the dependencies the project declares.

Returns `buildSystem`, `dependencies[]` (`groupId`, `artifactId`, `version`, where it is used), and `deadRepositoryHints`. A declaration without a literal or resolved version can have `version: null`.

For Gradle, a row with `resolvedBy: "gradle"` gives the selected `version`, one consuming `module` and the resolved `configuration`. Each entry in `sources[]` identifies a matching declaration in that module, its declaring configuration and its `requestedVersion` before selection. For example, `:app` might request `1.0` on `implementation` in `app/build.gradle.kts` and resolve `2.0` on `runtimeClasspath`. A platform or constraint can select a different version. A versionless declaration has `requestedVersion: null`.

Direct declarations give a project-relative `file`. Gradle reports each project's build script, including changes to `projectDir` or `buildFileName`. If `:app` uses `modules/app/build.gradle`, a leftover `app/build.gradle` cannot supply its sources. An inaccessible or out-of-project script leaves the usage unmatched.

Catalog references give `tomlPath`, `catalogName` and `alias`. Additional catalogs can coexist with `gradle/libs.versions.toml`. A literal and a catalog alias for the same module and configuration count as separate declarations, even when only one requests the selected version. When several declarations could explain a usage or none was found, `sourceAmbiguous` is true, `sourceKind` is `gradle-resolved` and `source` is empty. Check the build before proposing an edit.

Gradle's direct rows exclude constraint edges. For example, if the build depends on OkHttp and constrains its transitive Kotlin dependency, only OkHttp appears as direct. A `constraints { ... }` block can affect the selected version without supplying a direct declaration in `sources[]`.

Unused aliases, separate `buildSrc` and `build-logic` declarations, and other unmatched declarations keep their own `resolvedBy: "provenance"` rows. The Gradle conflict check excludes these rows.

Maven scan and audit read application dependencies from `project/dependencies`. Plugin and plugin-management classpaths are outside that inventory. The scanner skips declarations inside profiles because it cannot determine the active profile set for a specific Maven invocation. When a POM contains profiles, both tools return `partial: true` and `mavenIssues[]`. Each issue gives a project-relative `path` and a `reason`. A parent or imported BOM can also contain profiles. Its diagnostic names that model and the consuming project POM. These diagnostics survive `onlyIssues` filtering.

The reactor walk follows project-level module declarations inside the project root. A module can point to a directory or a named POM file. For a nonstandard filename such as `shared/api.xml`, both the module label and source file use this project-relative path. This keeps two POMs in one directory distinct.

The walk ignores commented declarations and visits each canonical POM once. A missing, unreadable or empty POM, a cycle, an out-of-project path or an omitted child beyond five levels also sets `partial: true` and adds a `mavenIssues` entry. A leaf at the limit is complete. A skipped module contributes no rows. The audit summary covers only the dependencies that were scanned.

For Maven, a module inherits management through its declared `parent` chain. Listing a module under `modules` only includes it in the scan. An explicit dependency version wins. Direct managed pins are applied before imported BOMs. Among pins, and separately among imports, a nearer POM takes precedence and the first matching declaration in that POM wins. A child property can override an inherited version expression. The scanner searches the project for a matching parent or BOM, then uses local caches and the configured repository scope. Unavailable models and unresolved version expressions appear in `mavenIssues`.

A Maven management key includes group, artifact, type and classifier. Scan and audit rows include `type` when it differs from `jar` and `classifier` when present. A test jar and a main jar may have different pins in the same module. Each imported BOM uses its own parent chain and properties. Its direct managed pins win over nested imports even when declared later. `managedBy` identifies the BOM the consumer imported.

For example, when `app/pom.xml` omits a dependency version and `parent/pom.xml` manages it at `1.4`, the scan reports `version: null`, `effectiveVersion: "1.4"` and `managedBy` with `kind: "pom"` and `file: "parent/pom.xml"`. A published parent is identified by its coordinates. For an import, `managedBy.kind` is `bom` and the coordinates identify the imported BOM. The audit uses `1.4` as `currentVersion` for that module and carries the same management fields. Check each module separately before suggesting an edit.

Both the scan and the audit can return `gradleErrors` and `notes` even without `partial: true`. Inspect them before drawing conclusions about project coverage. A failed runtime resolution can leave only catalog declarations. The scan's top-level `resolvedBy: "gradle"` means Gradle resolved at least one production dependency. Check the individual rows to identify which ones.

### `audit_project_dependencies`

Goal: one report on the dependencies the project already has. Available updates are part of that report. The vulnerability, license, and health facts are about the pinned version, not about a version the server picked.

The Gradle audit groups resolved usages by selected coordinate and version. `currentVersion` is that selected version. Check `usages[].sources` to see which declarations apply to each module and configuration. The row's `sources` includes all those declarations. Two modules pinning the same version in separate files yield one audit row with `sourceAmbiguous: true`, even when each individual usage has a clear target. Two references to the same catalog alias can share a single target. The convenience fields `module` and `configuration` are null when their values vary across usages.

Each dependency carries the pin (`currentVersion`, `currentLine`, `currentStability`) and the `candidates` set from `compare_dependency_versions` for that pin. It does not carry one `latestVersion` or one `upgradeType`. Vulnerability, license, and health fields describe `currentVersion`. They do not describe a candidate. The model queries a candidate's advisories only when it is about to name that candidate, through `get_dependency_vulnerabilities`. `onlyIssues` keeps findings (a vulnerability, license signal, error or non-empty `candidates`) and incomplete requested checks. Each affected row lists `incompleteChecks` drawn from `versions`, `vulnerabilities` and `licenses`. Missing pins, partial version listings, unavailable OSV and unknown licenses leave the corresponding requested checks incomplete. A deadline before OSV sets `capabilityUnavailable: "deadline"` on skipped pins. Report any results that did arrive.

For Gradle plugin markers, `currentVersion` and `candidates` stay on the marker. OSV checks the pinned `resolvedImplementation`. An unknown implementation leaves the vulnerability check incomplete, including in `onlyIssues` mode.

Both response modes summarize the full scanned set. `summary.incomplete` counts rows with at least one gap. `summary.incompleteChecks` counts individual gaps. `summary.advisoriesWithoutDetails` counts findings with missing details, once per reported dependency and advisory. The same row can contribute to `vulnerable` and `incomplete`. `summary.disabledChecks` lists checks the caller excluded. With `onlyIssues: true`, `summary.withIssues` counts each retained row once and `summary.clean` counts the others. Clean covers only the requested checks. Do not add `upgradeable`, `vulnerable` and `incomplete` together because the same row can contribute to all three.

A failed version lookup has an `error` on the dependency and omits `candidates`. An advisory can still be present for that pin. The audit returns a compact finding with `id`, `malicious`, `severity`, `fixedVersion` and, when needed, `detailsUnavailable`. For advisory summaries, send batches of at most 100 pins to `get_dependency_vulnerabilities`.

With `includeLicenses: true`, read `signals` on the dependency, `licenses.dependencies` for the individual observations, and `licenses.summary` for category counts and SPDX identifiers. With at least two license rows, `newLicenseCategories` lists categories appearing only once in the audit.

### `detect_dependency_conflicts`

Goal: the same coordinate already resolved at two or more versions inside this project.

Returns `conflicts[]` with the versions seen, `resolvedTo` under the build's own rule (Gradle highest-wins, Maven nearest-wins), and `risk`. `resolvedTo` is what the build would select. It is not an upgrade offer.

### `catalog_entry`

Goal: a Gradle version-catalog entry, or a list of catalog mistakes. No network.

`mode: generate` returns `alias`, `accessor`, `entry`, and `suggestedDiff`. `mode: validate` returns `violations[]`. The model applies `suggestedDiff` only through the catalog rules already in that result.

## A version the caller names

These tools do not choose the version. The model names it, then calls the tool. Vulnerability calls take the versions the model names. A changelog call takes the two ends the model names.

### `get_dependency_changes`

The caller supplies `fromVersion` (exclusive) and `toVersion` (inclusive). `changes[]` keeps every version listed in that interval, even if a provider is unavailable. A row can include a `body`, the release-note text for that exact version, with its `provider` and `releaseUrl`. A link alone can identify a release with no notes.

The server checks AndroidX or AGP documentation where applicable. For remaining gaps it checks GitHub releases and matching headings in `CHANGELOG.md` on the default branch. The corresponding provider names are `androidx`, `agp`, `github-releases` and `github-changelog`. A release outside the range cannot fill a gap. `repositoryUrl` and `changelogUrl` identify the repository or documentation page and the file used. The Maven `source` describes the listing of `toVersion`, separately from the release-note links.

An empty version heading or page footer does not cover a release. When looking for the source repository in a POM, only the project's SCM and home page count. License URLs and plugin examples are ignored. An unreadable or mismatched POM returned with HTTP 200 is a provider error.

| `retrievalStatus` | Meaning |
| --- | --- |
| `complete` | Every listed version in the interval has text, including the target, and no lookup failed. |
| `partial` | At least one version has text, but a version or the target is missing, or a provider or repository failed. |
| `missing` | The lookup found no matching text and reported no provider or repository failure. This includes an empty interval or no discoverable source. |
| `unavailable` | The server could not establish the version range or a failure left it with no matching text. |

`providerErrors[]` records the provider, `reason` (`http`, `invalidResponse`, `offline`, `unreachable` or `pageLimit`), and HTTP `status` when known. A full page of 100 GitHub releases with gaps after changelog fallback raises `pageLimit`. Older notes may still exist. A `pom` or `github-repository` entry identifies a source discovery failure. A missing file (404) alone is a miss. `repositoryNotFound` means the server could not identify a source. Check `capabilityUnavailable` and `providerErrors` before interpreting it. `error` explains an empty interval or failed metadata request.

The skill reads the text, cites the matching version and link, and decides whether it supports a migration, a concrete caller edit or a version-only change. The tool never emits `notesStatus` or `upgradeEffect` and never widens the search.

### `get_dependency_vulnerabilities`

Goal: known advisories for the pinned versions the caller names. A coordinate without a version is not queried.

Returns `results[]` with `version`, `vulnerabilities[]`, and `vulnerabilityCount`. An empty list is evidence of no known advisory only for a row without `capabilityUnavailable`. OSV cannot guarantee safety.

A Gradle plugin marker such as `org.jetbrains.kotlin.jvm:org.jetbrains.kotlin.jvm.gradle.plugin` keeps its own name and version. With `implementationStatus: "resolved"`, `resolvedImplementation` identifies the package and version actually sent to OSV. With `implementationStatus: "unknown"`, the marker was skipped. `capabilityUnavailable` reports `plugin_marker_unresolved` or `deadline`. An empty list on such a row cannot establish that the plugin has no advisories.

The marker POM must be a complete Maven project. Its declared group, artifact and version must agree with the requested marker. The server follows one direct, non-optional compile or runtime dependency with a concrete version. Examples in descriptions, managed pins and plugin configuration cannot identify the implementation. These checks also apply to audits, health reports and both endpoints of an upgrade preview.

OSV must return exactly one result per input. Both `{}` and `{"vulns":[]}` are complete empty results. A malformed, short or oversized response sets `capabilityUnavailable: "invalid_response"` on the entire affected batch. Other batches keep their answers in input order. `offline` and `unreachable` indicate missing provider access. A row with `truncated` retains first-page findings but may have more. The top-level capability reports the first affected row. Check each row separately.

Each call to `get_dependency_vulnerabilities`, `audit_project_dependencies`, `get_vulnerability_paths` or `compare_upgrade_closure` has one 30-second network budget. Maven parent discovery, POM reads, repository probes, retries, OSV batches, advisory details and optional verification or license checks draw from that same budget. A Gradle wrapper runs under its own timeout before enrichment starts.

Unsent rows have `capabilityUnavailable: "deadline"`. If OSV returned an ID but the server could not fetch its details, the finding keeps that ID and its malicious flag. Its `detailsUnavailable` explains the gap.

| Value | Meaning |
| --- | --- |
| `cap` | The request reached the limit of 100 distinct advisory detail lookups. |
| `deadline` | The request ran out of time. |
| `provider` | The advisory lookup failed or returned unusable data. |

Missing details leave the vulnerability check incomplete. Keep the finding in the report. Only a complete record without a line-matched fix supports saying the advisory reported no known fix for this version.

When the pin query is complete and has findings, read `safeUpgrade.verification` before using `safeUpgrade.version`. The default check takes the highest line-matched fix from those advisories. This boundary can fall in a later affected interval. A closure target can also report this inference.

| `verification` | Evidence |
| --- | --- |
| `inferred` | The advisories supplied a candidate. Publication and the exact candidate have not been checked. |
| `unavailable` | A complete advisory has no known fix for this line. No version is proposed. |
| `unpublished` | Repository checks completed without finding this version in scope. |
| `incomplete` | Details, publication or exact OSV coverage are missing, or the exact query contradicts an affected range. Read `reason` and keep any known IDs. |
| `checked` | A repository listed this version and the exact OSV query completed. Inspect both ID lists. |

Pass `verifySafeUpgrade: true` and the project's `projectPath` to check publication and query the exact candidate. The original and candidate checks share a 30-second budget and respect offline mode. For plugin markers the candidate belongs to `resolvedImplementation`. The check does not choose a marker version.

`remainingAdvisories` contains original IDs still affecting the candidate. `newAdvisories` contains IDs seen only at the candidate. These lists are complete only for `checked`. An earlier affected range can supply evidence even before verification. Only a checked candidate with both lists empty has `fixesAllKnown: true`. A false value alone does not distinguish an unchecked candidate from a vulnerable one. A published candidate carries its own `source`, `connectable` and, when available, `connectsThrough` under the same rules as version lookup. Always check compatibility and the build separately.

### `get_vulnerability_paths`

Goal: the path from one root GAV to each vulnerable transitive the POM graph can see.

Returns `vulnerabilityPaths[]` (`vulnerableNode`, `path`, `vulnerabilities`). An empty list with complete coverage means none were found on the walked graph. `partial: true` means the walk or the advisory check stopped short.

### `get_transitive_graph`

Goal: the POM graph of one GAV.

Returns `nodes[]`, `edges[]`, `partial`, and `truncated`. This is not the project's Gradle resolve.

### `expand_bom`

Goal: managed versions inside one BOM.

Returns `managed[]` of `groupId`, `artifactId`, `version`. Import BOMs are expanded first-wins. A missing POM entry is skipped.

### `compare_upgrade_closure`

Goal: what changes in the resolved graph if the caller applies the named `fromVersion` → `toVersion` pairs.

Returns the closure diff for those pairs. The model chooses `toVersion` before this call. The result is not a safety verdict. An unverified before or after version cannot establish that an advisory appeared or was fixed.

Send plugin marker coordinates and the original marker versions. The server resolves both pins. In `upgrades[]` and `targets[]`, `fromResolvedImplementation` identifies the old implementation and `resolvedImplementation` the new one. Their versions and even their package names can differ. The target's own advisories refer to the implementation. A missing endpoint leaves that comparison unknown and keeps any resolved endpoint visible.

Plugins use isolated implementation POM graphs even with a Gradle wrapper. A marker-only preview reports `graphSource: "pom"`. In mixed batches Gradle compares libraries on the runtime classpath and each marker row identifies its own POM source. Transitive changes and findings from a plugin carry its ID in `pluginMarker`. Counts include independent changes on separate classpaths. One OSV and license budget covers the whole request. An unresolved row cannot erase completed comparisons or turn a partial result into `none`.

### `get_aar_sdk_requirements`

Goal: SDK floors of one AAR version the caller names, compared with the application's literal `compileSdk` and `minSdk` when those are present.

Returns the floors it could read. A missing AAR or a missing floor omits that field and does not raise. The model decides whether a floor blocks the pin.

### `check_version_compatibility`

Goal: whether the toolchain and dependency versions the caller passed contradict a shipped matrix or a Spring Boot BOM.

When a Spring Boot BOM comes from the disk cache, `observedAt` dates the cached evidence. Checks that only read the bundled compatibility matrices omit this field.

Returns `compatible`, `conflicts[]` (`kind`, `requested`, `expected`, `suggestion`, `reference`), and `notes[]`. `suggestion` is the matrix or BOM value. The model decides whether to apply it. An unknown AGP or Kotlin line is a note, not a conflict.

### `get_eol_status`

Goal: published end-of-life facts for the Kotlin, Gradle, Spring Boot, or JDK version the caller names. JDK requires a vendor.

Returns one item per requested product: `cycle`, `isEol`, `eolDate`, `isMaintained`, `isLts`, `latestInCycle`, or `error`, or `capabilityUnavailable`. The model decides what an end-of-life date means for the project.

### `check_license_compliance`

Goal: SPDX licenses on the POM graph of the roots the caller names, judged against the passed posture.

Returns `results[]` with `verdict` `ok`, `review`, or `violation`, plus `reason`. A missing license is `review`. The model does not treat the verdict as legal advice.

## Facts about a coordinate

### `get_dependency_health`

Goal: maintenance signals for the named coordinates. A passed `version` is the version inspected. When `version` is omitted, the newest bare stable is inspected so there is a POM to read. That choice is not an upgrade offer.

Returns `versionCount`, `latestVersion`, `stability`, `signals[]`, GitHub activity when a repository is known, and `scorecard` when deps.dev has one. `latestVersion` here is the inspected version's newest bare stable, the same value as `get_latest_version`. The model does not use it as the pin to write when the user asked about a different version.

For a plugin marker, `version` identifies the inspected marker and `latestVersion`, publication counts and provenance describe the marker. `resolvedImplementation` supplies the POM, SCM, GitHub, license and Scorecard evidence. When `implementationStatus` is `unknown`, report `healthError` and any available publication data. Missing implementation evidence cannot establish maintenance health.

### `get_dependency_license`

Goal: the license of the named coordinates. A passed `version` is the POM read. When `version` is omitted, the newest bare stable is read. That choice is not an upgrade offer.

Returns `spdxId`, `name`, `category`, `notes`, and `source` (`pom`, `github`, or `spdx-normalized`). `category` `unknown` means the license was not identified.

### `search_artifacts`

Search a keyword, a field such as `g:io.ktor`, or a `groupId:artifactId` coordinate. A third coordinate segment is ignored. Use `check_version_exists` to check a particular version.

Central receives Solr expressions unchanged. Nexus and Artifactory translate simple field conjunctions such as `g:"io.ktor" AND a:"ktor-core"` into the manager's group and artifact filters. For a portable exact lookup, use `io.ktor:ktor-core`.

`results` lists unique `groupId` and `artifactId` pairs in first-seen index order. `indexLatest` is the index's version hint, when present. On component and file indexes this is the first version encountered. A backend-provided `versionCount` is optional. Only repository metadata can establish the published tags and eligible versions.

Artifactory results require a file matching the Maven artifact and version directories. Metadata files, checksums and signatures advance the search offset without consuming the hit limit. If Central or Artifactory returns an empty page before its reported total, the tool retains earlier hits and sets `truncated: true`.

The server follows index pages until it has `limit` hits (default 10, range 1–100) or reaches the end. `truncated` flags omitted hits or unread pages, including a repeated cursor or the 100-page safety bound. `searchBackend` identifies the index. `searchBackendUnavailable` reports a configuration problem. HTTP 429 sets `capabilityUnavailable` to `rate_limited`, 403 to `blocked`, and other HTTP or transport failures to `unreachable`. Earlier pages survive a later failure. A successful miss has empty `results` without a failure or truncation signal.

### `verify_coordinates`

Goal: whether a coordinate exists, and whether an absent name is close to a real one.

`existenceStatus` (`exists`, `absent` or `unknown`) describes the group and artifact. When a version is supplied, `gavExists` checks that exact listing and is omitted for incomplete misses. On a hit, `repository` and `source` describe the version. Without a version, `repository` identifies the first responding repository. Closed mode skips optional public search probes. `likelyHallucination: true` only for `absent` with a close candidate. `suggestions[]` are candidates to verify, not replacements. `typosquatRisk` on an existing coordinate is a heuristic, not a verdict. `unknown` is not clean. `stability`, when present, is the class of the newest bare stable and is not a version to pin.
