---
name: check-deps
description: >-
  Use when the user asks to "check deps", "check dependencies",
  "outdated dependencies", "update dependencies", "are my deps up to date", "scan for updates",
  "find outdated libraries", "upgrade dependencies", or wants to know which Maven/Gradle
  dependencies have newer versions available. Resolves the Gradle project via gradlew and
  reports available updates.
---

# Check Dependencies

Scan the current project and report which dependencies have newer versions available, then
apply the updates the user confirms. Prefer the plugin MCP tools — they use project-declared
repositories, version classification, and OSV hydration already implemented in the server.

If `observedAt` is present, report the cached observation time. Use the row time when available. Do not describe a cached result as a fresh check.

## Step 1 — Audit via MCP (preferred)

Call **`audit_project_dependencies`** with:

- `projectPath` — project root (default: cwd)
- `includeVulnerabilities` — `true` by default; set `false` if the user only wants updates
- `productionOnly` — `true` by default; set `false` to include test-scoped deps

This single call resolves production dependencies through the project's Gradle wrapper
(one invocation), merges build-file provenance (catalogs, module paths, plugin DSL), looks
up latest versions against project repos, and optionally queries OSV. Requires `gradlew` at
the project root for Gradle. Maven projects use a static POM scan. It excludes plugin
classpaths and skips profile declarations. Report each `mavenIssues` path and reason,
even when the filtered list is empty. A partial scan cannot establish that the whole
project is up to date.

Alternatively, when you only need the declared list first:

1. `scan_project_dependencies` → extract coordinates
2. `compare_dependency_versions` with `{groupId, artifactId, currentVersion}` per entry
3. `get_dependency_vulnerabilities` for versioned coordinates in batches of at most 100 (optional)

Do **not** hand-parse `maven-metadata.xml` or POST to OSV yourself while MCP tools work.

## Step 2 — Build the report

Partition audit and compare rows before the upgrade table. Partition `error` first. A row with `error` was not checked.

**Not checked:** any row with `error`. List `groupId:artifactId`, `currentVersion` when present, and the error. Do not call these current. Do not put them in the upgrade table. Do not propose an edit for them.

**Candidates:** no `error`, and `candidates` is non-empty. Show `currentVersion`, `currentLine`, and each candidate's `version`, `line`, `distance`, and `stability` when that key is present. An omitted `stability` is not stable. Group rows that have `source` by `source.kind`:

- **catalog-library** / **catalog-plugin** — alias, current, candidates, catalog file, usages
- **module-direct** — module, file, artifact, current, candidates, configuration; flag catalog drift
- **plugins-dsl** — split settings `pluginManagement` vs root/module `plugins {}`
- **buildscript-classpath** — artifact, current, candidates, file; note legacy style
- **gradle-resolved** — show each usage and its possible declarations from `usages[].sources`. Say when a usage has no match.
- **buildsrc** / **convention-plugin** — report these declarations separately. A shared coordinate alone cannot tie them to a specific consuming module.

For Gradle, compare the selected `currentVersion` with each declaration's
`requestedVersion`. Include the module and declaring configuration when they differ.
Keep unused aliases separate from resolved usages.

**Partial lookup:** surface `repositoryErrors` and `warnings`. The available candidates cover only the repositories that answered. Show conflicting `published` tags by `repository` and never use `latest` or `release` to choose a pin. With a partial lookup, skip the all-up-to-date conclusion below.

**Current:** no `error` or `relocatedTo`, complete version coverage and empty `candidates`. That row is still up to date. Report any `incompleteChecks` and `capabilityUnavailable` separately, even for rows with candidates. `summary.disabledChecks` lists excluded checks. An unverified or disabled OSV lookup says nothing about advisory absence.

Name one version only when `currentLine` is `release` and `candidates` contains exactly one newer bare stable (`stability` `stable`, `line` `release`, `distance` `patch`) and no other bare stable. Several newer minors, a higher major, a pin whose line is not `release`, or only a newer prerelease: do not name a version from this rule. For a version you might name, read `get_dependency_changes` from the pin to that version and `get_dependency_vulnerabilities` for that version. For AGP, the Kotlin Gradle plugin, Gradle, Spring Boot, or JDK also call `check_version_compatibility`. Missing notes, an unsettled break, or an advisory means ask. Clear ordinary notes and no advisory: you may name that version. Writing the file still waits.

When `relocatedTo` is present, keep the candidates with the old coordinate and skip the current and naming rules for that row. Follow the relocation procedure in `/latest-version`. Call `get_latest_version` separately for each target with the same `projectPath`, `line` and `includePrereleases`. Stop on a cycle or an unavailable target. Only a verified terminal target can supply `use`. Do not propose adding the old coordinate.

For a proposed write, follow the evidence rules in `/dependency-changes`. Read `retrievalStatus`, `providerErrors` and `changes[]` for the precise pin-to-target range. Cite each breaking change's version and `releaseUrl`. Show a package migration and stop before writing it. Apply a concrete safe same-package caller edit together with the pin only after confirmation. Ask about ambiguous breaks, gaps or provider failures before editing. A wider web search requires the user's approval.

A question about a fix is not this naming rule. Call `compare_dependency_versions`, then one `get_dependency_changes` from the pin to the newest candidate, and read the bodies. Name the version whose text mentions the bug, including an alpha. No mention means the notes do not show the fix.

When `resolvedBy: "gradle"` is present on the scan/audit result, versions are Gradle-resolved
(effective versions from BOM/platform/constraints), not regex-guessed from build files.
Read `resolvedBy` on each audit row. Separate `provenance` rows, including unused
aliases, from dependencies selected by Gradle. Check `gradleErrors` and `notes`
before describing coverage, even when the candidate and advisory checks succeeded.

Catalog fallback is keyed off `gradleErrors` and the resolution-failure notes copied
only when Gradle resolution produced no production runtime rows. Those notes are
`All Gradle dependency tasks failed.` and `No production configurations resolved; project may lack applicable variants.`
Launch and exit failures stay on `gradleErrors` (`Gradle init-script invocation exited with code N: ...`,
`Failed to launch Gradle wrapper ...`). When either is present, quote that diagnostic and
say the versions came from the catalog because Gradle resolution failed. Do not describe
that result as a Gradle-resolved scan.

The deadline note `Stopped early after exceeding the {TOOL_DEADLINE}s tool deadline...`
is not that diagnostic. If both a resolution failure and the tool deadline are present,
report both. Do not replace one with the other.

A versionless row (no `currentVersion`, no lookup) has incomplete coverage. Report it separately without inventing an error or proposing an upgrade.

**Terminal branch:** print "All dependencies up to date." only when the not-checked set is empty, the scan is complete, there are no relocations or incomplete checks, the upgrade list is empty, and there are no vulnerabilities in the requested checks. Then stop — do not continue to edit steps. Do not print that sentence while any not-checked row exists, even if `summary.upgradeable` is 0.

**Vulnerabilities:** after upgrade tables, add a **Vulnerabilities** section for every entry
with non-empty `vulnerabilities`. Use `id`, `severity`, `fixedVersion` and `malicious`
when available. Report missing details from `detailsUnavailable`. Fetch advisory
summaries with `get_dependency_vulnerabilities` on the same pins only if needed.
Sort CRITICAL → HIGH → MEDIUM → LOW → unknown. Omit the section when empty.

Surface `warnings` and `repositoryErrors` when present. Compare and audit identify the exact listing on each candidate under `source.repository` and `source.alsoFoundIn`. Report `connectsThrough` separately when it differs. A declared proxy can have stale metadata. If `connectable: false`, keep the candidate visible, exclude it from automatic edits, and ask the user before any build edit. Never add a repository URL or public repository shorthand.
Surface `deadRepositoryHints` from the scan when present (e.g. `jcenter()`).

## Step 3 — Confirmation

Before the stable non-major library batch, split toolchain pins out. Identify them by
coordinate, not catalog alias. They get their own confirm even when the only newer bare stable is a patch, or `distance` is `minor` or `patch`. Do not put them in the library batch. A green
`compileDemoDebugKotlin` does not make one of these a library patch.

- AGP: plugin ids `com.android.application`, `com.android.library`, `com.android.test`,
  `com.android.dynamic-feature`, the marker `{id}:{id}.gradle.plugin`, and
  `com.android.tools.build:gradle`.
- KGP: `org.jetbrains.kotlin.android`, `org.jetbrains.kotlin.jvm`,
  `org.jetbrains.kotlin.multiplatform`, the marker form, and
  `org.jetbrains.kotlin:kotlin-gradle-plugin`.
- KSP: `com.google.devtools.ksp` and its marker.
- Compose compiler: `org.jetbrains.kotlin.plugin.compose` and
  `androidx.compose.compiler:compiler`.

For that confirm, call `check_version_compatibility`. Pass the proposed AGP as
`android.agp` and the proposed Kotlin as `android.kotlin`, plus the project's Gradle
and JDK only when the project actually states them. Do not invent a JDK. KSP and the
Compose compiler still get the confirm and still get the call with the project's known
AGP / Kotlin / Gradle. Do not invent a KSP or Compose row the tool does not have.

If a conflict kind is `agp_unknown` or `kotlin_unknown`, say the shipped matrix does not cover that version. Do not say the combination is known-good or known-bad. Other
kinds, including `kotlin_gradle` and `kotlin_agp`, are reported as the tool's conflicts.
Do not rewrite them into unknown.

Paired-version note on that confirm: name catalog entries that share the same
`version.ref` (a catalog comment that AGP and Android tools move together is the
example, not a hardcoded alias). Name matrix partners: Gradle and JDK for AGP, AGP
and Gradle for KGP. Do not bump the paired pin in that confirm.

Present the full report and **ask before making any edits**. Default proposal: update
catalog entries first. Ask separately for non-catalog groups. Flag every MAJOR upgrade
explicitly.

Do not call `compare_upgrade_closure` in step 1 or step 2. The audit stays direct.

## Closure preview — after confirm, before any edit

After the user confirms a concrete set, and before editing a build file, preview that
batch once with **`compare_upgrade_closure`**. Do not diff graphs yourself. Do not union
several POM-graph calls. The pre-edit and post-edit hooks do not call this tool.

`fromVersion` is the audited current version. `toVersion` is the version the user just
confirmed. Pass `projectPath` when the project is not the working directory. Leave
`substitution` unset (`exact`) unless the user accepts the retry below.

1. **Drop rows that this tool does not compare.** Print an explicit `not closure-checked`
   line for each dropped row, name the coordinate, and do not send it. Do not later
   describe that line as `advisory: none`.

   Keep Gradle plugin markers (`{id}:{id}.gradle.plugin`) in the preview with their
   original pins. The following classpath filters apply only to ordinary libraries.
   Plugin implementations are compared separately on their published POMs.

   **Gradle configuration names** (`gradlew` exists). The `runtimeClasspath` predicate
   applies only here. Also drop a row when no `usages[].configuration` is a production
   runtime classpath. Read every usage, not only the first `configuration`. A usage
   counts only when all of these hold: it is not a test configuration (the name starts
   with `test`, or matches `[a-z]Test`), it is not `classpath`, it is not `compileOnly`,
   it is not `compileClasspath` and does not end with `CompileClasspath`, and the name
   is `runtimeClasspath` or ends with `RuntimeClasspath`. The Java plugin name
   `runtimeClasspath` does not end with `RuntimeClasspath` (the leading `r` is
   lowercase); the equality arm is required. Keep a row that has at least one such
   usage. Dropped rows include buildscript-only classpath and a plugin coordinate that
   is not a marker and is not on that classpath (AGP and KGP included).

   **No `gradlew`.** Do not apply the `runtimeClasspath` predicate. Maven `compile` is
   stored as `implementation` and Maven `runtime` as `runtimeOnly`; neither is
   `runtimeClasspath`, and a row with either usage stays in the batch. Still drop,
   as `not closure-checked` and not as `none`:
   - test scopes (`testImplementation`, a name that starts with `test`, or matches
     `[a-z]Test`) and `compileOnly` / `provided`;
   - `classpath`, including a row whose usages are only `classpath` (buildscript
     classpath);
   - a non-marker plugin coordinate that is only on `classpath` or plugin DSL
     (`source.kind` `plugins-dsl` or `buildscript-classpath`, and no usage is
     `implementation` or `runtimeOnly`).
   Do not print `implementation` or `runtimeOnly` as `not closure-checked`. Do not
   send a dropped row, and do not later call it `none`.

   If no upgrade remains, do not call. Print the not-closure-checked lines
   only. An empty `upgrades` list is rejected; do not quote that error as `unknown`.

2. **No `gradlew`** (Maven project, or Gradle files without a wrapper). Do not call
   the tool once per coordinate. `auto` would select the POM graph.
   - For exactly one library or marker upgrade, call once with `graphSource: "pom"`.
   - More than one: say "a batch closure needs a Gradle wrapper" and do not call.
   - If that audit row has `isPlatform` or `managedBy`, add the BOM caveat on this
     call. The server has no `isPlatform` input; do not pass one. An empty
     POM-subset diff is not "no coordinate change" for a platform or a managed
     row: ranges, profiles, and the consumer's `dependencyManagement` are not applied.

3. **`gradlew` exists and at least one upgrade remains.** One call. Omit
   `graphSource` (`auto`). At most 20 upgrades including markers. The server rejects a longer
   list; it does not truncate. If more than 20 remain, send rows whose candidate `distance` is `major` first, then rows whose direct audit entry already has
   `vulnerabilities`. Say the rest were `not closure-checked`. Do not loop.

4. **Render that single result.** Lead with `advisory`, `graphSource`, `diffReliable`,
   and every `not closure-checked` line from the split. Then the block for `advisory`.
   Do not re-rank. A decision row is specified under [Decision row](#decision-row).
   Do not paraphrase a CVE `summary`. Skip a field only when the payload omitted it.

   For plugin rows, show `fromResolvedImplementation` and `resolvedImplementation`
   beside the marker. Tag transitive findings with `pluginMarker` when present.
   Versions on the implementation can differ from the build's marker pins.
   Report an unknown `implementationStatus` or `error` as a gap in that preview
   and keep the other comparisons.

   The upgraded coordinate is not in `vulnerabilities.introduced` / `remaining` /
   `fixed`. Its introduced, remaining, and fixed rows are `targets[].vulnerabilityDelta`;
   keep that relation. `targets[].vulnerabilities` is `relation: target` only. Do not
   relabel a delta row `target`, and do not use the target list to fill introduced,
   remaining, or fixed. Other coordinates come from the closure buckets.

   Render every CVE decision row in those lists, whatever `advisory` is. A `stop`
   result still shows a non-MAL HIGH CVE. A `review` result still shows `fixed` and
   `MEDIUM`/`LOW` rows. `advisory` only chooses the action; it does not hide rows.

   - **`stop`** — do not edit. Also call out each `MAL-` id in `targets[].vulnerabilities`,
     `targets[].vulnerabilityDelta`, and `vulnerabilities.introduced` / `remaining` /
     `uncompared`, including `path` when present. If the same id is in both the
     target list and the delta, one row, and the relation is the delta's. Do not
     edit. Do not call an `uncompared` `MAL-` "introduced".
   - **`review`** — one decision row per introduced id from `vulnerabilityDelta` and
     from `vulnerabilities.introduced` (include an id with no severity; do not drop
     it), per `relation: target` at `CRITICAL`/`HIGH` only when that id is not
     already in `vulnerabilityDelta`, and per remaining `CRITICAL`/`HIGH` from
     `vulnerabilityDelta` and from `vulnerabilities.remaining`, still labeled
     remaining. Then license rows whose `verdict` is `violation`, and every matrix
     reason that is set: `diffReliable` false, `fixesIncomplete`, a target not
     `landed`, `rewroteVersionless`, `capabilityUnavailable`. Report direct findings on the
     selected version. A larger fix boundary cannot prove clearance. Ask again
     before editing a different version and preview that change separately.
   - **`info`** — `added` / `changed` / `removed` counts and the first rows, then
     a decision row for each remaining `MEDIUM`/`LOW`, each `fixed` id, and each
     introduced `MEDIUM`/`LOW`, from `vulnerabilityDelta` and from the closure
     buckets. License rows whose `verdict` is `review` or `ok`. Do not call the
     bump safe. Those rows are in addition to the full CVE list above, not instead of it.
   - **`unknown`** — the closure was not compared. Quote `error`. Do not fill the
     gap, and do not describe empty buckets as "no change".
   - **`none` after a compare** (`diffReliable: true`, and the target has a
     `vulnerabilities` list, empty when nothing came back) — no coordinate change
     outside the target, then that target OSV result (`relation: target`). Quote
     the non-guarantee note from `notes`. Do not say safe. On a POM-graph platform
     or `managedBy` row, do not use that closure sentence: an empty POM-subset
     diff is not "no coordinate change".
   - **`none` from all-identity** (`vulnerabilities` omitted on the target, not
     `[]`) — nothing was requested to change and the current coordinate was not
     re-queried. Do not say the graphs were compared. Do not invent an empty OSV
     result. Do not say safe.

   `targets[].safeUpgrade` is a boundary inferred from the queried package and the line
   containing the pin. To check `safeUpgrade.version`, call `get_dependency_vulnerabilities`
   on the affected pin with `verifySafeUpgrade: true` and `projectPath`. Only consider
   a candidate when `verification` is `checked`, `fixesAllKnown` is `true`, and
   `connectable` is true. Report `remainingAdvisories` and `newAdvisories`
   separately. When verification is incomplete, show any available
   `reason` and do not name a version.

   If `landed` is false, you may offer one retry of that coordinate with
   `substitution: "module"`. The server does not launch that second pair. Do not
   send it unless the user accepts. An accepted retry is a new preview, not an edit.

`stop` ends the edit. `review` waits for the new answer. `info`, compared `none`,
all-identity `none`, and `unknown` do not mean safe; they also do not by themselves
cancel a set the user already confirmed. Step 5 stays a build check. This preview
is not a build.

### SDK floor — after confirm, before the edit

Not during the audit, and not for every audit row. For a confirmed pin that is not a
toolchain coordinate and whose `groupId` starts with `androidx.`, `com.google.android.`,
or `com.google.firebase.`, call `get_aar_sdk_requirements` once with the candidate
version and `projectPath`.

If `requiresCompileSdk` or `requiresMinSdk` is set, refuse the bump. Name the project
value and the required value. Either field blocks until the user explicitly accepts
the SDK change in a separate confirm. Do not apply the pin while either field is set. Do not apply the SDK edit in the same step as the pin. Do not edit `compileSdk` or `minSdk` to make the bump pass. If the tool returns neither field, do not block,
including when a note says the SDK was unparsed or the artifact was not an AAR.

### Decision row

One CVE, in this order. Same row as `/upgrade-closure`. Do not paraphrase `summary`.

1. `relation` — introduced, remaining, fixed, uncompared, or target.
2. `vulnerableNode` as `groupId:artifactId:version`.
3. `id`, linked with `url`. When `url` is empty, use `https://osv.dev/vulnerability/{id}`.
4. `severity`, or `severity unknown` when hydration left it off.
5. `summary`, or the id alone when `summary` is empty.
6. `fixedVersion`, the fix on the queried package and the line that contains the vulnerable node's version, or `fix unknown` when omitted, including when the containing range has no `fixed`. That string is the `fixed` event of the ECOSYSTEM interval that contains the queried version on the affected entry whose `package.ecosystem` is `Maven` and whose `package.name` is `groupId:artifactId`. Do not take the first ECOSYSTEM `fixed`. `fixed` is exclusive. `last_affected` is inclusive and is not a fix. `limit` is not a fix. Do not borrow a fix from another line of the same package or from a different package.
7. `clearedBySelection`: false means the selected version is still inside an affected range of that package or is listed in that entry's `versions`, even if it sorts above `fixedVersion`. True means the selected version is at or above the fix for the queried package and the line that contains it, and is not still inside an affected range or listed in its versions. A numeric win over `fixedVersion` is not clearance when that string is not the line that contains the selected version. Omit this clause when there is no `fixedVersion`. For `relation: fixed`, say the bump no longer selects the vulnerable version.
8. `path` as an arrow chain (`g:a:v → g:a:v`) when present. When `pathOmitted` is present, say the middle was shortened and the leaf is the vulnerable node.
9. When the node is not the target and `clearedBySelection` is false: this coordinate is not the line being edited; clearing it needs a constraint or a higher root, and this preview does not propose that pin.

## Step 4 — Edit pass

Check `sourceAmbiguous` before editing a Gradle dependency. When true, inspect the
matching declarations per usage and confirm the intended module or shared change.
Never use input order or a coincidentally matching version to choose a file.
If the selected version differs from the request, trace the platform, constraint or
substitution before changing a literal. For a shared catalog alias, show all affected
modules before applying the edit.

Apply only the groups the user confirms, after the preview above. Touch only version values:

- Catalog — `[versions]` or inline version in `[libraries]` / `[plugins]`
- Module direct / Plugin DSL / Buildscript — inline version string in the build file
- Maven — check the consuming module. For an explicit dependency version, inspect its literal or property in that module's POM. When `managedBy` is present, trace the managing POM or BOM import and explain which other modules a change would affect. Ask before changing shared management. Never insert a version into a versionless dependency just to apply an update.

### Catalog-aware edits (`catalog_entry`, #288)

Gradle has **no** built-in command to update `gradle/libs.versions.toml`. Before adding
or renaming catalog aliases, call **`catalog_entry`**:

- **Upgrade existing alias** — `mode: "generate"` with the same alias + new `version` and
  the current `catalogToml`. Prefer the returned `suggestedDiff` (usually a single
  `[versions]` key bump). Do not rewrite the whole file.
- **Add a library/plugin** — `mode: "generate"` with `coordinate` + `kind`. Use the
  returned `alias` / `accessor` / `suggestedDiff` as-is (kebab-case alias, reserved-segment
  safe, `libs.x` or `alias(libs.plugins.x)`).
- **Sanity-check before/after** — `mode: "validate"` with `catalogToml` and, when editing
  build scripts, `buildContent`. Fix any `violations` (reserved aliases, invalid first
  subgroups, `id(libs.plugins.x)` misuse, `libs` inside `subprojects {}` / `buildscript {}`).

Hard rules when editing catalogs by hand:

- Default catalog path is exactly `gradle/libs.versions.toml`.
- Plugins: `alias(libs.plugins…)` — never `id(libs.plugins…)`.
- Do not use reserved aliases (`extensions` / `class` / `convention`) or first segments
  `bundles` / `versions` / `plugins` (e.g. `versions-foo` is invalid; `versionsFoo` or
  `foo-versions` is fine).

## Step 5 — Build verification

After every edit pass:

- **Gradle:** `./gradlew build` (or a faster resolve check when a full build is slow)
- **Maven:** `mvn dependency:tree`

Still revert a pin that did not stay. **Never report "versions updated" without a passing build.**

### Not updated

Every confirmed pin that did not stay gets a **Not updated** row: coordinate, from → to,
the failed command, and the diagnostic. Diagnostics to name: unresolved symbol,
spotless violation, `requiresCompileSdk`, `requiresMinSdk`.

- API rename: show the replacement patch. Do not apply it unasked, and do not apply it
  and then revert it together with the pin.
- Spotless: show the rule and the `spotlessApply` diff. Do not format the repo unasked.
  Do not run `spotlessApply` unless the user accepts that separately.
- A later `CheckAarMetadata` failure is parsed from that task's output into the same
  `requiresCompileSdk` / `requiresMinSdk` fields: the project's current value and the
  value the AAR requires. That is a refusal, not a follow-up edit. Do not edit
  `compileSdk` or `minSdk` while chasing a green build, and do not edit `compileSdk`
  or `minSdk` to make the bump pass.
- "manual upgrade required" is not a substitute for the diagnostic and is not the outcome.

## Constraints and non-goals

- Major version bumps require explicit per-entry confirmation.
- Step 1 stays direct: `audit_project_dependencies` is first-level production dependencies, not the closure. The closure preview runs only after confirm, for the confirmed upgrades, including markers. It cannot certify safety.
- The write hooks do not call `compare_upgrade_closure`. Do not add that call.
- The server does not name a version. Name one only by the rule in Step 2. A known prerelease stays a candidate row. Do not treat omitted `stability` as stable.
- Gradle resolution in step 1 needs `gradlew`. Maven projects are in scope: `audit_project_dependencies` still returns their rows, and the no-wrapper preview is one POM-graph call, or no call when the batch is larger or no upgrade remains. The Gradle wrapper path stays on Gradle and does not fall back to the POM graph.

## Fallback (MCP unavailable only)

Read the declared GAVs from the build files. Respect offline and mirror settings.
Follow the fallback in `/compare-dependency-versions` and, for requested OSV checks,
`/dependency-vulnerabilities`. Leave plugin markers unverified. State clearly that
project-private repos, plugin-marker→implementation resolution, and server-side cache are
skipped. Do not reconstruct a closure diff on this path, and do not treat
`mvn dependency:tree` or `./gradlew dependencies` as an OSV result.
