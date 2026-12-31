# Configuration

Environment variables and files the server reads. Defaults are enough for a project that uses Maven Central, Google Maven, and the Gradle Plugin Portal. Install steps are in the [README](../README.md).

Boolean toggles accept `1`, `true`, `on`, and `yes` (any case). Any other value leaves the toggle off.

## GitHub

`GITHUB_TOKEN` raises the GitHub API limit from 60 to 5000 requests per hour. Changelogs (`get_dependency_changes`) and health (`get_dependency_health`, including issue search) use it. The write-time hook removes this variable from the environment it passes to the server.

## Cache

Responses are stored under `${XDG_CACHE_HOME}/maven-central-mcp`, or `~/.cache/maven-central-mcp` when `XDG_CACHE_HOME` is unset.

| What | How long |
|------|----------|
| Maven metadata (version lists) | 1 hour |
| POM files | 7 days |
| Search results | 1 hour |
| deps.dev OpenSSF Scorecard and GetVersion license lookups | 1 hour |
| AndroidX and AGP release-note pages | 7 days |
| endoflife.date product documents | 7 days |
| A definitive HTTP 404 | 5 minutes |

Transitive graph tools read the artifact POM from the Gradle user cache (`GRADLE_USER_HOME` when set, otherwise `~/.gradle/caches/modules-2/files-2.1`), then `~/.m2/repository`, then the POM cache above. Scorecard still uses deps.dev.

OSV vulnerability queries, GitHub API calls, and any response that used a private-repo credential are not stored. HTTP 429, 5xx, and transport errors are not stored either.

A result that uses the disk cache includes `observedAt` in UTC, for example `2024-01-01T00:00:00.125000Z`. The time comes from the original stored response. Cache hits do not refresh it. The oldest contributing observation is shown when a result combines several responses. A cached 404 keeps its original time too. Live results omit the field.

`check_version_exists` can lag a publish by up to an hour because it reads the metadata cache. The existence probe and the did-you-mean lookup inside `verify_coordinates` stay live on every call. Two extra typosquat heuristics (a near-identical artifact under another group, and a recently published first version) reuse the 1-hour search cache.

`MAVEN_MCP_CACHE_DISABLE=1` turns the disk cache off. One audit run still deduplicates lookups in memory.

## Gradle scan timeout

`MAVEN_MCP_GRADLE_TIMEOUT` is a positive number of seconds. The default is `300`. One `gradlew` invocation resolves every module, so a large multi-module build may need more. A missing, non-integer, or non-positive value keeps the default.

## Which repositories are queried

Version lookups read the project's matching HTTP(S) repositories in declaration order, then one trusted public repository. A Gradle plugin marker uses the plugin scope. All other coordinates use the dependency scope.

| Coordinate | Trusted public repository |
| --- | --- |
| Artifact ID ending in `.gradle.plugin`, including Android plugin markers | Gradle Plugin Portal |
| Android or Google Maven group (`androidx`, `com.android`, `com.google.android`, `com.google.firebase`, `com.google.gms`, `com.google.mlkit`, `com.google.ar` and their subgroups) | Google Maven |
| Other coordinates, including `com.google.guava` | Maven Central |

**Private coordinates can reach a public host even when an internal repository responds.** In 2.0 the old `MAVEN_MCP_PUBLIC_FALLBACK` setting has no effect, including when set to `0`. Use [offline mode](#closed-network) to suppress direct contact with the public hosts. Automatic public queries never inherit a declaration's credentials. A configured internal mirror can use its own credentials.

Duplicate URLs count once, including a declared public repository that is also the trusted one. The first matching declaration takes precedence. Gradle group filters apply to declarations. A filtered-out declaration grants no build access even if a separate public query reaches that URL. `mavenLocal()` contributes no HTTP requests. A URL still containing `${...}` is used as written.

### Reading a version's source

`source.repository` is the first repository that lists this exact version. `source.alsoFoundIn` lists all later matches in query order. Each candidate and each available line has its own source. A single selected version also carries the per-version `resolvedFrom` record. Its `viaPublicFallback` flag is true for the automatic inquiry, including when the project declares no repositories.

`connectsThrough` is the declared route for a build. It prefers a declaration listing this exact version. If only the public host lists it, an earlier declared repository that serves the coordinate may still route the request, for example a proxy with stale metadata. This is a route inferred from metadata. The server does not download the jar or guarantee that the build will resolve that version.

A declared 404 or authentication failure cannot hide a version listed by a public host. If no eligible declaration returned metadata, the version stays visible with `connectable: false` and no `connectsThrough`. This also applies when no project declarations were discovered. Supply the correct `projectPath` and ask the user before editing the build. Never add a repository declaration to make an answer fit.

`repositoryErrors` identifies incomplete checks by redacted URL and message, plus HTTP status when available. It includes authentication, throttling, server, transport and malformed-document failures. A 404 is a definitive miss for that repository. `warnings` flags a selected version found only by the automatic query and any declared 401, 403 or 5xx. Empty diagnostics are omitted.

`published` shows each repository's own `latest` and `release` tags, including snapshots and older releases. A missing tag stays absent. A newer version in another repository can therefore appear in `candidates` even when this repository's tags have not changed. See the [tool contract](tool-contract.md#repository-tags-and-partial-results) for an example.

## Closed network

`MAVEN_MCP_OFFLINE` stops contact with `repo1.maven.org`, `dl.google.com`, and `plugins.gradle.org`. Repositories declared in the build are still queried. Public shorthands (`mavenCentral()`, `google()`, `gradlePluginPortal()`) are dropped unless a rewrite below points them at an internal base.

`MAVEN_MCP_REPOSITORY_BASE` replaces those three public repository URLs with one internal base (a Nexus or Artifactory group URL). Combined with offline mode, this is the closed-contour setup.

Maven mirrors are read from `MAVEN_MCP_SETTINGS` when set, otherwise `~/.m2/settings.xml`, otherwise `$M2_HOME/conf/settings.xml` or `$MAVEN_HOME/conf/settings.xml`. A `<mirror>` whose `mirrorOf` is `*`, `external:*`, `external:http:*`, a comma-separated list of ids, or a `!id` exclusion rewrites matching repository URLs. The mirror's `<id>` is the name used for credentials.

When no `settings.xml` mirror matches, and `~/.gradle/init.gradle`, `init.gradle.kts`, or one script under `init.d/` names exactly one non-public Maven URL next to a well-known shorthand, that URL is treated as a mirror of everything. A script that names more than one URL is ignored.

After choosing declarations and the trusted repository, the server applies `MAVEN_MCP_REPOSITORY_BASE`, then mirrors, then the offline block on public hosts. It checks each resulting URL once. Remote parent POM discovery follows the same network policy. Closed mode also disables optional public search suggestions in `verify_coordinates`.

Tools that call OSV, GitHub, deps.dev (OpenSSF Scorecard), developer.android.com, or endoflife.date return `capabilityUnavailable: "offline"` immediately in offline mode, so an empty CVE, health, changelog, Scorecard, or end-of-life result is an unavailable check. A transport failure against those hosts returns `capabilityUnavailable: "unreachable"` after a short timeout. A POM graph with nothing in the Gradle or Maven cache and no usable repository is `partial` with an explicit reason, including `capabilityUnavailable: "offline"` when public hosts are dropped and no mirror or `MAVEN_MCP_REPOSITORY_BASE` remains. Point these variables at an internal mirror to keep the enrichment feature:

| Variable | Points at |
|----------|-----------|
| `MAVEN_MCP_OSV_BASE` | OSV API |
| `MAVEN_MCP_GITHUB_BASE` | GitHub Enterprise root, usually ending in `/api/v3` |
| `MAVEN_MCP_DEPSDEV_BASE` | deps.dev |
| `MAVEN_MCP_ANDROID_DOCS_BASE` | Android developer docs |
| `MAVEN_MCP_ENDOFLIFE_BASE` | endoflife.date API (default `https://endoflife.date/api/v1`) |

An override whose host differs from the public default still runs when offline mode is on.

## Search

`search_artifacts` uses Maven Central outside closed mode. When offline mode, `MAVEN_MCP_REPOSITORY_BASE`, or a mirror is active, search goes to that base: Nexus 3 (`GET /service/rest/v1/search`) or Artifactory (GAVC for `group:artifact` coordinates, AQL for keywords). The manager is detected from the URL and the response. Set the tool argument `repositoryType`, or `MAVEN_MCP_REPOSITORY_TYPE`, to `auto` (default), `nexus`, `artifactory`, or `central`. An unknown manager returns an empty list and `searchBackendUnavailable`.

Search follows Central offsets, Nexus continuation tokens and Artifactory result ranges. Check `truncated` and `capabilityUnavailable` before concluding that a search found nothing. An index hint (`indexLatest`) may differ from a published tag or a stable release. See [search results](tool-contract.md#search_artifacts).

A Maven Central search that stays rate-limited reports `capabilityUnavailable: "rate_limited"` (HTTP 429). HTTP 403 reports `"blocked"`. Other failures report `"unreachable"`.

## Private repository credentials

Credentials are never read from the build file. For each repository the server tries, in order:

1. Environment: `MAVEN_REPO_<ID>_USER` and `MAVEN_REPO_<ID>_PASSWORD` (HTTP Basic), or `MAVEN_REPO_<ID>_TOKEN` alone (Bearer), or `USER` together with `TOKEN` (Basic, token as the password — GitHub Packages and Artifactory PATs).
2. A `<server>` in `~/.m2/settings.xml` whose `<id>` matches.
3. `~/.gradle/gradle.properties` keys `{id}Username` / `{id}Password` or `{id}Token`.

`<ID>` is the Maven `<id>` or the Gradle `name`, otherwise the repository hostname. Non-alphanumeric characters become `_` and the name is uppercased (`nexus.example.com` → `NEXUS_EXAMPLE_COM`).

A hostname-keyed secret applies directly: the host comes from the URL the request is sent to. A name-keyed secret applies only when `MAVEN_REPO_<ID>_HOST` equals that hostname. Without the pin the secret is skipped. This stops a build file from naming an `<id>` that belongs to another host and receiving that host's password (GHSA-m2hv-xh72-cccw). A repository rewritten by a `settings.xml` mirror is the exception: the mirror `<id>` comes from the same settings file as the URL, so it does not need `MAVEN_REPO_<ID>_HOST`.

A repository that answers 401 or 403 without a credential surfaces as `auth required for <repo>`. Secrets are not printed in tool output.

## TLS and HTTP proxy

`MAVEN_MCP_CA_CERT`, or `SSL_CERT_FILE`, or `NODE_EXTRA_CA_CERTS`, adds a CA bundle. Certificate verification stays on.

`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and the lowercase names) and `NO_PROXY` / `no_proxy` apply to every outbound call.

`MAVEN_MCP_INSECURE_TLS=1` turns verification off and logs a one-time warning. Prefer the CA bundle.

## HTTP transport

`MAVEN_MCP_TRANSPORT=http` serves `POST /mcp` (JSON responses, no sessions, no SSE). `MAVEN_MCP_HTTP_HOST` defaults to `127.0.0.1`. `MAVEN_MCP_HTTP_PORT` defaults to `8765`. There is no authentication. Bind to localhost or a trusted network. A non-loopback bind logs a warning.
