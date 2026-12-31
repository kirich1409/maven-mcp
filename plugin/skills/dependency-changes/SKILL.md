---
name: dependency-changes
description: Show what changed between two versions of a Maven/Gradle dependency — fetches release notes, changelog entries, and GitHub releases for the version range. Use when the user says "what changed", "show changelog", "release notes", "what's new in version X", "what broke in the upgrade", "before I update show me", or provides two versions of a dependency and wants to know what's different. Also trigger when the user has just seen dependency update suggestions (from check-deps) and wants to review changes before committing to an upgrade.
---

# Dependency Changes

Show what changed between two versions of a Maven artifact by fetching release notes and
changelog data.

## Preferred — MCP

1. Parse `groupId`, `artifactId`, `fromVersion`, `toVersion` from the user or conversation
   (e.g. a prior check-deps table). If `fromVersion` is missing, ask or use the current
   version from context. If `fromVersion` equals `toVersion`, say there is nothing to show.

2. Call **`get_dependency_changes`** with:
   - `groupId`, `artifactId`
   - `fromVersion` (exclusive)
   - `toVersion` (inclusive)
   - optional `projectPath`

   The server checks applicable AndroidX or AGP documentation, GitHub releases,
   then `CHANGELOG.md` on the default branch for uncovered versions. GitHub
   authentication stays on the server.

3. Report `retrievalStatus` and any `providerErrors` or `repositoryErrors`.
   Use `changes[]` for the versions in the requested interval. Keep a version
   with no `body` visible as a gap. For each claim give the version, a short
   quote from its `body` and the matching `releaseUrl`. Its `provider` names
   the source. A Maven publication tag supplies no release-note text.

   - `complete` means each listed version through the target has text.
   - `partial` means some evidence is available but the range has gaps or
     a lookup failed. Name the affected versions or providers.
   - `missing` means no matching text was found. Report `repositoryNotFound`
     or an empty range if applicable.
   - `unavailable` means a failure prevented the check. Show the reported
     error, HTTP status or offline condition. Never infer compatibility.

## Evidence for an upgrade

Classify `upgradeEffect` in the skill only when the notes support it. The
server supplies the text. Keep the requested target fixed throughout.

| Evidence in the notes | Effect and action |
| --- | --- |
| A package moved from `com.example.lib` to `com.example.lib2` or the release explicitly requires a migration guide | `migration`. Show the move or guide and stop before writing the upgrade. |
| A concrete caller change in the same packages, such as replacing `oldName()` with `newName()` | `source-adaptation`. With the user's approval, apply the pin and safe caller edits together. Ask if the edit is ambiguous or unsafe. |
| Explicit confirmation that updating the version is sufficient and callers need no changes | `bump`. Ask for approval before writing the version. |

For a vague breaking-change warning, contradictory evidence, missing text or
a failed check, leave the effect undecided and ask before editing. A partial
result can still document a specific break. Report it and keep the coverage
gap visible. A clean compile or a compiler error alone cannot classify an
upgrade. The notes never select another version.

A wider web search happens only after the user agrees.

## Context: used after check-deps

When the user asks "show me what changed for X" after a candidate table, pull coordinates
and the pin from that table. The caller names both ends. The tool lists every published
version in the span.

## Finding a fix

When the user asks whether a newer version already fixes a bug, call
`compare_dependency_versions` for the pin, then one `get_dependency_changes` from the pin
to the newest candidate. Read the bodies. Name the version whose text mentions the bug,
including an alpha. No mention means the notes do not show the fix. Do not invent a
version and do not replace that answer with the naming rule in `/check-deps`.

When comparison or changelog lookup returns `relocatedTo`, keep the original
notes with their coordinate. Follow the relocation procedure in `/latest-version`.
Call `get_latest_version` for each target with the same `projectPath`, `line` and
`includePrereleases`. Stop on cycles and unavailable targets. Do not propose
adding the old coordinate or assume its notes cover the new package.

## Error handling

For a rate limit, report the affected provider and stop. Never send a GitHub
token from the client. If the artifact is missing, verify the spelling before
retrying. Do not invent release text or present a provider failure as an
empty changelog.

## Fallback (MCP unavailable only)

If the tool cannot be called, tell the user which check is unavailable.
With approval, consult published metadata, the POM's SCM link and the same
official release sources without client credentials. State that private
repositories were skipped. If rate-limited, say so and stop.
