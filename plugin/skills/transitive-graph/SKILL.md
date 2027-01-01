---
name: transitive-graph
description: >-
  Use when the user asks to "show me the dependency tree for X", "what does this library
  pull in transitively", "full transitive graph of Y", "what does adding this dependency
  bring with it", or wants the resolved dependency graph (nodes and edges) for a single
  Maven artifact.
disable-model-invocation: true
---

# Transitive Graph

Fetch the resolved transitive dependency graph for one Maven GAV from its POM.

## Steps

1. Parse `groupId`, `artifactId`, `version` (all required — this tool needs one specific,
   already-known version; there is no "latest" shortcut).

2. Call **`get_transitive_graph`** with `groupId`, `artifactId`, `version`. Supply the project's `projectPath` to use its repositories. The default is the working directory.

3. Present the result:
   - `nodes` — every `{groupId, artifactId, version}` in the graph
   - `edges` — `{from, to}` pairs, indices into `nodes` (render as an indented tree or a
     `groupId:artifactId:version → groupId:artifactId:version` list, whichever fits the
     size better)
   - If `partial: true` (a POM is missing, a declaration was skipped, or the graph was
     truncated by the node cap) — say so explicitly; do not present a partial graph as
     complete. Offline with nothing cached and no usable repository is partial with an
     explicit reason, not a complete empty graph.

Report `relocatedTo` on each affected node. Entries under `relocations[]` can name parent and import POMs outside the graph. Keep the edges as returned. Follow the relocation procedure in `/latest-version` for each target.

## Constraints and non-goals

- Not for finding version conflicts across a whole project's dependencies — use
  `/dependency-conflicts`, which unions graphs like this one across every direct
  dependency.
- Not for a project's own declared (non-transitive) dependencies — use
  `/scan-project-dependencies`.

## Known limitations

The walk is a documented Maven subset of published POMs, resolved in isolation from this
one root. Version ranges, profiles, and the consumer's `dependencyManagement` are not
applied. Gradle `ResolutionStrategy` / strict versions / `enforcedPlatform` are not
modeled. State this when the graph is used to make a decision (e.g. "is X actually on
the classpath"). A Gradle wrapper's classpath is a different question — use the Gradle
scan, not this tool.

## Fallback (MCP unavailable only)

No practical manual fallback — hand-walking a transitive Maven/Gradle resolution from POMs
is impractical to reproduce correctly. Tell the user the live graph is unavailable rather
than guessing at transitive contents.
