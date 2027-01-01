# postdoc

Postdoc claims samples from hopper, analyzes them with scan, and uploads
the version 8 result. Its server answers beamline analysis requests.

## Drift

For a worker claim with digest-bound package provenance, fletch selects the
last release below the artifact's published version. It uses the registry's
version ordering and skips prereleases for a final release. An explicitly
named archive must have a matching variant in the predecessor. An artifact
without a usable predecessor has no drift opinion.

While the worker scans the new release, it fetches the predecessor from
Hopper by verified digest when available. It falls back to fletch and the
registry. A baseline verdict from the same ruleset or confirmed within the
past 48 hours can serve Prism. When that verdict needs a refresh, the worker
classifies the baseline from its in-memory analysis and uploads it alongside
the new release, using the normal result upload. The comparison uses both
in-memory reports under the current ruleset. The resulting
`drift_traits` uses the trait floor on diff-rule findings, and
`drift_heuristic` is scan's built-in heuristic. `drift_ml` is the file model's
reading of the changed content alone. When the worker has an interpreter
configured, it can also record `drift_llm`. Every opinion names the baseline
digest and the patch digest, and scan blends them into the artifact's verdict. See [JSON.md](JSON.md) for the wire fields.

The server makes the same comparison for package URLs that name a version. It
looks up the predecessor while it analyzes the new release, and waits at most
250 ms for it once that analysis is done. If the baseline is analyzed by then,
the response includes the drift opinions. Otherwise the server responds
without them, finishes in the background when no request is active, and sends
Hopper an amended result. It drops background comparisons when it is
overloaded, short of memory, or shutting down. The
`postdoc.drift.comparisons` metric counts each outcome.

A failed baseline lookup or comparison leaves the ordinary result available
for upload.

## September 2026 proposal

The sections below preserve the original rollout proposal and its progress
notes. Current commands and rollout behavior are documented in
[README.md](../README.md), [DEPLOY.md](DEPLOY.md), and [SERVER_API.md](SERVER_API.md).

## Modes

**worker** is the hopper pull loop. postdoc does not copy it and scan does
not lose it: scan's `worker::run` takes a backend, `fn analyze(&self, job:
&Job) -> Result<impl Serialize>`, and scan's default backend is what
`atomscan worker` runs today. postdoc supplies a backend that runs the judges
and returns the result object. Claim, download, provenance, memory admission,
cleave gate, spooling, heartbeat, lease renewal, release, retry, dependency
mirroring, and the two-phase LLM renewal are all unchanged. Hopper spawns its
local worker as `atomscan worker --url … --name local [--data-dir …]
[--max-rss-gb …] [--workers …] [--interpret]` with `SCAN_LLM`,
`CLEAVE_VALIDATE_SOFT`, and `TMPDIR` set; `postdoc worker` accepts that argv
verbatim, so the binary name is the only thing hopper's config changes.

**serve** began as a drop-in replacement for `atomscan serve`, answering
every route scan did. It now answers only what its callers use, all behind the
`--token-file` bearer token, which `serve` requires:

| Route | Caller | |
|---|---|---|
| `GET  /v1/lookup` | beamline | The decision API. |
| `POST /v1/analyze` | beamline, promoter | Analyze and answer; NDJSON progress frames, then the decision. |
| `GET  /v1/status` | beamline | The reconnect probe: is an analysis of this artifact running here? |
| `POST /v1/appeal` | beamline | A false-positive appeal, filed with hopper's primary. |
| `GET  /_/stats` | beamline, promoter, deploy | Routing signals, uptime, idle-worker state. |
| `GET  /_/health` | probes, deploy, promoter | Readiness in one word. The only unauthenticated route. |

The legacy upload, coordinate and path routes, the bundle hot-swap routes,
and the `/_/info`, `/_/memory`, `/_/requests`, `/_/threads` and `/_/metrik`
diagnostics were removed (2026-11, after the Neo and ARTEX pentests): an
unused route is attack surface with nobody watching it. Metrics still reach
`otel` by OTLP push.

**`/v1` is scan's.** It is scan's contract and postdoc follows it: the same
decision on `/v1/lookup` and `/v1/analyze`, and on `/v1/analyze?full=1` the
full result, the version 8 body without the worker name, streamed like a
decision: progress frames, then the body's lines. `full=1` does not ask for an
analysis: a verdict already held is answered with the full result hopper holds
(`GET /v1/files/{sha256}/result`), on `/v1/lookup` too, and `reanalyze=1` is how a
caller insists on a new run. Beamline's `isFullEnvelope` still
tests for the old `{ml, llm, raw}` envelope and needs to read the version 8
body instead.

This changes how the server gets built. The earlier draft had postdoc writing
a small server against the `Analyzer` API. Byte-compatibility with `/v1` is
not something to re-derive from a specification — it is a hundred small
behaviours, each of which is a bug if it differs: which `X-Scan-Source`
values are emitted, that `?url=` alone always answers 404, the
`X-Hopper-Fresh` header alias, the 50-key limit, single-flight followers
replaying a leader's rendered error, the 250 ms grace before progress frames
begin. So scan's server modules move to postdoc substantially intact, and
`/v2` is added beside them. The handlers are 267 KB and get split by route
family on the way, but they are moved, not rewritten.

There is no one-shot CLI. `atomscan` and `isomer` remain the tools for that.

## Hopper changes

1. **Claims carry the baseline.** `ClaimJob` gains `purl` (built with
   `pkgparse.SourcePURL` from the row's identity columns, as `/v1/lookup`
   does) and an optional `baseline` object `{sha256, purl, version, path,
   label, fires_at, analyzed_at}`, filled by one batch query at claim time
   the way `ShasWithProvenance` fills `has_provenance`. `path` is relative to
   the data root so a co-located worker reads bytes off disk; otherwise it
   fetches `/api/file/{sha256}`.
2. **`GET /api/baseline?purl=`** answers the same query for one PURL, for
   serve-mode analyses that arrive by PURL rather than by claim. 200 with the
   baseline object, 204 when none.
3. **`POST /api/result` takes the version 8 body**, as it does from
   `atomscan --hopper` (hopper's `scanresult` package). The drift jurors
   are two more juror rows. A failed analysis is still posted as version
   7's error object until version 8 has a failure form hopper can classify.

`/v1/lookup` on hopper is unchanged. `litmus.go` gains the binary name as a
setting; the argv does not change.

## Beamline changes

Beamline's `isFullEnvelope`, `llmWhy`, and `topHits` read `ml.eng`,
`llm.interpretation`, and `raw.files[].traits` from a `full=1` answer. That
answer is now the version 8 body, so they become reads of its header
(`scan.engine`), the artifact's `verdict` and `llm`, and its report lines.

## Scan changes

Scan keeps everything it has. These are additions and one refactor, and
`atomscan serve` and `atomscan worker` keep working throughout.

- **One daemon entry point.** `Analyzer::scan(&self, Subject) ->
  Result<ScanResult>`, where `Subject` is `{source: Path | Bytes, label,
  registry: Option<RegistryProvenance>, follow: FetchPolicy, extract_dir,
  cancellation, phase}`. Scan's server calls it in place of its ten-argument
  `classify_file` and `classify_bytes`, which become private wrappers, so
  there is one analysis path.
- **The trait floor is a pure function.** `trait_floor(findings,
  active_level, grid_max) -> Option<FloorDecision>`, public, and `ScanResult`
  carries the raw model decision and the floor outcome separately. Scan's own
  paths apply the floor as they do now, so nothing scan emits changes.
- **The worker takes a backend.** `worker::run(config, backend)`, with
  scan's current behavior as the default backend.
- **Small server modules become public.** `acl`, `access`, `flight`,
  `corpus`, `decision`, `idle`, `latency`, `lookup`, and the `/_/stats`
  counters are each self-contained and are reused by postdoc's server as-is.
- `MlSection` and `Interpretation` gain `Deserialize`.

## Isomer changes

Isomer is binary-only today and every type is crate-private. postdoc needs it
as a library.

- Add `src/lib.rs`. `Severity`, `Format`, and `Gate` move out of `main.rs`;
  `main.rs` keeps the clap derive and builds an `Options` struct the library
  takes in place of `&Cli`. `analysis.rs` reads nine fields off `Cli`
  (`fail_on`, `gate`, `offline`, `no_follow`, `deps`, `llm`, `llm_timeout`,
  `format`, `progress`); those are `Options`.
- `printable` and `clip` move into the library; `write_stdout` stays.
- One entry point. `isomer::judgement::judge(old: &Path, new: &Path,
  &Options) -> Result<Judgement>`. A `Judgement` carries the verdict at both
  stages — `deterministic` is the rubric alone, `severity` is after the
  interpreter — plus the gate, the interpretation, and the JSON envelope.
  The envelope stays pre-serialized as a `RawValue`, so postdoc embeds it in
  a result without a parse or a re-encode.
- `Severity::band(self) -> scan::Classification`, the inverse of
  `Risk::model_severity`, so the mapping into scan's bands is isomer's.
- `pub(crate)` becomes `pub` where reached from those entry points;
  `missing_docs` is already a warning and gets satisfied on the way.
- `terminal`, `markdown`, `sarif`, `ci`, and `fs` stay binary-side.

## Layout

```
postdoc/
  Cargo.toml            bin `postdoc`, lib `postdoc`; deps: scan, isomer,
                        cleave (default-features = false), axum, tokio,
                        reqwest, serde, serde_json, anyhow, clap, tracing
  src/main.rs           clap: serve | worker
  src/lib.rs
  src/report.rs         the two scales: Severity and Level
  src/combine.rs        the fold: the worse of scan's and isomer's outcomes
  src/engine.rs         reading each engine's types onto those scales
  src/judge.rs          isomer's opinions into scan's upload as drift jurors
  src/baseline.rs       hopper baseline client (claim field or /api/baseline)
  src/server/mod.rs     router, state, config
  src/server/lookup.rs  /v1/lookup
  src/server/analyze.rs /v1/analyze
  src/server/diag.rs    /_/stats, /_/health
  src/server/acl.rs     peer ACL and the bearer token
  src/worker.rs         the postdoc backend for scan::worker::run
  docs/DESIGN.md
  docs/JSON.md          what postdoc adds to scan's version 8 body
```

Lints mirror scan's `[workspace.lints]` plus isomer's `unsafe_code = "deny"`.
No file over 2000 lines.

## Phases

1. **Libraries.** Isomer library split and `Severity::band`. Scan:
   `Analyzer::scan(Subject)`, the trait floor as a pure function, the worker
   backend, `Deserialize` on the wire types, the small server modules made
   public. Both CLIs and scan's daemon modes stay byte-identical, checked by
   their existing tests.

   - **done** — postdoc's wire types (`src/report.rs`) and the fold
     (`src/combine.rs`), with no dependency on an analysis stack, so the
     contract is reviewable and testable on its own.
   - **done** — scan's trait floor as the pure `engine::trait_floor`,
     returning a `FloorDecision` (class, confidence, level, arm, counts)
     instead of mutating in place. `apply_trait_floor` is now a thin wrapper
     over it, so scan's own paths and all 21 existing floor tests are
     unchanged; 5 tests were added, including one pinning the two forms
     against drift.
   - **done** — the isomer library split. `src/lib.rs` owns the modules and
     the shared types; `src/main.rs` keeps clap and is a thin verb dispatch.
     `Options` replaces `&Cli` everywhere in library code, with a `Default`
     pinned against clap's own defaults by a test. `isomer::judgement::judge`
     is the entry point postdoc calls: two paths in, a verdict at both stages
     plus the JSON envelope out. `Severity::band` maps isomer's five grades
     into scan's three, tested as the inverse of `Risk::model_severity`.
     Public surface is 40 items; everything else stayed `pub(crate)`.
   - **done** — postdoc links all three engines. The engine seam is
     `src/engine.rs`, the only module naming a foreign type: scan's
     `Classification` and firing level into postdoc's, and isomer's grade
     through its own `band`. A test there asserts the two engines agree on a
     shared band, which also fails to *compile* if scan is ever linked twice.
   - **done** — the concrete result (`src/result.rs`): the full report, a
     golden test pinning field order, a round trip, and the `full=1` strip.
   - **done** — scan reports the model and the floor apart. `ScanResult`
     gained `model` (what the model alone reached, root and members, before
     the floor) and `floor` (the gravest firing anywhere). Neither is
     serialized, so the envelope is byte-identical — scan's two
     serialization-parity tests prove it. Recovering the model's own reading
     is cheap because the floor fires only on a model-Benign decision: on a
     file it raised, the model said benign, and everywhere else the stored
     decision is already the model's. This is what lets the `cleave` and `ml`
     judges be two opinions rather than postdoc re-deriving one from the
     other. 6 tests added; scan's suite is 746 and still green.
   - **done** — the judges (`src/judge.rs`): each engine's result unpacked
     into the judge that shows its pieces, the two outcomes folded, the
     verdict written. An example runs it end to end against real bundles;
     `docs/example-report.json` is its output.
   - **done** — scan's worker startup resolves through `worker::Startup`.
     The model bundle, operating point, slot count, memory ceiling and
     trait-validation gate were decided in scan's CLI `main.rs`, private, so
     no second binary could start a worker the same way. They now live beside
     the worker they configure, and `atomscan`'s own command line is
     unchanged — same flags, same `--help`, 746 tests still green.
   - not started — `Analyzer::scan(Subject)`, the server modules made public.

   A third thing changed while building: **`duration_ms` on a judge is
   optional**. Only the interpreter is separately timed. Cleave's analysis and
   the model's inference happen in one pass through scan, and isomer's
   interpreter runs inside its judgement, so an invented share of a combined
   measurement would read like a real one to whoever is chasing a slow
   analysis. Splitting those timings properly is scan-side work, not a
   postdoc guess.

   Two things changed while building. **The baseline moved to the top level**
   of the result: it describes what was analyzed, like `sha256` beside it,
   not what an engine concluded, and no judge then needs a field its siblings
   lack. **Every engine's output rides as pre-serialized JSON** rather than a
   named type — postdoc never reads inside one, so naming five foreign types
   would buy nothing and would tie the wire contract to five crates'
   internals. That also made `Judge`'s deserializer hand-written: serde's
   internally-tagged representation buffers a value before dispatching on its
   tag, and a buffered value can no longer be borrowed by a pre-serialized
   payload. Parsing through a flat intermediate fixed it and moved the
   envelope's invariants to the boundary, where a malformed document is
   refused rather than half-accepted.

   A deviation from the plan above: isomer has one entry point, not two. The
   interpreter runs inside `judge` when `Options::llm` names an endpoint,
   because separating it would mean unpicking `Analysis::finish`. postdoc
   still reports the two judges apart, because a judgement carries the
   verdict both before and after the interpreter.
2. **Worker.** `postdoc worker` running scan's loop and posting the legacy
   `{ml, llm, raw}` body. Wire output is unchanged and hopper needs no
   change. This is the cutover-safe point: postdoc can take claims beside
   scan workers with no consumer noticing.

   - **done** — the binary exists and accepts the argv hopper supervises a
     local worker with, so the cutover is a binary name and nothing else.
     A test pins that argv.
   - The plan called for a backend trait here. There is nothing yet for one
     to abstract: phase 2 posts the legacy body, which is scan's own
     behaviour, so a trait would have one implementation and no second
     caller. It arrives in phase 3, where the posted body actually differs.
3. **Jurors and the worker's new body.** The worker posts scan's version 8
   body, as `atomscan --hopper` does, with `scan.worker` and `scan.ms` in its
   header; failures stay on version 7's error object. The postdoc result
   object this phase first planned was dropped for it.
4. **The server moves.** Scan's server modules come over intact and `/v1`
   answers byte-for-byte as it does now, proved by replaying recorded
   requests against both binaries. This is the step that lets a deployment
   swap `atomscan serve` for `postdoc serve`.

   Taken in two parts, because the second is only worth doing once the first
   proves the drop-in works:

   - **done** — `postdoc serve` exists and runs scan's server. Startup
     resolution moved to `server::Startup` beside `worker::Startup`: the
     listen address, body limit, memory ceiling, allowed directories, CIDR
     list, bearer token, model bundle, operating point and idle-worker slots
     were all settled in scan's CLI, private, so no second binary could serve
     the same way. `atomscan serve`'s own command line is unchanged.
   - **done** — the startup rule refresh is `scan::refresh_rules_at_startup`,
     shared by both binaries and both modes. It is also what installs the
     traits on a fresh deploy; without it a server starts, reports healthy,
     and fails every analysis.
   - in progress — scan's 38 global flags become a public `clap::Args` that
     both binaries flatten. Until then `postdoc serve` accepts only its own
     14 flags, so an operator passing `--llm` or `--fetch` gets different
     behaviour from `atomscan serve` and gets no warning about it. That is
     the gap between "runs the same server" and "is a drop-in".
   - not started — moving the server's source out of scan. Nothing needs it
     until `/v2`, and while both binaries call one implementation there is
     nothing to drift.
5. **`/v2`.** Dropped: `/v1/analyze?full=1` answers with the version 8 body,
   which carries every juror.
6. **Drift.** Hopper: `purl` and `baseline` on claims, `/api/baseline`.
   postdoc: isomer run in the worker, its opinions sent as the `drift_heuristic`
   and `drift_llm` jurors (`judge`, done; the worker wiring waits on the
   baseline in claims).

Retiring scan's serve and worker modes is separate work, after postdoc has
rolled out.

## Testing

- `combine::verdict` is a table test over (scan outcome, isomer outcome)
  band pairs, including the no-baseline case, and `judge` checks which juror
  is credited for each.
- `/v1` compatibility is proved by replay, not by reading: the same recorded
  requests go to `atomscan serve` and `postdoc serve`, and the responses are
  compared body and header. Reading two implementations and agreeing they
  look equivalent is how the small differences survive.
- Worker and server run against scan's existing mock hopper binary, which
  gains the `baseline` claim field and `/api/baseline`.
- Phase 2 is verified by diffing `POST /api/result` bodies from `atomscan
  worker` and `postdoc worker` over the same samples.
