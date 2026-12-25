# Scan-compatible API served by Postdoc

`postdoc serve` is an HTTP daemon that takes a file and returns a
classification. It binds to loopback and requires `--token-file`: every route
but `/_/health` needs that bearer token, and there is no unauthenticated mode.

For the pull-based worker, see [WORKERS.md](WORKERS.md).
For the response schema, see [JSON.md](JSON.md).

## Running the server

    postdoc serve --token-file ~/.tok/scan

The defaults are deliberate. Override them only when you have a reason.

| Flag             | Default            | Meaning                                                    |
| ---------------- | ------------------ | ---------------------------------------------------------- |
| `--bind`         | `127.0.0.1:49999`  | Listen address.                                            |
| `--workers`      | auto | One slot per physical core, capped at one per whole GiB of budget after reserving 1 GiB, with at least one slot. Excess requests get 429. |
| `--max-size-mb`  | `8192`             | Per-request upload limit.                                  |
| `--max-rss-gb`   | `0` (auto)         | RSS ceiling. `0` resolves 85 % of RAM, or of the cgroup limit when lower. `-1` disables. |
| `--allow-cidr`   | none               | Extra CIDR networks allowed beyond loopback.               |
| `--token-file`   | none               | File holding the required bearer token. See below.         |
| `--analysis-timeout` | `0` (off)      | Per-request analysis budget in seconds.                    |
| `--hopper`       | none               | The primary hopper's address(es), in preference order; the first that answers as the primary at startup is used. Every analyzed result is renewed on its `/v1/work/result`. Needs a hopper token; see below. |
| `--hopper-replica` | none             | Replica address(es), chosen the same way. Lookups fall back to it only when the primary does not answer. |
| `--idle-worker-slots` | on when `--hopper` is set | Runs a companion `postdoc worker` process that claims hopper queue work, frozen by the kernel for the whole of every analysis request except promoter's (by `Atomdrift-Origin`, else User-Agent), which is background work. Any non-zero value enables it; `0` disables. |

Environment variables read at startup:

| Variable               | Effect                                                       |
| ---------------------- | ------------------------------------------------------------ |
| `CLEAVE_TRAITS_DIR`    | Traits directory. Its rules serve whatever the feed; with no `--feed`, the feed is `auto`. |
| `SCAN_FEED`            | Rule feed, as `--feed`: `zero-day` (the default), `supporter`, `oss` or `auto`. |
| `SCAN_TOKEN`           | Atomdrift sign-in for a paid feed, in place of the saved `isotope13-api.json`. |
| `CLEAVE_RAYON_THREADS` | Override the analysis pool width. Automatic sizing uses the same CPU and memory limits as [workers](WORKERS.md). |
| `SCAN_MODELS_REPO`   | Model repository URL.                                        |

The variables that size pools and the LLM are under
[Performance tuning](#performance-tuning).

### Startup and rule updates

The listener binds before the model is loaded. While loading, an analysis
gets 503 with code `starting`. Poll `/_/health` until it answers `ok`.

Models and traits are refreshed at startup, which is also what installs traits
on a fresh host, and again every 10 minutes while serving: a new ruleset or
model bundle is validated and swapped in without a restart, and a request
keeps the bundle it started with. A renewal that fails keeps the rules in use.
The server is the only process on its host that fetches; its idle worker
reloads within a minute of each install.

`-u` forces the refresh even when the local copy looks current; `--no-update`
(before the subcommand) skips it and pins the installed rules for the run.

A traits refresh that fails, for any reason, stops the start: the process
exits with the reason, so a rollout sees the host fail and its supervisor
keeps retrying, rather than serving rules nobody deployed. A host meant to run
on the rules it already has starts with `--no-update`.

A models or filter refresh that fails is logged and ridden out on what is
installed. If traits still cannot be resolved afterwards the server never
reports ready: `/_/health` returns 503 `failed` and the log names the path,
rather than reporting healthy and failing every analysis.

## Example session

    $ postdoc serve --bind 127.0.0.1:49999 --workers 4 --token-file ~/.tok/scan
    $ AUTH="Authorization: Bearer $(cat ~/.tok/scan)"
    $ curl -s http://127.0.0.1:49999/_/health
    ok
    $ curl -s -H "$AUTH" -X POST \
        'http://127.0.0.1:49999/v1/analyze?purl=pkg:npm/left-pad@1.3.0' | jq .decision
    "allow"

## Authentication

`--token-file PATH` is required. It reads a token from the first non-empty
line of `PATH`, stripped of surrounding whitespace — a trailing newline is not
part of the secret — and requires it on every route except `/_/health`:

    curl -H "Authorization: Bearer $(cat ~/.tok/scan)" ...

The examples further down abbreviate that as
`AUTH="Authorization: Bearer $(cat ~/.tok/scan)"`.

The scheme is case-insensitive; the token is compared byte-exactly. A
missing or invalid token gets `401` with `WWW-Authenticate: Bearer` and an
identical body either way, so the endpoint is not an oracle for guesses.

The token itself must be at least 16 bytes and drawn from the character set a
bearer credential is allowed to carry (RFC 6750 `token68`: `A-Z a-z 0-9 - . _
~ + /`, plus trailing `=` padding). Hex, base64, and URL-safe base64 all pass.
This is a sanity check, not a strength policy: a token containing anything
else — a space, a quote, a stray `Bearer ` prefix pasted into the file — cannot
be sent in a header at all, so the server refuses to start and names the
offending character rather than 401ing every request for the rest of its life.

Four properties are deliberate:

- **Loopback is not exempt.** A Cloudflare tunnel runs `cloudflared` on the
  host and dials the service over loopback, so every remote request arrives
  with a loopback peer address. Exempting loopback would exempt the internet.
  For the same reason `--allow-cidr` cannot filter tunnelled traffic, and no
  route grants anything for arriving over loopback.
- **The token is a file, never an argument or an environment variable.**
  `argv` is world-readable through `ps`, and systemd unit files are
  world-readable in `/etc/systemd/system`. Only the SHA-256 digest is kept in
  memory, so the token cannot surface in a log line or a core file.
- **Missing means fatal.** Without `--token-file`, or with a file that is
  missing, empty, unreadable or too weak, the server refuses to start. There
  is no unauthenticated mode to fall back to.
- **Rotation needs a restart.** The token is read once at startup;
  rotation needs a restart. A rotated-but-not-restarted server is the
  usual cause of a 401 against a token file that looks correct — the access
  log's `cred_fp` field distinguishes that from a wrong token, see
  [Logging](#logging).

`/_/health` stays open so tunnel and load-balancer probes work without a
credential. It answers one word and nothing a token could unlock.

Callers: beamline (`/v1/lookup`, `/v1/analyze`, `/v1/status`, `/v1/appeal`,
`/_/stats`) and
promoter (`/_/health`, `/_/stats`, `POST /v1/analyze?full=1`), both with the
token from `~/.tok/scan`. Hopper runs postdoc as a pull worker and never calls
this API; forager talks only to hopper.

### Deploy

`make deploy-server` installs a long-lived `postdoc serve`: the `postdoc`
systemd service on Linux, the `postdoc` rc.d service on FreeBSD, the
`dev.atomdrift.postdoc` LaunchDaemon on macOS, and the `postdoc` NSSM
service on Windows. [DEPLOY.md](DEPLOY.md) has the settings, the memory
limits and the platform differences.

The deploy keeps the loopback bind and always requires the API token. The
token comes from `~/.tok/scan` (`SCAN_TOKEN_FILE` overrides the source), is
installed as `<state>/.tok/scan`, and is passed as `--token-file`. It is the
credential Beamline already sends as `SCAN_TOKEN`. Give clients the token
from `~/.tok/scan`.

A server that calls hopper needs a second, unrelated credential.
`~/.tok/scan` authenticates clients to this server; `~/.tok/hopper` (or
`HOPPER_TOKEN_FILE`) authenticates this server to hopper. See
[WORKERS.md](WORKERS.md#authenticating-to-hopper). A server deploys with the
default hopper; `URL=` names another, and `HOPPER=none` deploys without one.

Cloudflare Tunnel setup is managed separately from these scripts.

## Security

The server is built for trusted networks. The defaults reflect that.

- **Bind is loopback.** Do not change `--bind` without thinking about
  what else can now reach it.
- **Authentication is mandatory; there is no TLS.** `serve` will not start
  without `--token-file`. Terminate TLS in front of it (the tunnel does).
- **No loopback-trusted routes.** `/analyze-path`, `/_/reload` and
  `/_/update` were removed, so tunnel loopback is never treated as
  local trust.
- **Filenames are sanitised.** Alnum plus `_.-` only. `..` is
  collapsed. The result is truncated to 63 bytes. The original name is
  never used on disk.
- **`--allow-cidr` is a footgun if `--bind` is loopback.** The CIDR
  list cannot match a loopback peer. The server logs a warning at
  startup; read it.
- **Body size is capped** by `--max-size-mb` and enforced during
  streaming, not after.
- **RSS is capped.** New requests get 503 once the process exceeds
  the limit. The auto value is 85 % of RAM, or of the cgroup limit when
  lower, and assumes 16 GiB of RAM when neither can be read; `-1` disables
  the check (use only behind `MemoryMax=` or
  equivalent).
- **Concurrency is a hard semaphore.** When `--workers` slots are
  full, new requests get 429 immediately. There is no queue.
- **Static analysis only.** No untrusted code is executed. External analysis tools run under process supervision.

## Endpoints

### `GET /v1/lookup`

What is known about an artifact, as a decision. Never analyzes.

    GET /v1/lookup?purl=<url-encoded>
    GET /v1/lookup?sha256=<64hex>
    GET /v1/lookup?purl=a&purl=b          up to 50 per URL
    GET /v1/lookup?purl=<p>&level=4
    GET /v1/lookup?sha256=<64hex>&full=1  the full result, for one artifact

Answers from this worker's own index first. On a miss it defers to the
corpus — hopper's `/v1/lookup` on `--hopper`, falling back to
`--hopper-replica` only when the primary does not answer — so one question
gets one answer and a caller need not know two services exist. Without
`--hopper` it answers from the local index alone.

    {
      "decision": "block",
      "purl": "pkg:npm/evil@1.0.0",
      "sha256": "2cf24dba…",
      "severity": "hostile",
      "fires_at": 3,
      "reason": "Postinstall launches a reverse shell.",
      "label": null,
      "findings": [{"id": "objectives/execution/shell/bash", "crit": 5}],
      "engine_version": "3.0.0",
      "traits_version": "e9489",
      "traits_at": "2026-07-30T12:00:00Z",
      "analyzed_at": "2026-08-01T00:00:00Z",
      "ingested_at": "2026-07-29T18:20:00Z",
      "schema": 4
    }

`fires_at` is the level; `label` (a review's ruling) and `findings` say why,
with outside evidence as `intel/` findings. `traits_version` and `traits_at`
name the rules behind the verdict and when they were written, so a reader
with rules of its own (`atomscan` asking OpenHash) can tell whether its rules
would reach the same answer, or are older.

`schema` is the version of the decision's shape, `4` today. From 2 on it
changes only by adding a field or a value. In 3, a finding says where a rule
matched (`file`, `off`, `line`), never what, and `reason` is only the
interpreting model's sentence. In 4, `ingested_at` says when the bytes were
first received: by hopper, or when this server first judged them. See scan's `docs/SERVER_API.md` for the finding
fields.

One package answers with one object; a repeated `purl` answers with a
list, in the order asked. Every field is always present — `null` when
unknown, `[]` when empty.

`X-Scan-Source` names the layer that answered: `scan:index`, `scan:bloom`,
`scan:replica`, `scan:primary`, or `none` when nothing could. A list reports
the most expensive layer any row reached, in that order.

`decision` is one of:

| | |
| --- | --- |
| `allow` | Analyzed. Not hostile at the caller's budget. |
| `block` | Analyzed. Hostile at the caller's budget. |
| `unanalyzed` | Nobody has analyzed it, and nothing is wrong. |
| `unavailable` | We could not answer. Nothing about the artifact. |

`unanalyzed` and `unavailable` are kept distinct on purpose: one is a
claim about the package, the other about us, and a caller's policy is
entitled to treat them differently. A verdict index that has not
loaded, or a corpus that cannot be reached, is `unavailable` — never
`unanalyzed`, which would report our own outage as a clean bill of health.

`fires_at` is the stored `lvl`: the tightest false-positive budget per
100 million benign files at which the artifact grades hostile, `-1` for
one that fires at no level, `null` for a record predating levels or
written under manual `--threshold-*`. It is measured.

The budget is chosen: what the caller will tolerate. `level=0..9` is a
preset relative to each artifact's recommendation (`cutoff`, or 25 without
one), halving or doubling per step; omitted, it is `5`, the recommendation.
For existing callers, `fpr=0..32767` is an exact budget, and the legacy
`false_positive_budget` scales with the recommendation (25 is the
recommendation). `decision` is `block` when `fires_at` is at or below the
budget. More than one, or a value out of range, is a 400 rather than a
silent fall back.

`severity` is read against the same budget; see [Thresholds](#thresholds). It
is `benign`, `suspicious`, `hostile` or `dual-use`, and `null` when there is no
verdict.

`label` is a person's ruling on these exact bytes, `null` when no review
settled them: `good`, `bad` or `dual-use`. A dual-use artifact answers
`severity: "dual-use"` and is never a `block`. One exception: a
`good` ruling on bytes that two or more distinct hostile rules still match is
held at `severity: "suspicious"`, and still allowed.

Errors carry a stable code: `missing_package`, `invalid_purl`,
`invalid_sha256`, `invalid_url`, `invalid_false_positive_budget`, `too_many_packages`
(413: more than 50, or more than one `url`), and `multiple_locators` (409: a
request names artifacts one way — `purl`, `sha256` or `url`, never two).

### `POST /v1/analyze`

Analyze a package and answer with a decision.

    POST /v1/analyze?purl=pkg:npm/evil@1.0.0
    POST /v1/analyze?purl=pkg:npm/evil@1.0.0&level=4
    POST /v1/analyze?url=https://example.com/app.tgz
    POST /v1/analyze?sha256=<64hex>&refresh=1
    POST /v1/analyze?purl=pkg:npm/evil@1.0.0&reanalyze=1
    POST /v1/analyze?purl=pkg:npm/evil@1.0.0&follow=none
    POST /v1/analyze?purl=pkg:npm/evil@1.0.0&follow=dependencies,references
    POST /v1/analyze                  <the artifact as the body>

A named package is looked up before anything is analyzed, exactly the way
`GET /v1/lookup` resolves it — same normalization, same index-then-corpus order,
same budget. A verdict already held is returned immediately and costs no
analysis slot; `unanalyzed` and `unavailable` are not verdicts, so both fall
through and run. Pass `reanalyze=1` to analyze regardless of what is already known,
which is what to use after an engine upgrade.

`full=1` answers with the full result instead of the decision: the version 8
body postdoc uploads to hopper, without the worker name, and with the
ClamAV, malcontent and GuardDog opinions under `scanners` when the server runs them
(see [JSON.md](JSON.md)), as `application/x-ndjson`. It does not ask for a new
analysis: a verdict already held is answered with the full result hopper holds
for those bytes, and an analysis runs only when hopper has none. Add
`reanalyze=1` to insist on one. It streams like a decision: progress
frames while the run goes on, then the result's lines, which end the stream.
Read until a line carries `"v":8`; that line and every one after it are the
result.

The requested artifact is always retrieved. `follow` controls which references
discovered inside it are also retrieved and analyzed: `dependencies` follows
manifest and lockfile declarations, `references` follows packages and URLs
named by install/download commands, `ci-actions` follows third-party CI actions
and implies dependencies, `all` selects every category, and `none` follows
nothing. Values may be comma-separated or repeated. Omitting `follow` uses the
server's configured policy. An explicit selection may only narrow that policy:
naming a category the server does not follow is a `400 follow_not_allowed`.
The server's depth, size, and fan-out limits still apply.

A request under any policy may be answered from a verdict already held, and
every analysis is filed whatever policy produced it. Pass `reanalyze=1` to analyze
under exactly the requested policy. Requests under different policies never
share an in-flight analysis. `X-Scan-Follow` names the policy an analysis ran
under.

Any non-empty body is the artifact itself, whatever its content type, analyzed
in memory under the digest of its bytes. A verdict already held for that digest
answers immediately; `reanalyze=1` analyzes anyway. Two callers uploading one
artifact share a single analysis. `X-Filename` names the upload so cleave can
type it by extension; without one it is typed by content. The upload is bounded
by `--max-size-mb`.

A body may come with one `?url=` or one `?purl=`, never both. Either is the
caller's unverified claim about where the bytes came from: it does not name the
artifact, and the answer is looked up by digest alone. A `?url=` sent with a
body is filed in hopper as the source of the bytes. It must be an `http`,
`https`, `ftp`, `scp` or `sftp` URL with a host, no credentials and at most
2048 bytes. Without a body, `?url=` is fetched and must be `http` or `https`.

`?sha256=…&refresh=1` reconciles one digest with hopper. The local index
answers first, then hopper's verdict if it came from the same traits; otherwise
the sample is fetched from hopper and analyzed here.

The reply is newline-delimited JSON: progress while the run is going,
then the decision. Read lines until one carries `decision`.

    {"state":"analyzing","elapsed_ms":1002,"phase":"fetch","purl":"…"}
    {"state":"analyzing","elapsed_ms":6004,"phase":"unpack","purl":"…"}
    {"decision":"block","fires_at":3,"purl":"pkg:npm/evil@1.0.0",…}

This exists because a proxy gives up on a silent connection — measured
at 125 seconds in front of this fleet — and tears it down, costing the
caller an analysis that in fact completed: the worker finishes, files
its verdict, and answers the next asker in milliseconds, but the reply
to that request had nowhere to go. Progress frames keep the connection
from being idle, and say what a long run is doing.

Nothing is sent for the first 250ms, so an outcome that needed no work
still gets an ordinary status code. That is what keeps `429 At
capacity` a real 429 a router can act on rather than a decision buried
in a 200 body — capacity is refused the instant a slot is asked for, so
it never reaches the streaming path.

Once streaming starts the status is committed, so an analysis that
fails past that point arrives as `decision: unavailable` rather than a
5xx. A caller reads `decision`, not the status line.

An analysis that finishes before the first frame is due emits only the
decision, so a fast call is a single JSON object.

A stream that ends without a decision was cut short, not answered. The
analysis continues regardless — it is not that connection's to lose —
and a caller that reconnects joins the run already in progress rather
than starting a second one.

### A PURL's release

A versioned PURL names a release, and a release can ship several files: a
wheel per platform beside a source distribution, a gem per platform. An
analysis of a PURL that names the whole release judges every file the
registry lists for it, analyzed one after another under the request's one
slot. The file a fetch of the PURL would choose goes first, exactly as
before; each other file is fetched by its own PURL (`?file_name=…`, which
carries the registry's checksum), analyzed, and offered to hopper with its
verdict. The next file downloads while one is analyzed, so a release's
network time hides behind its analysis without holding the whole release in
memory. The answer is the worst file; every other file's verdict is filed under its own
digest. A file that cannot be fetched or analyzed is logged
(`release file not judged`) and the release is answered by the files that
could be. A PURL that selects one file (`file_name`, `checksum`) is about
that file alone. `atomscan purl` still judges the one file it would fetch.

### A release's files

A package's answer, from `/v1/lookup` and `/v1/analyze` alike, adds `files`:
one decision per file the registry lists for the release, each with its
`file_name` (and `yanked: true` for a withdrawn one).

- The listing comes from the registry, through the blob cache. Each file is
  then looked up by the sha256 the registry publishes for it, through the
  index, the filters and the corpus, by digest alone: named by PURL too, the
  corpus would answer an unseen digest with the release's worst file. A file
  with no published sha256 is `unanalyzed`. A release of one file reuses the
  release's answer.
- The top level is the worst file. A file graded worse than the release's
  answer on record replaces it.
- `files` is absent from `sha256` and `url` answers, from a versionless
  PURL's (its newest analysis need not be of the release the registry now
  calls newest), and when the registry cannot list the release.
- `/v1/analyze` answers from what is held only when every file with a
  published digest is answered; otherwise it analyzes.
- `full=1` is unchanged: the full result of the analysis.

### `GET /v1/status`

`?sha256=…`, `?purl=…` or `?url=…`; `sha256` may accompany either of the
others. Where an analysis of this artifact stands, without starting one:

| state | meaning |
| --- | --- |
| `running` | an analysis is in progress here, with `elapsed_ms` and `attached` |
| `complete` | a verdict is stored; fetch it from `/v1/lookup` |
| `unknown` | nothing running here and nothing stored |

For the caller whose connection did not survive the analysis. A proxy
that gives up at its own ceiling leaves the run going here, but from
outside, a run in progress looks like one that never started — and
confusing them means paying for a twenty-minute analysis twice. A caller that reconnects asks here
first and sends the retry to whichever worker answers `running`, which
attaches it to the run already going rather than starting another.

`attached: 0` is the normal case, not an error: it says the proxy gave
up but the analysis did not.

There is no `lost`. That is the caller's own inference — they
dispatched, their connection died, and this says `unknown` — and
reporting it would mean keeping a record of every run that ever ended
in order to tell a caller something they already know.

`complete` is found by digest or PURL only, so a `url` alone reports `running`
or `unknown`.

400 for a malformed digest, PURL or URL, both `purl` and `url`, or no key at
all.

### `POST /v1/appeal`

    POST /v1/appeal?sha256=<64hex>&oid=<org id>[&token=<16hex>|&ip=<addr>]      no body

A customer's false-positive appeal. Beamline holds no hopper credential, so it
forwards appeals here, and this server files them with hopper's primary
(`--hopper`) as `POST /v1/triage/appeals` with `{"sha256", "oid", "token"?,
"ip"?}` and the `~/.tok/hopper` token. `token` (the customer token's
fingerprint) or `ip` (a visitor to our own site) says who appealed, for the
operators who answer it; beamline sends at most one. Never a replica: an appeal is a write. No slot and no
admission; each attempt has 5s, and a refused connection or a 5xx is retried
once (hopper's write is idempotent).

| Status | Body | When |
| --- | --- | --- |
| 200 | `{"status": S, "sha256"}` | hopper answered `S`: `queued`, `upheld`, `cleared` or `unanalyzed` |
| 200 | `{"status": "unavailable", "sha256", "cause": "unreachable"}` | no hopper configured, unreachable, slow, any non-200 but 400 (a 404 or 405 from an older hopper included), or a status outside the four |
| 400 | `missing_sha256`, `invalid_sha256`, `invalid_oid`, `invalid_token`, `invalid_ip` | validated here before hopper is asked; `sha256` is 64 hex (lowercased), `oid` 1-64 of `[A-Za-z0-9._:-]`, `token` 16 lowercase hex, `ip` an address (IPv4-mapped sent as IPv4), not with `token` |
| 400 | hopper's code (`invalid_appeal` when it is not one of the above) | hopper refused the request |

A hopper outage is `unavailable` at 200, never a 404 or a 5xx: beamline reads a
worker's 404 as a missing route and a 5xx as a broken worker, and would take a
healthy analyzer out of the fleet for hopper's failure. Each appeal logs one
line with `sha256`, `oid`, `outcome`, `hopper_status` and `ms`; failures at warn.

### `GET /_/health`

Readiness, in one word, as `text/plain`. The only route that does not require
a bearer token, so it reports nothing else: no load, memory, versions or
sample names.

| Status | Body       | Meaning                                              |
| ------ | ---------- | ---------------------------------------------------- |
| 200    | `ok`       | Serving. A full pool is still `ok`; analyze refuses past capacity itself. |
| 503    | `starting` | Model, rules or traits still loading.                |
| 503    | `failed`   | Startup failed; the log names why.                   |
| 503    | `degraded` | RSS is over `--max-rss-gb`.                          |

Load, memory, uptime and versions are on `/_/stats`, behind the token.

### Metrics (OTLP push)

The same metrics the Go services export through `obs` (see
`../obs/OBSERVABILITY.md`), on the same terms:

- **Pushed** every 15s as OTLP/HTTP (JSON) to the Prometheus receiver at
  `http://otel:9090/api/v1/otlp/v1/metrics`. `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`
  is used verbatim; `OTEL_EXPORTER_OTLP_ENDPOINT` gets `/v1/metrics` appended;
  `OTEL_METRICS_EXPORTER=none` turns pushing off. A box that cannot reach the
  receiver warns once and logs again on recovery.
- Series carry `job="postdoc"` and `instance="<host>-<pid>"`;
  `target_info` carries `host_name`, `service_version` and
  `deployment_environment` (`OTEL_DEPLOYMENT_ENVIRONMENT`, default `dev`).

| Series | Labels | Meaning |
| ------ | ------ | ------- |
| `postdoc_analyses_finished_total` | `ecosystem`, `outcome` | Analyses finished, counted once per run however many callers shared it. `ecosystem` is the PURL type (`cargo`, `golang`, `npm`, `pypi`, `other`), `url`, or `sha256`. `outcome` is `analyzed`, `cached`, or the error code the run ended with (`unretrievable`, `invalid_artifact`, `at_capacity`, `internal`, …). |
| `postdoc_analyses_running`, `postdoc_slots`, `postdoc_slots_free` | | Saturation, as on `/_/stats`. |
| `postdoc_ready`, `postdoc_overloaded` | | `1` or `0`. |
| `postdoc_uptime_seconds`, `postdoc_memory_rss_bytes` | | Process. |
| `postdoc_corpus_lookups_total` | `result` | `found`, `nothing`, `unreachable`. |
| `postdoc_corpus_requests_total` | `address`, `result` | Per corpus address, `answered` or `failed`. |
| `postdoc_hopper_renewals_total` | `result` | `uploaded` or `failed`. |
| `postdoc_hopper_renewals_pending` | | Queue depth. |

A server whose analyses all end `unretrievable` while its peers' do not
has lost its registry egress; `/_/stats` cannot show that, because a box
failing every fetch in two seconds looks idle and fast.

### Removed legacy routes

`POST /analyze`, `POST /analyze-purl`, `POST /analyze-path`, `GET /lookup`,
`POST /_/reload`, `POST /_/update`, `GET /_/info`, `GET /_/memory`,
`GET /_/requests`, `GET /_/threads` and `GET /_/metrik` were removed: no caller
used them. Rules/model updates happen on their own ([Running the server](#running-the-server)), not by API
call. Metrics are pushed over OTLP (above), not scraped.

## Status codes

| Code | Cause                                                                   |
| ---- | ----------------------------------------------------------------------- |
| 400  | Malformed request: query, locator, or body; or a `follow` wider than the server's. |
| 401  | Missing or invalid bearer token (`--token-file`).                       |
| 403  | Peer address outside loopback and every `--allow-cidr`.                 |
| 409  | Two kinds of locator in one request (`multiple_locators`).              |
| 413  | Body exceeds `--max-size-mb`, or a fetched artifact exceeds the fetch limit (`too_large`). |
| 415  | Unsupported file, archive, or compression format.                       |
| 422  | Corrupt, truncated, encrypted-without-password, depth or count limit (`invalid_artifact`); or the artifact's source refused it — 403, 404, 410, a non-public address (`unretrievable`). |
| 429  | At capacity (`at_capacity`).                                            |
| 500  | Internal error.                                                         |
| 502  | Hopper served bytes that do not match the digest (`sample_digest_mismatch`). |
| 503  | Starting, failed, or overloaded; hopper cannot serve a `refresh`; or the artifact's source is down, slow, throttling or failing (`fetch_unavailable`) — retry elsewhere. |
| 504  | Analysis exceeded the per-request watchdog.                             |

`/v1/analyze` and `/v1/lookup` also set `X-Total-Ms` and `X-Scan-Source` on the response.

Error messages are fixed text per code; the error chain, which names temp
paths and internal addresses, stays in the log under the request's id. The
caller's filename never decides the code.

On `SIGTERM` the server stops accepting, lets open requests finish for 30s,
then cancels the analyses still running (a streamed caller gets `unavailable`)
and closes what remains 15s later. A connection that sends no request header
within 30s is closed; at most 1024 are served at once.

`/v1/lookup`, `/v1/analyze` and `/v1/appeal` errors carry a stable code:

    {"error": {"code": "invalid_purl", "message": "not a package URL"}}

`/v1/status` and access refusals answer `{"error": "string"}`.

## Logging

The server writes to stderr (journald under systemd). Every request produces
exactly one access line when its response is ready:

    INFO postdoc::server::access: POST /v1/analyze id=9 status=200 dur_ms=10351
      peer=127.0.0.1 fwd=203.0.113.9 auth="token"
      purl="pkg:npm/left-pad@1.3.0" trace="bl-9f2c" ua="beamline/0.3"

A field with nothing to say is left off the line rather than printed empty.

| Field       | Meaning                                                                |
| ----------- | ---------------------------------------------------------------------- |
| `id`        | Server-assigned request id; every other line about this request repeats it. |
| `status`    | HTTP status returned.                                                  |
| `dur_ms`    | Wall time from arrival to response.                                    |
| `peer`      | Socket peer address. Behind a tunnel this is always loopback.          |
| `fwd`       | Client address a proxy reported (`CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`). Advisory: logged, never used for access control. |
| `auth`      | `token`, `anon` (unauthenticated `/_/health`), or a rejection reason: `no-credential`, `malformed-credential`, `bad-token`, `peer-denied`, `no-peer-info`. |
| `req_bytes` | Request `Content-Length`, when the client sent one.                    |
| `shared`    | `true` when this request attached to an analysis already in flight for the same bytes, PURL or URL and replayed its result instead of doing the work. Absent otherwise. |
| `streamed`  | `true` when the answer went out as an NDJSON stream; `status` and `dur_ms` then describe the headers, and the stream logs its own outcome under the same `id`. |
| `sha256`    | The artifact the request was about, by digest: the `?sha256=` key, or the digest of the bytes uploaded to `/v1/analyze`. |
| `purl`      | The artifact the request was about, by package locator, in canonical form. A locator that failed to parse is echoed as sent, so a 400 names the typo. |
| `url`       | The exact URL a `?url=` request named. |
| `cred_len`  | Length of the rejected bearer credential (`bad-token` only).           |
| `cred_fp`   | First four bytes of its SHA-256, hex (`bad-token` only). See below.    |
| `trace`     | The caller's `X-Request-Id`, for correlating with the calling service. |
| `ua`        | `User-Agent`, control-stripped and truncated to 120 characters.        |

### Following a result to hopper

An analysis that succeeds writes a completion line before its access line, and
that line ends with where the verdict goes next:

    INFO postdoc::server::analyze: <-- 200 OK id=45 key=purl:pkg:npm/left-pad@1.3.0
      elapsed_ms=11563 classification=benign analysis="fresh" hopper="queued"

`hopper="queued"` means the verdict was handed to the background uploader;
`hopper="disabled"` means the server was started without `--hopper`, so the
answer lives only in this process's verdict index. A server with no `--hopper`
also says so once, at startup.

The uploader reports the outcome on its own thread, after the response has
already gone back to the caller, naming the artifact by digest and — when the
request named one — by PURL:

    INFO scan::upload: upload: result renewed on hopper
      sha256=870c0fe… purl="pkg:npm/left-pad@1.3.0" attempt=0

    WARN scan::upload: upload: hopper unreachable, giving up after retries
      sha256=870c0fe… purl="pkg:npm/left-pad@1.3.0" attempts=4

A rejected upload logs `upload: rejected by hopper; not retrying` with the
status and body — a 401 there means this server's `~/.tok/hopper` is not the
token hopper loaded. See
[WORKERS.md](WORKERS.md#authenticating-to-hopper).

An upload failure never fails the request: the caller already has its answer,
and hopper renewal is best-effort by design.

The identifier is never taken from the raw query string or request body: each
handler attaches the key it actually parsed and validated, control-stripped and
bounded to 200 characters. A newline in a caller-supplied locator therefore
cannot fabricate a second log line.

A 401 never says which token was presented — but `cred_fp` identifies it to
anyone already holding the token, without recording a secret. Compare it with
whichever token file you believe is current:

    printf %s "$(cat ~/.tok/scan)" | shasum -a 256 | cut -c1-8

A match means the client is using the right token and the *server* is not —
the token is read once at startup, so a rotation without a restart looks
exactly like this. A mismatch means the client is holding a different token.
The startup log names the file the running process actually read.

Levels: 5xx logs at WARN, every access-control rejection at WARN, a missing
peer address at ERROR, a successful `/_/health` probe at DEBUG (so liveness checks do not fill the log), and
everything else at INFO. Rejected requests are logged only here — the ACL does
not log a second line of its own.

Analyses add `--> POST …` when they start and `<-- 200 OK` / `<-- analysis
failed` when they finish, both carrying the same `id`. A successful analysis
carries two fields naming where its answer came from, so a fast response is
never a mystery:

| Field      | Values                          | Meaning                          |
| ---------- | ------------------------------- | -------------------------------- |
| `analysis` | `fresh` / `cached`              | Whether cleave ran the pipeline or replayed the whole report from its on-disk cache (SQLite, keyed by content digest, options, and traits revision). Survives restarts. |
| `llm`      | `queried` / `cached` / `failed` | Where the `--interpret` verdict came from. Absent when no pass ran. |

Together with `shared=true` on the access line, those cover every way a request
avoids work: riding another request's in-flight run (`shared`), replaying a
stored report (`analysis=cached`), and skipping the LLM call (`llm=cached`). A failure line carries
the whole error chain, which the response never does:

    WARN postdoc::server::handlers: <-- analysis failed id=5 status=422
      error=cleave analysis of bad.tgz: Failed to read tar entry: corrupt deflate stream

`RUST_LOG` overrides the defaults (`postdoc=info,scan=info`) —
`RUST_LOG=postdoc::server=debug` turns on per-request diagnostics.

## Thresholds

`fires_at` is the lowest false-positive budget (FP per 100M benigns) at
which the model flags the file as hostile — a property of the file and
model, not of the deploy level:

    fires_at in grid   -> lowest level at which the file fires (lower = more hostile)
    fires_at == -1     -> fires at no grid level (clean)
    fires_at == null   -> manual --threshold-* mode (no level table)

The calibrated grid currently tops out at L25000, and consumers should
tolerate a future L50000. Atomdrift Scan also reserves off-grid `grid_max + 1`
and `grid_max + 2` markers for trait-floor overrides where the model was
clean but confident severe cleave traits manually raised the result to
suspicious; with today's grid those are `25001` and `25002`.

Because `fires_at` is swept over the full grid independent of `-l`, it is
identical across deploy levels, so a result can be cached once and shared.
A caller derives the verdict from it and its own budget `N`:

    hostile     when fires_at <= N
    suspicious  when fires_at <= min(grid_max, max(500, 32 × N))
    benign      otherwise

The verdict mode is resolved as follows:

1. **Level mode (default).** The model's per-level grid
   (`route_policies.json`, falling back to `config.json` `levels[]`)
   drives the per-file `lvl` sweep. The active level `N` sets the verdict
   caps and comes from `-l <N>` / `--level <N>` for any integer in
   `0`-`25000` (`src/main.rs`). The default deploy level is L50
   (= 50 FP/100M = 0.5 FP/M). Higher `N` is more sensitive. Crucially, `N` only
   moves the caps — it does **not** change `fires_at`.
2. **Manual mode.** `--threshold-hostile` / `--threshold-suspicious`
   bypass the level grid entirely: the verdict comes from those raw
   cutoffs, `fires_at` is `null`, and only hostile/benign verdicts are
   possible (suspicious is not derived).
3. If the bundle carries no level grid (e.g. a single-bundle dev model),
   the verdict falls back to the bundle's recommended/fallback thresholds
   and `fires_at` is `null`.

The level/grid is baked in at server start. To change models: stop the
server and restart it. The active level is fixed per server process; there is
no per-request override.

See scan's `docs/JSON.md` for the full `fires_at` encoding.

## Performance tuning

The defaults are measured. These variables, read at startup, override them:

| Variable               | Effect                                                       |
| ---------------------- | ------------------------------------------------------------ |
| `SCAN_WHALE_POOL_THREADS` | Threads in each whale's private pool (below); `0` sends whales to the global pool. Default: a quarter of the physical cores, 2–16. |
| `SCAN_SMALL_POOL_THREADS` | Threads in a small payload's private pool; `0` keeps small payloads on the global pool. Default: an eighth of the physical cores, 2–8. |
| `SCAN_LANE_SHARE` | `0` pins every private pool at its tier width above. Default: a lane gets an even share of the physical cores among the requests in flight (never below its tier width), and a request alone on the box uses the global pool. |
| `SCAN_WHALE_SLOTS` | Big whales analyzing at once; the rest wait. Default: an eighth of the physical cores, 1–8. |
| `SCAN_SMALL_JOB_MB`  | Payloads above this many MiB are whales. Default 1. Shared with the slot lanes. |
| `SCAN_BIG_JOB_MB`    | Payloads above this many MiB are *big* whales and take a `SCAN_WHALE_SLOTS` slot. Default 8. |
| `SCAN_LLM_CONCURRENCY` | In-flight LLM calls per process (default: physical cores, 4–16). |
| `SCAN_LLM_BACKGROUND_CONCURRENCY` | Of those, how many queue work (a worker job, serve's own puller) may hold at once; the rest are reserved for requests with a caller waiting. Default: a quarter, at least one. vLLM shares each prefill step across every running request, so this is what keeps the fleet's background calls from setting serve's latency floor. |
| `SCAN_LLM_SYSTEM_PROMPT_FILE` | Replace the built-in LLM system prompt with this file's contents (prompt-tuning A/B). Verdict caches key on the prompt text, so an override never replays built-in verdicts. |
| `SCAN_INTERPRET_BUDGET_BYTES` | Byte budget for the primary artifact's LLM render; over budget, low-severity member files are dropped first. Default 98304. cleave's tiny view already caps each file at 12 KiB of context windows (`CLEAVE_TINY_LEGACY_WINDOWS=1` restores the uncapped windows, `CLEAVE_TINY_NO_RELABEL=1` the pre-2026-09-06 composite handling). |

### Why every payload gets its own pool

Every payload analyzes on a rayon pool of its own rather than on the global
pool, sized by load: an even share of the physical cores among the requests in
flight, floored at `SCAN_SMALL_POOL_THREADS` at or below `SCAN_SMALL_JOB_MB`
and `SCAN_WHALE_POOL_THREADS` above it; a request that is alone on the box
runs on the global pool instead. The floors are the widths measured best at
concurrency 8 (64 cores / 8 = 8 for small), but at concurrency 1 a fixed
8-thread lane left 120 threads idle: purls-128 p90 1.63 s against 1.12 s on
the global pool, wall 164 → 111 s (2026-09-06). Each pool is built for one
analysis and dropped after it (reusing idle pools measured as a wash).

Every analysis runs on a blocking thread, so its inner parallel work is
injected into a rayon pool from outside, and rayon workers only take injected
work when their own queues are empty; while one 40 MB wheel's members fill
those queues, every package that shares the pool waits.

A single shared whale pool was the first cut (2026-09-05, 64 cores,
concurrency 8 over 128 real PURLs): the p90 fell from 5.3s to 4.1s, but three
36–254 MB wheels in flight then starved each other and any 1–5 MB package that
landed on the same pool for the whole 200s sweep. With a private pool per
whale the same sweep runs in 53s at 145 analyses/min, p99 31s, and each whale
finishes in the 25–40s it takes alone.

Big whales (`SCAN_BIG_JOB_MB`) also take one of `SCAN_WHALE_SLOTS`, so a burst
queues instead of oversubscribing the host; mid-size payloads never wait.
Sized to the host: a 4-core box runs one whale at a time on 2 threads, a
128-core box up to eight on 16 each.

A whale's analysis tells cleave it owns its pool
(`AnalysisOptions::dedicated_pool`), so it neither takes one of the shared
pool's bounded inner-parallel owner slots (`CLEAVE_INNER_PARALLEL_OWNERS`,
threads/32) nor counts as in flight there — otherwise four whales held all
four slots for 30s each and every small package meanwhile analyzed its members
serially, 2.5× slower than alone. With that exemption the 128-PURL sweep's p90
is 1.7–1.9s (LLM off) at 160 analyses/min; raising the owner cap instead (8 or
16) lowers the p50 but lifts the p90 to 2.3–3.1s, so the cap stays where it
is.

Giving small payloads private pools as well (8 threads each, measured better
than 16 for them) took the 256-PURL sweep from p50 0.48s to 0.36s, mean 1.64s
to 1.3s and 205 to 235 analyses/min; nothing on the global pool then competes
for the owner slots at all.

### Warm starts

The server also flushes cleave's learned regex list (`regex-warm-v1.json` in
the cache dir) every 30s, so the next start prewarms the ~24k first-use trait
regex compiles this workload needs instead of paying them on its first
requests.

### Where the time went

Each completed request logs `phases="purl:fetch=53 cleave:analyze=555 …"`
(milliseconds per phase, in order) next to `elapsed_ms`, so a server log
attributes latency without a profiler: `purl:fetch` is registry lookup and
download (overlapped), `whale:lane` the wait for a big-whale slot,
`cleave:analyze` the analysis proper, `classify:report` features, model and
dependency follow-up.
