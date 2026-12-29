# Postdoc workers

`postdoc worker` is the pull-based counterpart to `postdoc serve`. It
exposes no HTTP. It polls a [hopper](https://github.com/atomdrift-project/hopper)
instance for jobs, analyses each file, and posts the result back.

The classifier and thresholds are identical to the server's. See
[SERVER_API.md](SERVER_API.md) for the server, and [JSON.md](JSON.md) for
the result every worker posts.

For release comparisons, the worker looks up the target's immediate
predecessor. When Hopper has never seen those bytes, the worker uploads them
with collector `scan+drift-baseline+<worker>` and leaves the first verdict to
Hopper's regular scan queue. That scan can get a standalone LLM opinion.
The marker prevents another predecessor lookup, so only the target gets
Drift opinions for the pair.

When refreshing a predecessor without a comparison, the worker omits both
Drift judgments. Hopper keeps the original heuristic and LLM opinions with
their comparison ruleset. A forced rescan treats that file as the target
and can replace the pair without scheduling another predecessor scan.

## Running a worker

    postdoc worker --url http://hopper-host:8081

`--url` is required. Everything else has a sensible default.

| Flag             | Default          | Meaning                                                                  |
| ---------------- | ---------------- | ------------------------------------------------------------------------ |
| `--url`          | (required)       | Hopper base URL.                                                         |
| `--name`         | hostname         | Worker identity reported to hopper.                                      |
| `--workers` (`-j`) | auto           | Concurrent analysis slots.                                               |
| `--max-rss-gb`   | `0` (auto)       | RSS ceiling. Auto = 85 % of RAM, or of the cgroup limit when lower. `-1` disables. |
| `--data-dir`     | none             | Local file root. When set, the worker reads files locally instead of fetching them; SHA-256 is verified before use. |
| `--nice`         | `18`             | `nice(2)` value applied at startup. `0` leaves priority unchanged; a Unix deploy passes `0`, so the worker keeps the priority its supervisor gave it. |
| `--no-update`    | off              | Skip the startup rules refresh and pin the on-disk rules for the run. Without it, a traits refresh that fails stops the worker from starting, and rules and models are renewed every 10 minutes. |

The same environment variables apply as for the server:
`CLEAVE_TRAITS_DIR`, `CLEAVE_RAYON_THREADS`, `SCAN_MODELS_REPO`.

Workers with a memory budget of 5 GiB or less ask hopper for files up to
16 MiB. Larger jobs stay queued for other machines. A fleet consisting
only of small workers needs a machine with a higher limit to drain them.
The default on larger machines and the absolute maximum are 16 GiB.
Set `SCAN_MAX_CLAIM_MB` to a positive number of MiB to override the default.
Compressed files can expand far beyond their input size. Keep a service
memory limit in place.

With `--scanners` (`POSTDOC_SCANNERS`) naming any of `clamav`,
`malcontent` and `guarddog`, every sample is also scanned by them, and their
findings are posted beside the verdict under `scanners`
([JSON.md](JSON.md#other-scanners)). The default is `none`. Each one named is
checked at startup, and a worker without one it was asked for refuses to
start: `make scanners` installs them.

### Authenticating to hopper

Hopper requires `Authorization: Bearer <token>` on every API route, so a
worker needs the token before it can claim work. The same token authenticates
`scan <path> --hopper` / `--upload` and `serve --hopper`, which renew results
over the same API. It is attached to every call: `/v1/work/next`,
`/v1/work/heartbeat`, `/v1/work/result`, `/v1/intake/upload`,
`/v1/intake/held`, `/v1/files/{sha256}`, `/v1/files/{sha256}/provenance`,
`/v1/lookup`, and `/data/`.

It is resolved once per process, in this order:

1. `$HOPPER_TOKEN` — the token itself, for callers that inject it some other way.
2. `$HOPPER_TOKEN_FILE` — a path to the token file.
3. `~/.tok/hopper` in the process's own home — the default, and what the
   deploy scripts install.

Loopback is not exempt on hopper's side, so a worker supervised on the hopper
host authenticates exactly like a remote one. The startup log names the source
it resolved (never the secret); with no token it warns that every request will
be rejected with 401.

The supported deploy scripts install the token as `<state>/.tok/hopper` with
mode 0600 on Unix. `HOPPER_TOKEN_FILE=/path/to/token` selects another source;
`TOKEN_FILE` remains a legacy alias on Unix. See [DEPLOY.md](DEPLOY.md) for
the Linux, FreeBSD, macOS and Windows deploy commands. Fleet rollout is handled by
`make rollout`; each host needs its own token source file.

Rotation is an edit plus a worker restart — the token is read once per
process. Re-running the installer with a changed token restarts the service on
its own.

A worker on the hopper host used to pick the token up from
`/usr/local/etc/hopper/env` (as `HOPPER_UPLOAD_TOKEN`, later `HOPPER_TOKEN`).
That path is gone: `~/.tok/hopper` is the only file the worker reads.

## Job lifecycle

1. **Claim.** The worker calls hopper to claim a job. The job carries
   the file path (relative to `--data-dir`, if set) or a download URL,
   plus the expected SHA-256.
2. **Fetch.** If `--data-dir` is set and the file exists there, the
   worker hashes it and uses it directly. Otherwise it downloads.
   Mismatched SHA-256 fails the claim.
3. **Analyse.** Same `classify_file` / `classify_bytes` path used by
   the server.
4. **Report.** The worker posts the result back to hopper: scan's
   version 8 body ([JSON.md](JSON.md)), the same one the server answers
   `/v1/analyze?full=1` with, plus the worker's name and the analysis
   time. A failed analysis posts its error instead.
5. **Sleep.** If the queue was empty on the last claim, the worker
   sleeps two seconds before trying again.

## Resource discipline

Run by hand, the worker is built to share a host with other work. A
deployed worker is given the whole host instead: on Linux and FreeBSD its
supervisor runs it at nice -20, and the deploy passes `--nice 0` so the
worker keeps that priority ([DEPLOY.md](DEPLOY.md)).

- **Nice.** The default `--nice 18` keeps analysis bursts from
  starving interactive processes on a shared host. Unprivileged callers
  can only raise the nice value, never lower it; pass `0` when profiling.
- **RSS ceiling.** When current RSS exceeds the limit, the worker
  *pauses claims* — it does not abort jobs in flight. It will resume
  once memory drops. Auto-resolves to 85 % of system RAM, or of the
  cgroup limit when that is lower. Set
  `-1` only behind an external supervisor (`MemoryMax=`, jail
  `memoryuse`, cgroup, etc.) that already enforces a hard cap.
  On Linux, a local cgroup limit of 6 GiB or less enables accounting for
  helpers, file cache and temporary files. Set `SCAN_ADMISSION_CGROUP=0`
  for process RSS or `1` for cgroup usage.
  On macOS, kernel memory warnings pause new analyses until pressure clears,
  including when the worker is idle. `SCAN_HOST_FLOOR_MB=0` disables this
  host-wide check.
- **Concurrency.** Workers overlap fetches and analysis with up to three
  slots per physical core. Allow two slots per whole GiB of memory budget
  above 3 GiB, with at least one slot. Override with `--workers`.
- **Rayon pool.** Automatic sizing uses the available logical CPUs, capped
  at two threads per whole GiB of budget. On x86-64 hosts with at least
  eight physical cores, the pool also caps threads at 1.5 times the core
  count. Wide workers adjust this width as described below.
- **Wide workers.** When at least 32 physical cores are available and the
  sizing above allows at least 48 threads and one per core, the worker
  sizes Rayon at half the physical cores. One analysis per eight pool
  threads can start nested parallel work. The large analysis limit is the
  pool width plus the number of these analyses. Jobs up to 4 MiB have a
  separate limit of one per four physical cores. Round each division up.
  For example, a 64-core host gets 32 Rayon threads, up to 36 large and
  16 small analyses, and 192 download and posting slots if memory allows.
  Defaults include 512 MiB of staged inputs, 48 MiB member windows and
  4 MiB of regex scratch per logical CPU. On Linux these workers spool
  downloads over 16 MiB to disk. Explicit `CLEAVE_RAYON_THREADS`,
  `SCAN_CLEAVE_CONCURRENCY`, `SCAN_SMALL_LANE`, `SCAN_SMALL_JOB_MB`,
  `SCAN_STAGED_BUFFER_MB`, `SCAN_SPOOL_THRESHOLD_MB`,
  `CLEAVE_MEMBER_WINDOW_MB`, `CLEAVE_REGEX_SCRATCH_MB` and
  `CLEAVE_INNER_PARALLEL_OWNERS` take precedence over their respective
  defaults.
- **Large queue inputs.** With at least 32 large analysis permits, the
  worker reserves one of them for inputs of 1 GiB or more. Such jobs
  can also use the ordinary permits. On hosts with at least 32 physical
  cores and 16 Rayon threads, these jobs share one extra analysis pool.
  Its width is a quarter of the physical cores, capped at 16. The normal
  admission and slot limits still apply.
- **Linux downloads.** Where the spool filesystem supports `O_TMPFILE`,
  the worker writes spooled downloads of at least 512 bytes to private
  temporary files. GGUF models keep using named files for sparse reads.
  The worker maps each completed private download read-only, passes the
  original job name to analysis and periodically releases resident pages.
  Linux can reuse file cache for later reads. Other files, platforms and
  unsupported filesystems use named spools. See the
  [worker experiments](../EXPERIMENTS.md) for results.

Sizing runs once at startup. It uses the smaller of physical RAM and the
tightest cgroup `memory.high` or `memory.max` along the process hierarchy.
The default budget is 85% of that capacity, rounded down to whole GiB with
a minimum of one. A positive `--max-rss-gb` replaces the percentage for
sizing, up to the detected capacity. With `-1`, sizing uses the full
capacity and the admission ceiling is disabled.

On a 16 GiB Apple silicon host with four performance cores and four efficiency
cores, a worker starts with six slots, eight analysis threads and an 8 GiB
admission ceiling. These settings reduced wall time and memory compression on
the M1 Mac mini replay.

On a Steam Machine with six cores, twelve threads and a 6 GiB service
limit, this gives four slots, ten analysis threads and a 5 GiB admission
ceiling. SteamOS uses RAM for `/tmp`. Put `TMPDIR` and `SCAN_SPOOL_ROOT`
on local disk so scratch files do not compete with the desktop for RAM.

## Operations

- **Idempotent deploys.** The worker tolerates repeated launches and
  trait/model directories that already exist; it does not re-clone if
  the working tree is current.
- **Service deploys.** `make deploy-worker URL=...` installs and supervises the
  Postdoc worker on Linux, FreeBSD, macOS or Windows. `make rollout`
  redeploys the fleet.

## Security

The worker is a client of hopper. It does not listen on any port.

- **Outbound only.** The trust boundary is the hopper URL; treat it
  the way you treat the rest of your service mesh.
- **File integrity.** Both download and local-file paths verify
  SHA-256 before analysis. A worker will not analyse a file whose
  hash does not match the job claim.
- **No code execution.** Same static-analysis-only guarantees as the
  server. See [SERVER_API.md#security](SERVER_API.md#security).
- **Worker identity.** `--name` is purely identifying. The bearer token
  is what hopper authenticates; it is shared by the whole fleet and
  says "a worker", not "which worker".
