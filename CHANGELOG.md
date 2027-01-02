# Changelog

All notable changes to postdoc. Versions follow [semantic versioning](https://semver.org/spec/v2.0.0.html).

## 1.7.0 (2027-01-01)

### Features

- The server now compares package releases with their predecessor, answering first and amending Hopper if the comparison runs late.
- Diff rules now cast their own `drift_traits` vote, instead of sharing a ballot with the built-in drift heuristic.
- New `postdoc.drift.comparisons` metric counts comparisons by outcome, including the ones shed under load.
- Rollouts retry a failed deploy once, since most failures are just a mirror dropping a download.
- Analysis moves to scan 3.5, which reads code embedded in YAML, such as ConfigMaps, Tekton steps, and Nuclei templates.
- PowerShell is recognized under any filename, and `-EncodedCommand` is decoded however it is abbreviated or capitalized.

### Fixes

- ClamAV deploys on macOS now manage group membership with `dseditgroup`, and never add the service user to admin groups.
- Tarballs split into several compressed streams are now read to the end; everything after the first used to go unscanned.
- Compressing a lone file no longer softens its verdict; gzip is not an alibi.
- Resembling well-known software no longer earns leniency on hostile findings; only a verified signature does.
- APKs stuffed with encrypted filler, bogus compression methods, or padded manifests are now read the way Android reads them.
- The analysis cache now stays under its size cap; eviction used to lose the race, once by a full terabyte.

### Optimizations

- Servers with 12 or more cores run fewer concurrent analyses; median latency fell from 6.8 to 1.7 seconds.
- Servers load common models and rule indexes before reporting ready, so the first caller no longer pays for them.
- Idle servers keep compiled regexes until memory passes half its limit, instead of discarding them after every quiet moment.
- The model now walks four decision trees at once, and the scores match the old ones bit for bit.
- Identical files shipped in both a wheel and an sdist are analyzed once, not twice.

## 1.6.1 (2026-12-29)

### Features

- ClamAV now scans covered members inside archives and source packages instead of whole archives, recording `member` on hits.
- Drift lookups now retry transient registry errors, skip unsupported ecosystems, and fall back to Hopper's `predecessor=1` for yanked packages.

### Fixes

- Deploys now set `SCAN_SPOOL_ROOT` to local disk instead of letting spooled inputs fill a RAM-backed tmpfs.
- ClamAV deploys now fix 1.5 `clamd` directives, Debian database startup, RHEL socket permissions, and Windows freshness checks.

### Optimizations

- Drift workers cap upstream fetches, release CPU holds during slow downloads, and fall back to serial analysis under load.
- ClamAV skips source-only archives, streams and deduplicates covered members in memory, and stops on the first `hostile` hit.

## 1.6.0 (2026-12-28)

### Features

- Breaking: deploys now require ClamAV by default; set `SCANNERS=none` if you really want to skip it.
- Deploys now manage `freshclam` on Linux, FreeBSD, macOS and Windows, and fail if signatures stay older than 48 hours.
- ClamAV now works on Windows and over TCP, speaking to `clamd` on loopback port 3310 or any configured address.

### Fixes

- ClamAV's Adware, Packed, Tool and Joke signatures now report `suspicious` instead of hostile, matching its other noisy hedges.
- Transient `clamd` socket errors during database reloads now retry once, and cancelled jobs stop streaming immediately.
- Unanalyzed drift predecessors now upload bytes only, leaving their first verdict to hopper without triggering another predecessor lookup.
- Forced rescans now compare against the predecessor without refreshing it, fixing an inverted check on `forced_rescan` jobs.

### Optimizations

- ClamAV now streams and scans covered artifacts in parallel with native analysis instead of waiting for scan to finish.
- ClamAV skips source code, scripts, configs and source-package ecosystems without touching `clamd`, scanning only formats it actually covers.
- Cached `VERSION` replies for 60 seconds and 256 KiB stream chunks cut redundant sockets and syscalls per ClamAV scan.

## 1.5.0 (2026-12-27)

### Features

- Analysis moves to scan 3.4.2, folding release drift into the main engine and dropping the separate `isomer` dependency.
- Workers now diff package releases against their predecessor, recording `drift_heuristic` and drift LLM opinions beside scan's verdict.
- Predecessors come from registry version order, skipping prereleases for final releases and matching wheel tags or archive variants.
- Stale or unanalyzed baselines get classified from the drift pass and uploaded to hopper alongside the new release.

### Optimizations

- Workers fetch the predecessor in parallel with the scan, grabbing hopper's verified copy before hitting the registry.
- Drift comparisons reuse both in-memory analysis reports instead of scanning the new release twice.
- Releases whose predecessor carries the same SHA-256 skip the download and diff altogether.
- Package lookups to hopper now pass `files=0`, stopping hopper from building release lists the server already assembles.

## 1.4.0 (2026-12-24)

### Features

- Analysis moves to the scan 3.4 engine, which takes patches apart and analyzes each changed file in its own language.
- Commands in `SKILL.md` and other AI agent instructions are now followed, because agents run whatever they read.
- Lookups with `full=1` now return the whole report hopper holds, one artifact per request.
- The `reanalyze=1` parameter demands a new analysis; the old name, force, still works.

### Fixes

- Breaking: analyze requests with `full=1` return the report hopper already holds, and analyze only without one.
- A malicious script could pass as benign merely because it sat inside an archive; the graver reading now stands.

### Optimizations

- Uploads of 64 MB and up now wait on disk, instead of sitting in memory for the whole analysis.
- Idle servers now give back their regex caches, which could hold over a gigabyte.
- Large archives no longer wait on one slow file; the next batch starts while it finishes.

## 1.3.0 (2026-12-23)

### Features

- Analysis moves to the scan 3.3 engine, which analyzes programs fed to interpreters through shell heredocs and here-strings.
- One hostile rule claiming certainty now blocks files up to 16 KB alone; larger files still need corroboration.
- Strings hidden by rotating, affine, xorshift and indexed XOR routines are now decoded from Windows binaries.
- Base64 text XORed with a single byte is now decoded, whatever the byte.
- JavaScript packed with Dean Edwards' Packer in base 36 or 62 is now unpacked, including inside web pages.
- Web pages written through a rotating substitution alphabet are now decoded, and the scripts inside them analyzed.
- NSIS installers that hide `System::Call` code loaders in a data file no longer get away with it.

### Fixes

- Verdicts wait up to 10 seconds for their LLM opinion, so hopper usually gets one post, not two.
- Version 1.2.0 called itself 1.1.0 in its user agent and metrics; the number is now correct.
- Go ELF binaries with C code linked in now have their functions placed at the right addresses.
- Compiled rules cached by an older engine are no longer reused after an upgrade.

### Optimizations

- Large ZIP members are inflated ahead of the scan and hashed as they arrive, so analysis starts sooner.
- Large ELF binaries now have their strings, structure and functions read in parallel.
- Go ELF analysis trusts the function table in `pclntab`, instead of rediscovering every function the hard way.
- Raw-content rules now search each file in one pass instead of six.
- Syntax-tree queries now run only when a rule asks; the shared walk cost 5-20% more instructions.
- Imported YARA rules that hash whole files or sections no longer run; they read every byte to find one sample.

## 1.2.0 (2026-12-22)

### Features

- Analysis moves to scan 3.2, carving crontab jobs, systemd `Exec*` lines and desktop entries out as scripts.
- Inline commands like `python3 -c` inside systemd units and desktop entries now unwrap to their real language, not shell.
- HTML frames, helper-injected scripts and literal JavaScript `import()` calls are now tracked as references or imports.

### Fixes

- Followed references no longer stall on slow servers: they get 3 seconds, and three timeouts in a row pause it for a minute.
- `--no-update` no longer demands a token for paid feeds whose rules are already on disk.
- Multi-line UTF-16 strings in Windows and .NET binaries are no longer dropped as garbage.
- Single-line shell pipelines with spaced separators or `/dev/null` redirections no longer slip past content detection.
- Script and frame URLs carrying HTML character references are now decoded instead of skipped.

## 1.1.0 (2026-12-20)

### Security

- A tiny hostile SquashFS image could exhaust memory through `ruzstd` (RUSTSEC-2026-0344); the new decoder enforces limits.

### Features

- Analysis moves to scan 3.1, which traces Perl data flow and flags install hooks that reach suspicious scripts.
- Uploads up to 8 GiB are accepted by default, up from 1 GiB; `--max-size-mb` changes that.

### Fixes

- Workers with 5 GiB or less stop claiming files over 16 MiB, which stalled them; `SCAN_MAX_CLAIM_MB` overrides.
- On macOS, kernel memory pressure is no longer ignored: new analyses pause, and servers answer `503` until it clears.
- Workers limited to 6 GiB or less on Linux now count helpers and scratch files against that limit.

### Optimizations

- Worker slots, server slots and analysis threads are now sized from cores and memory; `--workers` still overrides.
- Servers now default to at most one slot per physical core, not three; excess requests get `429`.
- On Linux, large downloads become private memory-mapped snapshots that the kernel can page out mid-scan.
- Wide workers hold one slot for GiB-scale jobs, so the separate large-job pool no longer sits idle.

## 1.0.0 (2026-12-16)

### Features

- Analyze every file in a versioned PURL release and report per-file decisions in `files`, worst verdict on top.
- File false-positive appeals through `POST /v1/appeal`, forwarding straight to hopper's primary without consuming an analysis slot.
- Select API verdicts with `level=0..9` relative to each artifact's cutoff; exact budgets move to fpr, capped at 32767.
- Breaking: replace the CLI level flag with `--fpr` and preset selection, matching scan's re-leveled policy.
- Bump decisions to schema 4 with `ingested_at`, showing when hopper or this server first received the bytes.
- Export OTLP counters for appeal outcomes and dependencies spared by the corpus before fetch or analysis.
- Breaking: rollout deploys workers together and drops `SERVER_BATCH`; set BATCH=1 to deploy all servers at once.
- Refuse to start servers or workers when the fetch cache cannot hold downloads, instead of failing every PURL quietly.

### Fixes

- Servers renew rules and models every 10 minutes and idle workers follow; both previously ran deploy-time rules until restarted.
- Stop following URLs inside samples already fetched from a URL, breaking infinite loops on self-referencing error pages.
- Identify dependency-sync uploads as `postdoc` rather than atomdrift-scan, so hopper records which service actually sent them.
- Raise service stop timeouts to 90 seconds and set `TimeoutStopFailureMode=kill`, preventing mid-drain kills and disk-filling Fedora core dumps.
- Refuse Linux deploys when a systemd drop-in overrides `ExecStart` or memory limits, which silently ignored deployed flags.
- Record defaulted `LLM`, model, and scanner settings in deploy manifests only when named, so rollouts follow new defaults.
- Own the shared Linux state parent as `root`, letting fletch trust the fetch cache on upgraded scan hosts.
- Narrow the suspicious band from 100x to 32x the cutoff, cutting noisy low-confidence warnings.

### Optimizations

- Download the next release file while judging the current one, hiding network latency behind analysis without buffering everything.
- Skip release files already answered by the local index, filters, or hopper unless `refresh=1` asks to rejudge them.
- Raise the daemon fetch cache ceiling to 80 GiB, stopping large artifacts from thrashing re-analyzed releases and imports.

## 0.9.10 (2026-12-09)

### Security

- Breaking: mixing locator kinds now gets `409`; lookups could pin one artifact's verdict on another's name.
- Stop echoing an upload's unverified `purl`, which let arbitrary bytes pose as a reputable package.
- Never file a re-analyzed upload's lower grade; a harmless filename could whitewash known malware.

### Features

- Breaking: servers and workers refuse to start when traits cannot refresh; `--no-update` runs installed rules.
- Breaking: reviews now shape verdicts, including a new `dual-use` severity that is always allowed.
- Breaking: the suspicious band now scales with your false-positive budget instead of stopping at 3000.
- Decisions now carry review label, traits version and date, and a `schema` number.
- Uploads may name their source in `url`, including FTP, SCP and SFTP, and hopper records it.
- Deploy to macOS under launchd, with the same make targets as Linux and FreeBSD.
- Breaking: rollout overwrites each host's rules and LLM tokens with yours; empty `TOKENS` stops it.
- Hopper can list analyzable samples with `postdoc iter-files`, so it needs no separate cleave binary.
- Harden Debian, Ubuntu or Fedora hosts with `harden-server.sh`: key-only SSH on port 32022, hourly updates, reboots.
- Deploys now default to the public hopper at atomdrift.net, not atomdrift.org.

### Fixes

- Answer unavailable, not unanalyzed, when hopper refuses a query or returns a record for other bytes.
- Stop filing verdicts on registry metadata under the real artifact's digest.
- Ask hopper about digests and single lookups, instead of taking the known-good filter's word.
- Send `fresh=1` on to hopper, so a lagging replica no longer answers it.
- Breaking: refuse URLs carrying credentials, which were headed for logs and provenance records.
- Workers analyze large payloads instead of failing them whenever the big-job slots are full.
- Give slow downloads six minutes, and abort only those that stall for sixty seconds.
- Count remaining commit on Windows when admitting work, since free RAM alone overstates headroom.
- Restart the Windows service when NSSM itself dies, instead of leaving it stopped.
- Rollout probes hopper's `/_/ready` route and builds hopper with gmake on FreeBSD.

## 0.9.7 (2026-11-28)

### Features

- Breaking: analyze with the zero-day feed by default; a host without its token refuses to start.
- Sign in with `postdoc login`, or supply a token through SCAN_TOKEN, for the paid feeds.
- Breaking: deploys demand a zero-day token in ~/.tok/rules; `FEED=oss` or TRAITS_DIR runs without one.
- Breaking: `--hopper` names only the primary; replicas move to --hopper-replica and answer only when it will not.
- Use the first hopper address that answers at startup, so a dead LAN address costs one timeout, not thousands.
- Deploys default to the atomdrift.org hopper and replicas, and to the LAN GPUs before the public LLM routers.
- Deploy against a local rules tree with `TRAITS_DIR`, instead of a feed.
- File uploads in hopper under the caller's `Atomdrift-Origin`, not under whichever relay happened to carry them.
- Export per-phase analysis durations as OTLP histograms, so a slow phase shows up without reading logs.
- Deploys pull upstream before installing anything; `PULL=0` skips it.

### Fixes

- Abort the oldest analysis when RSS stays over the cap, instead of killing sixty healthy requests alongside it.
- Log the archive member and rule every analysis was chewing on when memory ran out.
- Refuse scan's `--local` and --offline, which mean nothing to a server for other machines.
- Windows deploys install the rules token and name the feed, as Linux and FreeBSD always did.
- Windows redeploys replace the binary reliably, rather than tripping over the one already installed.
- Record hopper addresses in a host's manifest only when named, so a rollout follows a changed default.

### Optimizations

- Promoter's background uploads no longer freeze the idle worker, which now drains the queue beside them.
- Re-probe a load-shedding LLM endpoint after 10 s, not 60 s, so a drained GPU gets traffic back.

## 0.9.6 (unreleased)

### Features

- Follow references two levels deep by default, since a shallow answer gets cached for every host that asks.
- Accept scan's renamed `--uplink` flag, and refuse its always mode, which means nothing here.
- Breaking: `serve` refuses to start without a token, and every route but health demands it.
- Breaking: `/_/health` answers one plain-text word; load and uptime moved to the stats route.
- Breaking: remove five diagnostic routes nobody called; metrics still ship over OTLP.
- Breaking: the status route moves under `/v1`, beside the other per-artifact routes.

### Fixes

- Install Windows service tokens in the LocalSystem profile, where postdoc actually looks for them.
- Create the Windows service's AppData directories, without which it refused to start.
- Restart a Windows service NSSM paused after a crash loop, instead of declaring it healthy.
- Watch a fresh Windows service through a grace period, catching crashes an instant check missed.

## 0.9.5 (unreleased)

### Features

- Speak scan's version 8 result format, rather than a private one nobody else could read.
- Run ClamAV, malcontent and GuardDog on request with `--scanners`; they report beside the verdict and never change it.
- Install requested scanners on Linux and FreeBSD deploys with `SCANNERS`, and fail loudly if one will not answer.
- Return the full version 8 result instead of the decision when asked with `full=1`.
- Breaking: talk only to hopper's `/v1` routes; older hoppers need not apply.
- Breaking: analyses no longer time out by default; `--analysis-timeout` brings the limit back.

### Fixes

- Name ourselves to hopper with a user agent, since it refuses anonymous clients.
- Read a hopper record holding unanalyzed bytes as nothing known, not as a failure.

## 0.9.0 (unreleased)

First release. postdoc replaces `atomscan serve` and `atomscan worker`.

### Security

- Grant no route loopback trust; behind a tunnel, atomscan serve let remote callers read server paths and reload rules.
- Stop following hopper redirects, which let a hostile hopper probe internal addresses and read the replies back.
- Cap every hopper response body, so a hostile peer can no longer exhaust a worker's memory.
- Charge spooled downloads to the disk budget as bytes arrive, so an understated size cannot fill the disk.
- Delay wrong bearer tokens on `/_/health` too, which had given token guessers a fast oracle.
- Close connections that send no request header within 30 seconds; idle peers could hold sockets forever.
- Answer unavailable when hopper returns something other than a record, rather than failing open as unanalyzed.
- Stop echoing error chains to callers; they exposed temporary paths and internal addresses.
- Escape hopper-supplied names and Unicode line breaks in logs, which could forge log records.

### Features

- Judge each artifact with cleave, the azoth model, scan's LLM interpreter and isomer, reporting every engine's verdict.
- Diff a package release against an earlier one hopper holds, catching what a compromised release added.
- Keep the worse of scan's and isomer's outcomes, and record which engine decided it.
- Claim and judge hopper artifacts with `postdoc worker`, a drop-in for atomscan worker.
- Serve scan's existing v1 HTTP API with `postdoc serve`, a drop-in for atomscan serve.
- Accept uploads up to 1 GiB by default, so promoter's larger archives and images need no flag.
- Pick the rule feed (zero-day, supporter, oss) with `--feed`, the saved choice, or a held token, as atomscan does.
- Fail over LLM requests across an ordered chain of endpoints.
- Push server metrics over OTLP, configured by the standard OpenTelemetry environment variables.
- Reap temporary files and download spools a crashed process abandoned on the next startup.
- Deploy and roll out workers and servers on Linux, FreeBSD and Windows, including SELinux hosts.
- Stop requiring rizin on worker and server hosts.
- Answer `?url=` lookups and repeat analyses from the digest that URL last served.
- Answer lookups for known-good artifacts from the local bloom and NSRL filters, without asking hopper.
- Breaking: drop atomscan serve's legacy analyze, lookup, reload and update routes; Beamline uses only v1.
- Breaking: read the traits directory from `CLEAVE_TRAITS_DIR` instead of a flag.
- Breaking: report a failing artifact source as a retryable 503, not a 422 that marks the package gone.
- Breaking: size the analysis pool like atomscan does; `CLEAVE_RAYON_THREADS` replaces RAYON_NUM_THREADS.

### Fixes

- Patch the vendored bash scanner's Unicode lookahead, which segfaulted the production worker.
- Give analysis threads 256 MB stacks like atomscan; the 2 MiB default could crash on nested archives.
- Finish answers for 30 seconds on shutdown, then cancel the rest, instead of outlasting the supervisor.
- Classify analysis failures by what went wrong, never by the caller's filename.
- Reuse hopper's verdict on refresh only when this server's traits actually classified it.
- Never signal a reaped idle worker's pid on FreeBSD or macOS, where it may name another process.

### Optimizations

- Build releases with profile-guided optimization, which cut scan's CPU 7–10% with identical findings.
- Analyze uploads in memory on whale lanes, cutting small-file latency threefold under concurrent load.
- Hash with hardware SHA-256 on ARM, making a 600 MiB upload 3.6 times faster.
- Size upload buffers from Content-Length, cutting a 600 MiB upload's peak memory from 1 GiB.
- Skip followed dependencies that the bloom filters vouch for, instead of fetching and analyzing them.
