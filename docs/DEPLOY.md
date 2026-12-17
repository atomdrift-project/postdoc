# Deploying postdoc

```sh
make deploy-worker                              # this host
make deploy-server                              # this host
make deploy-server HOPPER=none                  # a server without Hopper
make rollout                                    # the fleet
```

Both deploy targets start with `git pull --ff-only`, so a host installs what is
upstream; a checkout that has diverged stops the deploy instead of being merged.
`PULL=0` skips the pull. `make rollout` passes it, having already fetched and
reset each host's checkout to upstream.

`make` picks the platform:

| Platform | Supervision | Script |
| --- | --- | --- |
| Linux | systemd | `scripts/deploy.sh` |
| FreeBSD | rc.d + daemon(8) | `scripts/deploy-freebsd.sh` |
| macOS | launchd | `scripts/deploy-macos.sh` |
| Windows | NSSM | `scripts/deploy-windows.ps1` |

Nothing else is supported, and the Makefile says so rather than guessing.

### Hopper

| Setting          | Default                                                                                 | Used for |
|------------------|-----------------------------------------------------------------------------------------|----------|
| `HOPPER`         | `http://hopper-api:8081,http://10.9.8.10:8081,https://hops.atomdrift.net`               | every write; every read first |
| `HOPPER_REPLICA` | `http://hopper-api-ro:8081,http://10.9.8.149:8081,https://hops-ro.atomdrift.net`        | a server's reads, when no primary answers |

Each list names one hopper several ways; at startup postdoc uses the first
address that answers in its role, and skips one that says it is the other.
When none answers, the last is used, so list the most widely reachable last.
Workers and a server's idle worker use only `HOPPER`. `URL=` overrides
`HOPPER`; `HOPPER=none` deploys a server without uploads, corpus lookups or
idle work. A host's manifest records an address only when it was named, so a
rollout follows a changed default.

On Linux, FreeBSD and macOS, run `make deploy-worker` or `make deploy-server` as your
usual user. The build runs as you; installation and service management prefer
`doas`, falling back to `sudo` when `doas` is unavailable. No wrapper is needed
when already root. Deployment creates the `postdoc` service account and
installs the binary in that user's `~/bin/postdoc`. The binary and its `bin`
directory remain root-owned (`root:root` on Linux, `root:wheel` on FreeBSD
and macOS). On macOS the account is the hidden `_postdoc` (UID/GID 400–499),
and only `sudo` is used.
Redeploys replace the binary by rename so a running service can be upgraded.
On Linux, deployment repairs traversal permissions on the default shared
`/var/lib/atomdrift` directory, which older Scan installs may leave at `0750`.
It preserves that directory's ownership and read/write permissions; the
postdoc home remains private at `0750`. Custom home ancestors are left alone.
Systemd waits for the executable to start, so working-directory and execution
failures fail deployment instead of appearing to succeed before a restart loop.
Linux worker deploys also require five seconds of continuous active status to
catch immediate application exits; this does not verify job completion.
Unix migration reuses credentials from the old `scan` account when both the
operator's default token file and postdoc's installed token are absent. Explicit
token-file overrides take precedence, and existing postdoc tokens are preserved.
When LLM analysis is enabled, Unix deployment requires a nonblank key for at
least one configured endpoint before changing services, including mixed
endpoint/OpenRouter chains. `LLM=` explicitly disables analysis and this key
requirement. Preflight checks key availability; endpoint authentication is
validated when postdoc starts.

| Platform | Service home and writable state | Enabled/restarted service |
| --- | --- | --- |
| Linux | `/var/lib/atomdrift/postdoc` | `postdoc-worker.service` or `postdoc.service` |
| FreeBSD | `/var/db/atomdrift/postdoc` | `postdoc_worker` or `postdoc` (rc.d) |
| macOS | `/var/db/atomdrift/postdoc` | `dev.atomdrift.postdoc-worker` or `dev.atomdrift.postdoc` (LaunchDaemon) |

macOS has no cgroups, so its job has no memory ceiling beyond postdoc's own
throttle. It logs to `/var/log/postdoc-worker.log` or `/var/log/postdoc.log`
(readable by the `admin` group), sets `TMPDIR` to `~/tmp` in the service home
because periodic(8) sweeps `/tmp`, and raises launchd's 256-descriptor default
to 65536. Like FreeBSD's log, it is not rotated. Stop it with
`sudo launchctl bootout system/dev.atomdrift.postdoc-worker`. A worker deploy
fails if launchd restarts the job during its first five seconds.

## Runtime prerequisites

Both worker and server deployments require `upx`, `innoextract`, and
one of `7z`, `7za`, `7zz`, or `7zr`. These checks run before retiring Scan or
replacing the service binary. An unavailable tool fails deployment.

Linux and FreeBSD automatically install missing tools using the host package
manager through `doas` or `sudo`; macOS uses Homebrew as the deploying user. Already available tools need no package
operation. Linux supports apt, dnf/yum, zypper, pacman, and xbps; FreeBSD uses
pkg. The installer tries current package names before older names and checks
again after installation. It does not enable additional repositories or
perform a full system upgrade; install unavailable packages manually before
retrying. Windows validates tools on the service's inherited PATH; install
missing tools using Scoop, winget, or another system installer first.

Unix services use the explicit PATH
`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, which is also
used for prerequisite checks; on macOS Homebrew's `bin` and `sbin` come
first. Tools installed only in the deploying user's home do not satisfy this
check. Restart after installing tools on a running host: tool availability is
cached by the analysis engines.

Run `make test-deploy` to exercise the Unix prerequisite installer with mock
package managers. These tests do not install software or change host services.

## Third-party scanners

postdoc can run ClamAV, malcontent and GuardDog on every artifact, and
refuses to start without one it was asked for. None runs by default. A
Linux, FreeBSD or macOS deploy with `SCANNERS=` naming some installs and
starts them after creating the service user, before the service starts
(`scripts/deploy-scanners.sh`); `make scanners` installs all three on its
own. A scanner that already answers is left alone.

| Scanner | Linux | FreeBSD | macOS |
| --- | --- | --- | --- |
| ClamAV | the distro's clamd and freshclam packages (apt, dnf/yum, zypper, pacman; EPEL on RHEL), configured with a local socket, started with systemd | `clamav` from pkg, enabled in rc.conf | Homebrew's `clamav`, clamd started with `sudo brew services` |
| malcontent | built from source against yara-x (`scripts/build-malcontent.sh`; Go, Rust and cargo-c, ~12 minutes the first time) into `/usr/local/bin/mal` | the same | Homebrew's `malcontent` |
| GuardDog | a virtualenv in `/usr/local/lib/postdoc-guarddog` on Python 3.10–3.13 (`python3.13` is installed when no Python fits), linked into `/usr/local/bin` | the same, built against `yara` and `libgit2` from pkg and a stub for its sandbox library, which has no FreeBSD build (`scripts/nono-stub-wheel.py`); postdoc passes `--no-sandbox` there | the same, under Homebrew's prefix |

ClamAV is configured, not just installed: a disabled sample configuration is
enabled, a `LocalSocket` (mode 666) is set where none is, the signature
databases are fetched before clamd starts (clamd will not start without
them, and loading them can take minutes), and the service user joins the
socket's group when the package keeps it to one. Its `StreamMaxLength`,
`MaxFileSize` and `MaxScanSize` are raised to 1024M (`CLAMD_MAX`), postdoc's
own body limit: packages ship 25-100M, past which clamd refuses the stream
and the artifact goes unscanned. clamd is restarted when that changes them,
and the deploy waits until it answers `PING`, not merely until its socket
exists (systemd may hold the socket while clamd loads its databases). Homebrew schedules no
signature updates on macOS; run `freshclam` from time to time.

GuardDog stops at Python 3.13: the `pygit2` it pins has no wheels for 3.14
or later, and building it there from source fails. The installer takes the
first Python in range (on macOS, Homebrew's `python3`, then `python3.13`
down to `python3.10`, installing `python@3.13` when none fits).

`SCANNERS=clamav,guarddog` (or `none`) picks which are installed, and is
passed to the service as `--scanners` and kept in its manifest for later
rollouts. The deploy fails if a scanner it was asked for cannot be installed
or does not answer; the service then checks each again every time it starts.
Deploys default to `SCANNERS=none`, and postdoc itself runs none unless
`--scanners` names some, so a unit or drop-in that omits the flag runs none.
Windows deploys install none.

## Deployment parity fixes

The 2026-10-18 audit findings are now covered by the deploy paths and tests:

- Linux and FreeBSD bootstrap missing runtime and build tools before Cargo
  runs. Rustup installs a missing Rust toolchain in the invoking user's home;
  older compilers are updated through Rustup, selecting stable for this build
  without changing an existing default toolchain.
- Explicit `BIND`, `ALLOW_CIDR`, `WORKERS`, `DATA_DIR` (workers),
  `MAX_RSS_GB`, and `IDLE` settings reach the service. `IDLE=0` disables
  background claims. Omitted values retain the binary's defaults.
- Credentials are checked for non-whitespace content before stopping services.
  Missing source files reuse valid installed credentials; an explicit blank
  rotation fails. Unix and Windows install LLM and OpenRouter keys from
  `LLM_TOKEN_FILE`, `OPENROUTER_TOKEN_FILE`, or their default `.tok` files.
  `SCAN_LLM_KEY` provisions the OpenRouter key when that endpoint appears in
  the chain, otherwise the LLM endpoint key. Secrets stay out of service argv,
  configuration manifests, and service environment blocks.
- Windows reads exported `LLM`/`LLM_MODEL`; FreeBSD persists an explicit
  `LLM=` so a previous endpoint can be turned off.
- Binary, unit/rc.d script, credential, and saved configuration contents are
  compared before restarting. An unchanged deployment leaves a running
  service alone, while a credential rotation restarts it.
- Direct server deployment waits for authenticated API readiness and, on Unix
  when enabled, a running idle worker. `HEALTH_WAIT` sets the timeout (default
  300 seconds). A running process alone does not count as a successful deploy.
- Existing Unix account homes are honored. Linux resolves relocated state
  storage and binds that home into the service sandbox, including homes
  beneath `/home`. Other users' home directories remain hidden.
- Linux explicitly sets `LimitNOFILE=1048576` and `RUST_BACKTRACE=1`.

Nonsecret deployment settings are stored as `/etc/postdoc/serve.json` or
`worker.json` on Linux, `/usr/local/etc/postdoc/` on FreeBSD and macOS, and
`deploy-serve.json` or `deploy-worker.json` in the Windows service state
home. Rollout reads these settings before redeploying. For older installs
without a manifest, it recovers literal flags from the installed service.
A named address, `HOPPER=none` included, is preserved; an explicit rollout
`URL=` overrides it.

Settings the Makefile defaults (`LLM`, `LLM_MODEL`, `SCANNERS`) are recorded
the same way: only when named on the command line or in the environment, so a
rollout follows a changed default. A manifest written before that rule may
hold a former default `LLM` chain as if it were named; rollout drops one that
matches a former default, and the host takes today's.

Secrets are not in the manifest. Instead, rollout copies each token named in
`TOKENS` (default `rules llm`) from the operator's `~/.tok` to the deploying
user's `~/.tok` on every postdoc host, over the ssh session's stdin, just
before that host deploys. The deploy then installs it for the service and
restarts the service if it changed. A token with no local file is skipped,
and the host keeps the one it has. A blank token stops the rollout before
any host is touched. `TOKENS=` turns the refresh off. Hopper is sent none.

Rollout's Hopper phase now connects to `HOPPER_NODE` (default `10.9.8.10`),
updates `$HOME/hopper`, runs `make deploy` (`gmake` on FreeBSD), and checks
`HOPPER_HEALTH` (default `http://127.0.0.1:8081/_/ready` on that host).
Failure to connect, deploy, or become ready blocks all analysis hosts.
`PHASES="workers servers"` explicitly skips queue deployment. No remote fleet
rollout is performed by the regression tests.

`make test-deploy` runs prerequisite, Unix deployment, and fake-SSH rollout
regressions. When `pwsh` is installed it also runs mocked Windows deployments.
The tests verify unchanged redeploys, token rotation, empty-token rejection,
configuration preservation, paths with spaces, and the failed-Hopper gate.
Native FreeBSD/macOS/Windows service-manager validation still requires those hosts.

## The binary owns its defaults

Deployment passes the hopper URL and rule feed, and installs credentials as
files. The API credential used by Beamline and the hopper credential are
separate secrets and must remain separate during the Scan/Postdoc fleet
transition.

```
worker   worker --feed zero-day --url <hopper>   # reads <state>/.tok/hopper
serve    serve --feed zero-day --token-file <state>/.tok/scan [--hopper <hopper> [--hopper-replica <replica>]]
```

Everything else — slot count, memory ceiling, nice value, bind address, body
limit, analysis timeout, follow policy, operating point — is postdoc's own
default, stated once in the binary and visible from `postdoc <mode> --help`.

This is deliberate, and it is the thing scan's deployment got wrong. There,
the same setting was written in the Makefile, in a shell variable, in a
systemd unit and in the binary, with different values on different platforms.
`--max-rss-gb` alone was `-1` under systemd, `0` on FreeBSD, and unset on
macOS and Windows, each for a defensible reason that nobody could see from any
one of those places. A default stated in four places is a default that
disagrees with itself, and the disagreement surfaces as one host behaving
unlike its neighbour.

The same rule applies inside the binary: `--workers` and `--max-rss-gb` apply
to both modes, so they are declared once and shared, not written twice.

For deployment, `~/.tok/scan` is installed as `<state>/.tok/scan` and passed
to `serve --token-file`; it stays the API token Beamline supplies as
`SCAN_TOKEN`. `SCAN_TOKEN_FILE` overrides its source path. The separate
`~/.tok/hopper` is installed as `<state>/.tok/hopper` for worker/server hopper
calls; `HOPPER_TOKEN_FILE` overrides its source path (`TOKEN_FILE` remains a
legacy alias on Unix). A server deploy requires the API token; a hopper token
is required only when that service will call hopper.

Unix deployments also copy `~/.tok/llm`, when present, into the service's home
with mode 0600. `LLM_TOKEN_FILE` overrides its source path. The server and its
idle child use this credential when the configured LLM endpoint requires one.

### Rules

Every platform takes its rules from one of three sources:

| Setting            | Rules                                          | Token    |
|--------------------|------------------------------------------------|----------|
| (default)          | zero-day feed: `--feed zero-day`               | required |
| `FEED=oss`         | open-source feed: `--feed oss`                 | none     |
| `TRAITS_DIR=/path` | that tree, as `CLEAVE_TRAITS_DIR`; no `--feed` | none     |

The token is read from `~/.tok/rules` (`RULES_TOKEN_FILE` overrides the source)
and installed, private to the service, where cleave reads it:
`<state>/.config/atomdrift/isotope13-api.json` on Unix,
`<state>\AppData\Roaming\atomdrift\isotope13-api.json` on Windows. Without a
source, the installed token is reused; without either, deployment stops before
touching the service. `FEED` and `TRAITS_DIR` are exclusive, and saved in the
deployment manifest so a rollout keeps them. On Linux, `TRAITS_DIR` is
bind-mounted read-only, so a tree under `/home` is visible.

Run by hand, postdoc defaults to the zero-day feed, or `auto` when
`CLEAVE_TRAITS_DIR` is set. A missing or refused token stops it starting; one
refused at a later renewal is logged at error level while the installed rules
go on serving. `postdoc login` signs an operator's own account in. postdoc
never asks Uplink for a verdict, and refuses scan's `--local` and `--offline`.

## The platforms are treated alike

Same flags, same defaults, same behaviour. Scan diverged on three: `--interpret`
was passed everywhere except FreeBSD, `--max-rss-gb` took a different value per
platform, and `--hopper` came from `rc.conf` on FreeBSD but `ExecStart` on
Linux.

postdoc drops the divergence. The LLM is configured through `SCAN_LLM`, which
works identically everywhere, so `--interpret` — already deprecated in favour
of `--llm` — is never passed. Only supervision differs, because systemd, rc.d,
launchd and NSSM are different things.

The deployment default is
`LLM=http://10.9.8.149:9000/v1,http://10.9.8.14:9000/v1,https://router.atomdrift.net/v1,https://router2.atomdrift.net/v1`:
the two LAN GPUs, then the two routers. `LLM=` disables the pass; `LLM=<chain>`
overrides the endpoints. Every request tries the chain in order. An endpoint
that fails three times in a row is skipped: for 60 s when it is down, for 10 s
when it is shedding load (408, 429, 503, or a timeout after connecting), so a
saturated GPU takes its traffic back once it drains. These endpoints use
`~/.tok/llm`; an `openrouter` entry uses `~/.tok/openrouter`. Both files are
installed for the service when present.

`cargo test --locked --test llm_failover` exercises model discovery,
authentication, and ordered failover against local HTTP servers. To test each
real endpoint with the current user's credentials, run
`cargo test --locked --test llm_failover live_ -- --ignored --nocapture`.
These live tests send a small completion request to each endpoint, including
OpenRouter.

### What each platform needs that the others do not

**FreeBSD** runs on libc's jemalloc rather than the one linked into the
binary, so the allocator is tuned in the unit instead:
`MALLOC_CONF=dirty_decay_ms:1000,muzzy_decay_ms:0,abort_conf:true,junk:false`,
injected through `/usr/bin/env` so it survives `daemon(8)`'s user switch and
`login.conf` filtering. Two of those values carry measurements. Adding
`background_thread:true` wedges the process: libc's jemalloc is built without
`JEMALLOC_BACKGROUND_THREAD`, init fails late enough to leave
`malloc_initialized()` false forever, and every allocation then serializes on
the global init lock — measured as a 128-core host at 14-28 cores busy with
zero completions for 14h27m. `junk:false` turns off fill-on-malloc and
fill-on-free, worth 20% and 2 GiB of peak RSS.

FreeBSD also needs the nice value applied twice. `daemon(8) -u` switches user
with `setusercontext(3)`, which applies the login class's priority — 0 — after
rc's `nice(1)` has run, so the supervisor keeps the value and the child it
forks does not. The rc.d script re-applies it to the child with an absolute
`renice`, not `renice -n`, which on FreeBSD is an increment and would compound
on every restart. And it uses `protect(1)` for `P_PROTECTED` where Linux uses
`OOMScoreAdjust`.

**Windows** has no jemalloc here; postdoc links mimalloc for the same reason,
and routes tree-sitter's C allocator through it. The CRT heap measured 12%
exclusive with rayon workers convoying on it, which is the contention jemalloc
is chosen to avoid elsewhere.

## Deploying stands atomscan down

Every Linux, FreeBSD and Windows deploy disables and stops scan's services
before it installs postdoc. The macOS deploy does not look for scan: there
are no scan installs on macOS to stand down. `make rollout` inherits this because it runs the same
`make deploy-worker` / `make deploy-server` on each host, and so does a deploy
run by hand.

| Platform | Stood down | How |
| --- | --- | --- |
| Linux | `scan-worker.service`, `scan-server.service`, `scan.service`, `scan-idle.service`, `ascan-worker.service` | `systemctl disable`, `stop`, then remove local unit files |
| FreeBSD | `scan-worker`, `scan-server`, `scan`, `scan-idle`, `ascan-worker` | `sysrc *_enable=NO`, `service onestop`, then remove rc.d scripts |
| Windows | `scan-worker` | `Set-Service -StartupType Disabled` then `nssm stop` |

Windows has one service because scan has no Windows server. Unix deployment
also handles `ascan-worker`, the worker's pre-rename name, and server aliases
and companions that may remain from older installs.

They cannot share a host. Each sizes its memory ceiling against the whole
machine and each runs at nice -20, so a box running both carries two analysis
daemons that each believe they own it. They claim from the same queue and reach
the same memory ceiling together, which is how a host that survived either one
alone gets OOM-killed running the pair.

Three details carry the weight:

**Scan stops before postdoc starts.** The overlap is the dangerous window. The
gap is not, because hopper re-leases anything left unfinished.

**It is a hard gate.** If a scan service will not stop, the deploy dies rather
than starting postdoc beside it, which would produce exactly the collision the
step exists to prevent.

On FreeBSD and Windows that check reaches past the service, because on both a
stop can leave an `atomscan` process behind. FreeBSD's `daemon(8)` pidfile names
the supervisor, not the child it forked, so a stop that times out leaves the
analysis process running and still holding leases. On Windows nssm kills the
tree it supervises, but a worker started by hand or orphaned by an earlier crash
sits outside it. Both reap the straggler the way scan's own uninstaller does —
FreeBSD by process name, Windows by command line so an interactive `atomscan
scan` is untouched — and only on a host where a scan service was actually stood
down. An `atomscan` someone is running by hand elsewhere is left alone.

**Legacy services stay retired.** Linux deployment also removes their unit
files or symlinks from `/etc/systemd/system`, including disabled or static
units. Vendor unit files stay installed but disabled. Scan binaries and data
are retained. FreeBSD removes the corresponding scripts from
`/usr/local/etc/rc.d` after confirming their supervisors and leftover atomscan
processes stopped. Windows keeps the service registered with startup disabled.

This happens on every deploy path on those platforms, including the one the
rollout drives, so there is no way to install postdoc on such a host and leave
scan running beside it.

## Memory

postdoc resolves its own ceiling and sheds work when it reaches it: 85% of
RAM, or of the cgroup limit when one is lower. A server with 8 GiB or less
keeps 512 MiB back instead. The Linux server unit sets
`MemoryMax=min(80% RAM, 128 GiB)` as a hard backstop and `MemoryLow` to half
that allowance. Explicit `MEMORY_MAX`/`MEMORY_LOW` overrides are supported.
Standalone workers default to 80% RAM without a reclaim-protected floor.
Under either unit the cgroup limit is `MemoryMax`, so the ceiling is 85% of
it. The two are layered on purpose: a soft gate that refuses new work first,
a kernel kill above it that a `Restart=always` recovers from.

**One consequence worth a decision.** Scan passed `--max-rss-gb -1` under
systemd to turn the soft gate off entirely, reasoning that in-process
throttling "would only turn a leak into a paused worker instead of a restart".
That is real: a genuine leak now parks postdoc at its ceiling rather than
growing to `MemoryMax` and being restarted, and nothing here notices a parked
worker. If that
trade is wrong, `--max-rss-gb -1` restores scan's behaviour — but it should be
set explicitly with `MAX_RSS_GB=-1 make deploy-server`.

## The unit

`scripts/deploy.sh` owns the systemd unit, including `MemoryMax`/`MemoryLow`,
`OOMScoreAdjust=-900` with
`ManagedOOMPreference=avoid`, `Nice=-20` applied before the privilege drop so
analysis children inherit it, `CPUWeight`/`IOWeight` at maximum but
deliberately *not* realtime — a CPU-bound analysis at realtime priority can
starve sshd and lock the box out. Plus the sandbox: an empty capability
bounding set, `SystemCallFilter=@system-service`, `ProtectSystem=strict`.

The Linux companion keeps its kernel freeze/thaw behavior. With the deployed
resource policy, the server moves into a foreground leaf and enables delegated
CPU, IO, and memory controllers. The idle leaf gets CPU/IO weights of 1,
nice 19, idle IO scheduling, no memory protection, and its own `memory.max`.
The idle ceiling defaults to half the unit allowance; `IDLE_MEMORY_MAX` may
lower it. A tighter systemd drop-in also lowers that ceiling. An idle OOM
kills the idle group and the server supervisor restarts it.

Both leaves remain inside the unit's total memory budget. This deliberately
retains Postdoc's supervised companion and immediate freezing rather than
reintroducing Scan's independent idle service. `IDLE` also controls the child
worker's actual concurrency. Delegation is needed for server idle work;
`ProtectControlGroups` allows that delegated subtree while protecting the rest
of the hierarchy.

## What the process itself carries

Not deployment configuration, but the reason a deployment behaves. postdoc
declares the same jemalloc allocator as atomscan, configured from the same
`cleave::JEMALLOC_CONF` string, and routes tree-sitter's C allocator through
it. It calls `scan::runtime::install()` first thing in `main` for the signal
mask, the ptrace permission and the environment the analysis crates read.

Running this workload on the system allocator is not a small difference.
Rayon workers convoy on the process heap and freed pages are retained rather
than returned. A worker whose memory behaviour diverges from the one the fleet
was sized against is a worker that gets OOM-killed on a host the old one
survived.

## Rollout

`make rollout` redeploys the fleet in three phases. `DRY_RUN=1` prints the
plan and stops; `HOSTS="a b c"` skips discovery.

Ordering is the point:

1. **Hopper, and it is a hard gate.** If the queue does not come back, no
   worker or server is touched. A fleet redeployed against a dead queue is a
   fleet that claims nothing and looks fine doing it.
2. **Workers, all at once.** Losing some of them costs throughput and nothing
   else. Authentication is serialized and the deploys are not, which is what
   SSH multiplexing buys: one touch of a hardware key per host, not per
   command.
3. **Servers, one at a time, each gated before the next.** They answer live
   traffic. `BATCH=1` deploys them all at once, the way workers go, and checks
   each one's health afterwards; an unhealthy server is reported, not a reason
   to stop.

**Discovery** reads hopper's `workers` table for anything that checked in
within `DAYS`. A server is told from a worker by the `-idle` suffix its
embedded companion worker registers under — the server spawns it via
`current_exe`, so a postdoc server's idle worker is a postdoc worker and the
convention carries. The host running the rollout is always skipped; it would
be cutting the connection driving it.

**What runs on a host is decided by what is installed there**, not by the
roster: `/etc/systemd/system/postdoc-worker.service`,
`/usr/local/etc/rc.d/postdoc_worker`, and the server equivalents. A host can
be reimaged or repurposed between check-ins, and the unit on disk is the only
thing that knows what it is now.

Windows keeps no unit file, so the service manager is asked instead:
`sc.exe query postdoc-worker`. Worker only, the way scan's rollout has it,
since scan has no Windows server to have modelled one on. A Windows host needs
an ssh server and a POSIX `sh` for the rollout to drive it, which is the same
thing scan's rollout assumes.

It also needs that ssh session to be elevated, because registering a service
and writing under `Program Files` both require it. `deploy-windows.ps1` refuses
with `run this from an elevated prompt` rather than half-installing, so a host
whose session is not elevated shows up as FAILED with that line in the summary's
log tail. It does not self-elevate: `Start-Process -Verb RunAs` needs an
interactive desktop and would hang an ssh session waiting for a consent dialog
nobody can see.

Saved settings preserve each host's Hopper URLs, LLM configuration, and explicit runtime overrides. Older installs recover Hopper URLs from their service rather than from the roster. On
Windows that means `nssm get postdoc-worker AppParameters`, whose answer is
UTF-16 and has its NULs stripped before anything tries to tokenize it.

**The health gate asks two questions**, not one. `/_/health` answering `ok`
proves the port is bound and the server ready; a small `uptime_secs` on
`/_/stats` proves it is the *new* process answering. `/_/stats` needs the
token, which the probe reads from `SCAN_TOKEN_FILE` or `~/.tok/scan` on the
host — the same file the deploy installs from. A server that failed to restart answers happily with the old
binary, and that is exactly the failure worth catching before touching the
next one.

Each host gets a timeout with a killer subshell, so one wedged deploy cannot
hold the rollout. The summary table exits non-zero if any host is not `ok`.

**Not carried over** from scan's version: the Steam Deck binary push, the
ad-hoc macOS launch, and the beamline pinned-query check that asks a known
coordinate for a known verdict after a rollout. That last one is a genuinely
good end-to-end proof and is worth adding back if you want it.

## Server hardening

```sh
ssh HOST sh -s < scripts/harden-server.sh                               # stage 1
ssh -p 32022 -o ControlPath=none HOST sh -s < scripts/harden-server.sh  # stage 2
```

`scripts/harden-server.sh` hardens a Debian, Ubuntu or Fedora host in two
ways. It locks sshd down to public keys on port 32022, and it keeps every
package up to date. Each run does the SSH stage first, so that change is in
place before an update can start a reboot, then sets up updates. Both stages
set up updates, and rerunning them changes nothing.

### SSH

This remediates pentest finding ATD-01-006, where scanner origins offered
password authentication. The SSH part runs in two stages, one per run:

1. **Over the usual port.** Opens tcp/32022 in SELinux (`ssh_port_t`) and in
   firewalld or ufw, whichever is active, and adds a second listener that
   accepts keys and nothing else. Port 22 behaves exactly as before.
2. **Over port 32022**, on a fresh connection (`ControlPath=none` keeps a
   multiplexed port-22 session from being reused). That login is the proof
   that a key works for that account through sshd, SELinux and every firewall
   in the path. Only then does the script close port 22, remove the firewall's
   ssh rule, and make `AuthenticationMethods publickey` global. It also turns
   off what rollout never uses: `AllowUsers` admits only the account that ran
   stage 2 (root, or `client_8815_N` on the hosts that log in that way), which
   shuts out the image's default user and its provider-injected keys;
   `DisableForwarding yes` ends agent, TCP, X11 and socket forwarding; and
   `PermitUserRC no` stops `~/.ssh/rc` from running at login. Rollout's
   multiplexed sessions are not forwarding and keep working. The script will
   not run this stage from a session on any other port, and a later run from
   elsewhere leaves a finished host's drop-in alone.

Any failure leaves port 22 open. Both stages are idempotent, and the script
never undoes stage 2, so fix the cause and run it again. A firewall the script
cannot see, such as the provider's, makes the second connection time out.
Either open tcp/32022 there, or pick a port that firewall already admits and
pass it as `SSH_PORT` on both runs:

```sh
ssh HOST SSH_PORT=8447 sh -s < scripts/harden-server.sh
ssh -p 8447 -o ControlPath=none HOST SSH_PORT=8447 sh -s < scripts/harden-server.sh
```

A port that answers "connection refused" from outside, rather than timing out,
is getting through. Once stage 2 is done, add `Port 32022`, or your
`SSH_PORT`, to that host's entry in `~/.ssh/config`. Running stage 2 again as
a different account moves `AllowUsers` to that account, so log in as the same
one.

Everything lives in `/etc/ssh/sshd_config.d/00-atomdrift-hardening.conf`. It
sorts ahead of the distribution's drop-ins, and sshd keeps the first value it
reads, which matters on Ubuntu, where cloud-init's `50-cloud-init.conf` enables
passwords. Each change must pass `sshd -t`, then show the intended ports and
auth methods in `sshd -T` for both the login user and root. After the reload,
sshd must be listening on every intended port. Otherwise the previous drop-in
is restored. Ubuntu 24.04 listens through `ssh.socket`, so the script restarts
the socket there; sessions survive the restart.

The script needs systemd and root or sudo. It reads `SSH_CONNECTION` before it
elevates, so run it as `sh`, not under `sudo`: sudo hides the session's port and
the script would only ever repeat stage 1. Restricting ingress to management
networks, the finding's other recommendation, is a provider firewall change
and is not done here.

### Updates

Packages update hourly, and the host reboots when an update needs it. 7-Zip,
UPX and innoextract come from distribution packages (`deploy-deps.sh`), so
their security fixes arrive this way too, without a deploy. Pentest finding
ATD-01-003 concerned outdated 7-Zip builds.

Each run refreshes package metadata first, then installs every stable update:

- **Debian and Ubuntu:** `unattended-upgrades` over the security and
  `-updates` pockets. `APT::Periodic::Unattended-Upgrade "always"` lets the
  timer set the pace; otherwise `apt.systemd.daily` skips any run within a day
  of the last. `needrestart` restarts services still running a replaced
  library, such as OpenSSL or glibc, and a new kernel reboots the host at the
  end of the run.
- **Fedora:** dnf automatic (`dnf5-plugin-automatic` on Fedora 41 and later)
  installs every update, because Fedora's security tagging is unreliable. With
  `reboot = when-needed`, the host reboots five minutes after dnf says an
  update needs it.

Each host runs at its own minute past the hour, from a hash of its hostname,
so servers reboot minutes apart, not together. The script prints the minute.
Moving a timer's schedule can make it fire right away, so the first update,
and a reboot, may follow within minutes of running the script. On apt hosts
the script also sets `DPkg::Lock::Timeout "300"`, so a rollout's
`apt-get install` waits out an upgrade instead of failing on the dpkg lock.

## Other platforms

**Dropped.** Bastille jails, Alpine and OpenBSD cron, OmniOS SMF and
Debian-over-SSH are all dropped. Scan carries deploy paths for them; postdoc
supports Linux, FreeBSD, macOS and Windows and nothing else.

The service names still differ — `postdoc` and `postdoc-worker` against scan's
`scan` and `scan-worker` — but they no longer coexist. See
[Deploying stands atomscan down](#deploying-stands-atomscan-down).
