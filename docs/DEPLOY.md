# Deploying postdoc

```sh
make deploy-worker                 # install and start a worker on this host
make deploy-server                 # install and start a server on this host
make deploy-server HOPPER=none     # a server without hopper
make rollout                       # redeploy the fleet
```

Run a deploy on the host it is for, as your usual user. The build runs as
you. Installation and service management use `doas`, or `sudo` when `doas`
is unavailable; neither is needed when you are already root. On macOS only
`sudo` is used. On Windows, run from an elevated prompt.

`make` picks the platform. Nothing else is supported, and the Makefile says
so rather than guessing.

| Platform | Supervision | Script | Services |
| --- | --- | --- | --- |
| Linux | systemd | `scripts/deploy.sh` | `postdoc.service`, `postdoc-worker.service` |
| FreeBSD | rc.d + daemon(8) | `scripts/deploy-freebsd.sh` | `postdoc`, `postdoc_worker` |
| macOS | launchd | `scripts/deploy-macos.sh` | `dev.atomdrift.postdoc`, `dev.atomdrift.postdoc-worker` |
| Windows | NSSM | `scripts/deploy-windows.ps1` | `postdoc`, `postdoc-worker` |

The defaults for `HOPPER` and `LLM` name Atomdrift's own hosts. Anyone else
sets both; see [Settings](#settings).

## What a deploy does

1. **Pulls.** `git pull --ff-only`, so a host installs what is upstream. A
   checkout that has diverged stops the deploy instead of being merged.
   `PULL=0` skips the pull; `make rollout` passes it, having already fetched
   and reset each host's checkout to upstream.
2. **Builds** the release binary. Linux and FreeBSD install missing build
   tools first. Rustup installs a missing Rust toolchain in your home, and
   updates one that is too old, selecting stable for this build without
   changing your default toolchain.
3. **Checks before it touches a service.** Credentials must be present and
   nonblank, and the [runtime tools](#runtime-prerequisites) present or
   installable. A failure here leaves the running services alone.
4. **Stops atomscan.** See [Replacing atomscan](#replacing-atomscan).
5. **Installs** the service account, the binary, the credentials, the
   saved settings and, when `SCANNERS` names any, the
   [third-party scanners](#third-party-scanners).
6. **Starts the service, if anything changed.** The binary, the unit or rc.d
   script, the credentials and the saved settings are compared with what is
   installed. An unchanged deploy leaves a running service alone. A rotated
   credential restarts it.
7. **Waits for proof.** A running process does not count as a successful
   deploy.
   - A server must answer its authenticated API and, on Unix when idle work
     is enabled, have a running idle worker. `HEALTH_WAIT` is the timeout,
     300 seconds by default.
   - systemd waits for the executable to start, so a bad working directory
     or binary fails the deploy rather than a later restart loop.
   - A Linux worker must stay active for five continuous seconds. A macOS
     worker deploy fails if launchd restarts the job in its first five
     seconds. Neither verifies that a job completed.

## Settings

Settings are make variables: `make deploy-server BIND=0.0.0.0:49999`. An
omitted setting keeps the binary's default.

| Setting | Default | Meaning |
| --- | --- | --- |
| `HOPPER` | Atomdrift's primary | The primary hopper's addresses. `none` deploys a server without uploads, corpus lookups or idle work. See [Hopper](#hopper). |
| `HOPPER_REPLICA` | Atomdrift's replicas | Read-only replicas a server's lookups fall back to. |
| `URL` | | Overrides `HOPPER`. |
| `LLM` | Atomdrift's endpoints | The LLM endpoint chain. `LLM=` disables the LLM. See [LLM](#llm). |
| `LLM_MODEL` | | The model to ask for. Unset, postdoc takes what the endpoint serves. |
| `FEED` | `zero-day` | The rule feed: `zero-day` or `oss`. See [Rules](#rules). |
| `TRAITS_DIR` | | A rules tree on disk, in place of a feed. |
| `SCANNERS` | `clamav` | Third-party scanners to install and run. |
| `BIND` | `127.0.0.1:49999` | Server listen address. |
| `ALLOW_CIDR` | | Networks beyond loopback that may reach the server. |
| `WORKERS` | auto | Hardware-sized slots for [worker throughput](WORKERS.md) or [server latency](SERVER_API.md). |
| `IDLE` | half the request slots | A server's idle-worker slots. `IDLE=0` disables background claims. |
| `DATA_DIR` | | A worker's local sample tree, read in place of downloading. |
| `MAX_RSS_GB` | auto | postdoc's own memory ceiling. `-1` disables it. See [Memory](#memory). |
| `MEMORY_MAX`, `MEMORY_LOW`, `IDLE_MEMORY_MAX` | see [Memory](#memory) | Linux cgroup limits. |
| `NICE` | `-20` | Scheduling priority, on Linux and FreeBSD. |
| `HEALTH_WAIT` | `300` | Seconds a server may take to answer after a deploy. |
| `PULL` | `1` | `0` skips the `git pull`. |

Nonsecret settings are saved on the host, and a rollout reads them back
before it redeploys:

| Platform | Saved settings |
| --- | --- |
| Linux | `/etc/postdoc/serve.json`, `/etc/postdoc/worker.json` |
| FreeBSD, macOS | `/usr/local/etc/postdoc/` |
| Windows | `deploy-serve.json`, `deploy-worker.json` in the service state home |

A setting the Makefile defaults (`HOPPER`, `HOPPER_REPLICA`, `LLM`,
`LLM_MODEL`, `SCANNERS`) is saved only when you named it on the command
line or in the environment. A rollout therefore follows a changed default.
A named address is kept, `HOPPER=none` included; an explicit `URL=` on the
rollout overrides it.

Two cases cover older installs. A host without saved settings has its
literal flags recovered from the installed service. A host whose saved `LLM`
chain matches a former default is treated as if it had named none, and
takes today's default.

## Credentials

Each credential is a file. The deploy copies it into the service's home;
on Unix the copy is mode 0600 and owned by the service account. Secrets
stay out of the service's arguments, its environment and the saved
settings.

| Source | Override | Installed as | Needed |
| --- | --- | --- | --- |
| `~/.tok/hopper` | `HOPPER_TOKEN_FILE` | `<state>/.tok/hopper` | when the service calls hopper |
| `~/.tok/scan` | `SCAN_TOKEN_FILE` | `<state>/.tok/scan` | by a server |
| `~/.tok/rules` | `RULES_TOKEN_FILE` | see [Rules](#rules) | by the zero-day feed |
| `~/.tok/llm` | `LLM_TOKEN_FILE` | `<state>/.tok/llm` | when the LLM endpoint wants a key |
| `~/.tok/openrouter` | `OPENROUTER_TOKEN_FILE` | `<state>/.tok/openrouter` | when the chain names `openrouter` |

- **`hopper` and `scan` are different secrets.** `scan` is the API token
  clients present to a server; Beamline sends it as `SCAN_TOKEN`. It is
  passed to `serve --token-file`. `hopper` authenticates a worker or server
  to hopper. Keep them separate.
- **A missing source file reuses the installed credential.** A source file
  that exists but is blank fails the deploy. Without either, the deploy
  stops before it touches the service.
- **The LLM needs a key.** When the LLM is enabled, a Unix deploy requires a
  nonblank key for at least one endpoint in the chain before it changes any
  service. `LLM=` lifts the requirement. The deploy checks only that a key
  exists; the endpoint checks it when postdoc starts.
- **`SCAN_LLM_KEY`** in the environment supplies a key without a file: the
  OpenRouter key when the chain names `openrouter`, otherwise the LLM key.
- **Credentials migrate from scan.** On Unix, when neither your default
  token file nor an installed postdoc token exists, the deploy takes the
  token from the old `scan` account. An explicit override wins, and an
  installed postdoc token is never replaced this way.
- `TOKEN_FILE` remains a legacy alias for `HOPPER_TOKEN_FILE` on Unix.

## Rules

Every platform takes its rules from one of three sources:

| Setting            | Rules                                          | Token    |
|--------------------|------------------------------------------------|----------|
| (default)          | zero-day feed: `--feed zero-day`               | required |
| `FEED=oss`         | open-source feed: `--feed oss`                 | none     |
| `TRAITS_DIR=/path` | that tree, as `CLEAVE_TRAITS_DIR`; no `--feed` | none     |

`FEED` and `TRAITS_DIR` are exclusive. On Linux, `TRAITS_DIR` is
bind-mounted read-only, so a tree under `/home` is visible to the service.

The feed token is installed where cleave reads it:
`<state>/.config/atomdrift/isotope13-api.json` on Unix,
`<state>\AppData\Roaming\atomdrift\isotope13-api.json` on Windows.

Run by hand, postdoc defaults to the zero-day feed, or to `auto` when
`CLEAVE_TRAITS_DIR` is set. A missing or refused token stops it starting.
A token refused at a later renewal is logged at error level while the
installed rules go on serving. `postdoc login` signs an operator's own
account in. postdoc never asks OpenHash for a verdict, and refuses scan's
`--local` and `--offline`.

## Hopper

| Setting          | Default                                                                          | Used for |
|------------------|----------------------------------------------------------------------------------|----------|
| `HOPPER`         | `http://hopper-api:8081,http://10.9.8.10:8081,https://hops.atomdrift.net`        | every write; every read first |
| `HOPPER_REPLICA` | `http://hopper-api-ro:8081,http://10.9.8.149:8081,https://hops-ro.atomdrift.net` | a server's reads, when no primary answers |

Each list names one hopper several ways. At startup postdoc uses the first
address that answers in its role, and skips one that says it is the other.
When none answers, the last is used, so list the most widely reachable
last. Workers and a server's idle worker use only `HOPPER`.

## LLM

The LLM is configured through `SCAN_LLM`, the same way on every platform.
The deploy default is the two LAN GPUs, then the two routers:

    LLM=http://10.9.8.149:9000/v1,http://10.9.8.14:9000/v1,https://router.atomdrift.net/v1,https://router2.atomdrift.net/v1

`LLM=` disables the pass. `LLM=<chain>` replaces the endpoints. Every
request tries the chain in order. An endpoint that fails three times in a
row is skipped: for 60 s when it is down, for 10 s when it is shedding load
(408, 429, 503, or a timeout after connecting), so a saturated GPU takes
its traffic back once it drains.

## Runtime prerequisites

Workers and servers both need `upx`, `innoextract`, and one of `7z`, `7za`,
`7zz` or `7zr`. A tool that cannot be found fails the deploy, before
atomscan is stopped or the binary replaced.

- **Linux and FreeBSD** install missing tools with the host's package
  manager, through `doas` or `sudo`: apt, dnf/yum, zypper, pacman or xbps on
  Linux, pkg on FreeBSD.
- **macOS** uses Homebrew, as the deploying user.
- **Windows** only checks the service's inherited PATH. Install missing
  tools with Scoop, winget or another system installer first.

The installer tries current package names before older ones, and checks
again afterwards. It does not enable repositories or upgrade the system;
install an unavailable package by hand and retry. A tool already present
needs no package operation.

Unix services run with the PATH
`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`, and the
check uses the same one; on macOS Homebrew's `bin` and `sbin` come first.
A tool installed only in your home does not count. Restart the service
after installing tools on a running host: the analysis engines cache which
tools they found.

## Third-party scanners

postdoc can run ClamAV, malcontent and GuardDog on every artifact. **ClamAV is
required on deploys** (`SCANNERS=clamav` by default); malcontent and GuardDog
are opt-in.

`SCANNERS=clamav,guarddog` picks which. The deploy installs and starts
them, passes the list to the service as `--scanners`, and saves explicit
overrides for later rollouts. `make scanners` installs all three without
deploying. A scanner that already answers with current state is left alone.
Windows deploys install and manage ClamAV (over TCP loopback `127.0.0.1:3310`);
malcontent and GuardDog are Unix-only.

A deploy fails if a scanner it was asked for cannot be installed, does not
answer, or (for ClamAV) cannot bring its loaded signature database within
48 hours. The service checks each again every time it starts, and refuses to
start without one it was asked for. A unit or drop-in that omits `--scanners`
runs none.

| Scanner | Linux | FreeBSD | macOS | Windows |
| --- | --- | --- | --- | --- |
| ClamAV | the distro's clamd and freshclam packages (apt, dnf/yum, zypper, pacman; EPEL on RHEL), configured with a local socket and auto-updating freshclam, started with systemd | `clamav` from pkg, clamd and freshclam enabled in rc.conf | Homebrew's `clamav`, clamd started with `sudo brew services`, and a `dev.atomdrift.freshclam` LaunchDaemon for 4-hourly signature updates | `Cisco.ClamAV` via winget (or choco), configured on `127.0.0.1:3310` with NSSM-managed `clamav-clamd` and `clamav-freshclam` services |
| malcontent | built from source against yara-x (`scripts/build-malcontent.sh`; Go, Rust and cargo-c, ~12 minutes the first time) into `/usr/local/bin/mal` | the same | Homebrew's `malcontent` | — |
| GuardDog | a virtualenv in `/usr/local/lib/postdoc-guarddog` on Python 3.10–3.13 (`python3.13` is installed when no Python fits), linked into `/usr/local/bin` | the same, built against `yara` and `libgit2` from pkg and a stub for its sandbox library, which has no FreeBSD build (`scripts/nono-stub-wheel.py`); postdoc passes `--no-sandbox` there | the same, under Homebrew's prefix | — |

**ClamAV is configured, auto-updating, and verified fresh.**

- Both `clamd` and `freshclam` are installed if either is missing.
- Disabled sample configurations are enabled, a `LocalSocket` (mode 666) is
  set where none is, and `freshclam.conf` is configured with `DatabaseMirror`,
  `Checks 24`, and `NotifyClamd` pointing at `clamd.conf` so updates reload
  `clamd` automatically. The service user joins the socket's group when the
  package keeps the socket to one.
- The signature databases are fetched before clamd starts. clamd will not
  start without them, and loading them can take minutes.
- `StreamMaxLength`, `MaxFileSize` and `MaxScanSize` are raised to 1024M
  (`CLAMD_MAX`). Packages ship 25-100M. Past the limit clamd refuses the
  stream and the artifact goes unscanned by it, though postdoc accepts
  uploads up to 8 GiB. clamd is restarted when this changes them.
- The deploy waits until clamd answers `PING`, not merely until its socket
  exists: systemd may hold the socket while clamd loads its databases.
- The deploy queries clamd's `VERSION` to verify the loaded signature
  database is within 48 hours (`CLAMAV_MAX_DB_AGE_HOURS`). If it is older,
  the deploy runs `freshclam` and reloads `clamd`; if the database is still
  older than 48 hours, the deploy fails.
- On macOS, where Homebrew ships no freshclam service, the deploy installs
  and loads `/Library/LaunchDaemons/dev.atomdrift.freshclam.plist` to run
  `freshclam` every 4 hours.

**GuardDog stops at Python 3.13.** The `pygit2` it pins has no wheels for
3.14 or later, and building it there from source fails. The installer takes
the first Python in range: on macOS, Homebrew's `python3`, then
`python3.13` down to `python3.10`, installing `python@3.13` when none fits.

## Accounts and files

| Platform | Account | Service home and writable state |
| --- | --- | --- |
| Linux | `postdoc` | `/var/lib/atomdrift/postdoc` |
| FreeBSD | `postdoc` | `/var/db/atomdrift/postdoc` |
| macOS | `_postdoc`, hidden, UID/GID 400–499 | `/var/db/atomdrift/postdoc` |

On Unix the binary is installed as `~/bin/postdoc` in that home. The binary
and its `bin` directory stay root-owned: `root:root` on Linux, `root:wheel`
on FreeBSD and macOS. A redeploy replaces the binary by rename, so a
running service can be upgraded.

An existing account's home is honored. Linux resolves relocated state
storage and binds that home into the service sandbox, including a home
beneath `/home`. Other users' home directories remain hidden.

On Linux the deploy repairs traversal permissions on the shared
`/var/lib/atomdrift` directory, which older scan installs may leave at
`0750`. It keeps that directory's ownership and read/write permissions. The
postdoc home stays private at `0750`. Custom home ancestors are left alone.

## Memory

Two limits are layered on purpose: a soft gate that refuses new work
first, and a kernel kill above it that `Restart=always` recovers from.

- **The soft gate is postdoc's own.** It sheds work at 85% of RAM, or of
  the cgroup limit when one is lower. A server with 8 GiB or less keeps
  512 MiB back instead.
- **The hard limit is the Linux unit's.** A server gets
  `MemoryMax=min(80% RAM, 128 GiB)` and `MemoryLow` at half that. A
  standalone worker gets 80% of RAM and no reclaim-protected floor.
  `MEMORY_MAX` and `MEMORY_LOW` override both.

Under either unit the cgroup limit is `MemoryMax`, so the soft gate sits at
85% of it.

**One consequence worth a decision.** Scan passed `--max-rss-gb -1` under
systemd to turn the soft gate off entirely, reasoning that in-process
throttling "would only turn a leak into a paused worker instead of a
restart". That is real: a genuine leak now parks postdoc at its ceiling
rather than growing to `MemoryMax` and being restarted, and nothing here
notices a parked worker. If that trade is wrong, `--max-rss-gb -1` restores
scan's behaviour, but set it explicitly: `MAX_RSS_GB=-1 make deploy-server`.

## Linux: the systemd unit

`scripts/deploy.sh` owns the unit.

- **Sandbox.** An empty capability bounding set,
  `SystemCallFilter=@system-service`, `ProtectSystem=strict`.
- **Memory.** `MemoryMax` and `MemoryLow`, as above, with
  `OOMScoreAdjust=-900` and `ManagedOOMPreference=avoid`.
- **Priority.** `Nice=-20`, applied before the privilege drop so analysis
  children inherit it, and `CPUWeight`/`IOWeight` at maximum. Deliberately
  *not* realtime: a CPU-bound analysis at realtime priority can starve sshd
  and lock the box out.
- **Limits and diagnostics.** `LimitNOFILE=1048576` and `RUST_BACKTRACE=1`.

The deploy refuses a host whose systemd drop-in overrides `ExecStart` or a
memory limit, because the drop-in would outrank the deployed flags. Pass
the values as settings and remove those lines from the drop-in.

**The idle worker.** A server's idle worker is a supervised child that the
kernel freezes and thaws, not an independent service as scan's was. The
server moves into a foreground cgroup leaf and enables the delegated CPU,
IO and memory controllers; idle work needs that delegation. The idle leaf
gets CPU and IO weights of 1, nice 19, idle IO scheduling, no memory
protection, and its own `memory.max`: half the unit's allowance by default,
lower with `IDLE_MEMORY_MAX` or a tighter drop-in. An idle OOM kills the
idle group, and the server restarts it. Both leaves stay inside the unit's
total memory budget. `IDLE` also sets the child's concurrency.
`ProtectControlGroups` allows the delegated subtree while protecting the
rest of the hierarchy.

## macOS

macOS has no cgroups, so the job has no memory ceiling beyond postdoc's own
soft gate.

- It logs to `/var/log/postdoc-worker.log` or `/var/log/postdoc.log`,
  readable by the `admin` group. Like FreeBSD's log, it is not rotated.
- `TMPDIR` is `~/tmp` in the service home, because periodic(8) sweeps
  `/tmp`.
- launchd's 256-descriptor default is raised to 65536.
- Stop it with `sudo launchctl bootout system/dev.atomdrift.postdoc-worker`.

## FreeBSD

**The allocator is tuned in the rc.d script.** FreeBSD runs on libc's
jemalloc rather than the one linked into the binary, so the script sets
`MALLOC_CONF=dirty_decay_ms:1000,muzzy_decay_ms:0,abort_conf:true,junk:false`,
injected through `/usr/bin/env` so it survives `daemon(8)`'s user switch
and `login.conf` filtering. Two of those values carry measurements:

- Adding `background_thread:true` wedges the process. libc's jemalloc is
  built without `JEMALLOC_BACKGROUND_THREAD`, init fails late enough to
  leave `malloc_initialized()` false forever, and every allocation then
  serializes on the global init lock. Measured: a 128-core host at 14-28
  cores busy with zero completions for 14h27m.
- `junk:false` turns off fill-on-malloc and fill-on-free, worth 20% and
  2 GiB of peak RSS.

**The nice value is applied twice.** `daemon(8) -u` switches user with
`setusercontext(3)`, which applies the login class's priority, 0, after
rc's `nice(1)` has run. The supervisor keeps the value and the child it
forks does not. The rc.d script re-applies it to the child with an absolute
`renice`, not `renice -n`, which on FreeBSD is an increment and would
compound on every restart.

FreeBSD uses `protect(1)` for `P_PROTECTED` where Linux uses
`OOMScoreAdjust`. An explicit `LLM=` is saved, so a previous endpoint can
be turned off.

## Windows

The deploy must run elevated: registering a service and writing under
`Program Files` both require it. `deploy-windows.ps1` refuses with `run this
from an elevated prompt` rather than half-installing. It does not
self-elevate: `Start-Process -Verb RunAs` needs an interactive desktop and
would hang an ssh session waiting for a consent dialog nobody can see.

The deploy reads `LLM` and `LLM_MODEL` as the Unix deploys do.

postdoc links mimalloc on Windows, where there is no jemalloc, and routes
tree-sitter's C allocator through it. The CRT heap measured 12% exclusive
with rayon workers convoying on it, which is the contention jemalloc is
chosen to avoid elsewhere.

## Replacing atomscan

Every Linux, FreeBSD and Windows deploy disables and stops scan's services
before it installs postdoc. A deploy run by hand does, and so does
`make rollout`, which runs the same `make deploy-worker` and
`make deploy-server` on each host. The macOS deploy does not look for scan:
there are no scan installs on macOS to stand down.

| Platform | Stood down | How |
| --- | --- | --- |
| Linux | `scan-worker.service`, `scan-server.service`, `scan.service`, `scan-idle.service`, `ascan-worker.service` | `systemctl disable`, `stop`, then remove local unit files |
| FreeBSD | `scan-worker`, `scan-server`, `scan`, `scan-idle`, `ascan-worker` | `sysrc *_enable=NO`, `service onestop`, then remove rc.d scripts |
| Windows | `scan-worker` | `Set-Service -StartupType Disabled` then `nssm stop` |

Windows has one service because scan has no Windows server. `ascan-worker`
is the worker's name before a rename; the other Unix entries are server
aliases and companions that older installs may have left.

**The two cannot share a host.** Each sizes its memory ceiling against the
whole machine and each runs at nice -20, so a box running both carries two
analysis daemons that each believe they own it. They claim from the same
queue and reach the same memory ceiling together, which is how a host that
survived either one alone gets OOM-killed running the pair.

Three details carry the weight:

- **Scan stops before postdoc starts.** The overlap is the dangerous
  window. The gap is not, because hopper re-leases anything left
  unfinished.
- **It is a hard gate.** If a scan service will not stop, the deploy dies
  rather than starting postdoc beside it.
- **Legacy services stay retired.** Linux removes their unit files or
  symlinks from `/etc/systemd/system`, including disabled or static units;
  vendor unit files stay installed but disabled. FreeBSD removes the
  scripts from `/usr/local/etc/rc.d` once their supervisors and leftover
  atomscan processes have stopped. Windows keeps the service registered
  with startup disabled. Scan's binaries and data are kept.

On FreeBSD and Windows the check reaches past the service, because on both
a stop can leave an `atomscan` process behind. FreeBSD's `daemon(8)`
pidfile names the supervisor, not the child it forked, so a stop that times
out leaves the analysis process running and still holding leases. On
Windows nssm kills the tree it supervises, but a worker started by hand or
orphaned by an earlier crash sits outside it. Both reap the straggler the
way scan's own uninstaller does: FreeBSD by process name, Windows by
command line so an interactive `atomscan scan` is untouched. They do so
only on a host where a scan service was actually stood down. An `atomscan`
someone is running by hand elsewhere is left alone.

## Rollout

`make rollout` redeploys the fleet in three phases. `DRY_RUN=1` prints the
plan and stops. `HOSTS="a b c"` skips discovery.

Ordering is the point:

1. **Hopper, and it is a hard gate.** Rollout connects to `HOPPER_NODE`,
   updates `$HOME/hopper`, runs `make deploy` (`gmake` on FreeBSD), and
   checks `HOPPER_HEALTH`. If the queue does not connect, deploy or become
   ready, no worker or server is touched. A fleet redeployed against a dead
   queue is a fleet that claims nothing and looks fine doing it.
2. **Workers, all at once.** Losing some of them costs throughput and
   nothing else. Authentication is serialized and the deploys are not,
   which is what SSH multiplexing buys: one touch of a hardware key per
   host, not per command.
3. **Servers, one at a time, each gated before the next.** They answer live
   traffic. `BATCH=1` deploys them all at once, the way workers go, and
   checks each one's health afterwards; an unhealthy server is reported,
   not a reason to stop.

| Setting | Default | Meaning |
| --- | --- | --- |
| `HOSTS` | | Hosts to deploy, skipping discovery. |
| `SKIP` | | Hosts to leave alone. |
| `PHASES` | `hopper workers servers` | Which phases run. `PHASES="workers servers"` skips the queue. |
| `BATCH` | `0` | `1` deploys every server at once. |
| `DAYS` | `2` | How far back a check-in still counts. |
| `HOPPER_NODE` | `10.9.8.10` | The ssh host for hopper. |
| `HOPPER_HEALTH` | `http://127.0.0.1:8081/_/ready` | Hopper's health URL, on that host. |
| `HOPPER_DASH` | `http://$HOPPER_NODE:8082` | Hopper's dashboard; its `/workers.json` is the roster. |
| `URL` | | A hopper address for every host, over each host's own. |
| `STEAM_DIR` | `../sneaky-steam` | The checkout the Steam Deck is deployed from. Without one, the deck is left out. |
| `TOKENS` | `rules llm` | `~/.tok` files pushed to each host. Empty for none. |
| `MIN_FREE_GB` | `20` | Free disk a host must have before it is built on. |
| `TIMEOUT` | `1800` | Seconds before a wedged deploy is cut loose, counting its second try. |
| `HEALTH_ADDR` | `127.0.0.1:49999` | Where a server answers `/_/health`. |
| `HEALTH_WAIT` | `300` | Seconds a server may take to come back. |
| `HEALTH_UPTIME` | `600` | Largest `uptime_secs` still counted as a restart. |
| `DRY_RUN` | | Set to print the plan and stop. |
| `TRACE` | | Set to run under `set -x`. |

**Discovery** reads hopper's roster for anything that checked in within
`DAYS`. A server is told from a worker by the `-idle` suffix its idle
worker registers under: the server spawns that worker from its own binary,
so the convention carries over from scan. A server also uploads its own
results under its plain hostname, so any `-idle` check-in within `DAYS`
makes the host a server, even when the plain name was seen more recently.
The host running the rollout is always skipped; it would be cutting the
connection driving it.

**The Steam Deck** has no postdoc checkout and no system service, so rollout
runs `make deploy` in `STEAM_DIR` for it instead, which builds postdoc on
another host and installs it on the deck. It goes out with the workers even
when hopper has not seen it within `DAYS`, because its worker stops whenever
somebody is playing. `SKIP=steamdeck` leaves it alone, and `HOSTS=steamdeck`
deploys nothing else.

**What runs on a host is decided by what is installed there**, not by the
roster: `/etc/systemd/system/postdoc-worker.service`,
`/usr/local/etc/rc.d/postdoc_worker`, and the server equivalents. A host
can be reimaged or repurposed between check-ins, and the unit on disk is
the only thing that knows what it is now. Windows keeps no unit file, so
the service manager is asked instead: `sc.exe query postdoc-worker`.
Rollout drives Windows workers only.

**Each host keeps its settings.** Rollout reads the host's saved settings:
hopper addresses, LLM configuration and explicit overrides. An older
install has its hopper address recovered from the service itself. On
Windows that is `nssm get postdoc-worker AppParameters`, whose answer is
UTF-16 and has its NULs stripped before anything tokenizes it.

**Credentials go out with the code.** Secrets are not in the saved
settings. Rollout copies each token named in `TOKENS` from your `~/.tok` to
the deploying user's `~/.tok` on every postdoc host, over the ssh session's
stdin, just before that host deploys. The deploy then installs it for the
service and restarts the service if it changed. A token with no local file
is skipped, and the host keeps the one it has. A blank token stops the
rollout before any host is touched. Hopper is sent none.

**The health gate asks two questions.** `/_/health` answering `ok` proves
the port is bound and the server ready. A small `uptime_secs` on `/_/stats`
proves it is the *new* process answering. `/_/stats` needs the token, which
the probe reads from `SCAN_TOKEN_FILE` or `~/.tok/scan` on the host, the
same file the deploy installs from. A server that failed to restart answers
happily with the old binary, and that is exactly the failure worth catching
before touching the next one.

A `make deploy-worker` or `make deploy-server` that fails is run once more
in the same session, as is the Steam Deck's `make deploy`; the host is
reported as `ok, on the second try` or `FAILED`. Hopper's own deploy is not
retried.

Each host gets a timeout with a killer subshell, so one wedged deploy
cannot hold the rollout. The summary table exits non-zero if any host is
not `ok`.

**Windows hosts** need an ssh server, a POSIX `sh`, and an elevated ssh
session. One whose session is not elevated shows up as FAILED, with `run
this from an elevated prompt` in the summary's log tail.

**Not carried over** from scan's rollout: the
ad-hoc macOS launch, and the beamline pinned-query check that asks a known
coordinate for a known verdict after a rollout. That last one is a good
end-to-end proof and is worth adding back.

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

## Testing the deploy scripts

`make test-deploy` runs the prerequisite, Unix deployment and fake-ssh
rollout regressions with mock package managers. When `pwsh` is installed it
also runs mocked Windows deployments. The tests install no software, change
no host services and roll out to no remote fleet. They cover unchanged
redeploys, token rotation, empty-token rejection, settings preservation,
paths with spaces, and the failed-hopper gate. Validating the FreeBSD,
macOS and Windows service managers themselves still requires those hosts.

`cargo test --locked --test llm_failover` exercises model discovery,
authentication and ordered failover against local HTTP servers. To test
each real endpoint with your own credentials, run
`cargo test --locked --test llm_failover live_ -- --ignored --nocapture`.
The live tests send a small completion request to each endpoint, OpenRouter
included.

## Design notes

### The binary owns its defaults

A deploy passes the hopper address and the rule feed, and installs
credentials as files:

```
worker   worker --feed zero-day --url <hopper> --nice 0
serve    serve --feed zero-day --token-file <state>/.tok/scan [--hopper <hopper> [--hopper-replica <replica>]]
```

A Unix deploy passes `--nice 0`, so the worker keeps the priority its
supervisor gave it. Everything else — slot count, memory ceiling, bind address, body
limit, analysis timeout, follow policy, operating point — is postdoc's own
default, stated once in the binary and visible from `postdoc <mode> --help`.
A setting you name is the only other thing that reaches the command line.

This is deliberate, and it is the thing scan's deployment got wrong. There,
the same setting was written in the Makefile, in a shell variable, in a
systemd unit and in the binary, with different values on different
platforms. `--max-rss-gb` alone was `-1` under systemd, `0` on FreeBSD, and
unset on macOS and Windows, each for a defensible reason that nobody could
see from any one of those places. A default stated in four places is a
default that disagrees with itself, and the disagreement surfaces as one
host behaving unlike its neighbour.

The same rule applies inside the binary: `--workers` and `--max-rss-gb`
apply to both modes, so they are declared once and shared.

### The platforms are treated alike

Same flags, same defaults, same behaviour. Scan diverged on three:
`--interpret` was passed everywhere except FreeBSD, `--max-rss-gb` took a
different value per platform, and `--hopper` came from `rc.conf` on FreeBSD
but `ExecStart` on Linux.

postdoc drops the divergence. The LLM is configured through `SCAN_LLM`,
which works identically everywhere, so `--interpret` — already deprecated
in favour of `--llm` — is never passed. Only supervision differs, because
systemd, rc.d, launchd and NSSM are different things.

### The allocator

postdoc declares the same jemalloc allocator as atomscan, configured from
the same `cleave::JEMALLOC_CONF` string, and routes tree-sitter's C
allocator through it. It calls `scan::runtime::install()` first thing in
`main` for the signal mask, the ptrace permission and the environment the
analysis crates read.

Running this workload on the system allocator is not a small difference.
Rayon workers convoy on the process heap and freed pages are retained
rather than returned. A worker whose memory behaviour diverges from the one
the fleet was sized against is a worker that gets OOM-killed on a host the
old one survived.

### Platforms scan had and postdoc does not

Bastille jails, Alpine and OpenBSD cron, OmniOS SMF and Debian-over-SSH are
dropped. Scan carries deploy paths for them; postdoc supports Linux,
FreeBSD, macOS and Windows and nothing else.
