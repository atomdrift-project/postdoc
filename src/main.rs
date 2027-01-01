//! postdoc — worker and server coordination for the Atomdrift analysis fleet.
//!
//! Two modes. `worker` claims artifacts from hopper, judges them, and posts
//! results back. `serve` answers beamline. Both are long-lived daemons; there
//! is no one-shot analysis mode, which `atomscan` already supplies.
//! `iter-files` tells hopper which of the files new to its sample tree
//! are samples, so the master runs one binary rather than postdoc and cleave.

/// jemalloc, plus the compile-time tuning it reads at initialization.
///
/// A `#[global_allocator]` static has to be declared in the binary crate, so
/// this cannot live in a library and every binary running cleave's analysis
/// declares its own. The tuning string does not: it is
/// [`cleave::JEMALLOC_CONF`], shared with `atomscan`, so the two allocate
/// alike. See that constant for what each option buys.
///
/// Running this workload on the system allocator is not a small difference.
/// Rayon workers convoy on the process heap, and on macOS the default
/// small-object zone retains freed pages — measured at ~0.8 GB still held at a
/// peak. A worker whose memory behaviour diverges from the one the fleet was
/// sized against is a worker that gets OOM-killed on a host the old one
/// survived.
///
/// Allocator and configuration share one `cfg` so they cannot drift apart: a
/// build that swaps in the system allocator must not leave a
/// `_rjem_malloc_conf` symbol behind, and one that uses jemalloc must never be
/// left unconfigured. On the excluded targets this crate uses the system
/// allocator; on FreeBSD that *is* jemalloc, but it reads the unprefixed
/// `MALLOC_CONF`, so this symbol would not reach it anyway.
#[cfg(all(
    unix,
    not(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "illumos",
        target_os = "solaris",
    ))
))]
// A binary that owns its process has to configure the allocator, and that is
// unsafe by construction. Scoped here rather than relaxed crate-wide: no other
// module in postdoc has any business writing unsafe.
#[allow(unsafe_code)]
mod jemalloc {
    #[global_allocator]
    static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

    /// A `Sync` wrapper so a raw `*const c_char` can live in a static;
    /// jemalloc reads the pointer, it is never written after link time.
    #[repr(transparent)]
    struct SyncPtr(*const std::os::raw::c_char);
    // SAFETY: the pointer targets a NUL-terminated 'static CStr and is never
    // mutated, so sharing it across threads is sound.
    unsafe impl Sync for SyncPtr {}

    #[allow(non_upper_case_globals)]
    #[unsafe(no_mangle)]
    static _rjem_malloc_conf: SyncPtr = SyncPtr(cleave::JEMALLOC_CONF.as_ptr());

    /// Route tree-sitter's C-core allocations through jemalloc.
    ///
    /// Its parse trees otherwise go to the system malloc — outside every
    /// jemalloc budget, decay policy, and heap profile this stack relies on.
    ///
    /// Installs via the tree-sitter crate's [`tree_sitter::set_allocator`]
    /// rather than raw `ts_set_allocator`: the crate keeps an internal free-fn
    /// for C strings it releases, and bypassing the wrapper would free
    /// jemalloc pointers with libc `free`.
    ///
    /// # Safety
    ///
    /// Inherits [`tree_sitter::set_allocator`]'s contract: no tree-sitter API
    /// may have run, no tree-sitter object may be live, and no other thread
    /// may be in tree-sitter concurrently. In practice: call once, first thing
    /// in `main`.
    pub(super) unsafe fn route_tree_sitter_through_jemalloc() {
        // SAFETY: jemalloc's malloc/calloc/realloc/free are one allocator
        // family, never return null for non-zero sizes, and satisfy libc
        // malloc alignment. The ordering and thread-exclusivity clauses are
        // this function's own documented precondition.
        unsafe {
            tree_sitter::set_allocator(Some(tree_sitter::Allocator {
                malloc: tikv_jemalloc_sys::malloc,
                calloc: tikv_jemalloc_sys::calloc,
                realloc: tikv_jemalloc_sys::realloc,
                free: tikv_jemalloc_sys::free,
            }));
        }
    }
}

use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};

mod admission;
mod allocator;
mod drift;
mod inflight;
mod memory;
mod renewal;
mod server;
#[allow(unsafe_code)]
mod suspend;
mod temp_space;
mod tuning;
mod worker;

/// The user agent postdoc sends hopper, which refuses a client that does not
/// name itself.
const USER_AGENT: &str = concat!("postdoc/", env!("CARGO_PKG_VERSION"));

/// Operational error. A worker that cannot start says why and stops, rather
/// than idling in a loop that will never claim anything.
const EXIT_ERROR: u8 = 1;

/// The fetch cache's byte ceiling on a worker, ten times a one-off scan's: a
/// release's files and the packages they import come back with every
/// re-analysis, and a single 2 GiB artifact would churn a scan-sized cache.
/// fletch's free-space floor still gives disk back before it fills.
const FETCH_CACHE_BYTES: u64 = 80 << 30;

/// How long the server of a followed reference may stay silent: twice what a
/// scan at a terminal allows, since what a worker misses the corpus lacks and
/// nobody is waiting on it.
const REFERENCE_TIMEOUT: Duration = Duration::from_millis(3000);

/// Settings both daemons take.
///
/// Declared once and flattened into each mode rather than written twice. A
/// flag defined in two places is a flag whose two definitions will eventually
/// disagree — a different default, a different unit, a different help string —
/// and the disagreement shows up as a host behaving unlike its neighbour.
#[derive(Debug, clap::Args)]
struct DaemonArgs {
    /// Concurrent analysis slots. Auto-sized for throughput in worker mode and
    /// request latency in serve mode, within CPU and memory limits.
    ///
    /// Worker slots can outnumber cores because jobs spend time waiting on
    /// the network, not on CPU.
    #[arg(short = 'j', long, global = true)]
    workers: Option<NonZeroUsize>,

    /// RSS ceiling in gigabytes. `0` resolves one from the host; `-1` disables
    /// in-process throttling, for when an external supervisor enforces a cap.
    ///
    /// Deployment does not pass this. The default resolves a ceiling well
    /// below any cgroup limit, so postdoc sheds work before the kernel sheds
    /// postdoc.
    #[arg(long, global = true, allow_hyphen_values = true)]
    max_rss_gb: Option<i64>,

    /// Third-party scanners every artifact is also run through, their
    /// findings sent beside the verdict under `scanners`: any of `clamav`,
    /// `malcontent` and `guarddog`, comma-separated, or `none`. Each is found
    /// and checked at startup, and postdoc refuses to start without one it
    /// was asked for.
    #[arg(
        long,
        global = true,
        value_name = "LIST",
        env = "POSTDOC_SCANNERS",
        default_value = postdoc::scanners::DEFAULT
    )]
    scanners: String,

    /// clamd's local socket, when clamd's configuration does not name it.
    #[arg(long, global = true, value_name = "SOCKET", env = "POSTDOC_CLAMAV")]
    clamav: Option<PathBuf>,

    /// The malcontent binary, when `mal` is not on PATH.
    #[arg(long, global = true, value_name = "BIN", env = "POSTDOC_MALCONTENT")]
    malcontent: Option<PathBuf>,

    /// The GuardDog binary, when `guarddog` is not on PATH.
    #[arg(long, global = true, value_name = "BIN", env = "POSTDOC_GUARDDOG")]
    guarddog: Option<PathBuf>,
}

impl DaemonArgs {
    /// The scanners asked for, and where any of them was named.
    fn scanners(&self) -> anyhow::Result<postdoc::scanners::Settings> {
        Ok(postdoc::scanners::Settings {
            names: postdoc::scanners::parse_names(&self.scanners)
                .map_err(|e| anyhow::anyhow!("--scanners: {e}"))?,
            clamav: self.clamav.clone(),
            malcontent: self.malcontent.clone(),
            guarddog: self.guarddog.clone(),
        })
    }
}

/// Worker and server coordination for the Atomdrift analysis fleet.
#[derive(Debug, Parser)]
#[command(version, about, max_term_width = 100)]
// Scan's `--local` and `--offline` keep a scan on one machine. postdoc serves
// other machines, so it can honor neither: they are hidden, and refused.
#[command(mut_arg("local", |arg| arg.hide(true)))]
#[command(mut_arg("offline", |arg| arg.hide(true)))]
// Scan's `--format` chooses interactive output (and its help describes
// `--local` / OpenHash behavior); postdoc serves JSON and never reads it.
#[command(mut_arg("format", |arg| arg.hide(true)))]
// Scan's `--drift` compares releases inside one scan. postdoc never reads it:
// its server runs its own comparison (`server::drift`), its workers none.
#[command(mut_arg("drift", |arg| arg.hide(true)))]
// The fleet analyzes with the zero-day feed. See `feed_choice`.
#[command(mut_arg("feed", |arg| arg.default_value("zero-day")))]
struct Cli {
    /// Scan's own global flags, flattened rather than restated.
    ///
    /// `--llm*`, `--fetch*`, `--follow`, `-l`, `--mode`,
    /// `--zip-password` and the rest all reach the analysis stack here. They
    /// are declared once, in scan, so `postdoc serve --llm …` cannot come to
    /// mean something different from `atomscan serve --llm …` — which is what
    /// restating thirty-eight flags in a second binary would eventually do.
    #[command(flatten)]
    global: scan::cli::GlobalArgs,

    #[command(flatten)]
    daemon: DaemonArgs,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Poll a hopper instance for analysis jobs and post back verdicts.
    ///
    /// Accepts the arguments `atomscan worker` accepts, so a deployment that
    /// supervises one supervises the other by changing the binary name and
    /// nothing else.
    Worker {
        /// Hopper API base URL (e.g. http://hopper-host:8081). Every call
        /// authenticates with `~/.tok/hopper` (or `$HOPPER_TOKEN_FILE` /
        /// `$HOPPER_TOKEN`); without it hopper rejects the poll with 401.
        ///
        /// Accepts the comma list `serve --hopper` takes, so one deploy
        /// variable feeds both: the primary reached several ways, in
        /// preference order. The first that answers as the primary at startup
        /// is used.
        #[arg(long, env = "SCAN_HOPPER")]
        url: String,

        /// Worker name (defaults to hostname).
        #[arg(long)]
        name: Option<String>,

        /// A sample tree this worker can read directly, skipping the download.
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Nice value for the analysis threads.
        #[arg(long, default_value = "18", allow_hyphen_values = true)]
        nice: i32,

        /// Another process on this host keeps the rules current: never fetch
        /// them, and reload whenever it installs new ones. A server passes
        /// this to its idle worker, which shares the server's rules tree.
        #[arg(long, hide = true)]
        follow_rules: bool,
    },

    /// Serve the HTTP analysis API.
    ///
    /// A drop-in for `atomscan serve`: the same routes, answered the same
    /// way, so swapping the binary is a deployment change and nothing else.
    Serve {
        /// Address to listen on.
        #[arg(long, default_value = "127.0.0.1:49999")]
        bind: SocketAddr,

        /// Largest request body accepted, in megabytes.
        #[arg(long, default_value = "8192")]
        max_size_mb: usize,

        /// Comma-separated CIDRs allowed to reach non-loopback routes.
        #[arg(long)]
        allow_cidr: Option<String>,

        /// File holding the bearer token required on every route but
        /// `/_/health`. Required: the server has no unauthenticated mode.
        #[arg(long, value_name = "PATH")]
        token_file: PathBuf,

        /// The primary hopper, reached several ways in preference order: the
        /// first that answers as the primary at startup is used. Enables
        /// result renewal, corpus deferral for unknown lookups, and the
        /// companion idle worker.
        #[arg(long, value_name = "URL", env = "SCAN_HOPPER")]
        hopper: Option<String>,

        /// Hopper replicas lookups fall back to when the primary does not
        /// answer, in preference order. Never asked first: a replica lags.
        #[arg(long, value_name = "URL", env = "SCAN_HOPPER_REPLICA")]
        hopper_replica: Option<String>,

        /// Slots for the companion idle worker. Defaults to half the request
        /// slots; ignored without `--hopper`.
        #[arg(long, value_name = "N", env = "SCAN_IDLE_WORKER_SLOTS")]
        idle_worker_slots: Option<usize>,

        /// Per-request analysis timeout in seconds. `0` disables.
        #[arg(long, default_value_t = server::DEFAULT_ANALYSIS_TIMEOUT_SECS)]
        analysis_timeout: u64,
    },
    /// List the files among the targets (or under them, for a directory) that
    /// cleave recognizes as analyzable, one `{"path","type","sz"}` JSON line
    /// each. Hopper runs it on files its hash cache has never seen.
    #[command(name = "iter-files")]
    IterFiles {
        /// Files or directories to classify.
        #[arg(required = true)]
        targets: Vec<String>,
    },
    /// Show postdoc's version and which rules it analyzes with.
    Version,
    /// Sign in to Atomdrift, for the zero-day and supporter feeds. Shared
    /// with atomscan, cleave and hood.
    Login,
}

/// The feed postdoc runs on: `--feed` (or `SCAN_FEED`), defaulting to the
/// zero-day feed the fleet analyzes with. A `CLEAVE_TRAITS_DIR` tree supplies
/// the rules itself, and cleave refuses a feed named beside one, so with one
/// set and no feed named the default is `auto`.
fn feed_choice(
    feed: cleave::feed::Choice,
    source: Option<clap::parser::ValueSource>,
    traits_override: bool,
) -> cleave::feed::Choice {
    if traits_override && source == Some(clap::parser::ValueSource::DefaultValue) {
        cleave::feed::Choice::Auto
    } else {
        feed
    }
}

/// Windows counterpart of [`jemalloc`].
///
/// The CRT heap was measured 12% exclusive on a two-Go profile, with rayon
/// workers convoying on it — the same contention jemalloc is chosen to avoid
/// elsewhere. Route tree-sitter's C allocator through the same arena so parse
/// trees are not a second heap.
#[cfg(windows)]
// Same reasoning as `mod jemalloc`: a binary that owns its process has to
// configure the allocator, and that is unsafe by construction.
#[allow(unsafe_code)]
mod mimalloc_alloc {
    #[global_allocator]
    static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

    /// mimalloc exposes no `calloc`, so zeroing is done here.
    ///
    /// # Safety
    ///
    /// Same contract as [`super::jemalloc::route_tree_sitter_through_jemalloc`]:
    /// call once, first thing in `main`, before any tree-sitter API.
    unsafe extern "C" fn calloc_compat(count: usize, size: usize) -> *mut std::ffi::c_void {
        let Some(bytes) = count.checked_mul(size) else {
            return std::ptr::null_mut();
        };
        // SAFETY: `mi_malloc` is mimalloc's own allocation entry point.
        let ptr = unsafe { libmimalloc_sys::mi_malloc(bytes) };
        if !ptr.is_null() && bytes > 0 {
            // SAFETY: the allocation above succeeded and is `bytes` long.
            unsafe { std::ptr::write_bytes(ptr.cast::<u8>(), 0, bytes) };
        }
        ptr
    }

    /// Route tree-sitter's C-core allocations through mimalloc.
    ///
    /// # Safety
    ///
    /// Inherits [`tree_sitter::set_allocator`]'s contract: call once, first
    /// thing in `main`, before any tree-sitter API and before any thread.
    pub(super) unsafe fn route_tree_sitter_through_mimalloc() {
        // SAFETY: mimalloc's entry points are one allocator family, and the
        // ordering clauses are this function's documented precondition.
        unsafe {
            tree_sitter::set_allocator(Some(tree_sitter::Allocator {
                malloc: libmimalloc_sys::mi_malloc,
                calloc: calloc_compat,
                realloc: libmimalloc_sys::mi_realloc,
                free: libmimalloc_sys::mi_free,
            }));
        }
    }
}

#[allow(unsafe_code)] // see `mod jemalloc`
fn main() -> ExitCode {
    // SAFETY: the first statements of `main`. No tree-sitter API has run, no
    // tree-sitter object is live, no thread has been spawned, and nothing has
    // read the environment yet.
    #[cfg(all(
        unix,
        not(any(
            target_os = "freebsd",
            target_os = "dragonfly",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "illumos",
            target_os = "solaris",
        ))
    ))]
    unsafe {
        jemalloc::route_tree_sitter_through_jemalloc();
    }
    // SAFETY: as above.
    #[cfg(windows)]
    unsafe {
        mimalloc_alloc::route_tree_sitter_through_mimalloc();
    }
    // SAFETY: as above — still before any thread or environment read.
    unsafe { scan::runtime::install() };
    // A drop-in for atomscan's daemons, so a sign-in comes as scan's
    // `SCAN_TOKEN`.
    cleave::feed::set_token_env(scan::env::SCAN_TOKEN.name);

    // Still single-threaded: every dependency and helper inherits this root.
    // Keep it alive until run returns; a later startup reaps it after a crash.
    let _scratch = match unsafe { temp_space::Scratch::install() } {
        Ok(scratch) => scratch,
        Err(error) => {
            eprintln!("postdoc: cannot prepare temporary storage: {error}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
    cli.global.feed = feed_choice(
        cli.global.feed,
        matches.value_source("feed"),
        scan::env::text(scan::env::CLEAVE_TRAITS_DIR).is_some(),
    );
    let _spool_scratch = if matches!(&cli.command, Command::Worker { .. }) {
        if let Some(root) = std::env::var_os("SCAN_SPOOL_ROOT") {
            // SAFETY: startup is still single-threaded. Large downloaded
            // inputs use the process-owned disk root; archive extraction and
            // other dependency scratch remain on the private tmpfs.
            match unsafe { temp_space::Scratch::install_spool(std::path::Path::new(&root)) } {
                Ok(scratch) => Some(scratch),
                Err(error) => {
                    eprintln!("postdoc: cannot prepare spool storage: {error}");
                    return ExitCode::from(EXIT_ERROR);
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                // `cache_sweep` and `cache` are fletch's: what its sweeps
                // evict, and why it refuses a cache directory or cannot
                // write an entry. `fletch` warns of fetches that fail.
                .unwrap_or_else(|_| {
                    tracing_subscriber::EnvFilter::new(
                        "postdoc=info,scan=info,cache_sweep=info,cache=warn,fletch=warn",
                    )
                }),
        )
        // Stdout carries command output (`iter-files` JSON lines, `version`).
        .with_writer(std::io::stderr)
        .init();

    _scratch.cleanup_abandoned();
    if let Some(spool) = &_spool_scratch {
        spool.cleanup_abandoned();
    }

    let worker_mode = matches!(cli.command, Command::Worker { .. });
    let hardware = tuning::Hardware::detect(cli.daemon.max_rss_gb, worker_mode);
    if worker_mode || matches!(cli.command, Command::Serve { .. }) {
        tracing::info!(?hardware, "detected analysis capacity");
        let worker = matches!(cli.command, Command::Worker { .. });
        for (name, value) in hardware.analysis_defaults(worker) {
            if std::env::var_os(name).is_some() {
                continue;
            }
            // SAFETY: still single-threaded, before the runtime reads
            // these settings and constructs the global pool.
            unsafe { std::env::set_var(name, value.to_string()) };
            if name == "CLEAVE_RAYON_THREADS" {
                tuning::AUTO_RAYON.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    // Before anything reads scan's settings.
    if let Err(error) = scan::settings::configure(scan::settings::Settings {
        reference_timeout: Some(REFERENCE_TIMEOUT),
        ..Default::default()
    }) {
        eprintln!("postdoc: {error:#}");
        return ExitCode::from(EXIT_ERROR);
    }

    // The global analysis pool atomscan runs on: its measured width (SMT-aware;
    // `CLEAVE_RAYON_THREADS` overrides), 256 MB stacks for cleave's nested
    // archive recursion, threads demoted a scheduling notch and registered for
    // the thread dump. Before anything touches rayon, or its defaults win:
    // every logical CPU and 2 MiB stacks.
    scan::runtime::install_rayon_pool();
    // Crash and thread dumps: a wedged worker has to be diagnosable in place,
    // and this must follow the signal mask `runtime::install` set.
    scan::runtime::install_diagnostics();
    // Reclaim stale and oversized caches on a recurring loop, as a
    // never-exiting daemon needs.
    if matches!(cli.command, Command::Worker { .. } | Command::Serve { .. }) {
        if let Err(in_force) = fletch::cache_sweep::set_max_bytes(FETCH_CACHE_BYTES) {
            tracing::warn!(
                in_force,
                wanted = FETCH_CACHE_BYTES,
                "the fetch cache's limits were read before postdoc set its ceiling"
            );
        }
        scan::cache_cleanup::start(true);
    }
    match run(cli, hardware) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("postdoc: {error:#}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run(cli: Cli, hardware: tuning::Hardware) -> anyhow::Result<ExitCode> {
    for (set, flag) in [
        (cli.global.local, "--local (or SCAN_LOCAL)"),
        (cli.global.offline, "--offline"),
    ] {
        anyhow::ensure!(
            !set,
            "{flag} has no meaning for postdoc: it serves other machines"
        );
    }
    // The rule feed picks the rules tree, so it is decided before anything
    // resolves one. A daemon on a named paid feed is signed in before the
    // first refresh, and a refusal stops it starting; `login` signs in
    // itself, and `version` only reports.
    cleave::feed::resolve(cli.global.feed)?;
    if matches!(cli.command, Command::Worker { .. } | Command::Serve { .. }) {
        cleave::rule_update::sign_in()?;
        // Every fetch hands its bytes back through this cache. Through one
        // that cannot hold them every PURL and URL analysis fails, quietly
        // enough to look like a registry that has nothing: refuse to start.
        scan::fetch::check_blob_cache().map_err(|error| {
            error.context("the fetch cache cannot hold downloads; refusing to start")
        })?;
    }
    // Stabilize trait discovery before any cleave shared resource initializes.
    scan::traits_repo::prepare_runtime_env();
    let command = cli.command;
    match command {
        // Classification is by magic bytes alone; no rules are read.
        Command::IterFiles { mut targets } => {
            // A file can move between hopper's walk and this run. One that is
            // gone is not a sample, and must not fail the rest of the batch,
            // as cleave's up-front existence check would.
            targets.retain(|target| std::path::Path::new(target).exists());
            // No size ceiling: hopper only sends files inside its own.
            let config = cleave::commands::IterFilesConfig {
                targets: &targets,
                max_file_size: 0,
                newer_than: None,
            };
            cleave::commands::iter_files_command(&config, std::io::stdout().lock())?;
            Ok(ExitCode::SUCCESS)
        }
        // The feed was resolved above, the way every command's is.
        Command::Version => {
            println!(
                "{}",
                cleave::version_report("postdoc", env!("CARGO_PKG_VERSION"))
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::Login => {
            cleave::rule_update::login()?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Worker {
            url,
            name,
            data_dir,
            nice,
            follow_rules,
        } => {
            // Every address may be sent the token while choosing the primary.
            scan::hopper::warn_if_cleartext(&url);
            // Every default is settled by scan's own resolver, so a postdoc
            // worker and an atomscan worker start on identical footing — the
            // same model bundle, operating point, slot count, memory ceiling
            // and validation gate.
            let Some(hopper_url) = scan::hopper::primary(&url) else {
                anyhow::bail!("--url names no hopper address");
            };
            let config = worker::Startup {
                hopper_url,
                name,
                workers: cli
                    .daemon
                    .workers
                    .unwrap_or_else(|| hardware.worker_slots()),
                claim_limit: hardware.worker_claim_limit(),
                auto_rss_gib: hardware.budget_gib() as u64,
                max_rss: scan::memory::MaxRssPolicy::from_cli(cli.daemon.max_rss_gb.unwrap_or(0)),
                nice,
                data_dir,
                scanners: cli.daemon.scanners()?,
                rules: worker::RulesStartup {
                    model_dir: None,
                    level: cli.global.fpr,
                    preset: cli.global.preset,
                    thresholds: None,
                    refresh: cli.global.refresh(),
                    follow: follow_rules,
                    slow_rule_ms: scan::cli::DEFAULT_SLOW_RULE_MS,
                    interpret: cli.global.interpret_config()?,
                    // A worker populates the shared corpus rather than
                    // answering one question quickly, so it takes every
                    // resolvable dependency: the fresh-risk window that keeps
                    // an interactive scan fast discards exactly the long tail
                    // the cache wants.
                    fetch: service_fetch_policy(&cli.global, scan::fetch::WORKER_MAX_DEP_AGE_DAYS),
                    zip_passwords: cli.global.zip_passwords.clone().into(),
                },
            }
            .resolve()?;
            publish_bloom_filters(cli.global.mode);

            let runtime = daemon_runtime()?;
            // A stalled worker exits EX_TEMPFAIL so its supervisor restarts it.
            let exit = runtime.block_on(worker::run(config))?;
            Ok(ExitCode::from(exit.code()))
        }

        Command::Serve {
            bind,
            max_size_mb,
            allow_cidr,
            token_file,
            hopper,
            hopper_replica,
            idle_worker_slots,
            analysis_timeout,
        } => {
            // Hopper drives three things at once here: result renewal, the
            // corpus deferral for unknown lookups, and whether the companion
            // idle worker has anything to claim.
            let hopper = hopper.filter(|url| !url.trim().is_empty());
            // The token goes to every address, replicas included.
            for addresses in [hopper.as_deref(), hopper_replica.as_deref()]
                .into_iter()
                .flatten()
            {
                scan::hopper::warn_if_cleartext(addresses);
            }
            let config = server::Startup {
                bind,
                max_size_mb,
                max_rss: scan::memory::MaxRssPolicy::from_cli(cli.daemon.max_rss_gb.unwrap_or(0)),
                workers: cli
                    .daemon
                    .workers
                    .unwrap_or_else(|| hardware.server_slots()),
                allow_cidr,
                token_file,
                hopper,
                hopper_replica,
                idle_worker_slots,
                analysis_timeout_secs: analysis_timeout,
                scanners: cli.daemon.scanners()?,
                rules: worker::RulesStartup {
                    model_dir: None,
                    level: cli.global.fpr,
                    preset: cli.global.preset,
                    thresholds: None,
                    refresh: cli.global.refresh(),
                    follow: false,
                    slow_rule_ms: scan::cli::DEFAULT_SLOW_RULE_MS,
                    interpret: cli.global.interpret_config()?,
                    fetch: service_fetch_policy(&cli.global, scan::fetch::DEFAULT_MAX_DEP_AGE_DAYS),
                    zip_passwords: cli.global.zip_passwords.clone().into(),
                },
            }
            .resolve()?;
            publish_bloom_filters(cli.global.mode);

            let runtime = daemon_runtime()?;
            runtime.block_on(server::run(config))?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// The follow policy for both daemons: scan's for a scanner that answers for
/// other hosts. Unless `--follow`/`--follow-depth` say otherwise, that follows
/// every reference kind at least two levels deep — a dependency's own
/// dependencies and a downloaded script's next stage — since a shallower
/// answer is cached for every host that asks.
fn service_fetch_policy(
    global: &scan::cli::GlobalArgs,
    max_dep_age_days: u32,
) -> scan::fetch::FetchPolicy {
    global.fetch_policy(
        global
            .follow
            .unwrap_or_else(scan::fetch::default_service_follow_policy),
        max_dep_age_days,
        true,
    )
}

/// The runtime both daemons run on, with the analysis pool's stack depth.
///
/// An analysis alone on the box runs inline on the `spawn_blocking` thread that
/// called it — cleave recurses there before any rayon worker is involved — so
/// tokio's 2 MiB default is the stack a nested archive gets. atomscan's daemons
/// have always sized it like the pool. Stacks are address space; only touched
/// pages are committed.
fn daemon_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(scan::RAYON_STACK_MB * 1024 * 1024)
        .build()
}

/// Load the known-good/known-bad and NSRL filters the startup refresh installed
/// and publish them process-wide, as `atomscan serve` does: `/v1/lookup`
/// answers a bless without the hopper round trip, and a followed dependency the
/// filters vouch for is not fetched and analyzed. `--mode slow` consults none.
fn publish_bloom_filters(mode: scan::Mode) {
    if mode != scan::Mode::Slow {
        scan::bloom_repo::set_global(std::sync::Arc::new(scan::bloom_repo::Lookup::load()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    /// postdoc serves other machines, so its help must not offer to keep a
    /// scan on this one.
    #[test]
    fn the_help_offers_no_local_mode() {
        let mut command = Cli::command();
        let help = command.render_long_help().to_string();
        for flag in ["--local", "--offline", "OpenHash"] {
            assert!(!help.contains(flag), "{flag} is listed:\n{help}");
        }
        // Rendering the root propagated the global flags to its subcommands.
        let serve = command
            .find_subcommand_mut("serve")
            .map(|serve| serve.render_long_help().to_string())
            .unwrap_or_default();
        assert!(serve.contains("[default: zero-day]"), "{serve}");
        assert!(!serve.contains("--local"), "{serve}");
    }

    /// The fleet runs on the zero-day feed unless a feed is named, or a
    /// traits override supplies the rules.
    #[test]
    fn the_feed_defaults_to_zero_day() {
        use cleave::feed::Choice;
        let feed = |args: &[&str], traits_override| {
            let matches = Cli::command().try_get_matches_from(args).unwrap();
            let cli = Cli::from_arg_matches(&matches).unwrap();
            feed_choice(
                cli.global.feed,
                matches.value_source("feed"),
                traits_override,
            )
        };
        let serve = ["postdoc", "serve", "--token-file", "/t"];
        assert_eq!(feed(&serve, false), Choice::ZeroDay);
        assert_eq!(feed(&serve, true), Choice::Auto);
        // Named after the subcommand, as hopper's own worker command does.
        let named = [
            "postdoc",
            "worker",
            "--url",
            "http://h:8081",
            "--feed",
            "zero-day",
        ];
        assert_eq!(feed(&named, true), Choice::ZeroDay, "named stays named");
        let auto = [
            "postdoc",
            "--feed",
            "auto",
            "worker",
            "--url",
            "http://h:8081",
        ];
        assert_eq!(feed(&auto, false), Choice::Auto);
    }

    /// The argv hopper sends: a batch of files after `--`, so no path can be
    /// read as a flag.
    #[test]
    fn iter_files_parses_hoppers_argv() {
        let cli =
            Cli::try_parse_from(["postdoc", "iter-files", "--", "/data/a.tgz", "-b.whl"]).unwrap();
        let Command::IterFiles { targets } = cli.command else {
            panic!("`iter-files` must parse as the iter-files command");
        };
        assert_eq!(targets, ["/data/a.tgz", "-b.whl"]);
        assert!(
            Cli::try_parse_from(["postdoc", "iter-files"]).is_err(),
            "a target is required"
        );
    }

    #[test]
    fn login_parses() {
        let cli = Cli::try_parse_from(["postdoc", "login"]).unwrap();
        assert!(matches!(cli.command, Command::Login));
    }

    #[test]
    fn a_worker_needs_only_a_hopper_url() {
        let cli = Cli::try_parse_from(["postdoc", "worker", "--url", "http://h:8081"]).unwrap();
        let Command::Worker { url, nice, .. } = cli.command else {
            panic!("`worker` must parse as the worker command");
        };
        assert_eq!(url, "http://h:8081");
        // Deployment passes none of these; the binary states them once.
        assert!(
            cli.daemon.max_rss_gb.is_none(),
            "unset means postdoc resolves its own ceiling"
        );
        assert!(cli.daemon.workers.is_none(), "automatic sizing");
        assert_eq!(nice, 18);
    }

    #[test]
    fn the_argv_hopper_spawns_a_local_worker_with_is_accepted() {
        // Hopper supervises its own worker with exactly this command line. If
        // postdoc cannot parse it, the binary is not a drop-in and the
        // cutover is a config change rather than a rename.
        let cli = Cli::try_parse_from([
            "postdoc",
            "worker",
            "--url",
            "http://127.0.0.1:8081",
            "--name",
            "local",
            "--data-dir",
            "/srv/hopper/data",
            "--max-rss-gb",
            "24",
            "--workers",
            "8",
        ])
        .unwrap();

        let Command::Worker {
            url,
            name,
            data_dir,
            ..
        } = cli.command
        else {
            panic!("`worker` must parse as the worker command");
        };
        assert_eq!(url, "http://127.0.0.1:8081");
        assert_eq!(name.as_deref(), Some("local"));
        assert_eq!(data_dir, Some(PathBuf::from("/srv/hopper/data")));
        assert_eq!(cli.daemon.max_rss_gb, Some(24));
        assert_eq!(cli.daemon.workers.map(NonZeroUsize::get), Some(8));
    }

    #[test]
    fn the_analysis_flags_are_scans_own() {
        // Flattened rather than restated, so they cannot drift. Spot-check
        // that they reach us and land where the analysis reads them; the
        // point is that the declarations exist in one crate.
        let cli = Cli::try_parse_from([
            "postdoc",
            "--llm",
            "http://vllm:8000/v1",
            "--fpr",
            "50",
            "--zip-password",
            "infected",
            "serve",
            "--token-file",
            "/t",
        ])
        .unwrap();

        assert_eq!(cli.global.llm.as_deref(), Some("http://vllm:8000/v1"));
        assert_eq!(cli.global.fpr, Some(50));
        assert_eq!(cli.global.zip_passwords, vec!["infected".to_owned()]);
    }

    /// There is no unauthenticated server: `serve` without a token does not
    /// even parse.
    #[test]
    fn serve_requires_a_token_file() {
        let err = Cli::try_parse_from(["postdoc", "serve"]).expect_err("no token");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn serve_defaults_match_the_binary_it_replaces() {
        // A drop-in that listens elsewhere is not a drop-in: the bind is
        // `atomscan serve`'s. The body limit was raised past its 100 MB so
        // promoter's larger archives and images upload without a flag.
        let cli = Cli::try_parse_from(["postdoc", "serve", "--token-file", "/t"]).unwrap();
        let Command::Serve {
            bind,
            max_size_mb,
            analysis_timeout,
            hopper,
            idle_worker_slots,
            ..
        } = cli.command
        else {
            panic!("`serve` must parse as the serve command");
        };

        assert_eq!(bind.to_string(), "127.0.0.1:49999");
        assert_eq!(max_size_mb, 8192);
        assert!(
            cli.daemon.max_rss_gb.is_none(),
            "unset means postdoc resolves its own ceiling"
        );
        assert_eq!(
            analysis_timeout,
            server::DEFAULT_ANALYSIS_TIMEOUT_SECS,
            "the timeout default is scan's own constant, not a copy of its value"
        );
        assert!(hopper.is_none(), "a pure analyze service by default");
        assert!(idle_worker_slots.is_none(), "half the request slots");
    }

    #[test]
    fn serve_accepts_an_operator_deployment() {
        let cli = Cli::try_parse_from([
            "postdoc",
            "serve",
            "--bind",
            "0.0.0.0:8080",
            "--hopper",
            "http://hopper:8081",
            "--token-file",
            "/etc/postdoc/token",
            "--allow-cidr",
            "10.0.0.0/8,192.168.0.0/16",
            "--max-rss-gb",
            "-1",
        ])
        .unwrap();

        let Command::Serve {
            bind,
            hopper,
            token_file,
            allow_cidr,
            ..
        } = cli.command
        else {
            panic!("`serve` must parse as the serve command");
        };
        assert_eq!(bind.to_string(), "0.0.0.0:8080");
        assert_eq!(hopper.as_deref(), Some("http://hopper:8081"));
        assert_eq!(token_file, PathBuf::from("/etc/postdoc/token"));
        assert_eq!(allow_cidr.as_deref(), Some("10.0.0.0/8,192.168.0.0/16"));
        assert_eq!(cli.daemon.max_rss_gb, Some(-1));
    }

    #[test]
    fn throttling_can_be_turned_off_with_a_negative_ceiling() {
        // `-1` has to survive clap's hyphen handling, or a deployment that
        // relies on an external supervisor silently gets in-process
        // throttling instead.
        let cli = Cli::try_parse_from([
            "postdoc",
            "worker",
            "--url",
            "http://h",
            "--max-rss-gb",
            "-1",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Worker { .. }));
        assert_eq!(cli.daemon.max_rss_gb, Some(-1));
    }

    /// Both daemons answer for every host that asks, so by default they follow
    /// references at least two levels deep; an operator's explicit depth wins.
    #[test]
    fn the_daemons_follow_at_least_two_levels_by_default() {
        for (args, max_dep_age_days) in [
            (
                &["postdoc", "worker", "--url", "http://h"][..],
                scan::fetch::WORKER_MAX_DEP_AGE_DAYS,
            ),
            (
                &["postdoc", "serve", "--token-file", "/t"][..],
                scan::fetch::DEFAULT_MAX_DEP_AGE_DAYS,
            ),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            let policy = service_fetch_policy(&cli.global, max_dep_age_days);
            assert!(policy.enabled(), "{args:?} follows references");
            assert!(
                policy.depth >= 2,
                "{args:?} follows {} level(s)",
                policy.depth
            );

            let mut shallow = args.to_vec();
            shallow.push("--follow-depth=1");
            let cli = Cli::try_parse_from(shallow).unwrap();
            assert_eq!(
                service_fetch_policy(&cli.global, max_dep_age_days).depth,
                1,
                "{args:?}: an explicit depth wins"
            );
        }
    }
}
