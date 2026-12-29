//! Third-party scanners: what ClamAV, malcontent and GuardDog say of an
//! artifact.
//!
//! Each opinion goes into scan's upload under `scanners`, keyed by the
//! scanner's name (scan's `JSON_PLAN.md`, "Other scanners"). A scanner never
//! feeds atomdrift's verdict; hopper stores what each said and decides what
//! they add up to when a lookup is answered.
//!
//! postdoc runs all three by default. Each is found (or named on the command
//! line) and checked when postdoc starts, and a postdoc that cannot run one it
//! was asked for refuses to start, saying which and why, rather than posting
//! results that quietly lack it. `--scanners` narrows the set, or turns them
//! off with `none`.
//!
//! A scanner that ran always reports: a failure is `{"outcome":"error"}` (or
//! `timeout`, or `unsupported`), which leaves its last good finding standing.
//! One that did not run is left out, which hopper reads as no statement.
//! ClamAV runs only on file types where its rules have coverage (native
//! binaries, Office/PDF/CHM documents, and binary-carrying archives and
//! installers); GuardDog reads only the packages it knows (npm, PyPI, Go,
//! RubyGems). For anything else neither runs.

mod clamav;
mod guarddog;
mod malcontent;

use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use scan::engine::{ScanResult, Scanner};
use serde_json::{Value, json};

use crate::bounded;
use clamav::ClamAv;
use guarddog::GuardDog;
use malcontent::Malcontent;

/// The scanners postdoc runs unless told otherwise: none. Third-party
/// scanners are opt-in (`--scanners`, `POSTDOC_SCANNERS`), so a worker that
/// is run by hand, supervised by hopper, or started by a unit that never
/// heard of them runs without them instead of refusing to start.
pub const DEFAULT: &str = "none";

/// The most bytes of a scanner's error text an object carries: what scan
/// allows any free text, so the object stays inside hopper's limit.
const MAX_ERROR: usize = 400;

/// Which scanners to run and, where discovery will not do, where each is.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    /// The scanners to run.
    pub names: Vec<Scanner>,
    /// clamd's local socket. `None` reads it from clamd's configuration.
    pub clamav: Option<PathBuf>,
    /// The malcontent binary. `None` looks for `mal`.
    pub malcontent: Option<PathBuf>,
    /// The GuardDog binary. `None` looks for `guarddog`.
    pub guarddog: Option<PathBuf>,
}

/// `clamav,malcontent,guarddog`, any subset of them, or `none`.
///
/// # Errors
///
/// The list names something that is not one of the three.
pub fn parse_names(list: &str) -> Result<Vec<Scanner>> {
    let mut names = Vec::new();
    for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        let scanner = match name {
            "none" => continue,
            "clamav" => Scanner::Clamav,
            "malcontent" => Scanner::Malcontent,
            "guarddog" => Scanner::Guarddog,
            other => bail!("unknown scanner {other:?}; known: clamav, malcontent, guarddog, none"),
        };
        if !names.contains(&scanner) {
            names.push(scanner);
        }
    }
    Ok(names)
}

/// The scanners this process runs, each one checked at startup.
#[derive(Debug, Default)]
pub struct Scanners {
    clamav: Option<ClamAv>,
    malcontent: Option<Malcontent>,
    guarddog: Option<GuardDog>,
}

/// What a scanner reads: a file on disk, or bytes in memory with the name
/// they arrived under (malcontent types a file by its extension).
#[derive(Debug, Clone, Copy)]
pub enum Input<'a> {
    /// A file on disk.
    Path(&'a Path),
    /// Bytes in memory, and the artifact's name.
    Bytes {
        /// The artifact's bytes.
        bytes: &'a [u8],
        /// Its name, for its extension.
        name: &'a str,
    },
}

impl Scanners {
    /// Find and check every scanner `settings` names.
    ///
    /// Every one is tried before any failure is reported, so an operator
    /// fixing a host sees all that is wrong with it at once.
    ///
    /// # Errors
    ///
    /// A named scanner cannot be found, or does not answer.
    pub fn start(settings: Settings) -> Result<Self> {
        let Settings {
            names,
            clamav,
            malcontent,
            guarddog,
        } = settings;
        let mut scanners = Self::default();
        let mut problems = Vec::new();
        for name in names {
            let started = match name {
                Scanner::Clamav => ClamAv::start(clamav.clone()).map(|s| scanners.clamav = Some(s)),
                Scanner::Malcontent => {
                    Malcontent::start(malcontent.clone()).map(|s| scanners.malcontent = Some(s))
                }
                Scanner::Guarddog => {
                    GuardDog::start(guarddog.clone()).map(|s| scanners.guarddog = Some(s))
                }
                other => Err(anyhow::anyhow!("{other:?} is not a scanner postdoc runs")),
            };
            if let Err(e) = started {
                problems.push(format!("{e:#}"));
            }
        }
        if !problems.is_empty() {
            bail!(
                "{}\n\nInstall them with `make scanners` (or a postdoc deploy), name their \
                 locations with --clamav, --malcontent and --guarddog, or leave them out with \
                 --scanners (`--scanners none` runs none).",
                problems.join("\n")
            );
        }
        if scanners.is_empty() {
            tracing::warn!("no third-party scanners: results will carry atomdrift's jurors only");
        }
        Ok(scanners)
    }

    /// The switches that start the same scanners in another postdoc process,
    /// at the locations this one found: what the server hands its companion
    /// idle worker, which cannot inherit its command line.
    #[must_use]
    pub fn args(&self) -> Vec<OsString> {
        let mut names = Vec::new();
        let mut args = Vec::new();
        if let Some(clamd) = &self.clamav {
            names.push("clamav");
            args.extend([OsString::from("--clamav"), clamd.arg()]);
        }
        if let Some(mal) = &self.malcontent {
            names.push("malcontent");
            args.extend([OsString::from("--malcontent"), mal.bin().into()]);
        }
        if let Some(dog) = &self.guarddog {
            names.push("guarddog");
            args.extend([OsString::from("--guarddog"), dog.bin().into()]);
        }
        let list = if names.is_empty() {
            "none".to_owned()
        } else {
            names.join(",")
        };
        [OsString::from("--scanners"), list.into()]
            .into_iter()
            .chain(args)
            .collect()
    }

    /// Whether no scanner runs.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.clamav.is_none() && self.malcontent.is_none() && self.guarddog.is_none()
    }

    /// Run `analyze` (native analysis) in parallel with ClamAV when enabled and
    /// `input` looks covered, then record ClamAV's opinion and run any other
    /// configured scanners (`malcontent`, `guarddog`).
    ///
    /// # Errors
    ///
    /// Propagates any error from `analyze`.
    pub fn run_with<F>(
        &self,
        input: Input<'_>,
        file_type_hint: Option<&str>,
        cancel: Option<&AtomicBool>,
        analyze: F,
    ) -> Result<ScanResult>
    where
        F: FnOnce() -> Result<ScanResult>,
    {
        let Some(clamd) = &self.clamav else {
            let mut result = analyze()?;
            self.run(&mut result, input);
            return Ok(result);
        };
        let prescan = clamav::should_prescan(input, file_type_hint);
        let (result, clamav_outcome) = if prescan {
            std::thread::scope(|s| {
                let handle = s.spawn(|| {
                    let started = Instant::now();
                    let opinion = clamd.scan_raw(input, cancel);
                    (opinion, started.elapsed())
                });
                let result = analyze();
                let clam = handle.join().ok();
                (result, clam)
            })
        } else {
            (analyze(), None)
        };
        let mut result = result?;
        self.record_all(&mut result, input, clamav_outcome, cancel);
        Ok(result)
    }

    /// Run every scanner on `input` and record each one's opinion on
    /// `result`'s upload. Nothing happens when the result was not classified
    /// for upload.
    pub fn run(&self, result: &mut ScanResult, input: Input<'_>) {
        self.record_all(result, input, None, None);
    }

    fn record_all(
        &self,
        result: &mut ScanResult,
        input: Input<'_>,
        clamav_outcome: Option<(Value, Duration)>,
        cancel: Option<&AtomicBool>,
    ) {
        if self.is_empty() {
            return;
        }
        let sha256 = result.sha256.clone();
        let file_type = result.file_type.clone();
        // Deduplicate covered archive members by SHA-256 so repeated copies of
        // the same binary inside an archive are only scanned once.
        let covered_members: Vec<&str> = if clamav::supported(&file_type) {
            Vec::new()
        } else {
            let mut seen_shas = std::collections::HashSet::new();
            result
                .embedded_files
                .values()
                .filter(|f| {
                    clamav::supported(&f.file_type)
                        && !f.path.contains('!')
                        && (f.sha256.is_empty() || seen_shas.insert(f.sha256.as_str()))
                })
                .map(|f| f.path.as_str())
                .collect()
        };
        let Some(doc) = result.upload.as_mut() else {
            return;
        };
        let mut record = |scanner: Scanner, object: Value, elapsed: Duration| {
            tracing::info!(sha256, ?scanner, elapsed_ms = scan::duration_ms(elapsed), opinion = %object, "scanned");
            if let Err(e) = doc.set_scanner(scanner, object) {
                // The scanner ran, so it reports something: a failure, which
                // keeps its last finding.
                tracing::warn!(sha256, ?scanner, error = %e, "scanner opinion does not fit; recorded as an error");
                let _ = doc.set_scanner(
                    scanner,
                    json!({"outcome": "error", "error": format!("unrecordable opinion: {e}")}),
                );
            }
        };
        if let Some(clamd) = &self.clamav {
            if clamav::supported(&file_type) {
                let (object, elapsed) = clamav_outcome.unwrap_or_else(|| {
                    let started = Instant::now();
                    let object = clamd.scan_raw(input, cancel);
                    (object, started.elapsed())
                });
                record(Scanner::Clamav, object, elapsed);
            } else if !covered_members.is_empty() {
                let started = Instant::now();
                if let Some(object) = clamd.scan_members(input, &covered_members, cancel) {
                    record(Scanner::Clamav, object, started.elapsed());
                }
            }
        }
        if let Some(mal) = &self.malcontent {
            let started = Instant::now();
            record(Scanner::Malcontent, mal.scan(input), started.elapsed());
        }
        if let Some(dog) = &self.guarddog {
            let started = Instant::now();
            if let Some(object) = dog.scan(input, &file_type) {
                record(Scanner::Guarddog, object, started.elapsed());
            }
        }
    }
}

/// A failed scan, with its error text cut to fit.
fn failed(outcome: &str, error: &str) -> Value {
    json!({"outcome": outcome, "error": bounded(error.trim(), MAX_ERROR)})
}

/// `name` on `PATH`, or in the places a deploy or a package manager puts
/// scanners when `PATH` is a service's narrow one.
fn find_program(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin"].map(PathBuf::from))
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable(candidate))
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// What a finished tool run left behind.
struct Ran {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// The environment a scanner process is given, by name: how to find programs,
/// scratch space and its own settings, how to reach the network, and what
/// Windows needs to start a process at all.
const TOOL_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
];

/// Prefixes of the other variables a scanner is given: locale, and the
/// scanners' own settings.
const TOOL_ENV_PREFIXES: &[&str] = &["LC_", "XDG_", "GUARDDOG_", "SEMGREP_", "MALCONTENT_"];

/// How long a tool that has exited may take to give up its output pipes. What
/// it wrote is already in them, so only a process it left behind takes longer.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a tool may take to say its version.
const VERSION_TIMEOUT: Duration = Duration::from_secs(120);

/// The most a tool may print when asked its version.
const MAX_VERSION_OUTPUT: u64 = 64 << 10;

/// Whether a scanner process is given the variable `name`.
fn passes_env(name: &str) -> bool {
    TOOL_ENV.contains(&name)
        || TOOL_ENV_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
        // Windows spells `Path` and `SystemRoot` as it likes.
        || (cfg!(windows) && TOOL_ENV.iter().any(|known| known.eq_ignore_ascii_case(name)))
}

/// Run `cmd` to completion, killing it and what it started past `timeout`, and
/// keeping at most `limit` bytes of each of its outputs. A failure is the
/// object to record in place of an opinion.
///
/// The tool parses hostile input, so it gets only the environment
/// [`passes_env`] admits: postdoc's own can carry the hopper and LLM tokens.
fn run_tool(mut cmd: Command, name: &str, timeout: Duration, limit: u64) -> Result<Ran, Value> {
    cmd.env_clear()
        .envs(std::env::vars_os().filter(|(key, _)| key.to_str().is_some_and(passes_env)));
    // A process group of its own, so a timeout reaches the helpers it started
    // (GuardDog runs semgrep) and not just the tool.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| failed("error", &format!("running {name}: {e}")))?;
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        kill_tree(&mut child);
        return Err(failed(
            "error",
            &format!("{name}'s output was not captured"),
        ));
    };
    let read = |pipe: Box<dyn Read + Send>| {
        let (done, output) = mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = pipe.take(limit).read_to_end(&mut out);
            let _ = done.send(out);
        });
        output
    };
    let (stdout, stderr) = (read(Box::new(stdout)), read(Box::new(stderr)));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                kill_tree(&mut child);
                return Err(failed(
                    "timeout",
                    &format!("{name} gave no answer in {}s", timeout.as_secs()),
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => {
                kill_tree(&mut child);
                return Err(failed("error", &format!("waiting for {name}: {e}")));
            }
        }
    };
    // Not a join: a process the tool left behind can hold the pipes open for
    // as long as it likes, and would hold this analysis slot with them.
    let drain = |output: mpsc::Receiver<Vec<u8>>| {
        output.recv_timeout(DRAIN_TIMEOUT).map_err(|_| {
            failed(
                "error",
                &format!("{name} exited but left a process holding its output"),
            )
        })
    };
    Ok(Ran {
        status,
        stdout: drain(stdout)?,
        stderr: drain(stderr)?,
    })
}

/// Kill a tool that has not been reaped yet, with everything in its process
/// group, and reap it.
fn kill_tree(child: &mut Child) {
    #[cfg(unix)]
    if let Ok(group) = libc::pid_t::try_from(child.id()) {
        // SAFETY: `kill(2)` has no memory effects. `run_tool` made the child
        // its own group's leader, and until it is reaped below its pid, and so
        // the group's id, cannot belong to anything else.
        #[allow(unsafe_code)]
        unsafe {
            libc::kill(-group, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// The last word of `bin --version`, the way each of these tools prints its
/// version (`malcontent version 1.28.1`, `guarddog, version 3.0.1`).
fn tool_version(bin: &Path) -> Result<String> {
    let mut cmd = Command::new(bin);
    cmd.arg("--version");
    let name = format!("{} --version", bin.display());
    let out = run_tool(cmd, &name, VERSION_TIMEOUT, MAX_VERSION_OUTPUT)
        .map_err(|e| anyhow::anyhow!("{}", e["error"].as_str().unwrap_or_default()))?;
    let text = String::from_utf8_lossy(&out.stdout);
    match text.split_whitespace().last() {
        Some(version) if out.status.success() => Ok(version.to_owned()),
        _ => bail!("{name} said {:?} ({})", text.trim(), out.status),
    }
}

/// The final component of `name`, so a path-shaped name cannot place a
/// staged file outside its directory.
fn file_name(name: &str) -> String {
    Path::new(name)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty() && n != "..")
        .unwrap_or_else(|| "artifact".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scanner_list_is_names_or_none() {
        assert_eq!(
            parse_names("clamav, guarddog,clamav").ok(),
            Some(vec![Scanner::Clamav, Scanner::Guarddog])
        );
        assert_eq!(parse_names("none").ok(), Some(Vec::new()));
        assert_eq!(parse_names("").ok(), Some(Vec::new()));
        assert!(parse_names("clamav,virustotal").is_err());
    }

    #[test]
    fn no_scanners_hands_a_child_none() {
        assert_eq!(
            Scanners::default().args(),
            vec![OsString::from("--scanners"), OsString::from("none")]
        );
    }

    #[test]
    fn a_scanner_that_cannot_start_names_itself_and_the_way_out() {
        let err = Scanners::start(Settings {
            names: vec![Scanner::Malcontent, Scanner::Guarddog],
            malcontent: Some(PathBuf::from("/nonexistent/mal")),
            guarddog: Some(PathBuf::from("/nonexistent/guarddog")),
            ..Settings::default()
        })
        .err()
        .map(|e| format!("{e:#}"))
        .unwrap_or_default();
        assert!(err.contains("malcontent"), "{err}");
        assert!(err.contains("guarddog"), "{err}");
        assert!(err.contains("--scanners"), "{err}");
    }

    #[test]
    fn a_staged_name_stays_in_its_directory() {
        assert_eq!(file_name("pkg/evil.tgz"), "evil.tgz");
        assert_eq!(file_name("../../etc/passwd"), "passwd");
        assert_eq!(file_name(".."), "artifact");
        assert_eq!(file_name(""), "artifact");
    }

    #[test]
    fn a_scanner_is_not_handed_postdocs_secrets() {
        for secret in [
            "HOPPER_TOKEN",
            "SCAN_TOKEN",
            "SCAN_LLM_KEY",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            assert!(!passes_env(secret), "{secret}");
        }
        for needed in ["PATH", "HOME", "TMPDIR", "LC_ALL", "GUARDDOG_PARALLELISM"] {
            assert!(passes_env(needed), "{needed}");
        }
    }

    #[cfg(unix)]
    fn shell(script: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]);
        cmd
    }

    /// The filter is applied to the process, a variable set on the command
    /// included, and does not cost the tool its `PATH`.
    #[cfg(unix)]
    #[test]
    fn a_tool_runs_with_only_the_admitted_environment() {
        let mut cmd = shell("env");
        cmd.env("HOPPER_TOKEN", "hunter2");
        let ran = run_tool(cmd, "env", Duration::from_secs(30), 1 << 20).unwrap();
        let env = String::from_utf8(ran.stdout).unwrap();
        assert!(!env.contains("hunter2"), "{env}");
        assert!(env.lines().any(|l| l.starts_with("PATH=")), "{env}");
        // Cargo sets these for the test itself, and they are not admitted.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert!(!env.contains("CARGO_MANIFEST_DIR="), "{env}");
    }

    /// A tool that exits and leaves a process holding its output is an error,
    /// not a wait for that process.
    #[cfg(unix)]
    #[test]
    fn a_process_left_holding_the_output_does_not_hold_the_slot() {
        let started = Instant::now();
        let failure = run_tool(
            shell("sleep 60 & echo done"),
            "leaver",
            Duration::from_secs(30),
            1 << 20,
        )
        .err()
        .unwrap();
        assert_eq!(failure["outcome"], "error", "{failure}");
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    /// Timing out kills what the tool started along with it.
    #[cfg(unix)]
    #[test]
    fn a_timeout_kills_the_tools_children_too() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let mut cmd = shell("sleep 60 & echo $! > \"$1\"; wait");
        cmd.arg("sh").arg(&pid_file);
        let failure = run_tool(cmd, "slow", Duration::from_secs(2), 1 << 20)
            .err()
            .unwrap();
        assert_eq!(failure["outcome"], "timeout", "{failure}");
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let alive = || {
            Command::new("/bin/kill")
                .args(["-0", pid.trim()])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        // Killed at once, but reaped by init in its own time.
        let deadline = Instant::now() + Duration::from_secs(10);
        while alive() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!alive(), "the tool's child outlived it");
    }
}
