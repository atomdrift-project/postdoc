//! Startup sizing. Keep I/O overlap for pull workers and limit the number
//! of foreground requests competing for the same analysis pool.
use std::num::NonZeroUsize;

/// An automatically chosen server pool must not override an idle child's
/// own sizing when the child runs in a smaller cgroup.
pub(crate) static AUTO_RAYON: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

const GIB: u64 = 1 << 30;

#[derive(Debug, Clone, Copy)]
pub(crate) struct Hardware {
    cores: usize,
    logical: usize,
    budget_gib: usize,
    /// Slot limit for the 16 GiB Apple silicon configuration measured on mini.
    apple_worker_slots: Option<usize>,
}

impl Hardware {
    pub(crate) fn detect(max_rss_gb: Option<i64>, worker: bool) -> Self {
        let tracker = crate::memory::worker_memory_basis();
        let mut hardware = Self::new(
            cleave::memory_tracker::physical_cpu_count(),
            cleave::memory_tracker::cpu_count(),
            tracker.bytes,
            max_rss_gb,
        );
        if worker && cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            hardware = hardware.apple_worker_profile(tracker.bytes, max_rss_gb);
        }
        hardware
    }

    fn new(
        physical: Option<usize>,
        available: Option<usize>,
        bytes: u64,
        max_rss_gb: Option<i64>,
    ) -> Self {
        // available_parallelism accounts for affinity and Linux CPU quotas.
        let logical = available.or(physical).unwrap_or(4).max(1);
        let cores = physical
            .unwrap_or_else(|| logical.div_ceil(2))
            .clamp(1, logical);
        let budget = match max_rss_gb.unwrap_or(0) {
            0 => crate::memory::automatic_budget_gib(bytes),
            n if n > 0 => (bytes / GIB).min(n.cast_unsigned()),
            _ => bytes / GIB,
        };
        let budget_gib = usize::try_from(budget).unwrap_or(usize::MAX).max(1);
        Self {
            cores,
            logical,
            budget_gib,
            apple_worker_slots: None,
        }
    }

    fn apple_worker_profile(mut self, bytes: u64, max_rss_gb: Option<i64>) -> Self {
        if self.cores == 4 && self.logical == 8 && bytes == 16 * GIB {
            // 2026-12-19, M1 mini, same 92 inputs and eight threads. Six
            // slots and an 8 GiB admission limit took 247.04 s vs 267.77 s at
            // 12 slots and 13 GiB and 257.64 s at four slots and 8 GiB.
            // Six slots compressed 5,982 pages vs 17,710 at 12 slots.
            // The runs used no swap. Apply the profile to this hardware
            // configuration.
            self.apple_worker_slots = Some(6);
            if max_rss_gb.unwrap_or(0) == 0 {
                self.budget_gib = self.budget_gib.min(8);
            }
        }
        self
    }

    pub(crate) fn budget_gib(self) -> usize {
        self.budget_gib
    }

    pub(crate) fn worker_slots(self) -> NonZeroUsize {
        // 2026-09-03 production replay: 16/32/48 slots on 16 cores used
        // about 5/5/9 cores while waiting for fetches and second opinions.
        // 2026-12-19 Fremont, 5 GiB admission: 90 triage inputs took
        // 64.85 s at 4 slots/10 threads vs 66.37 s at 8/12. Extrapolate
        // two slots per GiB above a 3 GiB allowance for the shared engine.
        let memory_slots = self.budget_gib.saturating_sub(3).saturating_mul(2);
        let cpu_slots = self
            .apple_worker_slots
            .unwrap_or(self.cores.saturating_mul(3));
        NonZeroUsize::new(cpu_slots.min(memory_slots)).unwrap_or(NonZeroUsize::MIN)
    }

    pub(crate) fn server_slots(self) -> NonZeroUsize {
        // Fremont, 36 POSTs at 1/4 clients (2026-12-19): nearest-rank p95
        // was 2.98/10.28 s at 10 threads and 4 slots. On a 12-core host
        // running 18 real-world PURLs (2026-12-30), 12 slots oversubscribed
        // private rayon pools ~3x (P50 6.77 s, wall 40.85 s), 4 slots (~3
        // physical cores/slot) gave P50 2.16 s, and 3 slots (4 physical
        // cores/slot) cut P50 to ~1.7 s with ~8% less total CPU and lower
        // peak RSS while keeping all cores saturated. Keep 4 slots on <12-core
        // hosts (Mac mini / Fremont) and allocate ~4 physical cores per
        // interactive slot on 12+ core hosts, bounded by memory budget.
        let cpu_slots = if self.cores >= 12 {
            self.cores / 4
        } else {
            4.min(self.cores)
        };
        NonZeroUsize::new(cpu_slots.min(self.budget_gib.saturating_sub(1)))
            .unwrap_or(NonZeroUsize::MIN)
    }

    pub(crate) fn worker_claim_limit(self) -> Option<u64> {
        // Fremont at MemoryHigh=6G stalled at 154/160 with large inputs,
        // even after raising high to 6.75 GiB. The 151 inputs <=16 MiB
        // finished in 179.67 s, peaking at 5486 MiB with zero high events.
        (self.budget_gib <= 5).then_some(16 << 20)
    }

    /// A wide worker already runs many analyses on blocking threads.
    /// Reserve Rayon for work within those analyses. Sizing both levels
    /// for the full machine multiplies live archive and parser state.
    /// See the triage replays in EXPERIMENTS.md.
    pub(crate) fn analysis_defaults(self, worker: bool) -> Vec<(&'static str, usize)> {
        if !worker || self.cores < 32 || self.rayon_threads() < self.cores.max(48) {
            return vec![("CLEAVE_RAYON_THREADS", self.rayon_threads())];
        }
        let pool = self.cores.div_ceil(2);
        // Owners can wait for their nested work while the remaining
        // top-level analyses make progress on their blocking threads.
        let owners = pool.div_ceil(8);
        vec![
            ("CLEAVE_RAYON_THREADS", pool),
            ("CLEAVE_INNER_PARALLEL_OWNERS", owners),
            ("CLEAVE_REGEX_SCRATCH_MB", 4),
            ("CLEAVE_MEMBER_WINDOW_MB", 48),
            ("SCAN_CLEAVE_CONCURRENCY", pool + owners),
            ("SCAN_SMALL_LANE", self.cores.div_ceil(4)),
            ("SCAN_SMALL_JOB_MB", 4),
            ("SCAN_STAGED_BUFFER_MB", 512),
            #[cfg(target_os = "linux")]
            ("SCAN_SPOOL_THRESHOLD_MB", 16),
        ]
    }

    pub(crate) fn rayon_threads(self) -> usize {
        // At four slots the same 90-file run took 78.19 s with 6 threads
        // and 64.85 s with 10. Use two threads per budget GiB as a ceiling.
        // Follow scan's wide x86 SMT policy (half the sibling threads).
        let cpu_limit = if cfg!(target_arch = "x86_64") && self.cores >= 8 {
            self.logical.min(self.cores.saturating_add(self.cores / 2))
        } else {
            self.logical
        };
        cpu_limit.min(self.budget_gib.saturating_mul(2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_apple_silicon_worker_uses_mini_replay_settings() {
        // The 92-file six-slot run was 20.73 s faster and compressed about
        // one third as many pages as the 12-slot run. Keep all eight threads.
        let host = Hardware::new(Some(4), Some(8), 16 * GIB, None);
        assert_eq!(host.worker_slots().get(), 12);
        // With four request slots, 32 Mac mini uploads gave 6.34/9.52 s p95
        // at one/four clients with eight threads and 6.67/9.49 with four.
        assert_eq!(host.server_slots().get(), 4);
        assert_eq!(host.rayon_threads(), 8);
        let worker = host.apple_worker_profile(16 * GIB, None);
        assert_eq!(worker.worker_slots().get(), 6);
        assert_eq!(worker.budget_gib(), 8);
        assert_eq!(worker.rayon_threads(), 8);
        assert_eq!(worker.worker_claim_limit(), None);

        let bigger = Hardware::new(Some(4), Some(8), 24 * GIB, None);
        assert_eq!(
            bigger
                .apple_worker_profile(24 * GIB, None)
                .worker_slots()
                .get(),
            12
        );

        let explicit = Hardware::new(Some(4), Some(8), 16 * GIB, Some(10));
        assert_eq!(
            explicit
                .apple_worker_profile(16 * GIB, Some(10))
                .budget_gib(),
            10
        );
    }

    #[test]
    fn fremont_under_the_six_gib_service_limit() {
        // SteamOS, 2026-12-19. The automatic replay finished 151 jobs
        // (148 unique inputs) in 178.88 s with 5557 MiB peak group usage,
        // 5408 MiB minimum host availability and no memory.high events.
        // All root verdicts matched the manually sized 179.67 s run.
        // Detailed reports varied on 16 roots, including one different
        // benign member of a 256-record archive. No full parity claim.
        // With these settings, p95 across 36 uploads was 3.21 s serial
        // and 10.25 s at four clients. The old defaults gave 3.18/10.60 s.
        let host = Hardware::new(Some(6), Some(12), 6 * GIB, None);
        assert_eq!(host.rayon_threads(), 10);
        assert_eq!(host.worker_slots().get(), 4);
        assert_eq!(host.server_slots().get(), 4);
        assert_eq!(host.worker_claim_limit(), Some(16 << 20));
    }

    #[test]
    fn constrained_claims_follow_the_rounded_budget() {
        // The 160-job replay stalled with large inputs on Fremont.
        // Five GiB is the measured admission budget. Releasing the cap
        // at six is a policy boundary, unmeasured on larger hosts.
        let below = Hardware::new(Some(6), Some(12), 7 * GIB, None);
        assert_eq!(below.worker_claim_limit(), Some(16 << 20));
        let above = Hardware::new(Some(6), Some(12), 8 * GIB, None);
        assert_eq!(above.worker_claim_limit(), None);
        assert_eq!(above.worker_slots().get(), 6);
        assert_eq!(above.server_slots().get(), 4);
        assert_eq!(above.rayon_threads(), 12);
    }

    #[test]
    fn roomy_worker_overlaps_io_while_server_limits_contention() {
        // On the 16-core production worker 48 slots kept about nine cores
        // busy vs five at 32 slots. The server cap here is an extrapolation.
        let host = Hardware::new(Some(16), Some(32), 32 * GIB, Some(0));
        assert_eq!(host.analysis_defaults(true), host.analysis_defaults(false));
        assert_eq!(host.worker_slots().get(), 48);
        assert_eq!(host.server_slots().get(), 4);
        assert_eq!(host.worker_claim_limit(), None);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(host.rayon_threads(), 24);
    }

    #[test]
    fn wide_workers_bound_nested_work_while_preserving_io_overlap() {
        let host = Hardware::new(Some(64), Some(128), 256 * GIB, None);
        assert_eq!(host.worker_slots().get(), 192);
        assert_eq!(
            host.analysis_defaults(false),
            [("CLEAVE_RAYON_THREADS", host.rayon_threads())]
        );
        let defaults = host.analysis_defaults(true);
        assert!(defaults.contains(&("CLEAVE_RAYON_THREADS", 32)));
        assert!(defaults.contains(&("SCAN_CLEAVE_CONCURRENCY", 36)));
        assert!(defaults.contains(&("SCAN_SMALL_LANE", 16)));
        assert!(defaults.contains(&("SCAN_SMALL_JOB_MB", 4)));
        #[cfg(target_os = "linux")]
        assert!(defaults.contains(&("SCAN_SPOOL_THRESHOLD_MB", 16)));
        let limited = Hardware::new(Some(64), Some(128), 256 * GIB, Some(6));
        assert_eq!(
            limited.analysis_defaults(true),
            [("CLEAVE_RAYON_THREADS", 12)]
        );
    }

    #[test]
    fn cpu_quota_bounds_a_larger_host() {
        let host = Hardware::new(Some(32), Some(2), 64 * GIB, None);
        assert_eq!(host.rayon_threads(), 2);
        assert_eq!(host.worker_slots().get(), 6);
        assert_eq!(host.server_slots().get(), 2);
    }

    #[test]
    fn explicit_memory_budget_can_only_reduce_detected_capacity() {
        let host = Hardware::new(Some(16), Some(32), 128 * GIB, Some(5));
        assert_eq!(host.rayon_threads(), 10);
        assert_eq!(host.worker_slots().get(), 4);
        assert_eq!(host.server_slots().get(), 4);
        for rss in [Some(-1), Some(128)] {
            let tiny = Hardware::new(None, Some(1), GIB / 2, rss);
            assert_eq!(tiny.rayon_threads(), 1);
            assert_eq!(tiny.worker_slots().get(), 1);
            assert_eq!(tiny.server_slots().get(), 1);
        }
    }

    #[test]
    fn missing_topology_still_yields_a_usable_pool() {
        let host = Hardware::new(None, None, 16 * GIB, None);
        assert_eq!(host.rayon_threads(), 4);
        assert_eq!(host.worker_slots().get(), 6);
        assert_eq!(host.server_slots().get(), 2);
    }
}
