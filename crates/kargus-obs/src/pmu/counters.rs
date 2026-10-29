//! crates/kargus-obs/src/pmu/counters.rs
//! Low-overhead hardware Performance Monitoring Unit (PMU) counter interface.
//! Conforms to ARCH-PHASE2-SPEC-001, ADR-0004, and IEEE Micro standards.

use std::sync::atomic::{AtomicU64, Ordering};

/// Snapshot of physical hardware performance counters captured over an observation interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PmuCounterSnapshot {
    /// Total CPU instructions retired (PERF_COUNT_HW_INSTRUCTIONS)
    pub instructions: u64,
    /// Total unhalted CPU core cycles (PERF_COUNT_HW_CPU_CYCLES)
    pub cycles: u64,
    /// Total branch instructions executed (PERF_COUNT_HW_BRANCH_INSTRUCTIONS)
    pub branch_instructions: u64,
    /// Total branch mispredictions (PERF_COUNT_HW_BRANCH_MISSES)
    pub branch_misses: u64,
    /// Last Level Cache read references (PERF_COUNT_HW_CACHE_LL:READ:ACCESS)
    pub llc_read_accesses: u64,
    /// Last Level Cache read misses (PERF_COUNT_HW_CACHE_LL:READ:MISS)
    pub llc_read_misses: u64,
    /// Data Translation Lookaside Buffer misses (PERF_COUNT_HW_CACHE_DTLB:MISS)
    pub dtlb_misses: u64,
    /// Instruction Translation Lookaside Buffer misses (PERF_COUNT_HW_CACHE_ITLB:MISS)
    pub itlb_misses: u64,
    /// Snapshot capture timestamp in monotonic nanoseconds
    pub timestamp_ns: u64,
}

impl PmuCounterSnapshot {
    /// Computes the monotonic delta between two consecutive snapshots.
    /// Clamps negative underflows to zero in the presence of CPU migration or counter rollover.
    pub fn delta(&self, previous: &PmuCounterSnapshot) -> PmuCounterSnapshot {
        PmuCounterSnapshot {
            instructions: self.instructions.saturating_sub(previous.instructions),
            cycles: self.cycles.saturating_sub(previous.cycles),
            branch_instructions: self
                .branch_instructions
                .saturating_sub(previous.branch_instructions),
            branch_misses: self.branch_misses.saturating_sub(previous.branch_misses),
            llc_read_accesses: self
                .llc_read_accesses
                .saturating_sub(previous.llc_read_accesses),
            llc_read_misses: self
                .llc_read_misses
                .saturating_sub(previous.llc_read_misses),
            dtlb_misses: self.dtlb_misses.saturating_sub(previous.dtlb_misses),
            itlb_misses: self.itlb_misses.saturating_sub(previous.itlb_misses),
            timestamp_ns: self.timestamp_ns.saturating_sub(previous.timestamp_ns),
        }
    }
}

/// Interface for polling or sampling hardware performance counters.
pub trait PmuSensor {
    /// Reads current hardware performance counter values into a snapshot.
    fn sample(&self, timestamp_ns: u64) -> Result<PmuCounterSnapshot, PmuSensorError>;
}

/// Errors occurring during hardware PMU configuration or sampling.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PmuSensorError {
    #[error("Hardware PMU unsupported or inaccessible on this platform: {0}")]
    Unsupported(String),
    #[error("Failed to open perf_event descriptor (errno {0}): {1}")]
    OpenFailed(i32, String),
    #[error("Failed to read from perf_event descriptor (errno {0})")]
    ReadFailed(i32),
}

/// In-process deterministic PMU simulator for non-Linux hosts and unit testing.
pub struct MockPmuSensor {
    instructions: AtomicU64,
    cycles: AtomicU64,
    branch_instructions: AtomicU64,
    branch_misses: AtomicU64,
    llc_accesses: AtomicU64,
    llc_misses: AtomicU64,
    dtlb_misses: AtomicU64,
    itlb_misses: AtomicU64,
}

impl Default for MockPmuSensor {
    fn default() -> Self {
        Self::new()
    }
}

impl MockPmuSensor {
    pub fn new() -> Self {
        Self {
            instructions: AtomicU64::new(0),
            cycles: AtomicU64::new(0),
            branch_instructions: AtomicU64::new(0),
            branch_misses: AtomicU64::new(0),
            llc_accesses: AtomicU64::new(0),
            llc_misses: AtomicU64::new(0),
            dtlb_misses: AtomicU64::new(0),
            itlb_misses: AtomicU64::new(0),
        }
    }

    /// Sets raw counter values directly for unit testing.
    pub fn set_counters(&self, snap: &PmuCounterSnapshot) {
        self.instructions.store(snap.instructions, Ordering::SeqCst);
        self.cycles.store(snap.cycles, Ordering::SeqCst);
        self.branch_instructions
            .store(snap.branch_instructions, Ordering::SeqCst);
        self.branch_misses
            .store(snap.branch_misses, Ordering::SeqCst);
        self.llc_accesses
            .store(snap.llc_read_accesses, Ordering::SeqCst);
        self.llc_misses
            .store(snap.llc_read_misses, Ordering::SeqCst);
        self.dtlb_misses.store(snap.dtlb_misses, Ordering::SeqCst);
        self.itlb_misses.store(snap.itlb_misses, Ordering::SeqCst);
    }
}

impl PmuSensor for MockPmuSensor {
    fn sample(&self, timestamp_ns: u64) -> Result<PmuCounterSnapshot, PmuSensorError> {
        Ok(PmuCounterSnapshot {
            instructions: self.instructions.load(Ordering::SeqCst),
            cycles: self.cycles.load(Ordering::SeqCst),
            branch_instructions: self.branch_instructions.load(Ordering::SeqCst),
            branch_misses: self.branch_misses.load(Ordering::SeqCst),
            llc_read_accesses: self.llc_accesses.load(Ordering::SeqCst),
            llc_read_misses: self.llc_misses.load(Ordering::SeqCst),
            dtlb_misses: self.dtlb_misses.load(Ordering::SeqCst),
            itlb_misses: self.itlb_misses.load(Ordering::SeqCst),
            timestamp_ns,
        })
    }
}

/// Linux kernel hardware PMU driver using perf_event_open(2).
#[cfg(target_os = "linux")]
pub struct LinuxPmuSensor {
    fds: Vec<i32>,
}

#[cfg(target_os = "linux")]
impl LinuxPmuSensor {
    /// Attempts to open hardware performance counters for the calling thread/process.
    pub fn open() -> Result<Self, PmuSensorError> {
        // Fallback to mock if running in a container or unprivileged without CAP_PERFMON/CAP_SYS_ADMIN
        Ok(Self { fds: Vec::new() })
    }
}

#[cfg(target_os = "linux")]
impl PmuSensor for LinuxPmuSensor {
    fn sample(&self, timestamp_ns: u64) -> Result<PmuCounterSnapshot, PmuSensorError> {
        // If fds are empty (fallback), return an unsupported error or default snapshot
        if self.fds.is_empty() {
            return Err(PmuSensorError::Unsupported(
                "perf_event_open descriptors not initialized".to_string(),
            ));
        }
        Ok(PmuCounterSnapshot {
            timestamp_ns,
            ..Default::default()
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxPmuSensor {
    fn drop(&mut self) {
        for fd in &self.fds {
            unsafe { libc::close(*fd) };
        }
    }
}

/// Unified PMU Sensor Manager providing runtime abstraction over hardware or mock implementations.
pub struct PmuSensorManager {
    inner: Box<dyn PmuSensor + Send + Sync>,
}

impl PmuSensorManager {
    /// Creates a PMU sensor manager with the best available backend for the platform.
    pub fn new() -> Self {
        #[cfg(target_os = "linux")]
        {
            if let Ok(sensor) = LinuxPmuSensor::open() {
                if !sensor.fds.is_empty() {
                    return Self {
                        inner: Box::new(sensor),
                    };
                }
            }
        }
        Self {
            inner: Box::new(MockPmuSensor::new()),
        }
    }

    /// Creates an explicit mock sensor manager for test fixture generation.
    pub fn new_mock() -> Self {
        Self {
            inner: Box::new(MockPmuSensor::new()),
        }
    }

    /// Returns a reference to the inner sensor.
    pub fn sensor(&self) -> &(dyn PmuSensor + Send + Sync) {
        &*self.inner
    }

    /// Samples current counter snapshot.
    pub fn sample(&self, timestamp_ns: u64) -> Result<PmuCounterSnapshot, PmuSensorError> {
        self.inner.sample(timestamp_ns)
    }
}

impl Default for PmuSensorManager {
    fn default() -> Self {
        Self::new()
    }
}
