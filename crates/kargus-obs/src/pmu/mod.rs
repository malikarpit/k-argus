//! crates/kargus-obs/src/pmu/mod.rs
//! Zone 1 Bare-Metal Hardware PMU Observability and Microarchitectural Telemetry.
//! Conforms to ARCH-PHASE2-SPEC-001, ARCH-HW-002, and IEEE Micro standards.

pub mod counters;

pub use counters::{
    MockPmuSensor, PmuCounterSnapshot, PmuSensor, PmuSensorError, PmuSensorManager,
};

/// 6-Dimensional Microarchitectural Feature Vector (\vec{X}_t).
/// Computed over bounded instruction and cycle deltas to identify execution anomalies.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MicroarchitecturalFeatureVector {
    /// Instructions Per Cycle: IPC = instructions / cycles
    pub ipc: f64,
    /// Cycles Per Instruction: CPI = cycles / instructions
    pub cpi: f64,
    /// Branch Misprediction Ratio: \rho_{branch} = branch_misses / branch_instructions
    pub branch_miss_ratio: f64,
    /// Instruction Density per Branch: D_{branch} = instructions / branch_instructions
    pub instructions_per_branch: f64,
    /// Last Level Cache Miss Rate: MissRate_{LLC} = llc_misses / llc_accesses
    pub llc_miss_rate: f64,
    /// TLB Miss Density: (dtlb_misses + itlb_misses) / instructions
    pub tlb_miss_density: f64,
}

impl Default for MicroarchitecturalFeatureVector {
    fn default() -> Self {
        Self {
            ipc: 2.0, // Baseline nominal compute
            cpi: 0.5,
            branch_miss_ratio: 0.02,
            instructions_per_branch: 15.0,
            llc_miss_rate: 0.05,
            tlb_miss_density: 0.001,
        }
    }
}

impl MicroarchitecturalFeatureVector {
    /// Computes normalized feature metrics from a snapshot delta.
    pub fn from_delta(delta: &PmuCounterSnapshot) -> Self {
        let instrs = delta.instructions.max(1) as f64;
        let cycles = delta.cycles.max(1) as f64;
        let branches = delta.branch_instructions.max(1) as f64;
        let b_misses = delta.branch_misses as f64;
        let llc_access = delta.llc_read_accesses.max(1) as f64;
        let llc_misses = delta.llc_read_misses as f64;
        let tlb_misses = (delta.dtlb_misses.saturating_add(delta.itlb_misses)) as f64;

        Self {
            ipc: instrs / cycles,
            cpi: cycles / instrs,
            branch_miss_ratio: (b_misses / branches).min(1.0),
            instructions_per_branch: instrs / branches,
            llc_miss_rate: (llc_misses / llc_access).min(1.0),
            tlb_miss_density: tlb_misses / instrs,
        }
    }

    /// Classifies the execution profile into an anomaly class using formal mathematical bounds.
    pub fn classify(&self) -> PmuAnomalyClassification {
        // 1. ROP / JOP Gadget Chains (Smashing the Gadgets, IEEE S&P):
        // Very low instructions per branch (<= 4.5) paired with high branch mispredictions (>= 35%)
        if self.instructions_per_branch <= 4.5 && self.branch_miss_ratio >= 0.35 {
            return PmuAnomalyClassification::RopJopGadgetChain;
        }

        // 2. Flush+Reload / Prime+Probe Side-Channel Snooping (USENIX Security 2014):
        // Abnormal Last Level Cache miss rate (>= 85%) during cryptographic table lookups
        if self.llc_miss_rate >= 0.85 {
            return PmuAnomalyClassification::FlushReloadSideChannel;
        }

        // 3. Execution Pipeline Collapse / Spinlock DoS:
        // IPC collapses below 0.20 on tight spinlocks or malicious memory bus contention
        if self.ipc < 0.20 {
            return PmuAnomalyClassification::PipelineStallDos;
        }

        // 4. Memory Scanning / ASLR Brute-Forcing:
        // Burst of TLB misses (> 5% of all retired instructions)
        if self.tlb_miss_density > 0.05 {
            return PmuAnomalyClassification::TlbScanAslrBruteforce;
        }

        PmuAnomalyClassification::Nominal
    }
}

/// Anomaly taxonomy derived from hardware Performance Monitoring Unit counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmuAnomalyClassification {
    /// Nominal legitimate workload execution
    Nominal,
    /// Return-Oriented Programming (ROP / JOP) short gadget execution chain
    RopJopGadgetChain,
    /// Flush+Reload or Prime+Probe cache eviction side-channel snoop
    FlushReloadSideChannel,
    /// Execution pipeline collapse or spinlock denial of service
    PipelineStallDos,
    /// Memory scanning, heap spraying, or ASLR brute-force address discovery
    TlbScanAslrBruteforce,
}

/// Sequential Hypothesis Testing (CUSUM Algorithm) for changepoint detection.
/// S_k = max(0, S_{k-1} + (X_k - \mu_0) - \delta / 2)
#[derive(Debug, Clone)]
pub struct CusumDetector {
    baseline_mean: f64,
    drift_delta: f64,
    threshold: f64,
    cumulative_sum: f64,
}

impl CusumDetector {
    /// Initializes a CUSUM changepoint detector with baseline mean \mu_0, expected jump \delta, and threshold h.
    pub fn new(baseline_mean: f64, drift_delta: f64, threshold: f64) -> Self {
        Self {
            baseline_mean,
            drift_delta,
            threshold,
            cumulative_sum: 0.0,
        }
    }

    /// Evaluates sample X_k and returns true if cumulative sum exceeds threshold h.
    pub fn update(&mut self, sample: f64) -> bool {
        let increment = (sample - self.baseline_mean) - (self.drift_delta / 2.0);
        self.cumulative_sum = (self.cumulative_sum + increment).max(0.0);
        self.cumulative_sum >= self.threshold
    }

    /// Resets the cumulative sum accumulator.
    pub fn reset(&mut self) {
        self.cumulative_sum = 0.0;
    }

    /// Current cumulative sum score.
    pub fn score(&self) -> f64 {
        self.cumulative_sum
    }
}

/// PMU Observability Subsystem integrating sensors, feature extraction, and CUSUM tracking.
pub struct PmuSubsystem {
    manager: PmuSensorManager,
    last_snapshot: Option<PmuCounterSnapshot>,
    branch_cusum: CusumDetector,
    llc_cusum: CusumDetector,
}

impl PmuSubsystem {
    /// Creates a new PMU observability subsystem with default CUSUM detectors.
    pub fn new(manager: PmuSensorManager) -> Self {
        Self {
            manager,
            last_snapshot: None,
            // Branch misprediction CUSUM: baseline 2%, shift 30%, threshold 3.0
            branch_cusum: CusumDetector::new(0.02, 0.30, 3.0),
            // LLC cache miss CUSUM: baseline 5%, shift 75%, threshold 3.0
            llc_cusum: CusumDetector::new(0.05, 0.75, 3.0),
        }
    }

    /// Polls counters, computes features, and classifies the current interval.
    pub fn evaluate(
        &mut self,
        now_ns: u64,
    ) -> Result<(MicroarchitecturalFeatureVector, PmuAnomalyClassification), PmuSensorError> {
        let current = self.manager.sample(now_ns)?;
        let features = match self.last_snapshot {
            Some(prev) => {
                let delta = current.delta(&prev);
                MicroarchitecturalFeatureVector::from_delta(&delta)
            }
            None => MicroarchitecturalFeatureVector::default(),
        };

        self.last_snapshot = Some(current);

        // Update sequential hypothesis detectors
        let branch_alarm = self.branch_cusum.update(features.branch_miss_ratio);
        let llc_alarm = self.llc_cusum.update(features.llc_miss_rate);

        let mut classification = features.classify();
        if classification == PmuAnomalyClassification::Nominal {
            if branch_alarm {
                classification = PmuAnomalyClassification::RopJopGadgetChain;
            } else if llc_alarm {
                classification = PmuAnomalyClassification::FlushReloadSideChannel;
            }
        }

        Ok((features, classification))
    }

    /// ARCHITECTURAL AUTHORITY SEPARATION MANDATE:
    /// Hardware PMU signals provide analytical telemetry for Zone 2 state assessment.
    /// Under the non-compensatory safety invariant, PMU signals ALONE must NEVER
    /// directly mint capability tokens or actuate autonomous kernel containment.
    pub fn is_autonomous_containment_permitted(&self) -> bool {
        false
    }
}
