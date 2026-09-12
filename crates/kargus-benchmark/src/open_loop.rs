//! # open_loop.rs
//! Open-Loop Poisson Workload Generator with Independent Scheduling.
//! Conforms to Problem 12 (P12.9), INV-P12-08, and ADR-0010.

pub struct XorShift64Star {
    state: u64,
}

impl XorShift64Star {
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0xdeadbeefcafe } else { seed },
        }
    }

    #[inline(always)]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }

    #[inline(always)]
    pub fn next_f64(&mut self) -> f64 {
        // Map to (0.0, 1.0)
        let v = (self.next_u64() >> 11) as f64;
        (v + 1.0) / ((1u64 << 53) as f64 + 1.0)
    }
}

pub struct OpenLoopGenerator {
    target_rate_events_sec: u64,
    expected_interval_ns: u64,
    rng: XorShift64Star,
    current_scheduled_ns: u64,
}

impl OpenLoopGenerator {
    pub fn new(target_rate_events_sec: u64, start_time_ns: u64, seed: u64) -> Self {
        let rate = target_rate_events_sec.max(1);
        let interval_ns = 1_000_000_000 / rate;
        Self {
            target_rate_events_sec: rate,
            expected_interval_ns: interval_ns,
            rng: XorShift64Star::new(seed),
            current_scheduled_ns: start_time_ns,
        }
    }

    pub fn expected_interval_ns(&self) -> u64 {
        self.expected_interval_ns
    }

    /// Generates next scheduled emission timestamp using exponential inter-arrival time.
    /// delta_t = -ln(U) / lambda
    pub fn next_scheduled_ns(&mut self) -> u64 {
        let u = self.rng.next_f64();
        let delta_seconds = -u.ln() / (self.target_rate_events_sec as f64);
        let delta_ns = (delta_seconds * 1_000_000_000.0).clamp(1.0, 10_000_000_000.0) as u64;

        self.current_scheduled_ns = self.current_scheduled_ns.saturating_add(delta_ns);
        self.current_scheduled_ns
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_open_loop_generator_rate_average() {
        let mut gen = OpenLoopGenerator::new(1000, 0, 42); // 1,000 events/sec -> mean interval 1ms = 1,000,000 ns
        let mut sum_deltas = 0;
        let mut prev = 0;
        let count = 10_000;

        for _ in 0..count {
            let next = gen.next_scheduled_ns();
            sum_deltas += next - prev;
            prev = next;
        }

        let mean_interval_ns = sum_deltas / count;
        // Poisson mean interval should be within ~10% of 1,000,000 ns
        assert!(
            mean_interval_ns > 900_000 && mean_interval_ns < 1_100_000,
            "Mean interval {}ns not close to 1,000,000ns",
            mean_interval_ns
        );
    }
}
