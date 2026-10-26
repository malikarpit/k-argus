//! # watchdog.rs
//! Automated Safety Watchdog & Rollback Circuit Breakers for Fault Campaigns.
//! Conforms to Problem 11 (§8), ADR-0024, and Phase ENG-13 Batch B02.
//! Unqualified rollback is unavailable: timeout never mutates host resources.

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::Instant;

pub const DEFAULT_WATCHDOG_TIMEOUT_SECONDS: f64 = 15.0;
pub const MAX_WATCHDOG_TIMEOUT_SECONDS: f64 = 3600.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogStatus {
    Idle,
    Armed,
    Disarmed,
    InvalidTimeout,
    Faulted,
    TimedOutRollbackUnavailable,
}

#[derive(Debug)]
struct State {
    status: WatchdogStatus,
    generation: u64,
    deadline: Option<Instant>,
}

#[derive(Debug)]
pub struct SafetyWatchdog {
    timeout: Option<Duration>,
    state: Arc<Mutex<State>>,
    task_handle: Option<JoinHandle<()>>,
}

fn refresh_deadline(state: &mut State) {
    if state.status == WatchdogStatus::Armed {
        state.status = match state.deadline {
            Some(deadline) if Instant::now() < deadline => WatchdogStatus::Armed,
            Some(_) => WatchdogStatus::TimedOutRollbackUnavailable,
            None => WatchdogStatus::Faulted,
        };
    }
}

impl SafetyWatchdog {
    pub fn new(timeout_seconds: f64) -> Self {
        let timeout = if timeout_seconds.is_finite()
            && timeout_seconds > 0.0
            && timeout_seconds <= MAX_WATCHDOG_TIMEOUT_SECONDS
        {
            Duration::try_from_secs_f64(timeout_seconds)
                .ok()
                .filter(|duration| !duration.is_zero())
        } else {
            None
        };
        Self {
            timeout,
            state: Arc::new(Mutex::new(State {
                status: if timeout.is_some() {
                    WatchdogStatus::Idle
                } else {
                    WatchdogStatus::InvalidTimeout
                },
                generation: 0,
                deadline: None,
            })),
            task_handle: None,
        }
    }

    pub fn validate_configuration(&self) -> Result<(), String> {
        self.timeout.map(|_| ()).ok_or_else(|| {
            "watchdog timeout must be finite, positive and at most 3600 seconds".into()
        })
    }

    fn mark_faulted(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.status = WatchdogStatus::Faulted;
        }
    }

    /// Compatibility entry point. New controllers must handle try_arm's error.
    pub fn arm(&mut self) {
        if let Err(error) = self.try_arm() {
            eprintln!("[WATCHDOG] unable to arm: {error}");
        }
    }

    pub fn try_arm(&mut self) -> Result<(), String> {
        self.disarm();
        self.validate_configuration()?;
        let timeout = self.timeout.ok_or("invalid watchdog timeout")?;
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            self.mark_faulted();
            "watchdog requires a Tokio runtime".to_string()
        })?;
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            self.mark_faulted();
            "watchdog deadline overflow".to_string()
        })?;
        // Tokio exposes an error here as a panic when the runtime lacks timers.
        // Convert it to an observable failure before publishing Armed state.
        let timer =
            std::panic::catch_unwind(|| tokio::time::sleep_until(deadline)).map_err(|_| {
                self.mark_faulted();
                "watchdog requires an enabled Tokio timer".to_string()
            })?;
        let generation = {
            let mut state = self.state.lock().map_err(|_| "watchdog state poisoned")?;
            let Some(generation) = state.generation.checked_add(1) else {
                state.status = WatchdogStatus::Faulted;
                return Err("watchdog generation exhausted".into());
            };
            state.generation = generation;
            state.status = WatchdogStatus::Armed;
            state.deadline = Some(deadline);
            generation
        };
        let shared = self.state.clone();
        self.task_handle = Some(runtime.spawn(async move {
            tokio::pin!(timer);
            loop {
                timer.as_mut().await;
                let next_deadline = {
                    let Ok(mut state) = shared.lock() else { return };
                    if state.generation != generation || state.status != WatchdogStatus::Armed {
                        return;
                    }
                    refresh_deadline(&mut state);
                    if state.status != WatchdogStatus::Armed {
                        eprintln!("[WATCHDOG] timed out; scoped rollback unavailable; no host changes attempted");
                        return;
                    }
                    state.deadline
                };
                let Some(deadline) = next_deadline else { return };
                timer.as_mut().reset(deadline);
            }
        }));
        Ok(())
    }

    fn refresh(&self, state: &mut State) {
        refresh_deadline(state);
        if state.status == WatchdogStatus::Armed
            && self
                .task_handle
                .as_ref()
                .is_some_and(|task| task.is_finished())
        {
            state.status = WatchdogStatus::Faulted;
        }
    }

    pub fn status(&self) -> WatchdogStatus {
        let Ok(mut state) = self.state.lock() else {
            return WatchdogStatus::Faulted;
        };
        self.refresh(&mut state);
        state.status
    }

    pub fn ensure_healthy(&self) -> Result<(), String> {
        match self.status() {
            WatchdogStatus::Armed => Ok(()),
            status => Err(format!("watchdog is not healthy: {status:?}")),
        }
    }

    pub fn ping(&self) {
        if let Ok(mut state) = self.state.lock() {
            self.refresh(&mut state);
            if state.status == WatchdogStatus::Armed {
                state.deadline = self
                    .timeout
                    .and_then(|timeout| Instant::now().checked_add(timeout));
                if state.deadline.is_none() {
                    state.status = WatchdogStatus::Faulted;
                }
            }
        }
    }

    pub fn disarm(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            self.refresh(&mut state);
            if state.status == WatchdogStatus::Armed {
                state.status = WatchdogStatus::Disarmed;
            }
        }
        if let Some(task) = self.task_handle.take() {
            task.abort();
        }
    }

    /// Atomically reject an overdue/faulted run or finish an armed generation.
    pub fn finish(&mut self) -> Result<(), String> {
        let result = match self.state.lock() {
            Ok(mut state) => {
                self.refresh(&mut state);
                if state.status == WatchdogStatus::Armed {
                    state.status = WatchdogStatus::Disarmed;
                    Ok(())
                } else {
                    Err(format!("watchdog cannot finish: {:?}", state.status))
                }
            }
            Err(_) => Err("watchdog state poisoned".into()),
        };
        if let Some(task) = self.task_handle.take() {
            task.abort();
        }
        result
    }

    pub fn try_emergency_rollback() -> Result<(), String> {
        // Legacy global firewall flush, fixed-interface qdisc deletion and
        // recursive host cgroup thaw had no resource ownership or recovery oracle.
        Err("BLOCKED: emergency rollback requires qualified owned resources; host-wide rollback is disabled".into())
    }

    /// Legacy compatibility wrapper; never implies that recovery succeeded.
    pub fn execute_emergency_rollback() {
        if let Err(error) = Self::try_emergency_rollback() {
            eprintln!("[WATCHDOG] {error}");
        }
    }
}

impl Drop for SafetyWatchdog {
    fn drop(&mut self) {
        self.disarm();
    }
}
