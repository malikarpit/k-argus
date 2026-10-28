//! Opt-in diagnostic only. Native Linux qualification and explicit attach approval
//! are prerequisites; this example is never invoked by the observer daemon.
use kargus_common::{KargusEventRecord, KARGUS_EVENT_EXEC};
use kargus_ebpf::BpfObserver;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const ATTEMPTS: usize = 3;
const CALLBACK_LIMIT: usize = 4096;
const RUN_LIMIT: Duration = Duration::from_secs(20);
const CHILD_LIMIT: Duration = Duration::from_secs(2);
const CLEANUP_LIMIT: Duration = Duration::from_secs(1);
const TAIL: Duration = Duration::from_millis(200);
const USAGE: &str =
    "exec_only_fixture --run-exec-only /absolute/object.bpf.o /absolute/exec_exit_zero";

enum Invocation {
    Help,
    Run { object: PathBuf, child: PathBuf },
}

fn parse(args: &[OsString]) -> Result<Invocation, &'static str> {
    if args.len() == 1 && args[0] == "--help" {
        return Ok(Invocation::Help);
    }
    if args.len() != 3 || args[0] != "--run-exec-only" {
        return Err("INVALID_INPUT");
    }
    let object = PathBuf::from(&args[1]);
    let child = PathBuf::from(&args[2]);
    if !object.is_absolute()
        || !child.is_absolute()
        || child.file_name() != Some("exec_exit_zero".as_ref())
    {
        return Err("INVALID_INPUT");
    }
    Ok(Invocation::Run { object, child })
}

fn exact_file(path: &Path) -> bool {
    path.is_file() && path.canonicalize().is_ok_and(|canonical| canonical == path)
}

#[derive(Default)]
struct Accounting {
    ids: [u32; ATTEMPTS],
    seen: [usize; ATTEMPTS],
    outcomes: [Option<bool>; ATTEMPTS],
    exit_codes: [Option<i32>; ATTEMPTS],
    spawned: usize,
    spawn_calls: usize,
    exited_zero: usize,
    reaped: usize,
    callbacks: usize,
    received: usize,
    unrelated: usize,
    non_exec: usize,
}

impl Accounting {
    fn observe(
        &mut self,
        record: &KargusEventRecord,
        child: &Path,
        deadline: Instant,
    ) -> Result<(), ()> {
        if Instant::now() >= deadline || self.callbacks >= CALLBACK_LIMIT {
            return Err(());
        }
        self.callbacks += 1;
        if record.event_type != KARGUS_EVENT_EXEC {
            self.non_exec += 1;
            return Ok(());
        }
        self.received += 1;
        // Compare only the owned PID, parent PID, and exact executable path. No
        // fabricated birth/namespace/time enrichment; PID reuse fails the run.
        let bytes = child.as_os_str().as_encoded_bytes();
        let path_matches = record.payload_len as usize == bytes.len() + 1
            && record.payload.get(..bytes.len()) == Some(bytes)
            && record.payload.get(bytes.len()) == Some(&0);
        if let Some(index) = self.ids[..self.spawned].iter().position(|id| {
            *id == record.anchor.host_pid && record.ppid == std::process::id() && path_matches
        }) {
            self.seen[index] += 1;
        } else {
            self.unrelated += 1;
        }
        Ok(())
    }

    fn matched(&self) -> usize {
        self.seen[..self.spawned]
            .iter()
            .filter(|count| **count > 0)
            .count()
    }

    fn duplicates(&self) -> usize {
        self.seen[..self.spawned]
            .iter()
            .map(|count| count.saturating_sub(1))
            .sum()
    }
}

// Child::drop does not reap. Every normal error path explicitly cleans the sole
// owned child. Kernel calls may still stall: a reviewed external watchdog and
// disposable guest isolation are mandatory, not an application-level guarantee.
fn stop_and_reap(child: &mut Child) -> Result<(), &'static str> {
    let status_failed = match child.try_wait() {
        Ok(Some(_)) => return Ok(()),
        Ok(None) => false,
        Err(_) => true,
    };
    let kill_failed = child.kill().is_err();
    let deadline = Instant::now() + CLEANUP_LIMIT;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return if kill_failed || status_failed {
                    Err("CLEANUP_ERROR_REAPED")
                } else {
                    Ok(())
                }
            }
            Err(_) => return Err("REAP_STATUS_ERROR"),
            Ok(None) if Instant::now() >= deadline => return Err("REAP_TIMEOUT"),
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

fn capture(
    observer: &mut BpfObserver,
    counts: &mut Accounting,
    child: &Path,
    deadline: Instant,
) -> Result<(), &'static str> {
    if Instant::now() >= deadline {
        return Err("DEADLINE");
    }
    observer
        .poll_events(25, |record| counts.observe(record, child, deadline))
        .map(|_| ())
        .map_err(|_| "CAPTURE_ERROR_OR_CALLBACK_LIMIT")
}

fn workload(
    observer: &mut BpfObserver,
    counts: &mut Accounting,
    child_path: &Path,
    deadline: Instant,
) -> Result<(), &'static str> {
    for index in 0..ATTEMPTS {
        if Instant::now() >= deadline {
            return Err("DEADLINE");
        }
        counts.spawn_calls += 1;
        let mut child = Command::new(child_path)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "SPAWN_ERROR_UNKNOWN_ATTEMPT")?;
        let pid = child.id();
        counts.ids[index] = pid;
        counts.spawned += 1;
        let child_deadline = (Instant::now() + CHILD_LIMIT).min(deadline);
        let mut reaped = false;
        let result = if counts.ids[..index].contains(&pid) {
            Err("PID_REUSE")
        } else {
            loop {
                if Instant::now() >= child_deadline {
                    break Err("CHILD_OR_RECORD_TIMEOUT");
                }
                if let Err(error) = capture(observer, counts, child_path, deadline) {
                    break Err(error);
                }
                if !reaped {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            // Outcome is independent of LSM attempt observation.
                            counts.outcomes[index] = Some(status.success());
                            counts.exit_codes[index] = status.code();
                            reaped = true;
                            counts.reaped += 1;
                            if !status.success() {
                                break Err("CHILD_NONZERO");
                            }
                            counts.exited_zero += 1;
                        }
                        Ok(None) => (),
                        Err(_) => break Err("CHILD_STATUS_ERROR"),
                    }
                }
                if reaped && counts.seen[index] > 0 {
                    break Ok(());
                }
            }
        };
        // Even capture/status/timeout errors stop spawning and clean this child.
        stop_and_reap(&mut child)?;
        if !reaped {
            counts.reaped += 1;
        }
        result?;
    }
    let tail_deadline = (Instant::now() + TAIL).min(deadline);
    while Instant::now() < tail_deadline {
        capture(observer, counts, child_path, deadline)?;
    }
    Ok(())
}

fn run(object: &Path, child: &Path) -> ExitCode {
    if !exact_file(object)
        || !exact_file(child)
        || child.as_os_str().as_encoded_bytes().len() >= 512
    {
        eprintln!("INVALID_FILE_IDENTITY");
        return ExitCode::FAILURE;
    }
    let deadline = Instant::now() + RUN_LIMIT;
    let mut observer = match BpfObserver::load_exec_only_no_pins(object) {
        Ok(observer) => observer,
        Err(_) => {
            eprintln!("INIT_FAILED");
            return ExitCode::FAILURE;
        }
    };
    let before = observer.query_drop_count().ok();
    let mut counts = Accounting::default();
    let result = if before.is_some() {
        workload(&mut observer, &mut counts, child, deadline)
    } else {
        Err("INITIAL_DROPS_UNKNOWN")
    };
    let after = observer.query_drop_count().ok();
    let delta = before
        .zip(after)
        .and_then(|(start, end)| end.checked_sub(start));
    let matched = counts.matched();
    let missing = counts.spawned - matched;
    let extra = counts.received - matched;
    let clean = result.is_ok()
        && counts.spawned == ATTEMPTS
        && counts.exited_zero == ATTEMPTS
        && counts.reaped == ATTEMPTS
        && missing == 0
        && extra == 0
        && counts.non_exec == 0
        && delta == Some(0)
        && Instant::now() < deadline;
    // Release the owned link before any output operation can fail or panic.
    drop(observer);
    for index in 0..counts.spawned {
        println!(
            "owned_child index={} pid={} success={:?} code={:?}",
            index, counts.ids[index], counts.outcomes[index], counts.exit_codes[index]
        );
    }
    println!("accounting requested={} spawn_calls={} expected={} received={} matched={} missing={} duplicate={} unrelated={} extra={} non_exec={} exited_zero={} reaped={} callbacks={}",
        ATTEMPTS, counts.spawn_calls, counts.spawned, counts.received, matched, missing,
        counts.duplicates(), counts.unrelated, extra, counts.non_exec, counts.exited_zero, counts.reaped, counts.callbacks);
    println!(
        "drops before={:?} after={:?} delta={:?} scope=guest_wide_not_workload_attribution",
        before, after, delta
    );
    println!(
        "completion clean={} status={}",
        clean,
        result.err().unwrap_or(if clean {
            "BOUNDED_ACCOUNTING_ONLY"
        } else {
            "INCOMPLETE"
        })
    );
    if clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).take(4).collect();
    match parse(&args) {
        Ok(Invocation::Help) => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}: {USAGE}");
            ExitCode::FAILURE
        }
        Ok(Invocation::Run { object, child }) => {
            if !cfg!(target_os = "linux") {
                eprintln!("UNSUPPORTED_PLATFORM: actual capture requires Linux");
                return ExitCode::FAILURE;
            }
            run(&object, &child)
        }
    }
}
