"""Finite host controls of the actual diagnostic source; never libbpf or a VM.

The runtime control substitutes ONLY the observer/record and child interfaces,
and the platform refusal. It does not qualify native ABI, signals, or cleanup.
The unadapted CLI control preserves the platform refusal and aborts on init.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "crates/kargus-ebpf/examples/exec_only_fixture.rs"
CHILD = ROOT / "testbed/fixtures/exec_exit_zero.c"
RUSTC = Path(os.environ.get("RUSTC") or shutil.which("rustc") or Path.home() / ".cargo/bin/rustc")

FAKES = r'''
mod kargus_common {
    pub const KARGUS_EVENT_EXEC:u32=1;
    pub struct Anchor { pub host_pid:u32 }
    pub struct KargusEventRecord { pub event_type:u32,pub anchor:Anchor,pub ppid:u32,pub payload:[u8;512],pub payload_len:u32 }
}
mod control {
    use std::sync::atomic::{AtomicU32,Ordering};
    pub static PID:AtomicU32=AtomicU32::new(0);
    pub fn mode()->String { std::env::var("FIXTURE_CONTROL_MODE").unwrap_or_default() }
    pub fn record(pid:u32)->crate::kargus_common::KargusEventRecord {
        let p=std::env::var("FIXTURE_CONTROL_CHILD").unwrap();
        let mut payload=[0;512];payload[..p.len()].copy_from_slice(p.as_bytes());
        crate::kargus_common::KargusEventRecord {event_type:1,anchor:crate::kargus_common::Anchor{host_pid:pid},ppid:std::process::id(),payload,payload_len:p.len() as u32+1}
    }
    pub struct Command;
    pub struct Child { pid:u32,killed:bool,reaped:bool,status_calls:usize }
    pub struct Status(bool);
    impl Status { pub fn success(&self)->bool{self.0} pub fn code(&self)->Option<i32>{Some(if self.0{0}else{1})} }
    impl Command {
        pub fn new(_: &std::path::Path)->Self{Self}
        pub fn env_clear(&mut self)->&mut Self{self}
        pub fn stdin(&mut self,_:std::process::Stdio)->&mut Self{self}
        pub fn stdout(&mut self,_:std::process::Stdio)->&mut Self{self}
        pub fn stderr(&mut self,_:std::process::Stdio)->&mut Self{self}
        pub fn spawn(&mut self)->Result<Child,()>{
            eprintln!("CONTROL spawn");
            if mode()=="spawn_error" {return Err(())}
            let pid=PID.fetch_add(1,Ordering::SeqCst)+1000;
            // Store exact expected child ID for the observer double; no real OS child.
            Ok(Child{pid,killed:false,reaped:false,status_calls:0})
        }
    }
    impl Child {
        pub fn id(&self)->u32{self.pid}
        pub fn try_wait(&mut self)->Result<Option<Status>,()>{
            self.status_calls+=1;
            let m=mode();
            if m=="status_error" && self.status_calls<=2{return Err(())}
            if m=="cleanup_stuck" || ((m=="child_timeout" || m=="capture_error_running") && !self.killed){return Ok(None)}
            if !self.reaped {self.reaped=true;eprintln!("CONTROL reap {}",self.pid)}
            Ok(Some(Status(m!="child_nonzero" && !self.killed)))
        }
        pub fn kill(&mut self)->Result<(),()>{self.killed=true;eprintln!("CONTROL kill {}",self.pid);Ok(())}
    }
    impl Drop for Child {fn drop(&mut self){eprintln!("CONTROL child_drop {} reaped={}",self.pid,self.reaped)}}
}
mod kargus_ebpf {
    pub struct BpfObserver { last:u32,queries:usize }
    impl BpfObserver {
        pub fn load_exec_only_no_pins(_: &std::path::Path)->Result<Self,()> {
            if std::env::var("FIXTURE_CONTROL_ALLOW_FAKE_INIT").is_err(){panic!("UNEXPECTED INITIALIZATION")}
            eprintln!("CONTROL fake_init");
            if crate::control::mode()=="init_error"{Err(())}else{Ok(Self{last:0,queries:0})}
        }
        pub fn query_drop_count(&mut self)->Result<u64,()> {
            self.queries+=1; let m=crate::control::mode();
            if m=="before_unknown" || (m=="after_unknown" && self.queries==2){Err(())}
            else if m=="drops" && self.queries==2{Ok(3)}
            else if m=="drops_decrease" && self.queries==1{Ok(9)}else{Ok(0)}
        }
        pub fn poll_events<F>(&mut self,_:i32,mut f:F)->Result<usize,()> where F:FnMut(&crate::kargus_common::KargusEventRecord)->Result<(),()> {
            let m=crate::control::mode();
            if m=="capture_error_running"{return Err(())}
            let pid=crate::control::PID.load(std::sync::atomic::Ordering::SeqCst)+999;
            if m=="flood" {
                for _ in 0..10000 { f(&crate::control::record(999999))?; }
                panic!("callback did not bound flood")
            }
            if m=="missing" {std::thread::sleep(std::time::Duration::from_millis(10));return Ok(0)}
            if pid!=self.last {
                self.last=pid;
                if m=="extra"{f(&crate::control::record(999999))?}
                let mut record=crate::control::record(pid);
                if m=="wrong_path"{record.payload[0]=b'!'}
                f(&record)?;
                if m=="duplicate"{f(&record)?}
                return Ok(1)
            }
            std::thread::sleep(std::time::Duration::from_millis(5));Ok(0)
        }
    }
    impl Drop for BpfObserver {fn drop(&mut self){eprintln!("CONTROL observer_drop")}}
}
'''

PURE_TESTS = r'''
#[cfg(test)] mod fixture_controls {
    use super::*;
    #[test] fn callback_deadline_and_budget() {
        let path=Path::new("/owned/exec_exit_zero");
        std::env::set_var("FIXTURE_CONTROL_CHILD",path);
        let record=crate::control::record(1000);
        let mut a=Accounting::default();
        assert!(a.observe(&record,path,Instant::now()-Duration::from_millis(1)).is_err());
        assert_eq!(a.callbacks,0);
        let deadline=Instant::now()+Duration::from_secs(1);
        for _ in 0..CALLBACK_LIMIT {assert!(a.observe(&record,path,deadline).is_ok())}
        assert!(a.observe(&record,path,deadline).is_err());
        assert_eq!(a.callbacks,CALLBACK_LIMIT);
        assert_eq!(a.received,CALLBACK_LIMIT);
    }
    #[test] fn raw_matching_and_nonexec_are_not_inferred() {
        let path=Path::new("/owned/exec_exit_zero");
        std::env::set_var("FIXTURE_CONTROL_CHILD",path);
        let mut a=Accounting::default();a.ids[0]=1000;a.spawned=1;
        let mut record=crate::control::record(1000);
        let deadline=Instant::now()+Duration::from_secs(1);
        record.event_type=2;a.observe(&record,path,deadline).unwrap();
        assert_eq!((a.received,a.non_exec,a.matched()),(0,1,0));
        record.event_type=1;record.ppid+=1;a.observe(&record,path,deadline).unwrap();
        assert_eq!((a.unrelated,a.matched()),(1,0));
        record.ppid=std::process::id();record.payload_len-=1;
        a.observe(&record,path,deadline).unwrap();assert_eq!(a.matched(),0);
        record.payload_len+=1;a.observe(&record,path,deadline).unwrap();
        a.observe(&record,path,deadline).unwrap();assert_eq!((a.matched(),a.duplicates()),(1,1));
    }
}
'''


def command(argv, env=None, timeout=20):
    result = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if len(result.stdout) + len(result.stderr) > 65536:
        raise AssertionError("control output limit")
    return result


@unittest.skipUnless(RUSTC.is_file() and shutil.which("clang"), "reviewed local compiler unavailable")
class ExecOnlyFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SOURCE.is_file() or not CHILD.is_file():
            raise AssertionError("required owned fixture source missing")
        cls.tmp = tempfile.TemporaryDirectory(prefix="exec-fixture-", dir=os.environ.get("EXEC_FIXTURE_CONTROL_ROOT"))
        # Default macOS temp paths can alias /private/var through /var.
        cls.scratch = Path(cls.tmp.name).resolve()
        cls.child = cls.scratch / "exec_exit_zero"
        cls.object = cls.scratch / "inert-object.bpf.o"
        cls.object.write_bytes(b"HOST CONTROL ONLY; never a BPF object")
        source = SOURCE.read_text().replace("//!", "//")
        adapted = source.replace("use std::process::{Child, Command, ExitCode, Stdio};", "use std::process::{ExitCode, Stdio};\nuse crate::control::{Child, Command};")
        if adapted == source or source.count('if !cfg!(target_os = "linux")') != 1:
            raise AssertionError("host adaptation seam changed; inspect source")
        adapted = adapted.replace('if !cfg!(target_os = "linux")', "if false")
        for name, text, extra in [("cli", source, []), ("adapted", adapted, []), ("pure", adapted + PURE_TESTS, ["--test"])]:
            src = cls.scratch / (name + ".rs")
            src.write_text(FAKES + text)
            proc = command([str(RUSTC), "--edition=2021", "-A", "dead_code", *extra, str(src), "-o", str(cls.scratch / name)])
            if proc.returncode:
                raise RuntimeError("HARNESS COMPILE FAILURE, NOT PRODUCT RED: " + proc.stderr.decode())
        proc = command(["/usr/bin/clang", "-std=c11", "-Wall", "-Wextra", "-Werror", str(CHILD), "-o", str(cls.child)])
        if proc.returncode:
            raise RuntimeError("OWNED CHILD COMPILE FAILURE: " + proc.stderr.decode())
        cls.identities = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in cls.scratch.iterdir() if p.is_file()}
        size = sum(p.stat().st_size for p in cls.scratch.rglob("*") if p.is_file())
        if size > 64 * 1024**2:
            raise AssertionError("standalone control scratch exceeds64MiB")
        print("HOST_FIXTURE_INPUTS " + json.dumps({"sha256": cls.identities, "scratch_bytes": size, "adaptation": "fake records/observer/owned-child interface + platform branch only"}))

    @classmethod
    def tearDownClass(cls):
        path = cls.scratch
        cls.tmp.cleanup()
        print("HOST_FIXTURE_CLEANUP " + json.dumps({"path": str(path), "removed": not path.exists()}))

    def invoke(self, mode):
        env = dict(os.environ, FIXTURE_CONTROL_MODE=mode, FIXTURE_CONTROL_ALLOW_FAKE_INIT="1", FIXTURE_CONTROL_CHILD=str(self.child))
        result = command([str(self.scratch / "adapted"), "--run-exec-only", str(self.object), str(self.child)], env)
        out, err = result.stdout.decode(), result.stderr.decode()
        print("HOST_FIXTURE_RESULT " + json.dumps({"mode": mode, "exit": result.returncode, "stdout": out, "effects": err}))
        self.assertEqual(err.count("CONTROL observer_drop"), 0 if mode == "init_error" else 1)
        self.assertLessEqual(err.count("CONTROL spawn"), 3)
        return result.returncode, out, err

    def test_cli_refuses_before_initialization(self):
        cases = [(["--help"], 0), ([], 1), (["--run-exec-only", "relative", str(self.child)], 1), (["--run-exec-only", str(self.object), str(self.child), "extra"], 1), (["--run-exec-only", str(self.object), str(self.child)], 1)]
        if sys.platform == "linux":
            cases = cases[:-1]  # Linux allows initialization; never run that CLI path here.
        for args, code in cases:
            with self.subTest(args=args):
                result = command([str(self.scratch / "cli"), *args])
                self.assertEqual(result.returncode, code)
                self.assertNotIn(b"UNEXPECTED INITIALIZATION", result.stderr)
                self.assertNotIn(b"CONTROL fake_init", result.stderr)

    def test_owned_child_and_pure_accounting(self):
        result = command([str(self.child)])
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
        result = command([str(self.scratch / "pure"), "--test-threads=1"])
        self.assertEqual(result.returncode, 0, result.stderr.decode() + result.stdout.decode())

    def test_three_attempts_accounting_and_extras(self):
        code, out, err = self.invoke("clean")
        self.assertEqual(code, 0)
        self.assertIn("expected=3 received=3 matched=3 missing=0 duplicate=0 unrelated=0 extra=0", out)
        self.assertEqual((err.count("CONTROL spawn"), err.count("CONTROL reap ")), (3, 3))
        for mode, field in [("duplicate", "duplicate=3 unrelated=0 extra=3"), ("extra", "duplicate=0 unrelated=3 extra=3")]:
            code, out, _ = self.invoke(mode)
            self.assertEqual(code, 1)
            self.assertIn(field, out)

    def test_error_unknown_and_drop_status_are_incomplete(self):
        for mode in ["init_error", "before_unknown", "after_unknown", "drops", "drops_decrease", "spawn_error", "child_nonzero"]:
            with self.subTest(mode=mode):
                code, out, err = self.invoke(mode)
                self.assertEqual(code, 1)
                self.assertNotIn("completion clean=true", out)
                if mode == "before_unknown":
                    self.assertNotIn("CONTROL spawn", err)
                    self.assertIn("before=None", out)
                if mode in ["after_unknown", "drops_decrease"]:
                    self.assertIn("delta=None", out)

    def test_missing_flood_and_cleanup_stop_further_spawns(self):
        for mode in ["missing", "wrong_path", "flood", "capture_error_running", "child_timeout", "status_error", "cleanup_stuck"]:
            with self.subTest(mode=mode):
                code, out, err = self.invoke(mode)
                self.assertEqual(code, 1)
                self.assertEqual(err.count("CONTROL spawn"), 1)
                if mode == "flood":
                    self.assertIn("callbacks=4096", out)
                if mode in ["capture_error_running", "child_timeout", "status_error", "cleanup_stuck"]:
                    self.assertEqual(err.count("CONTROL kill "), 1)
                if mode == "cleanup_stuck":
                    self.assertIn("REAP_TIMEOUT", out)
                    self.assertIn("reaped=false", err)
                else:
                    self.assertIn("reaped=true", err)
        # The actual reporting tail runs only after child handling and observer
        # destruction, even if stdout subsequently raises Rust's broken-pipe panic.
        env = dict(os.environ, FIXTURE_CONTROL_MODE="clean", FIXTURE_CONTROL_ALLOW_FAKE_INIT="1", FIXTURE_CONTROL_CHILD=str(self.child))
        proc = subprocess.Popen([str(self.scratch / "adapted"), "--run-exec-only", str(self.object), str(self.child)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        proc.stdout.close()
        proc.stdout = None
        _, err = proc.communicate(timeout=5)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"CONTROL observer_drop", err)
        self.assertNotIn(b"reaped=false", err)
        self.assertEqual(err.count(b"CONTROL reap "), 3)
        print("HOST_BROKEN_PIPE " + json.dumps({"exit": proc.returncode, "effects": err.decode()}))


if __name__ == "__main__":
    unittest.main()
