//! Timeout-enforced command execution (`RealRunner`) and deterministic in-memory
//! test harness (`MockRunner`) for `ironclad-doctor`.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum bytes read from stdout or stderr per command to keep memory bounded.
const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

/// Output captured from a single subprocess invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub elapsed_ms: u64,
}

impl CmdOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.exit_code == Some(0)
    }

    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            stdout: stdout.into(),
            stderr: String::new(),
            exit_code: Some(0),
            timed_out: false,
            elapsed_ms: 1,
        }
    }

    pub fn err(code: i32, stderr: impl Into<String>) -> Self {
        Self {
            stdout: String::new(),
            stderr: stderr.into(),
            exit_code: Some(code),
            timed_out: false,
            elapsed_ms: 1,
        }
    }

    pub fn timeout(elapsed_ms: u64) -> Self {
        Self {
            stdout: String::new(),
            stderr: "command timed out".to_string(),
            exit_code: None,
            timed_out: true,
            elapsed_ms,
        }
    }
}

/// Errors encountered while spawning a command or reading probe files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecError {
    NotFound(String),
    SpawnFailed(String),
    Io(String),
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExecError::NotFound(msg) => write!(f, "command not found: {msg}"),
            ExecError::SpawnFailed(msg) => write!(f, "failed to spawn command: {msg}"),
            ExecError::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ExecError {}

/// Abstraction over subprocess execution and read-only OS telemetry files so
/// probes and the closed-loop solver can be unit-tested deterministically.
pub trait CommandRunner: Send + Sync {
    /// Execute `program` with `args` under a strict wall-clock `timeout`.
    /// On timeout, kills the child process and returns `Ok(CmdOutput { timed_out: true, .. })`.
    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> Result<CmdOutput, ExecError>;

    /// Read a UTF-8 text file (e.g., `/proc/mounts`, `/sys/class/thermal/...`).
    fn read_file(&self, path: &str) -> Result<String, ExecError> {
        std::fs::read_to_string(path).map_err(|e| ExecError::Io(format!("{path}: {e}")))
    }

    /// List sorted entry names in a directory (e.g., `/sys/class/power_supply`, `/dev`).
    fn list_dir(&self, path: &str) -> Result<Vec<String>, ExecError> {
        let entries =
            std::fs::read_dir(path).map_err(|e| ExecError::Io(format!("{path}: {e}")))?;
        let mut names = Vec::new();
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Check whether a filesystem path exists.
    fn path_exists(&self, path: &str) -> bool {
        std::path::Path::new(path).exists()
    }

    /// Look up an environment variable.
    fn env_var(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

/// Convenience helper to execute an owned `argv` slice via any `CommandRunner`.
pub fn run_argv(
    runner: &dyn CommandRunner,
    argv: &[String],
    timeout: Duration,
) -> Result<CmdOutput, ExecError> {
    if argv.is_empty() {
        return Err(ExecError::SpawnFailed("empty argv".to_string()));
    }
    let args: Vec<&str> = argv[1..].iter().map(String::as_str).collect();
    runner.run(&argv[0], &args, timeout)
}

// ============================================================================
// `RealRunner` — strict timeout + bounded pipes + D-state-safe reaping
// ============================================================================

/// Production `CommandRunner` using `std::process::Command` with non-blocking
/// timeout enforcement and capped pipe readers so hung CIFS/DNS/serial probes
/// never freeze the CLI.
#[derive(Debug, Clone)]
pub struct RealRunner {
    /// Optional hard upper bound applied to every command timeout.
    pub max_timeout: Option<Duration>,
}

impl Default for RealRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl RealRunner {
    pub fn new() -> Self {
        Self { max_timeout: None }
    }

    pub fn with_max_timeout(max_timeout: Duration) -> Self {
        Self {
            max_timeout: Some(max_timeout),
        }
    }
}

impl CommandRunner for RealRunner {
    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> Result<CmdOutput, ExecError> {
        let effective_timeout = match self.max_timeout {
            Some(cap) if cap < timeout => cap,
            _ => timeout,
        };
        let start = Instant::now();

        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    ExecError::NotFound(format!("{program}: {e}"))
                } else {
                    ExecError::SpawnFailed(format!("{program}: {e}"))
                }
            })?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let (out_tx, out_rx) = mpsc::channel();
        let (err_tx, err_rx) = mpsc::channel();

        thread::spawn(move || {
            let bytes = stdout_pipe.map(read_capped).unwrap_or_default();
            let _ = out_tx.send(bytes);
        });
        thread::spawn(move || {
            let bytes = stderr_pipe.map(read_capped).unwrap_or_default();
            let _ = err_tx.send(bytes);
        });

        let deadline = start + effective_timeout;
        let mut exit_code: Option<i32> = None;
        let mut timed_out = false;
        let mut poll_ms = 5u64;

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_code = status.code();
                    break;
                }
                Ok(None) => {
                    let now = Instant::now();
                    if now >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        // Try a brief non-blocking reap; if stuck in kernel D-state
                        // (e.g., stale CIFS mount), hand off reaping to a detached thread.
                        let mut reaped = false;
                        for _ in 0..10 {
                            if let Ok(Some(_)) = child.try_wait() {
                                reaped = true;
                                break;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                        if !reaped {
                            thread::spawn(move || {
                                let _ = child.wait();
                            });
                        }
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let sleep_for = remaining.min(Duration::from_millis(poll_ms));
                    thread::sleep(sleep_for);
                    poll_ms = (poll_ms * 2).min(20);
                }
                Err(e) => {
                    let _ = child.kill();
                    return Err(ExecError::Io(format!("wait failed for {program}: {e}")));
                }
            }
        }

        let pipe_wait = if timed_out {
            Duration::from_millis(25)
        } else {
            Duration::from_millis(250)
        };
        let stdout = out_rx
            .recv_timeout(pipe_wait)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        let stderr = err_rx
            .recv_timeout(pipe_wait)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();

        Ok(CmdOutput {
            stdout,
            stderr,
            exit_code,
            timed_out,
            elapsed_ms: start.elapsed().as_millis() as u64,
        })
    }
}

fn read_capped<R: Read>(mut reader: R) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_CAPTURE_BYTES.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
                // Keep draining even if cap reached so the child never blocks on SIGPIPE/full pipe.
            }
            Err(_) => break,
        }
    }
    buf
}

// ============================================================================
// `MockRunner` — deterministic thread-safe in-memory runner for tests
// ============================================================================

/// Recorded subprocess invocation captured by `MockRunner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCall {
    pub program: String,
    pub args: Vec<String>,
    pub timeout_ms: u64,
}

type CmdKey = (String, Vec<String>);
type CmdResult = Result<CmdOutput, ExecError>;

#[derive(Default)]
struct MockState {
    exact_seq: BTreeMap<CmdKey, VecDeque<CmdResult>>,
    exact_sticky: BTreeMap<CmdKey, CmdResult>,
    prefixes: Vec<(String, Vec<String>, CmdResult)>,
    programs: BTreeMap<String, CmdResult>,
    files: BTreeMap<String, String>,
    dirs: BTreeMap<String, Vec<String>>,
    env: BTreeMap<String, String>,
    calls: Vec<RecordedCall>,
}

/// Deterministic, thread-safe in-memory `CommandRunner` completely isolated from host state.
#[derive(Default)]
pub struct MockRunner {
    state: Mutex<MockState>,
}

impl MockRunner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a sticky response for an exact `(program, args)` invocation.
    pub fn on_cmd(
        &mut self,
        program: &str,
        args: &[&str],
        result: Result<CmdOutput, ExecError>,
    ) -> &mut Self {
        let key = (
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        );
        self.state
            .lock()
            .expect("mock lock")
            .exact_sticky
            .insert(key, result);
        self
    }

    /// Push a one-shot FIFO response for an exact `(program, args)` invocation.
    /// Useful for multi-step closed-loop solver tests where probe 1 fails and probe 2 succeeds.
    pub fn on_cmd_once(
        &mut self,
        program: &str,
        args: &[&str],
        result: Result<CmdOutput, ExecError>,
    ) -> &mut Self {
        let key = (
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        );
        self.state
            .lock()
            .expect("mock lock")
            .exact_seq
            .entry(key)
            .or_default()
            .push_back(result);
        self
    }

    /// Register a sticky response matching any call to `program` whose args start with `args_prefix`.
    pub fn on_prefix(
        &mut self,
        program: &str,
        args_prefix: &[&str],
        result: Result<CmdOutput, ExecError>,
    ) -> &mut Self {
        self.state.lock().expect("mock lock").prefixes.push((
            program.to_string(),
            args_prefix.iter().map(|s| (*s).to_string()).collect(),
            result,
        ));
        self
    }

    /// Register a fallback sticky response for any call to `program`.
    pub fn on_program(
        &mut self,
        program: &str,
        result: Result<CmdOutput, ExecError>,
    ) -> &mut Self {
        self.state
            .lock()
            .expect("mock lock")
            .programs
            .insert(program.to_string(), result);
        self
    }

    /// Register a virtual file for `read_file` and `path_exists`.
    pub fn with_file(&mut self, path: &str, content: impl Into<String>) -> &mut Self {
        self.state
            .lock()
            .expect("mock lock")
            .files
            .insert(path.to_string(), content.into());
        self
    }

    /// Register a virtual directory listing for `list_dir` and `path_exists`.
    pub fn with_dir(&mut self, path: &str, entries: &[&str]) -> &mut Self {
        let mut names: Vec<String> = entries.iter().map(|s| (*s).to_string()).collect();
        names.sort();
        self.state
            .lock()
            .expect("mock lock")
            .dirs
            .insert(path.to_string(), names);
        self
    }

    /// Register a virtual environment variable for `env_var`.
    pub fn with_env(&mut self, key: &str, value: impl Into<String>) -> &mut Self {
        self.state
            .lock()
            .expect("mock lock")
            .env
            .insert(key.to_string(), value.into());
        self
    }

    /// Snapshot all recorded subprocess invocations.
    pub fn calls(&self) -> Vec<RecordedCall> {
        self.state.lock().expect("mock lock").calls.clone()
    }

    /// Return true if `program` was invoked at least once.
    pub fn was_called(&self, program: &str) -> bool {
        self.state
            .lock()
            .expect("mock lock")
            .calls
            .iter()
            .any(|c| c.program == program)
    }

    /// Return true if `program` was invoked with joined args containing `needle`.
    pub fn was_called_with(&self, program: &str, needle: &str) -> bool {
        self.state
            .lock()
            .expect("mock lock")
            .calls
            .iter()
            .any(|c| c.program == program && c.args.join(" ").contains(needle))
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> Result<CmdOutput, ExecError> {
        let mut guard = self.state.lock().expect("mock lock");
        let args_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        guard.calls.push(RecordedCall {
            program: program.to_string(),
            args: args_vec.clone(),
            timeout_ms: timeout.as_millis() as u64,
        });

        let key = (program.to_string(), args_vec.clone());

        if let Some(queue) = guard.exact_seq.get_mut(&key) {
            if let Some(resp) = queue.pop_front() {
                return resp;
            }
        }
        if let Some(resp) = guard.exact_sticky.get(&key) {
            return resp.clone();
        }
        // Check most-recently registered prefix match first.
        for (prog, prefix, resp) in guard.prefixes.iter().rev() {
            if prog == program
                && args_vec.len() >= prefix.len()
                && args_vec[..prefix.len()] == prefix[..]
            {
                return resp.clone();
            }
        }
        if let Some(resp) = guard.programs.get(program) {
            return resp.clone();
        }

        Err(ExecError::NotFound(format!(
            "unmocked command: {} {}",
            program,
            args.join(" ")
        )))
    }

    fn read_file(&self, path: &str) -> Result<String, ExecError> {
        let guard = self.state.lock().expect("mock lock");
        guard
            .files
            .get(path)
            .cloned()
            .ok_or_else(|| ExecError::Io(format!("mock file not found: {path}")))
    }

    fn list_dir(&self, path: &str) -> Result<Vec<String>, ExecError> {
        let guard = self.state.lock().expect("mock lock");
        guard
            .dirs
            .get(path)
            .cloned()
            .ok_or_else(|| ExecError::Io(format!("mock dir not found: {path}")))
    }

    fn path_exists(&self, path: &str) -> bool {
        let guard = self.state.lock().expect("mock lock");
        guard.files.contains_key(path) || guard.dirs.contains_key(path)
    }

    fn env_var(&self, key: &str) -> Option<String> {
        let guard = self.state.lock().expect("mock lock");
        guard.env.get(key).cloned()
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_runner_captures_stdout_and_exit_code() {
        let runner = RealRunner::new();
        let out = runner
            .run("sh", &["-c", "echo hello-ironclad; echo warn >&2"], Duration::from_secs(2))
            .expect("sh should run");
        assert!(out.success());
        assert_eq!(out.stdout.trim(), "hello-ironclad");
        assert_eq!(out.stderr.trim(), "warn");
        assert!(!out.timed_out);
    }

    #[test]
    fn real_runner_enforces_strict_timeout_on_hung_command() {
        let runner = RealRunner::new();
        let start = Instant::now();
        let out = runner
            .run("sleep", &["10"], Duration::from_millis(80))
            .expect("sleep should spawn and time out cleanly");
        let wall = start.elapsed();
        assert!(out.timed_out, "hung command must report timed_out=true");
        assert!(!out.success());
        assert_eq!(out.exit_code, None);
        assert!(
            wall < Duration::from_millis(1000),
            "timeout enforcement took too long: {wall:?}"
        );
    }

    #[test]
    fn real_runner_reports_missing_binary() {
        let runner = RealRunner::new();
        let err = runner
            .run("definitely-nonexistent-ironclad-binary-xyz", &[], Duration::from_secs(1))
            .unwrap_err();
        assert!(matches!(err, ExecError::NotFound(_)));
    }

    #[test]
    fn mock_runner_supports_exact_fifo_prefix_program_and_virtual_fs() {
        let mut mock = MockRunner::new();
        mock.on_cmd_once("ping", &["-c", "1", "1.1.1.1"], Ok(CmdOutput::err(1, "unreachable")))
            .on_cmd_once("ping", &["-c", "1", "1.1.1.1"], Ok(CmdOutput::ok("1 received")))
            .on_prefix("nmcli", &["-t"], Ok(CmdOutput::ok("connected")))
            .on_program("echo", Ok(CmdOutput::ok("fallback")))
            .with_file("/proc/loadavg", "0.25 0.30 0.28 1/500 1234\n")
            .with_dir("/dev", &["ttyUSB0", "ttyACM0"])
            .with_env("HOME", "/home/test");

        let r1 = mock.run("ping", &["-c", "1", "1.1.1.1"], Duration::from_secs(1)).unwrap();
        assert!(!r1.success());
        let r2 = mock.run("ping", &["-c", "1", "1.1.1.1"], Duration::from_secs(1)).unwrap();
        assert!(r2.success());

        let nm = mock.run("nmcli", &["-t", "-f", "STATE", "general"], Duration::from_secs(1)).unwrap();
        assert_eq!(nm.stdout, "connected");

        let ec = mock.run("echo", &["anything"], Duration::from_secs(1)).unwrap();
        assert_eq!(ec.stdout, "fallback");

        assert!(mock.run("unknown", &[], Duration::from_secs(1)).is_err());
        assert_eq!(mock.read_file("/proc/loadavg").unwrap().trim(), "0.25 0.30 0.28 1/500 1234");
        assert!(mock.read_file("/etc/hosts").is_err(), "mock must not leak host fs");
        assert_eq!(mock.list_dir("/dev").unwrap(), vec!["ttyACM0", "ttyUSB0"]);
        assert!(mock.path_exists("/proc/loadavg"));
        assert!(!mock.path_exists("/var/run/reboot-required"));
        assert_eq!(mock.env_var("HOME").as_deref(), Some("/home/test"));
        assert!(mock.was_called_with("ping", "1.1.1.1"));
        assert_eq!(mock.calls().len(), 5);
    }

    #[test]
    fn mock_runner_is_thread_safe_under_thread_scope() {
        let mut mock = MockRunner::new();
        mock.on_program("probe", Ok(CmdOutput::ok("ok")));
        let runner: &dyn CommandRunner = &mock;
        thread::scope(|s| {
            for i in 0..4 {
                s.spawn(move || {
                    let arg = format!("t{i}");
                    let res = runner.run("probe", &[arg.as_str()], Duration::from_secs(1)).unwrap();
                    assert!(res.success());
                });
            }
        });
        assert_eq!(mock.calls().len(), 4);
    }
}
