//! Windows: a Task Scheduler logon task runs the watcher, a named pipe asks it to stop
//! cleanly, plus owner-only DACLs and `MoveFileExW`.

mod acl;
pub use acl::{DaclAudit, create_new_owner_only, verify_owner_only_dacl};

use super::{LaunchSpec, Service, ServiceState, escape_xml, unescape_xml};
use crate::error::{Result, SyncError};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

/// The task lives at the root of the user's Task Scheduler library, as `\mcp-sync`.
const TASK_NAME: &str = super::SERVICE_NAME;

pub(super) fn system_service() -> Box<dyn Service> {
    Box::new(ScheduledTaskService::from_env())
}

/// Ask the watcher for `data_dir` to stop by connecting to its stop pipe. Returns
/// `true` if one was listening.
pub(super) fn request_stop(data_dir: &Path) -> bool {
    std::fs::OpenOptions::new()
        .write(true)
        .open(stop_pipe_name(data_dir))
        .is_ok()
}

/// A Task Scheduler task with a logon trigger for the current user, run without
/// elevation and only while the user is logged on. A standard user can create, run,
/// end and delete their own such task.
pub(crate) struct ScheduledTaskService {
    /// The user the task runs as (`DOMAIN\user`).
    user: String,
    /// Run `schtasks`. Off in tests.
    run_schtasks: bool,
    /// Tests: the "installed" task XML.
    #[cfg(test)]
    memory: std::sync::Mutex<Option<String>>,
}

impl ScheduledTaskService {
    pub(crate) fn from_env() -> Self {
        let domain = std::env::var("USERDOMAIN").unwrap_or_default();
        let user = std::env::var("USERNAME").unwrap_or_default();
        Self {
            user: if domain.is_empty() {
                user
            } else {
                format!("{domain}\\{user}")
            },
            run_schtasks: true,
            #[cfg(test)]
            memory: Default::default(),
        }
    }

    #[cfg(test)]
    fn for_test() -> Self {
        Self {
            user: r"EXAMPLE\example".into(),
            run_schtasks: false,
            memory: Default::default(),
        }
    }

    fn schtasks(&self, args: &[&str]) -> Result<String> {
        let out = super::run_tool("schtasks", args)?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// The installed task's XML, if any.
    fn query_xml(&self) -> Result<Option<String>> {
        #[cfg(test)]
        if !self.run_schtasks {
            return Ok(self.memory.lock().unwrap().clone());
        }
        // `schtasks /query /xml` prints UTF-16 on some systems and UTF-8 on others;
        // a missing task is a non-zero exit.
        let out = std::process::Command::new("schtasks")
            .args(["/query", "/tn", TASK_NAME, "/xml"])
            .output()
            .map_err(|e| SyncError::Daemon(format!("failed to run schtasks: {e}")))?;
        if !out.status.success() {
            return Ok(None);
        }
        Ok(Some(decode_console(&out.stdout)))
    }
}

/// Decode `schtasks` output, which is UTF-16LE when it starts with a BOM.
fn decode_console(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

impl Service for ScheduledTaskService {
    fn location(&self) -> String {
        format!(r"Task Scheduler: \{TASK_NAME}")
    }

    fn install(&self, spec: &LaunchSpec) -> Result<()> {
        let xml = render_task(spec, &self.user);
        #[cfg(test)]
        if !self.run_schtasks {
            *self.memory.lock().unwrap() = Some(xml);
            return Ok(());
        }
        // schtasks reads task XML as UTF-16 with a BOM.
        let tmp = tempfile::Builder::new()
            .prefix("mcp-sync-task-")
            .suffix(".xml")
            .tempfile()
            .map_err(SyncError::Io)?
            // Close our handle: schtasks can't open a file another process holds.
            .into_temp_path();
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(&tmp, bytes).map_err(|e| SyncError::io_path(&tmp, e))?;
        self.schtasks(&[
            "/create",
            "/tn",
            TASK_NAME,
            "/xml",
            &tmp.to_string_lossy(),
            "/f",
        ])?;
        Ok(())
    }

    fn uninstall(&self) -> Result<bool> {
        if self.query_xml()?.is_none() {
            return Ok(false);
        }
        self.stop()?;
        #[cfg(test)]
        if !self.run_schtasks {
            return Ok(self.memory.lock().unwrap().take().is_some());
        }
        self.schtasks(&["/delete", "/tn", TASK_NAME, "/f"])?;
        Ok(true)
    }

    fn start(&self) -> Result<()> {
        if self.query_xml()?.is_none() {
            return Err(SyncError::Daemon(
                "the scheduled task is not installed; run `mcp-sync daemon install`".into(),
            ));
        }
        if !self.run_schtasks {
            return Ok(());
        }
        // The task's MultipleInstancesPolicy is IgnoreNew, so this is a no-op if it
        // already runs.
        self.schtasks(&["/run", "/tn", TASK_NAME]).map(|_| ())
    }

    /// `schtasks /end` terminates the process without warning, so `daemon stop` first
    /// signals the watcher's stop event (see [`super::request_stop`]) and only ends the
    /// task if the watcher is still running after the grace period.
    fn stop(&self) -> Result<()> {
        if !self.run_schtasks || self.query_xml()?.is_none() {
            return Ok(());
        }
        if matches!(self.state()?, ServiceState::Running { .. }) {
            self.schtasks(&["/end", "/tn", TASK_NAME])?;
        }
        Ok(())
    }

    fn command(&self) -> Result<Option<String>> {
        Ok(self.query_xml()?.map(|xml| {
            let tag = |t: &str| {
                xml.split(&format!("<{t}>"))
                    .nth(1)
                    .and_then(|r| r.split(&format!("</{t}>")).next())
                    .map(unescape_xml)
                    .unwrap_or_default()
            };
            let (cmd, args) = (tag("Command"), tag("Arguments"));
            if args.is_empty() {
                format!("\"{cmd}\"")
            } else {
                format!("\"{cmd}\" {args}")
            }
        }))
    }

    fn state(&self) -> Result<ServiceState> {
        if self.query_xml()?.is_none() {
            return Ok(ServiceState::NotInstalled);
        }
        if !self.run_schtasks {
            return Ok(ServiceState::Stopped);
        }
        let out = self.schtasks(&["/query", "/tn", TASK_NAME, "/fo", "csv", "/nh"])?;
        Ok(parse_query_csv(&out))
    }
}

/// `schtasks /query /fo csv /nh`: `"\name","next run","Status"`. The status text is
/// localized, but "Running" is the state we look for and English is what Windows
/// prints for it in every locale we've seen; anything else counts as stopped.
fn parse_query_csv(out: &str) -> ServiceState {
    let status = out
        .lines()
        .find(|l| !l.trim().is_empty())
        .and_then(|l| l.rsplit(',').next())
        .map(|s| s.trim().trim_matches('"'))
        .unwrap_or_default();
    if status.eq_ignore_ascii_case("running") {
        ServiceState::Running { pid: None }
    } else {
        ServiceState::Stopped
    }
}

/// The task definition. Logon trigger for this user, run with their normal (not
/// elevated) token and only while they are logged on, no time limit, one instance,
/// restart up to 3 times a minute after a crash, and keep running on battery.
pub(crate) fn render_task(spec: &LaunchSpec, user: &str) -> String {
    let args = spec
        .args
        .iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let user = escape_xml(user);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>mcp-sync: keep MCP server configs in sync. Written by `mcp-sync daemon install`; remove with `mcp-sync daemon uninstall`.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{}</Command>
      <Arguments>{}</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        escape_xml(&spec.program.to_string_lossy()),
        escape_xml(&args)
    )
}

/// Quote one argument with the usual `CommandLineToArgvW` rules.
fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Owns a Win32 handle and closes it on drop.
pub(crate) struct OwnedHandle(HANDLE);

impl OwnedHandle {
    /// Take ownership of `h`, or `None` if it is null (the failure value of most
    /// handle-returning APIs used here).
    pub(crate) fn new(h: HANDLE) -> Option<Self> {
        if h.is_null() { None } else { Some(Self(h)) }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid handle we own and close exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

// SAFETY: Win32 handles can be used from any thread.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

/// `s` as a NUL-terminated UTF-16 string for Win32 `W` functions.
pub(crate) fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Atomically replace `to` with `from` (same volume), flushing to disk before returning.
pub(crate) fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let from_w = to_wide_null(from.as_os_str());
    let to_w = to_wide_null(to.as_os_str());
    // SAFETY: both are NUL-terminated UTF-16 strings that outlive the call.
    let ok = unsafe {
        MoveFileExW(
            from_w.as_ptr(),
            to_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Name of the stop pipe for a data folder, `\\.\pipe\mcp-sync-stop-<hash>`.
///
/// A named pipe rather than a named event: pipes are machine-wide, so `daemon stop` in
/// one logon session (say an SSH or service session) reaches the watcher Task
/// Scheduler started in the desktop session. The pipe's DACL lets only the current
/// user, SYSTEM and Administrators connect. Only one watcher holds a data folder's lock,
/// and the pipe is created after the lock is taken and closed before it is released.
fn stop_pipe_name(data_dir: &Path) -> String {
    let canonical = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let normalized = canonical.to_string_lossy().to_lowercase();
    let digest = Sha256::digest(normalized.as_bytes());
    format!(r"\\.\pipe\mcp-sync-stop-{}", hex::encode(&digest[..12]))
}

/// Listens on the stop pipe and for console Ctrl+C / close.
pub(super) struct StopListener {
    pipe_name: String,
    done: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

static CONSOLE_STOP: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();

/// Set by the watcher loop once it has stopped and released its lock.
static STOPPED: AtomicBool = AtomicBool::new(false);

/// Mark the watcher as fully stopped, so a pending console-close handler can return.
pub(super) fn mark_stopped() {
    STOPPED.store(true, Ordering::SeqCst);
}

unsafe extern "system" fn console_handler(ctrl: u32) -> windows_sys::core::BOOL {
    const CTRL_CLOSE_EVENT: u32 = 2;
    const CTRL_LOGOFF_EVENT: u32 = 5;
    const CTRL_SHUTDOWN_EVENT: u32 = 6;
    let Some(stop) = CONSOLE_STOP.get() else {
        return 0;
    };
    stop.store(true, Ordering::SeqCst);
    // For close/logoff/shutdown, Windows ends the process as soon as this handler
    // returns, so wait (within Windows' ~5 s limit) for the loop to finish its sync
    // and release the lock. Ctrl+C and Ctrl+Break return right away.
    if matches!(
        ctrl,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
    ) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(4500);
        while !STOPPED.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    1
}

impl StopListener {
    pub(super) fn install(data_dir: &Path, stop: Arc<AtomicBool>) -> Result<Self> {
        use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

        let pipe_name = stop_pipe_name(data_dir);
        // Create the first instance now, so a failure (another watcher on this data
        // folder, which the lock should prevent) shows up here and not in the thread.
        let pipe = acl::create_owner_only_pipe(&pipe_name)?;

        // Only the first listener in a process gets console events; the watcher only
        // ever installs one.
        if CONSOLE_STOP.set(Arc::clone(&stop)).is_ok() {
            // SAFETY: `console_handler` is a valid `extern "system"` handler that only
            // touches atomics.
            unsafe {
                SetConsoleCtrlHandler(Some(console_handler), 1);
            }
        }

        let done = Arc::new(AtomicBool::new(false));
        let thread = {
            let done = Arc::clone(&done);
            std::thread::Builder::new()
                .name("mcp-sync-stop".into())
                .spawn(move || {
                    use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
                    // Blocks until a client connects: `daemon stop`, or our own Drop
                    // waking it up. A client that connected between create and wait
                    // shows up as ERROR_PIPE_CONNECTED, which is also a connection.
                    // SAFETY: `pipe` is a valid pipe handle owned by this thread.
                    unsafe {
                        ConnectNamedPipe(pipe.0, std::ptr::null_mut());
                    }
                    if !done.load(Ordering::SeqCst) {
                        stop.store(true, Ordering::SeqCst);
                    }
                    drop(pipe);
                })
                .map_err(SyncError::Io)?
        };

        Ok(Self {
            pipe_name,
            done,
            thread: Some(thread),
        })
    }
}

impl Drop for StopListener {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        // Wake the thread blocked in ConnectNamedPipe by connecting to it. If it has
        // already returned (a stop request came in), this just fails.
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(&self.pipe_name);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn task_xml_quotes_and_escapes() {
        let spec = LaunchSpec {
            program: PathBuf::from(r"C:\Program Files\R&D\mcp-sync-daemon.exe"),
            args: vec![
                "--data-dir".into(),
                r"C:\Users\example\my data\".into(),
                "a\"b".into(),
            ],
        };
        let xml = render_task(&spec, r"EXAMPLE\example");
        assert!(xml.contains(r"<Command>C:\Program Files\R&amp;D\mcp-sync-daemon.exe</Command>"));
        assert!(xml.contains(
            r#"<Arguments>--data-dir &quot;C:\Users\example\my data\\&quot; &quot;a\&quot;b&quot;</Arguments>"#
        ));
        assert!(xml.contains("<UserId>EXAMPLE\\example</UserId>"));
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
    }

    #[test]
    fn install_command_round_trip_in_memory() {
        let svc = ScheduledTaskService::for_test();
        assert_eq!(svc.state().unwrap(), ServiceState::NotInstalled);
        assert!(svc.start().is_err());
        let spec = LaunchSpec {
            program: PathBuf::from(r"C:\Users\example\.cargo\bin\mcp-sync-daemon.exe"),
            args: vec!["--data-dir".into(), r"C:\data dir".into()],
        };
        svc.install(&spec).unwrap();
        assert_eq!(svc.state().unwrap(), ServiceState::Stopped);
        assert_eq!(
            svc.command().unwrap().unwrap(),
            r#""C:\Users\example\.cargo\bin\mcp-sync-daemon.exe" --data-dir "C:\data dir""#
        );
        assert!(svc.uninstall().unwrap());
        assert!(!svc.uninstall().unwrap());
    }

    #[test]
    fn query_csv_maps_to_state() {
        assert_eq!(
            parse_query_csv("\"\\mcp-sync\",\"N/A\",\"Running\"\r\n"),
            ServiceState::Running { pid: None }
        );
        assert_eq!(
            parse_query_csv("\"\\mcp-sync\",\"N/A\",\"Ready\"\r\n"),
            ServiceState::Stopped
        );
    }

    #[test]
    fn utf16_output_is_decoded() {
        let mut b = vec![0xFF, 0xFE];
        b.extend("<Task/>".encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(decode_console(&b), "<Task/>");
        assert_eq!(decode_console(b"<Task/>"), "<Task/>");
    }

    #[test]
    fn stop_pipe_name_is_stable_and_per_data_dir() {
        let a = stop_pipe_name(Path::new(r"C:\Users\example\data-a"));
        let b = stop_pipe_name(Path::new(r"C:\Users\example\data-b"));
        assert_ne!(a, b);
        assert_eq!(a, stop_pipe_name(Path::new(r"C:\USERS\example\DATA-A")));
        assert!(a.starts_with(r"\\.\pipe\mcp-sync-stop-"));
    }

    #[test]
    fn dropping_the_listener_does_not_set_the_flag() {
        let tmp = tempfile::TempDir::new().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let listener = StopListener::install(tmp.path(), Arc::clone(&stop)).unwrap();
        drop(listener);
        assert!(!stop.load(Ordering::SeqCst));
        assert!(!request_stop(tmp.path()), "no listener after drop");
    }

    #[test]
    fn stop_pipe_round_trip_sets_the_flag() {
        let tmp = tempfile::TempDir::new().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let listener = StopListener::install(tmp.path(), Arc::clone(&stop)).unwrap();
        assert!(request_stop(tmp.path()));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !stop.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(stop.load(Ordering::SeqCst));
        drop(listener);
        assert!(!request_stop(tmp.path()), "no listener after drop");
    }
}
