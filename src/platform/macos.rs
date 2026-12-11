//! macOS: the watcher runs as a LaunchAgent,
//! `~/Library/LaunchAgents/dev.mcp-sync.daemon.plist`, managed with `launchctl`.

use super::{LaunchSpec, Service, ServiceState, escape_xml, unescape_xml};
use crate::error::{Result, SyncError};
use std::path::PathBuf;

pub(crate) const LABEL: &str = "dev.mcp-sync.daemon";

/// Writes the plist and runs `launchctl`.
pub(crate) struct LaunchAgentService {
    agents_dir: PathBuf,
    /// Run `launchctl`. Off in tests.
    run_launchctl: bool,
}

impl LaunchAgentService {
    pub(crate) fn from_env() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        Self {
            agents_dir: home.join("Library").join("LaunchAgents"),
            run_launchctl: true,
        }
    }

    #[cfg(test)]
    fn in_dir(agents_dir: PathBuf) -> Self {
        Self {
            agents_dir,
            run_launchctl: false,
        }
    }

    fn plist_path(&self) -> PathBuf {
        self.agents_dir.join(format!("{LABEL}.plist"))
    }

    fn launchctl(&self, args: &[&str]) -> Result<String> {
        if !self.run_launchctl {
            return Ok(String::new());
        }
        let out = super::run_tool("launchctl", args)?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn domain() -> String {
        // SAFETY: getuid never fails.
        format!("gui/{}", unsafe { libc::getuid() })
    }

    fn target() -> String {
        format!("{}/{LABEL}", Self::domain())
    }

    /// Whether launchd has the agent loaded (it then runs it per the plist).
    fn loaded(&self) -> bool {
        self.run_launchctl && self.launchctl(&["print", &Self::target()]).is_ok()
    }
}

impl Service for LaunchAgentService {
    fn location(&self) -> String {
        self.plist_path().display().to_string()
    }

    fn install(&self, spec: &LaunchSpec) -> Result<()> {
        std::fs::create_dir_all(&self.agents_dir)
            .map_err(|e| SyncError::io_path(&self.agents_dir, e))?;
        // launchd keeps its own copy of a loaded plist: unload the old one first so a
        // changed command takes effect. This stops a running watcher (SIGTERM).
        if self.loaded() {
            self.launchctl(&["bootout", &Self::target()])?;
        }
        let path = self.plist_path();
        std::fs::write(&path, render_plist(spec)).map_err(|e| SyncError::io_path(&path, e))
    }

    fn uninstall(&self) -> Result<bool> {
        let path = self.plist_path();
        if !path.exists() {
            return Ok(false);
        }
        // `bootout` stops it with SIGTERM (a clean stop) and unloads it.
        if self.loaded() {
            self.launchctl(&["bootout", &Self::target()])?;
        }
        std::fs::remove_file(&path).map_err(|e| SyncError::io_path(&path, e))?;
        Ok(true)
    }

    fn start(&self) -> Result<()> {
        let path = self.plist_path();
        if !path.exists() {
            return Err(SyncError::Daemon(
                "the LaunchAgent is not installed; run `mcp-sync daemon install`".into(),
            ));
        }
        // `bootstrap` loads it, and RunAtLoad starts it. If it was loaded and then
        // stopped, `kickstart` starts it again.
        if !self.loaded() {
            self.launchctl(&["bootstrap", &Self::domain(), &path.to_string_lossy()])?;
        } else {
            self.launchctl(&["kickstart", &Self::target()])?;
        }
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        // `bootout` rather than `kill`: with KeepAlive, launchd would restart a killed
        // agent. The plist stays, so it starts again at the next login.
        if self.loaded() {
            self.launchctl(&["bootout", &Self::target()])?;
        }
        Ok(())
    }

    fn command(&self) -> Result<Option<String>> {
        let path = self.plist_path();
        let plist = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(SyncError::io_path(&path, e)),
        };
        let array = plist
            .split("<key>ProgramArguments</key>")
            .nth(1)
            .and_then(|rest| rest.split("</array>").next())
            .unwrap_or("");
        let args: Vec<String> = array
            .split("<string>")
            .skip(1)
            .filter_map(|s| s.split("</string>").next())
            .map(unescape_xml)
            .collect();
        Ok(Some(args.join(" ")))
    }

    fn state(&self) -> Result<ServiceState> {
        if !self.plist_path().exists() {
            return Ok(ServiceState::NotInstalled);
        }
        if !self.run_launchctl {
            return Ok(ServiceState::Stopped);
        }
        match self.launchctl(&["print", &Self::target()]) {
            Ok(out) => Ok(parse_print(&out)),
            Err(_) => Ok(ServiceState::Stopped),
        }
    }
}

/// Parse `launchctl print gui/<uid>/<label>`: `state = running` and `pid = N` lines.
fn parse_print(out: &str) -> ServiceState {
    let field = |name: &str| {
        out.lines().find_map(|l| {
            let (k, v) = l.trim().split_once(" = ")?;
            (k == name).then(|| v.trim().to_string())
        })
    };
    if field("state").as_deref() == Some("running") {
        ServiceState::Running {
            pid: field("pid").and_then(|p| p.parse().ok()),
        }
    } else {
        ServiceState::Stopped
    }
}

/// The LaunchAgent. launchd starts it at login (`RunAtLoad`), restarts it only after a
/// crash (`KeepAlive` / `SuccessfulExit = false`), and stops it with SIGTERM, which
/// the watcher handles by finishing its sync.
pub(crate) fn render_plist(spec: &LaunchSpec) -> String {
    let mut args = format!(
        "        <string>{}</string>\n",
        escape_xml(&spec.program.to_string_lossy())
    );
    for a in &spec.args {
        args.push_str(&format!("        <string>{}</string>\n", escape_xml(a)));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <!-- Written by `mcp-sync daemon install`. Remove with `mcp-sync daemon uninstall`. -->\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \x20   <key>Label</key>\n\
         \x20   <string>{LABEL}</string>\n\
         \x20   <key>ProgramArguments</key>\n\
         \x20   <array>\n\
         {args}\
         \x20   </array>\n\
         \x20   <key>RunAtLoad</key>\n\
         \x20   <true/>\n\
         \x20   <key>KeepAlive</key>\n\
         \x20   <dict>\n\
         \x20       <key>SuccessfulExit</key>\n\
         \x20       <false/>\n\
         \x20   </dict>\n\
         \x20   <key>ThrottleInterval</key>\n\
         \x20   <integer>10</integer>\n\
         \x20   <key>ProcessType</key>\n\
         \x20   <string>Background</string>\n\
         </dict>\n\
         </plist>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_escapes_and_round_trips_in_a_temp_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        let svc = LaunchAgentService::in_dir(tmp.path().join("LaunchAgents"));
        assert_eq!(svc.command().unwrap(), None);
        assert_eq!(svc.state().unwrap(), ServiceState::NotInstalled);
        assert!(!svc.uninstall().unwrap());

        let spec = LaunchSpec {
            program: PathBuf::from("/Users/example/My <Tools>/mcp-sync-daemon"),
            args: vec!["--data-dir".into(), "/tmp/a&b".into()],
        };
        svc.install(&spec).unwrap();
        let plist = std::fs::read_to_string(svc.plist_path()).unwrap();
        assert!(plist.contains("<string>/Users/example/My &lt;Tools&gt;/mcp-sync-daemon</string>"));
        assert!(plist.contains("<key>SuccessfulExit</key>"));
        assert_eq!(
            svc.command().unwrap().unwrap(),
            "/Users/example/My <Tools>/mcp-sync-daemon --data-dir /tmp/a&b"
        );
        assert!(svc.uninstall().unwrap());
        assert_eq!(svc.command().unwrap(), None);
    }

    #[test]
    fn print_output_maps_to_state() {
        let running = "gui/501/dev.mcp-sync.daemon = {\n\tactive count = 1\n\tstate = running\n\tpid = 4242\n}\n";
        assert_eq!(
            parse_print(running),
            ServiceState::Running { pid: Some(4242) }
        );
        let waiting = "gui/501/dev.mcp-sync.daemon = {\n\tstate = not running\n}\n";
        assert_eq!(parse_print(waiting), ServiceState::Stopped);
    }
}
