//! Linux: the watcher runs as a systemd user service,
//! `$XDG_CONFIG_HOME/systemd/user/mcp-sync.service`, managed with `systemctl --user`.

use super::{LaunchSpec, Service, ServiceState};
use crate::error::{Result, SyncError};
use std::path::PathBuf;

pub(crate) const UNIT_NAME: &str = "mcp-sync.service";

/// Writes the unit file and runs `systemctl --user`.
pub(crate) struct SystemdUserService {
    unit_dir: PathBuf,
    systemctl: Systemctl,
}

/// What [`SystemdUserService`] does instead of calling `systemctl --user`.
#[derive(Clone, Copy)]
enum Systemctl {
    Run,
    /// Tests: pretend every call succeeds.
    #[cfg(test)]
    Skip,
    /// Tests: pretend every call fails.
    #[cfg(test)]
    Fail,
}

impl SystemdUserService {
    pub(crate) fn from_env() -> Self {
        let config = dirs::config_dir().unwrap_or_else(|| PathBuf::from(".config"));
        Self {
            unit_dir: config.join("systemd").join("user"),
            systemctl: Systemctl::Run,
        }
    }

    #[cfg(test)]
    fn in_dir(unit_dir: PathBuf, systemctl: Systemctl) -> Self {
        Self {
            unit_dir,
            systemctl,
        }
    }

    fn unit_path(&self) -> PathBuf {
        self.unit_dir.join(UNIT_NAME)
    }

    fn systemctl(&self, args: &[&str]) -> Result<String> {
        match self.systemctl {
            Systemctl::Run => {}
            #[cfg(test)]
            Systemctl::Skip => return Ok(String::new()),
            #[cfg(test)]
            Systemctl::Fail => return Err(SyncError::Daemon("systemctl failed (test)".into())),
        }
        let mut full = vec!["--user"];
        full.extend_from_slice(args);
        let out = super::run_tool("systemctl", &full)?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn installed(&self) -> bool {
        self.unit_path().is_file()
    }
}

impl Service for SystemdUserService {
    fn location(&self) -> String {
        self.unit_path().display().to_string()
    }

    fn install(&self, spec: &LaunchSpec) -> Result<()> {
        std::fs::create_dir_all(&self.unit_dir)
            .map_err(|e| SyncError::io_path(&self.unit_dir, e))?;
        let path = self.unit_path();
        let previous = match std::fs::read(&path) {
            Ok(b) => Some(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(SyncError::io_path(&path, e)),
        };
        std::fs::write(&path, render_unit(spec)).map_err(|e| SyncError::io_path(&path, e))?;
        let result = self
            .systemctl(&["daemon-reload"])
            .and_then(|_| self.systemctl(&["enable", UNIT_NAME]));
        if result.is_err() {
            // Don't leave a unit file behind that looks installed but isn't enabled.
            match &previous {
                Some(old) => {
                    let _ = std::fs::write(&path, old);
                }
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
            let _ = self.systemctl(&["daemon-reload"]);
        }
        result.map(|_| ())
    }

    fn uninstall(&self) -> Result<bool> {
        let path = self.unit_path();
        if !self.installed() {
            return Ok(false);
        }
        // `disable --now` stops it (SIGTERM, a clean stop) and removes it from login.
        self.systemctl(&["disable", "--now", UNIT_NAME])?;
        std::fs::remove_file(&path).map_err(|e| SyncError::io_path(&path, e))?;
        let _ = self.systemctl(&["daemon-reload"]);
        Ok(true)
    }

    fn start(&self) -> Result<()> {
        self.systemctl(&["start", UNIT_NAME]).map(|_| ())
    }

    fn stop(&self) -> Result<()> {
        if !self.installed() {
            return Ok(());
        }
        self.systemctl(&["stop", UNIT_NAME]).map(|_| ())
    }

    fn command(&self) -> Result<Option<String>> {
        let path = self.unit_path();
        let unit = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(SyncError::io_path(&path, e)),
        };
        Ok(Some(
            unit.lines()
                .find_map(|l| l.strip_prefix("ExecStart="))
                .unwrap_or_default()
                .to_string(),
        ))
    }

    fn state(&self) -> Result<ServiceState> {
        if !self.installed() {
            return Ok(ServiceState::NotInstalled);
        }
        let out = self.systemctl(&[
            "show",
            UNIT_NAME,
            "--property=ActiveState,MainPID",
            "--value",
        ])?;
        Ok(parse_show(&out))
    }
}

/// Parse `systemctl show --property=ActiveState,MainPID --value`: one value per line,
/// in that order.
fn parse_show(out: &str) -> ServiceState {
    let mut lines = out.lines();
    let active = lines.next().unwrap_or_default().trim();
    let pid = lines
        .next()
        .and_then(|l| l.trim().parse::<u32>().ok())
        .filter(|&p| p != 0);
    match active {
        "active" | "activating" | "deactivating" | "reloading" => ServiceState::Running { pid },
        _ => ServiceState::Stopped,
    }
}

/// The unit. systemd stops it with SIGTERM, which the watcher handles by finishing its
/// sync. `Restart=on-failure` brings it back after a crash, not after a clean stop.
pub(crate) fn render_unit(spec: &LaunchSpec) -> String {
    let mut exec = quote_systemd_path(&spec.program.to_string_lossy());
    for arg in &spec.args {
        exec.push(' ');
        exec.push_str(&quote_systemd_arg(arg));
    }
    format!(
        "# Written by `mcp-sync daemon install`. Remove with `mcp-sync daemon uninstall`.\n\
         [Unit]\n\
         Description=mcp-sync: keep MCP server configs in sync\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec}\n\
         KillSignal=SIGTERM\n\
         Restart=on-failure\n\
         RestartSec=10\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Quote the executable path for `ExecStart=`. systemd expands `%` specifiers in it but
/// not `$` variables, so only `%`, `\` and `"` are escaped.
fn quote_systemd_path(word: &str) -> String {
    quote_systemd(word, false)
}

/// Quote an argument for `ExecStart=`: `$` is expanded in arguments, so it's escaped too.
fn quote_systemd_arg(word: &str) -> String {
    quote_systemd(word, true)
}

fn quote_systemd(word: &str, escape_dollar: bool) -> String {
    let mut out = String::with_capacity(word.len() + 2);
    out.push('"');
    for c in word.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '$' if escape_dollar => out.push_str("$$"),
            '%' => out.push_str("%%"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_quotes_paths_and_round_trips_in_a_temp_dir() {
        let tmp = tempfile::TempDir::new().unwrap();
        let svc =
            SystemdUserService::in_dir(tmp.path().join("systemd").join("user"), Systemctl::Skip);
        assert_eq!(svc.command().unwrap(), None);
        assert_eq!(svc.state().unwrap(), ServiceState::NotInstalled);
        assert!(!svc.uninstall().unwrap());

        let spec = LaunchSpec {
            program: PathBuf::from("/home/example/$tools/My Tools/mcp-sync-daemon"),
            args: vec!["--data-dir".into(), "/tmp/a$b%c".into()],
        };
        svc.install(&spec).unwrap();
        let unit = std::fs::read_to_string(svc.unit_path()).unwrap();
        assert!(
            unit.contains(
                "ExecStart=\"/home/example/$tools/My Tools/mcp-sync-daemon\" \"--data-dir\" \"/tmp/a$$b%%c\"\n"
            ),
            "{unit}"
        );
        assert!(unit.contains("Restart=on-failure"));
        assert!(unit.contains("WantedBy=default.target"));
        assert!(svc.command().unwrap().unwrap().contains("mcp-sync-daemon"));

        assert!(svc.uninstall().unwrap());
        assert_eq!(svc.command().unwrap(), None);
    }

    #[test]
    fn show_output_maps_to_state() {
        assert_eq!(
            parse_show("active\n1234\n"),
            ServiceState::Running { pid: Some(1234) }
        );
        assert_eq!(
            parse_show("activating\n0\n"),
            ServiceState::Running { pid: None }
        );
        assert_eq!(parse_show("inactive\n0\n"), ServiceState::Stopped);
        assert_eq!(parse_show("failed\n0\n"), ServiceState::Stopped);
    }

    /// A failed `daemon-reload` or `enable` must not leave a unit file behind, and
    /// must keep a previously working unit.
    #[test]
    fn failed_install_rolls_back_the_unit_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("systemd").join("user");
        let spec = |p: &str| LaunchSpec {
            program: PathBuf::from(p),
            args: vec![],
        };

        let failing = SystemdUserService::in_dir(dir.clone(), Systemctl::Fail);
        assert!(
            failing
                .install(&spec("/home/example/new/mcp-sync-daemon"))
                .is_err()
        );
        assert_eq!(failing.command().unwrap(), None, "no unit left behind");

        let ok = SystemdUserService::in_dir(dir.clone(), Systemctl::Skip);
        ok.install(&spec("/home/example/old/mcp-sync-daemon"))
            .unwrap();
        assert!(
            failing
                .install(&spec("/home/example/new/mcp-sync-daemon"))
                .is_err()
        );
        let kept = failing.command().unwrap().unwrap();
        assert!(kept.contains("/old/"), "previous unit restored: {kept}");
    }
}
