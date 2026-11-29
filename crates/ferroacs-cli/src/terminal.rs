//! The person at the other end of a command that needs them.

use std::io::{BufRead as _, IsTerminal as _, Read as _};
use std::process::{Command, Stdio};
use std::time::Duration;

pub trait Terminal: Send + Sync {
    /// Shows `message` while the command is still running.
    fn show(&self, message: &str);

    /// The line typed in answer to `prompt`; `None` when there is nobody to ask.
    fn ask(&self, prompt: &str) -> std::io::Result<Option<String>>;

    /// Like [`Terminal::ask`], showing a star for each character typed.
    fn ask_secret(&self, prompt: &str) -> std::io::Result<Option<String>>;

    /// What was piped or redirected to standard input; `None` when it is a terminal.
    fn piped_input(&self) -> std::io::Result<Option<String>>;

    /// Opens `url` in the person's browser; `false` when there is none to open.
    fn open_browser(&self, url: &str) -> bool;
}

/// Standard input and error, and the desktop's browser.
#[derive(Debug, Clone, Copy, Default)]
pub struct Console;

impl Terminal for Console {
    fn show(&self, message: &str) {
        eprintln!("{message}");
    }

    fn ask(&self, prompt: &str) -> std::io::Result<Option<String>> {
        if !std::io::stdin().is_terminal() {
            return Ok(None);
        }
        eprint!("{prompt}");
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(Some(line.trim().to_owned()))
    }

    fn ask_secret(&self, prompt: &str) -> std::io::Result<Option<String>> {
        if !std::io::stdin().is_terminal() {
            return Ok(None);
        }
        let stars = rpassword::ConfigBuilder::new()
            .password_feedback_mask('*')
            .build();
        rpassword::prompt_password_with_config(prompt, stars).map(Some)
    }

    fn piped_input(&self) -> std::io::Result<Option<String>> {
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            return Ok(None);
        }
        let mut input = String::new();
        // Far more than any password; something endless is not read for ever.
        stdin.lock().take(64 * 1024).read_to_string(&mut input)?;
        Ok(Some(input))
    }

    fn open_browser(&self, url: &str) -> bool {
        let Some(mut command) = opener(url) else {
            return false;
        };
        let spawned = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = spawned else {
            return false;
        };
        // An opener that finds no browser fails at once; one that runs the browser itself
        // keeps going.
        for _ in 0..20 {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                Err(_) => return false,
            }
        }
        std::thread::spawn(move || child.wait());
        true
    }
}

#[cfg(target_os = "macos")]
fn opener(url: &str) -> Option<Command> {
    let mut command = Command::new("open");
    command.arg(url);
    Some(command)
}

#[cfg(windows)]
fn opener(url: &str) -> Option<Command> {
    // Not `cmd /c start`, which would read the `&` of a query string.
    let mut command = Command::new("rundll32");
    command.args(["url.dll,FileProtocolHandler", url]);
    Some(command)
}

#[cfg(not(any(target_os = "macos", windows)))]
fn opener(url: &str) -> Option<Command> {
    let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    if !["DISPLAY", "WAYLAND_DISPLAY", "BROWSER"]
        .into_iter()
        .any(set)
    {
        return None;
    }
    let mut command = Command::new("xdg-open");
    command.arg(url);
    Some(command)
}
