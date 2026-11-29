//! The CLI, run in-process with a scripted person in front of it.

use clap::Parser;
use ferroacs_cli::{Cli, Terminal};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// A credentials file of a test's own.
pub fn credentials_file(name: &str) -> String {
    let unique = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
    std::env::temp_dir()
        .join(format!(
            "ferroacs-cli-{name}-{}-{unique}/credentials.json",
            std::process::id()
        ))
        .to_str()
        .unwrap()
        .to_owned()
}

/// The login stored for `base`, `null` if there is none.
pub fn stored_login(credentials: &str, base: &str) -> Value {
    std::fs::read_to_string(credentials).map_or(Value::Null, |text| {
        serde_json::from_str::<Value>(&text).unwrap()[base].clone()
    })
}

fn parse(base: &str, credentials: &str, token: &str, args: &[&str]) -> anyhow::Result<Cli> {
    let mut v = vec!["ferroacs", "--url", base, "--credentials", credentials];
    v.extend_from_slice(args);
    // An empty token counts as none, whatever the environment of the tests holds.
    v.extend_from_slice(&["--token", token]);
    Ok(Cli::try_parse_from(v)?)
}

/// Runs a command that authenticates with what is stored in `credentials`, with nobody to
/// ask anything.
pub async fn run(base: &str, credentials: &str, args: &[&str]) -> anyhow::Result<String> {
    run_with_token(base, credentials, "", args).await
}

pub async fn run_with_token(
    base: &str,
    credentials: &str,
    token: &str,
    args: &[&str],
) -> anyhow::Result<String> {
    let (terminal, _shown, _opened) = Scripted::new(Login::default());
    ferroacs_cli::run_with(parse(base, credentials, token, args)?, &terminal).await
}

/// [`run`] with `input` piped to the command.
pub async fn run_piped(
    base: &str,
    credentials: &str,
    input: &'static str,
    args: &[&str],
) -> anyhow::Result<String> {
    let how = Login {
        piped: Some(input),
        ..Login::default()
    };
    let (terminal, _shown, _opened) = Scripted::new(how);
    ferroacs_cli::run_with(parse(base, credentials, "", args)?, &terminal).await
}

/// How the person at the terminal behaves.
#[derive(Debug, Clone, Copy, Default)]
pub struct Login {
    /// Whether there is a browser to open.
    pub browser: bool,
    /// The answer to a question; `None` when nobody can be asked.
    pub answer: Option<&'static str>,
    /// What is piped to the command; `None` when nothing is.
    pub piped: Option<&'static str>,
}

struct Scripted {
    how: Login,
    shown: mpsc::UnboundedSender<String>,
    opened: mpsc::UnboundedSender<String>,
}

type Messages = mpsc::UnboundedReceiver<String>;

impl Scripted {
    fn new(how: Login) -> (Self, Messages, Messages) {
        let (shown, shown_rx) = mpsc::unbounded_channel();
        let (opened, opened_rx) = mpsc::unbounded_channel();
        (Self { how, shown, opened }, shown_rx, opened_rx)
    }
}

impl Terminal for Scripted {
    fn show(&self, message: &str) {
        let _ = self.shown.send(message.to_owned());
    }

    fn ask(&self, _: &str) -> std::io::Result<Option<String>> {
        Ok(self.how.answer.map(str::to_owned))
    }

    fn ask_secret(&self, prompt: &str) -> std::io::Result<Option<String>> {
        self.ask(prompt)
    }

    fn piped_input(&self) -> std::io::Result<Option<String>> {
        Ok(self.how.piped.map(str::to_owned))
    }

    fn open_browser(&self, url: &str) -> bool {
        if self.how.browser {
            let _ = self.opened.send(url.to_owned());
        }
        self.how.browser
    }
}

/// A command that is waiting for the person to sign in.
pub struct Running {
    command: Option<JoinHandle<anyhow::Result<String>>>,
    shown: Messages,
    opened: Messages,
}

pub fn start_login(base: &str, credentials: &str, args: &[&str], how: Login) -> Running {
    let cli = parse(base, credentials, "", args).unwrap();
    let (terminal, shown, opened) = Scripted::new(how);
    Running {
        command: Some(tokio::spawn(async move {
            ferroacs_cli::run_with(cli, &terminal).await
        })),
        shown,
        opened,
    }
}

impl Running {
    /// The next message holding `marker`.
    pub async fn shown_message(&mut self, marker: &str) -> String {
        loop {
            let next = tokio::time::timeout(std::time::Duration::from_secs(30), self.shown.recv());
            match next.await.expect("the CLI is silent") {
                Some(m) if m.contains(marker) => return m,
                Some(_) => {}
                None => panic!("the command ended: {:?}", self.finish().await),
            }
        }
    }

    /// The sign-in URL the CLI printed.
    pub async fn shown_url(&mut self) -> String {
        let message = self.shown_message("To sign in, open").await;
        message.lines().last().unwrap().to_owned()
    }

    /// The code of a device login.
    pub async fn shown_code(&mut self) -> String {
        let message = self.shown_message("enter the code ").await;
        let code = message.split("enter the code ").nth(1).unwrap();
        code.split_whitespace().next().unwrap().to_owned()
    }

    /// The URL the CLI opened in the browser.
    pub async fn opened(&mut self) -> String {
        tokio::time::timeout(std::time::Duration::from_secs(30), self.opened.recv())
            .await
            .expect("no browser was opened")
            .expect("the command ended")
    }

    /// What the command printed, or why it failed.
    pub async fn finish(&mut self) -> anyhow::Result<String> {
        let command = self.command.take().expect("finished once");
        tokio::time::timeout(std::time::Duration::from_secs(60), command)
            .await
            .expect("the command hangs")
            .unwrap()
    }
}
