//! The redirect of an authorization code flow, received on this machine (RFC 8252 §7.3).
//! It serves one sign-in: the answer to it, and refusals to everything else.

use std::time::Duration;

use anyhow::{Context as _, bail};
use reqwest::Url;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::idp::printable;

/// How long the person has to sign in.
const TIMEOUT: Duration = Duration::from_secs(300);
/// How long a connection has to send its request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REQUEST: usize = 16 * 1024;

/// What the authorization response has to match.
#[derive(Debug, Clone)]
pub struct Expected {
    pub state: String,
    pub issuer: String,
    /// The provider says it names itself in the response (RFC 9207), so it must.
    pub issuer_required: bool,
}

pub struct Loopback {
    listener: TcpListener,
    pub redirect_uri: String,
}

/// Listens on a free port of `127.0.0.1`; the literal address, as registered at the provider.
pub async fn bind() -> std::io::Result<Loopback> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let redirect_uri = format!("http://{}/callback", listener.local_addr()?);
    Ok(Loopback {
        listener,
        redirect_uri,
    })
}

impl Loopback {
    /// The authorization code, once the browser brings it.
    pub async fn code(self, expected: &Expected) -> anyhow::Result<String> {
        tokio::time::timeout(TIMEOUT, self.accept(expected))
            .await
            .map_err(|_| anyhow::anyhow!("nobody signed in within 5 minutes"))?
    }

    async fn accept(self, expected: &Expected) -> anyhow::Result<String> {
        // Browsers open connections they send nothing on, so none may hold up the others.
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = self.listener.accept() => {
                    let (stream, _) = accepted.context("accepting the browser's connection")?;
                    connections.spawn(serve(stream, expected.clone()));
                }
                Some(served) = connections.join_next() => {
                    if let Ok(Some(answer)) = served {
                        return answer;
                    }
                }
            }
        }
    }
}

/// What a request to the listener is.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    /// Not the answer to this sign-in: some other program, or an old tab.
    Other(&'static str),
    Code(String),
    Failed(String),
}

/// Reads the request line of the redirect. Only whoever knows `state` can end the sign-in.
fn judge(target: &str, expected: &Expected) -> Request {
    // The target is a path; the base only makes it parse.
    let Ok(url) = Url::parse(&format!("http://127.0.0.1{target}")) else {
        return Request::Other("404 Not Found");
    };
    if url.path() != "/callback" {
        return Request::Other("404 Not Found");
    }
    let param = |name: &str| {
        url.query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    if param("state").as_deref() != Some(expected.state.as_str()) {
        return Request::Other("400 Bad Request");
    }
    let issuer_ok = match param("iss") {
        Some(iss) => iss == expected.issuer,
        None => !expected.issuer_required,
    };
    if !issuer_ok {
        return Request::Failed(
            "the answer did not come from the identity provider that was asked".into(),
        );
    }
    if let Some(error) = param("error") {
        let description = param("error_description")
            .map(|d| format!(" ({d})"))
            .unwrap_or_default();
        return Request::Failed(printable(&format!(
            "the identity provider refused the login: {error}{description}"
        )));
    }
    match param("code") {
        Some(code) => Request::Code(code),
        None => Request::Failed("the identity provider sent no code".into()),
    }
}

/// The target of a `GET` request, read up to the end of its headers.
async fn read_target(stream: &mut TcpStream) -> anyhow::Result<String> {
    let mut head = Vec::new();
    let mut buffer = [0; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).await?;
        if read == 0 || head.len() + read > MAX_REQUEST {
            bail!("incomplete request");
        }
        head.extend_from_slice(&buffer[..read]);
    }
    let line = head.split(|b| *b == b'\r').next().unwrap_or_default();
    let mut parts = std::str::from_utf8(line)?.split(' ');
    match (parts.next(), parts.next()) {
        (Some("GET"), Some(target)) if target.starts_with('/') => Ok(target.to_owned()),
        _ => bail!("not a GET request"),
    }
}

/// A page of fixed text: nothing from the request is echoed.
async fn respond(stream: &mut TcpStream, status: &str, text: &str) {
    let body =
        format!("<!doctype html><meta charset=\"utf-8\"><title>ferroacs</title><p>{text}</p>\n");
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // The browser may be gone; the outcome stands either way.
    if stream.write_all(response.as_bytes()).await.is_ok() {
        let _ = stream.shutdown().await;
    }
}

/// Answers one connection; `Some` when it settles the sign-in.
async fn serve(mut stream: TcpStream, expected: Expected) -> Option<anyhow::Result<String>> {
    let target = tokio::time::timeout(REQUEST_TIMEOUT, read_target(&mut stream))
        .await
        .ok()?
        .ok()?;
    let (status, text, outcome) = match judge(&target, &expected) {
        Request::Other(status) => (
            status,
            "This is not the sign-in ferroacs is waiting for.",
            None,
        ),
        Request::Code(code) => (
            "200 OK",
            "ferroacs has your sign-in. You can close this page and return to the terminal.",
            Some(Ok(code)),
        ),
        Request::Failed(why) => (
            "200 OK",
            "The sign-in failed. The terminal says why.",
            Some(Err(anyhow::anyhow!(why))),
        ),
    };
    respond(&mut stream, status, text).await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected() -> Expected {
        Expected {
            state: "st".into(),
            issuer: "https://idp.example.com".into(),
            issuer_required: false,
        }
    }

    #[test]
    fn only_the_awaited_answer_counts() {
        let ok = "&iss=https%3A%2F%2Fidp.example.com";
        let judged = |target: &str| judge(target, &expected());
        assert_eq!(
            judged("/callback?code=c%2B1&state=st"),
            Request::Code("c+1".into())
        );
        assert_eq!(
            judged(&format!("/callback?code=c&state=st{ok}")),
            Request::Code("c".into())
        );
        for other in ["/favicon.ico", "/", "/callback/x?code=c&state=st"] {
            assert_eq!(judged(other), Request::Other("404 Not Found"), "{other}");
        }
        for other in [
            "/callback?code=c",
            "/callback?code=c&state=other",
            "/callback?error=access_denied",
        ] {
            assert_eq!(judged(other), Request::Other("400 Bad Request"), "{other}");
        }
        for failed in [
            "/callback?state=st",
            "/callback?code=c&state=st&iss=https%3A%2F%2Fevil.example.com",
            "/callback?state=st&error=access_denied&error_description=No",
        ] {
            assert!(matches!(judged(failed), Request::Failed(_)), "{failed}");
        }
        let required = Expected {
            issuer_required: true,
            ..expected()
        };
        assert!(matches!(
            judge("/callback?code=c&state=st", &required),
            Request::Failed(_)
        ));
        assert_eq!(
            judge(&format!("/callback?code=c&state=st{ok}"), &required),
            Request::Code("c".into())
        );
    }

    async fn request(address: &str, head: &str) -> String {
        let mut stream = TcpStream::connect(address).await.expect("connect");
        stream.write_all(head.as_bytes()).await.expect("send");
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.expect("read");
        answer
    }

    #[tokio::test]
    async fn waits_past_other_connections() {
        let loopback = bind().await.expect("bind");
        let uri = loopback.redirect_uri.clone();
        assert!(uri.starts_with("http://127.0.0.1:") && uri.ends_with("/callback"));
        let address = uri["http://".len()..uri.len() - "/callback".len()].to_owned();
        let waiting = tokio::spawn(async move { loopback.code(&expected()).await });
        // A connection that says nothing, as browsers open ahead of time.
        let _idle = TcpStream::connect(&address).await.expect("idle");
        let answer = request(&address, "GET /favicon.ico HTTP/1.1\r\n\r\n").await;
        assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
        let answer = request(
            &address,
            "GET /callback?code=x&state=forged HTTP/1.1\r\n\r\n",
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
        assert!(!waiting.is_finished());
        let answer = request(
            &address,
            "GET /callback?code=real&state=st HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(!answer.contains("real"), "{answer}");
        assert_eq!(waiting.await.expect("task").expect("code"), "real");
    }
}
