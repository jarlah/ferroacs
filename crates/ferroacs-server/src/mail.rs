//! SMTP for trigger e-mails (T-03).

use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::app::AppState;

pub async fn send(
    state: &AppState,
    to: &[String],
    subject: &str,
    body: &str,
) -> anyhow::Result<()> {
    let Some(cfg) = &state.config.smtp else {
        anyhow::bail!("smtp is not configured");
    };
    let mut b = Message::builder()
        .from(cfg.from.parse::<Mailbox>()?)
        .subject(subject);
    for t in to {
        b = b.to(t.parse::<Mailbox>()?);
    }
    let msg = b.body(body.to_owned())?;
    let mut t = match cfg.security.as_str() {
        "tls" => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host)?,
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host),
        _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)?,
    }
    .port(cfg.port);
    if let (Some(u), Some(p)) = (&cfg.username, &cfg.password) {
        t = t.credentials(Credentials::new(u.clone(), p.clone()));
    }
    t.build().send(msg).await?;
    Ok(())
}
