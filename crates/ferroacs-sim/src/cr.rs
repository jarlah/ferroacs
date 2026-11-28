//! CPE side of connection requests: an HTTP listener with its own digest challenge, a TR-111
//! UDP listener that verifies the Annex G signature, and a STUN client (TR-111 Part 2).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest as _, Md5};
use sha1::Sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

/// Credentials the ACS must use (kept in sync with the CPE's ConnectionRequestUsername/Password).
pub type SharedCreds = Arc<Mutex<(String, String)>>;

pub struct CrListener {
    pub http_addr: SocketAddr,
    pub udp_addr: SocketAddr,
    pub creds: SharedCreds,
    /// One message per accepted connection request: "http" or "udp".
    pub hits: mpsc::UnboundedReceiver<&'static str>,
    udp: Arc<UdpSocket>,
    stun_rx: mpsc::UnboundedReceiver<SocketAddr>,
}

fn md5_hex(s: &str) -> String {
    hex::encode(Md5::digest(s.as_bytes()))
}

fn header<'a>(req: &'a str, name: &str) -> Option<&'a str> {
    req.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn param(rest: &str, key: &str) -> Option<String> {
    rest.split(',').find_map(|kv| {
        let (k, v) = kv.trim().split_once('=')?;
        k.trim()
            .eq_ignore_ascii_case(key)
            .then(|| v.trim().trim_matches('"').to_owned())
    })
}

fn verify_digest(req: &str, creds: &(String, String), nonce: &str) -> bool {
    let Some(auth) = header(req, "Authorization") else {
        return false;
    };
    let Some(rest) = auth.strip_prefix("Digest ") else {
        return false;
    };
    let (Some(user), Some(uri), Some(resp), Some(nc), Some(cnonce), Some(n)) = (
        param(rest, "username"),
        param(rest, "uri"),
        param(rest, "response"),
        param(rest, "nc"),
        param(rest, "cnonce"),
        param(rest, "nonce"),
    ) else {
        return false;
    };
    if user != creds.0 || n != nonce {
        return false;
    }
    let h1 = md5_hex(&format!("{user}:cpe:{}", creds.1));
    let h2 = md5_hex(&format!("GET:{uri}"));
    md5_hex(&format!("{h1}:{nonce}:{nc}:{cnonce}:auth:{h2}")) == resp
}

/// Verifies a TR-069 Annex G UDP connection request; returns its message id.
pub fn verify_udp(msg: &str, creds: &(String, String)) -> Option<String> {
    let line = msg.lines().next()?;
    let url = line.strip_prefix("GET ")?.strip_suffix(" HTTP/1.1")?;
    let (_, query) = url.split_once('?')?;
    let get = |k: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(k).and_then(|r| r.strip_prefix('=')))
    };
    let (ts, id, un, cn, sig) = (get("ts")?, get("id")?, get("un")?, get("cn")?, get("sig")?);
    if un != creds.0 {
        return None;
    }
    // Seconds since the epoch, within 5 minutes (Annex G).
    let ts_n: i64 = ts.parse().ok()?;
    if (time::OffsetDateTime::now_utc().unix_timestamp() - ts_n).abs() > 300 {
        return None;
    }
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(creds.1.as_bytes()).ok()?;
    mac.update(format!("{ts}{id}{un}{cn}").as_bytes());
    let expected = hex::encode(mac.finalize().into_bytes());
    expected.eq_ignore_ascii_case(sig).then(|| id.to_owned())
}

fn mapped_address(buf: &[u8]) -> Option<SocketAddr> {
    if buf.len() < 20 || buf[..2] != [0x01, 0x01] {
        return None;
    }
    let mut off = 20;
    while off + 4 <= buf.len() {
        let ty = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let len = usize::from(u16::from_be_bytes([buf[off + 2], buf[off + 3]]));
        let v = buf.get(off + 4..off + 4 + len)?;
        if ty == 0x0001 && v.len() >= 8 && v[1] == 1 {
            let port = u16::from_be_bytes([v[2], v[3]]);
            return Some(SocketAddr::from(([v[4], v[5], v[6], v[7]], port)));
        }
        off += 4 + len.div_ceil(4) * 4;
    }
    None
}

impl CrListener {
    pub async fn start() -> anyhow::Result<Self> {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let creds: SharedCreds = Arc::new(Mutex::new((String::new(), String::new())));
        let (tx, hits) = mpsc::unbounded_channel();
        let (stun_tx, stun_rx) = mpsc::unbounded_channel();
        let http_addr = tcp.local_addr()?;
        let udp_addr = udp.local_addr()?;
        {
            let creds = Arc::clone(&creds);
            let tx = tx.clone();
            tokio::spawn(async move {
                let nonce = format!("{:016x}", rand::random::<u64>());
                while let Ok((mut sock, _)) = tcp.accept().await {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let c = creds.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    let resp = if verify_digest(&req, &c, &nonce) {
                        let _ = tx.send("http");
                        "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_owned()
                    } else {
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"cpe\", qop=\"auth\", nonce=\"{nonce}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
        {
            let udp = Arc::clone(&udp);
            let creds = Arc::clone(&creds);
            tokio::spawn(async move {
                let mut seen = HashSet::new();
                let mut buf = vec![0u8; 2048];
                while let Ok((n, _)) = udp.recv_from(&mut buf).await {
                    if let Some(addr) = mapped_address(&buf[..n]) {
                        let _ = stun_tx.send(addr);
                        continue;
                    }
                    let msg = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let c = creds.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    // Repeated datagrams carry the same id: count once (Annex G).
                    if let Some(id) = verify_udp(&msg, &c)
                        && seen.insert(id)
                    {
                        let _ = tx.send("udp");
                    }
                }
            });
        }
        Ok(Self {
            http_addr,
            udp_addr,
            creds,
            hits,
            udp,
            stun_rx,
        })
    }

    /// TR-111 Part 2: sends a Binding Request with CONNECTION-REQUEST-BINDING from the UDP
    /// connection-request socket and returns the mapped address.
    pub async fn stun_bind(
        &mut self,
        server: SocketAddr,
        username: &str,
    ) -> anyhow::Result<SocketAddr> {
        let mut t = [0u8; 16];
        t[..4].copy_from_slice(&0x2112_A442u32.to_be_bytes());
        t[4..].copy_from_slice(&rand::random::<[u8; 12]>());
        let mut attrs = Vec::new();
        for (ty, v) in [
            (0x0006u16, username.as_bytes()),
            (0xC001, b"dslforum.org/TR-111 ".as_slice()),
        ] {
            attrs.extend(ty.to_be_bytes());
            attrs.extend(u16::try_from(v.len())?.to_be_bytes());
            attrs.extend(v);
            attrs.resize(attrs.len().div_ceil(4) * 4, 0);
        }
        let mut msg = vec![0x00, 0x01];
        msg.extend(u16::try_from(attrs.len())?.to_be_bytes());
        msg.extend(t);
        msg.extend(attrs);
        self.udp.send_to(&msg, server).await?;
        let addr = tokio::time::timeout(std::time::Duration::from_secs(3), self.stun_rx.recv())
            .await?
            .ok_or_else(|| anyhow::anyhow!("no STUN response"))?;
        Ok(addr)
    }
}
