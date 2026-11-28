//! STUN server with TR-111 Part 2 extensions (C-05, SD-15).
//!
//! Answers Binding Requests (RFC 5389 with magic cookie, RFC 3489 without) with
//! MAPPED-ADDRESS (+ XOR-MAPPED-ADDRESS for RFC 5389). A request that carries
//! CONNECTION-REQUEST-BINDING ("dslforum.org/TR-111 ") and USERNAME updates the device's UDP
//! connection-request address. BINDING-CHANGE only marks the update as a change (logged).
//! CHANGE-REQUEST is not supported (single address); such requests get a normal response.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::net::UdpSocket;

use crate::app::AppState;

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_RESPONSE: u16 = 0x0101;
const MAGIC_COOKIE: u32 = 0x2112_A442;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_CONNECTION_REQUEST_BINDING: u16 = 0xC001;
const ATTR_BINDING_CHANGE: u16 = 0xC002;
pub const TR111_BINDING_VALUE: &[u8] = b"dslforum.org/TR-111 ";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingRequest {
    /// 16 bytes: RFC 5389 cookie + 12-byte transaction id, or RFC 3489 128-bit id.
    pub transaction: [u8; 16],
    pub rfc5389: bool,
    pub username: Option<String>,
    pub connection_request_binding: bool,
    pub binding_change: bool,
}

pub fn parse(buf: &[u8]) -> Option<BindingRequest> {
    if buf.len() < 20 {
        return None;
    }
    let ty = u16::from_be_bytes([buf[0], buf[1]]);
    let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    if ty != BINDING_REQUEST || buf.len() < 20 + len {
        return None;
    }
    let mut transaction = [0u8; 16];
    transaction.copy_from_slice(&buf[4..20]);
    let rfc5389 = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) == MAGIC_COOKIE;
    let mut req = BindingRequest {
        transaction,
        rfc5389,
        username: None,
        connection_request_binding: false,
        binding_change: false,
    };
    let mut off = 20;
    let end = 20 + len;
    while off + 4 <= end {
        let at = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let al = usize::from(u16::from_be_bytes([buf[off + 2], buf[off + 3]]));
        let v = buf.get(off + 4..off + 4 + al)?;
        match at {
            ATTR_USERNAME => {
                req.username = std::str::from_utf8(v)
                    .ok()
                    .map(|s| s.trim_end_matches('\0').trim().to_owned());
            }
            ATTR_CONNECTION_REQUEST_BINDING => {
                req.connection_request_binding = v.starts_with(b"dslforum.org/TR-111");
            }
            ATTR_BINDING_CHANGE => req.binding_change = true,
            _ => {}
        }
        off += 4 + al.div_ceil(4) * 4;
    }
    Some(req)
}

fn address_attr(out: &mut Vec<u8>, ty: u16, addr: SocketAddr, xor: Option<&[u8; 16]>) {
    let (family, ip): (u8, Vec<u8>) = match addr.ip() {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, v6.octets().to_vec()),
    };
    let mut port = addr.port();
    let mut ip = ip;
    if let Some(t) = xor {
        port ^= u16::from_be_bytes([t[0], t[1]]);
        for (i, b) in ip.iter_mut().enumerate() {
            *b ^= t[i % 16];
        }
    }
    out.extend(ty.to_be_bytes());
    out.extend(u16::try_from(4 + ip.len()).unwrap_or(8).to_be_bytes());
    out.extend([0, family]);
    out.extend(port.to_be_bytes());
    out.extend(ip);
}

pub fn response(req: &BindingRequest, from: SocketAddr) -> Vec<u8> {
    let mut attrs = Vec::new();
    address_attr(&mut attrs, ATTR_MAPPED_ADDRESS, from, None);
    if req.rfc5389 {
        // XOR with cookie (+ transaction id for IPv6).
        address_attr(
            &mut attrs,
            ATTR_XOR_MAPPED_ADDRESS,
            from,
            Some(&req.transaction),
        );
    }
    let mut out = Vec::with_capacity(20 + attrs.len());
    out.extend(BINDING_RESPONSE.to_be_bytes());
    out.extend(u16::try_from(attrs.len()).unwrap_or(0).to_be_bytes());
    out.extend(req.transaction);
    out.extend(attrs);
    out
}

/// Builds a TR-111 Binding Request (used by the simulator and tests).
pub fn binding_request(transaction: [u8; 16], username: &str, change: bool) -> Vec<u8> {
    let mut attrs = Vec::new();
    let mut push = |ty: u16, v: &[u8]| {
        attrs.extend(ty.to_be_bytes());
        attrs.extend(u16::try_from(v.len()).unwrap_or(0).to_be_bytes());
        attrs.extend(v);
        attrs.resize(attrs.len().div_ceil(4) * 4, 0);
    };
    push(ATTR_USERNAME, username.as_bytes());
    push(ATTR_CONNECTION_REQUEST_BINDING, TR111_BINDING_VALUE);
    if change {
        push(ATTR_BINDING_CHANGE, &[]);
    }
    let mut out = Vec::new();
    out.extend(BINDING_REQUEST.to_be_bytes());
    out.extend(u16::try_from(attrs.len()).unwrap_or(0).to_be_bytes());
    out.extend(transaction);
    out.extend(attrs);
    out
}

pub async fn run(state: AppState, socket: Arc<UdpSocket>) {
    let mut buf = vec![0u8; 2048];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "stun recv failed");
                continue;
            }
        };
        let Some(req) = parse(&buf[..n]) else {
            continue;
        };
        if let Err(e) = socket.send_to(&response(&req, from), from).await {
            tracing::debug!(error = %e, %from, "stun send failed");
        }
        if let (true, Some(user)) = (req.connection_request_binding, req.username.as_deref()) {
            let addr = from.to_string();
            match ferroacs_storage::devices::set_udp_binding(&state.pool, user, &addr).await {
                Ok(n) if n > 0 => {
                    tracing::info!(user, %addr, change = req.binding_change, "TR-111 binding updated");
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "stun binding update failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_tr111_request() {
        let mut t = [0u8; 16];
        t[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
        t[4..].copy_from_slice(b"abcdefghijkl");
        let req = parse(&binding_request(t, "SIM1", true)).unwrap();
        assert!(req.rfc5389 && req.connection_request_binding && req.binding_change);
        assert_eq!(req.username.as_deref(), Some("SIM1"));
        let from: SocketAddr = "192.0.2.1:32853".parse().unwrap();
        let resp = response(&req, from);
        assert_eq!(&resp[..2], &BINDING_RESPONSE.to_be_bytes());
        // MAPPED-ADDRESS: port and IP in clear.
        assert_eq!(&resp[20..24], &[0x00, 0x01, 0x00, 0x08]);
        assert_eq!(&resp[26..28], &32853u16.to_be_bytes());
        assert_eq!(&resp[28..32], &[192, 0, 2, 1]);
        // XOR-MAPPED-ADDRESS: RFC 5389 §15.2 (port XOR 0x2112).
        assert_eq!(&resp[32..34], &ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        assert_eq!(u16::from_be_bytes([resp[38], resp[39]]), 0x8055 ^ 0x2112); // 32853
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(&[0u8; 10]).is_none());
        let mut b = binding_request([1; 16], "x", false);
        b[0] = 0x01;
        b[1] = 0x11;
        assert!(parse(&b).is_none());
    }
}
