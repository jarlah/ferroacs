//! Typestate controller round: one outstanding request at a time, responses matched by
//! msg id and kind. Like the CWMP session, a round is stored between messages (in
//! `usp_requests`, keyed by the outstanding msg id) and lifted on whichever node receives the
//! response — over MQTT that can be any node.
//!
//! ```compile_fail
//! use ferroacs_usp::round::*;
//! let r: Round<Awaiting, ()> = todo!();
//! r.send(ferroacs_usp::message::Request::Get { paths: vec![] }); // no `send` while awaiting
//! ```

use serde::{Deserialize, Serialize};

use crate::message::{Inbound, Request, Resp};

#[derive(Debug)]
pub struct Idle;

#[derive(Debug)]
pub struct Awaiting {
    kind: Kind,
    msg_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Get,
    GetSupportedDm,
    GetInstances,
    GetSupportedProtocol,
    Set,
    Operate,
    Add,
    Delete,
}

impl Kind {
    fn of(r: &Request) -> Self {
        match r {
            Request::Get { .. } => Self::Get,
            Request::GetSupportedDm { .. } => Self::GetSupportedDm,
            Request::GetInstances { .. } => Self::GetInstances,
            Request::GetSupportedProtocol { .. } => Self::GetSupportedProtocol,
            Request::Set { .. } => Self::Set,
            Request::Operate { .. } => Self::Operate,
            Request::Add { .. } => Self::Add,
            Request::Delete { .. } => Self::Delete,
        }
    }

    fn matches(self, r: &Resp) -> bool {
        matches!(
            (self, r),
            (Self::Get, Resp::Get { .. })
                | (Self::GetSupportedDm, Resp::GetSupportedDm { .. })
                | (Self::GetInstances, Resp::GetInstances { .. })
                | (
                    Self::GetSupportedProtocol,
                    Resp::GetSupportedProtocol { .. }
                )
                | (Self::Set, Resp::Set { .. })
                | (Self::Operate, Resp::Operate { .. })
                | (Self::Add, Resp::Add { .. })
                | (Self::Delete, Resp::Delete { .. })
        )
    }
}

/// What came back for the outstanding request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok(Resp),
    /// USP Error message (e.g. 7000-series codes).
    Error {
        code: u32,
        message: String,
        param_errs: Vec<(String, u32, String)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoundError {
    #[error("response for msg {got}, expected {expected}")]
    WrongMsgId { expected: String, got: String },
    #[error("response kind does not match outstanding {0:?}")]
    WrongKind(Kind),
    #[error("not a response")]
    NotAResponse,
}

#[derive(Debug)]
pub struct Round<S, D> {
    prefix: String,
    seq: u32,
    pub data: D,
    state: S,
}

pub fn begin<D>(prefix: impl Into<String>, data: D) -> Round<Idle, D> {
    Round {
        prefix: prefix.into(),
        seq: 0,
        data,
        state: Idle,
    }
}

impl<D> Round<Idle, D> {
    /// Sends a request; returns the msg id and the encoded Msg.
    pub fn send(mut self, req: &Request) -> (Round<Awaiting, D>, String, Vec<u8>) {
        self.seq += 1;
        let msg_id = format!("{}-{}", self.prefix, self.seq);
        let bytes = crate::message::encode_request(&msg_id, req);
        let r = Round {
            prefix: self.prefix,
            seq: self.seq,
            data: self.data,
            state: Awaiting {
                kind: Kind::of(req),
                msg_id: msg_id.clone(),
            },
        };
        (r, msg_id, bytes)
    }

    pub fn finish(self) -> D {
        self.data
    }
}

impl<D> Round<Awaiting, D> {
    pub fn msg_id(&self) -> &str {
        &self.state.msg_id
    }

    pub fn on_inbound(
        self,
        inbound: Inbound,
    ) -> Result<(Round<Idle, D>, Outcome), (D, RoundError)> {
        let (id, outcome) = match inbound {
            Inbound::Response { msg_id, resp } => (msg_id, Outcome::Ok(resp)),
            Inbound::Error {
                msg_id,
                code,
                message,
                param_errs,
            } => (
                msg_id,
                Outcome::Error {
                    code,
                    message,
                    param_errs,
                },
            ),
            Inbound::Notify { .. } => return Err((self.data, RoundError::NotAResponse)),
        };
        if id != self.state.msg_id {
            return Err((
                self.data,
                RoundError::WrongMsgId {
                    expected: self.state.msg_id,
                    got: id,
                },
            ));
        }
        if let Outcome::Ok(r) = &outcome
            && !self.state.kind.matches(r)
        {
            return Err((self.data, RoundError::WrongKind(self.state.kind)));
        }
        Ok((
            Round {
                prefix: self.prefix,
                seq: self.seq,
                data: self.data,
                state: Idle,
            },
            outcome,
        ))
    }

    pub fn store(self) -> Stored<D> {
        Stored {
            prefix: self.prefix,
            seq: self.seq,
            kind: self.state.kind,
            msg_id: self.state.msg_id,
            data: self.data,
        }
    }
}

/// A stored awaiting round.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stored<D> {
    pub prefix: String,
    pub seq: u32,
    pub kind: Kind,
    pub msg_id: String,
    pub data: D,
}

impl<D> Stored<D> {
    pub fn lift(self) -> Round<Awaiting, D> {
        Round {
            prefix: self.prefix,
            seq: self.seq,
            data: self.data,
            state: Awaiting {
                kind: self.kind,
                msg_id: self.msg_id,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_by_id_and_kind() {
        let (r, id, _) = begin("dev", 7u8).send(&Request::Get {
            paths: vec!["Device.".into()],
        });
        assert_eq!(id, "dev-1");
        let r = r.store().lift();
        let wrong = Inbound::Response {
            msg_id: id.clone(),
            resp: Resp::Delete { failures: vec![] },
        };
        assert!(matches!(
            r.on_inbound(wrong),
            Err((7, RoundError::WrongKind(Kind::Get)))
        ));
        let (r, _, _) = begin("dev", ()).send(&Request::Get { paths: vec![] });
        let ok = Inbound::Response {
            msg_id: "dev-1".into(),
            resp: Resp::Get {
                values: vec![],
                errors: vec![],
            },
        };
        let (idle, out) = r.on_inbound(ok).unwrap();
        assert!(matches!(out, Outcome::Ok(Resp::Get { .. })));
        let (_r2, id2, _) = idle.send(&Request::Delete { paths: vec![] });
        assert_eq!(id2, "dev-2");
    }
}
