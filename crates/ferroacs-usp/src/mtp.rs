//! Message Transfer Protocols. WebSocket and MQTT implement [`Mtp`] in the server; the
//! controller logic only sees [`ReplyTo`] addresses.

use std::future::Future;

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum MtpError {
    #[error("agent not connected")]
    NotConnected,
    #[error("transport error: {0}")]
    Transport(String),
}

/// Where to send records for an agent. Stored in `devices.usp_reply_to`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mtp", rename_all = "snake_case")]
pub enum ReplyTo {
    /// The agent holds a WebSocket to `node_id`.
    WebSocket {
        node_id: String,
        /// Order in which the connections opened: a higher number is a newer connection.
        #[serde(default)]
        connection: i64,
    },
    /// Publish to the agent's MQTT topic.
    Mqtt { topic: String },
}

/// A transport that can deliver an encoded USP Record to an agent.
pub trait Mtp: Send + Sync {
    type Address: Send + Sync;
    fn send(
        &self,
        to: &Self::Address,
        record: Vec<u8>,
    ) -> impl Future<Output = Result<(), MtpError>> + Send;
}
