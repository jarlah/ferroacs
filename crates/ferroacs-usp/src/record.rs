//! USP Record layer (TR-369 §6). Only `NoSessionContext` payloads are used; `to_id` is checked
//! (SD-20) and connect/disconnect records are surfaced to the MTP layer.

use ferroacs_model::ids::EndpointId;
use prost::Message as _;

use crate::pbr::{self, record::RecordType};

/// Highest USP version we speak (the vendored protobufs).
pub const USP_VERSION: &str = "1.5";

#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    #[error("undecodable record: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("record addressed to {to}, not to this controller")]
    WrongDestination { to: String },
    #[error("invalid from_id: {0}")]
    BadSender(String),
    #[error("record has no payload")]
    Empty,
    #[error("unsupported record type ({0})")]
    Unsupported(&'static str),
}

/// What a received record carries.
#[derive(Debug, Clone, PartialEq)]
pub enum Inbound {
    /// A USP Msg (still encoded).
    Msg {
        from: EndpointId,
        version: String,
        payload: Vec<u8>,
    },
    /// The agent (re)connected over an MTP (WebSocketConnect / MQTTConnect / UDSConnect).
    Connect {
        from: EndpointId,
        version: String,
        /// MQTT: topic the agent subscribed to (reply-to for MQTT 3.1.1).
        mqtt_topic: Option<String>,
    },
    /// The agent is going away.
    Disconnect { from: EndpointId, reason: String },
}

/// Decodes a record and verifies it is addressed to `controller` (TR-369 §6.1: a record whose
/// `to_id` is not the receiver's endpoint id MUST be ignored).
pub fn decode(bytes: &[u8], controller: &EndpointId) -> Result<Inbound, RecordError> {
    let r = pbr::Record::decode(bytes)?;
    if r.to_id != controller.as_str() {
        return Err(RecordError::WrongDestination { to: r.to_id });
    }
    let from = EndpointId::try_from(r.from_id.as_str())
        .map_err(|e| RecordError::BadSender(e.to_string()))?;
    let version = r.version;
    match r.record_type.ok_or(RecordError::Empty)? {
        RecordType::NoSessionContext(n) => Ok(Inbound::Msg {
            from,
            version,
            payload: n.payload,
        }),
        RecordType::WebsocketConnect(_) | RecordType::UdsConnect(_) => Ok(Inbound::Connect {
            from,
            version,
            mqtt_topic: None,
        }),
        RecordType::MqttConnect(m) => Ok(Inbound::Connect {
            from,
            version,
            mqtt_topic: Some(m.subscribed_topic),
        }),
        RecordType::StompConnect(_) => Err(RecordError::Unsupported("STOMP")),
        RecordType::SessionContext(_) => Err(RecordError::Unsupported("session context")),
        RecordType::Disconnect(d) => Ok(Inbound::Disconnect {
            from,
            reason: d.reason,
        }),
    }
}

/// Picks the version to answer with: the agent's if we support it, else ours.
pub fn negotiate(agent: &str) -> String {
    let parse = |v: &str| {
        let mut it = v.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
        (it.next().unwrap_or(1), it.next().unwrap_or(0))
    };
    if parse(agent) <= parse(USP_VERSION) && !agent.is_empty() {
        agent.to_owned()
    } else {
        USP_VERSION.to_owned()
    }
}

fn wrap(from: &EndpointId, to: &EndpointId, version: &str, record_type: RecordType) -> Vec<u8> {
    pbr::Record {
        version: version.to_owned(),
        to_id: to.as_str().to_owned(),
        from_id: from.as_str().to_owned(),
        record_type: Some(record_type),
        ..pbr::Record::default()
    }
    .encode_to_vec()
}

/// Encodes an already-encoded Msg into a NoSessionContext record.
pub fn encode_msg(from: &EndpointId, to: &EndpointId, version: &str, payload: Vec<u8>) -> Vec<u8> {
    wrap(
        from,
        to,
        version,
        RecordType::NoSessionContext(pbr::NoSessionContextRecord { payload }),
    )
}

/// WebSocketConnect record (sent by agents; used by the simulator).
pub fn encode_ws_connect(from: &EndpointId, to: &EndpointId) -> Vec<u8> {
    wrap(
        from,
        to,
        USP_VERSION,
        RecordType::WebsocketConnect(pbr::WebSocketConnectRecord {}),
    )
}

/// MQTTConnect record (sent by agents; used by the simulator).
pub fn encode_mqtt_connect(from: &EndpointId, to: &EndpointId, topic: &str) -> Vec<u8> {
    wrap(
        from,
        to,
        USP_VERSION,
        RecordType::MqttConnect(pbr::MqttConnectRecord {
            version: pbr::mqtt_connect_record::MqttVersion::V5.into(),
            subscribed_topic: topic.to_owned(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_records_for_others() {
        let a = EndpointId::try_from("os::00D09E-SN1").unwrap();
        let c = EndpointId::try_from("proto::ferroacs").unwrap();
        let other = EndpointId::try_from("proto::other").unwrap();
        let bytes = encode_msg(&a, &other, "1.3", vec![1, 2, 3]);
        assert!(matches!(
            decode(&bytes, &c),
            Err(RecordError::WrongDestination { .. })
        ));
        let bytes = encode_msg(&a, &c, "1.3", vec![1, 2, 3]);
        assert_eq!(
            decode(&bytes, &c).unwrap(),
            Inbound::Msg {
                from: a,
                version: "1.3".into(),
                payload: vec![1, 2, 3]
            }
        );
        assert!(decode(&[0xff, 0xff], &c).is_err());
    }

    #[test]
    fn version_negotiation() {
        assert_eq!(negotiate("1.3"), "1.3");
        assert_eq!(negotiate("1.9"), "1.5");
        assert_eq!(negotiate(""), "1.5");
    }
}
