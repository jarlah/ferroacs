//! MQTT MTP (TR-369 §11.5) over an external broker, MQTT 5. All nodes share the controller
//! topic through `$share/ferroacs/<topic>`, so each record is processed by one node.

use std::time::Duration;

use ferroacs_usp::mtp::{Mtp, MtpError};
use rumqttc::v5::mqttbytes::QoS;
use rumqttc::v5::mqttbytes::v5::{Packet, PublishProperties};
use rumqttc::v5::{AsyncClient, Event, MqttOptions};

use crate::app::AppState;
use crate::config::MqttConfig;

pub struct MqttMtp {
    client: AsyncClient,
    /// Our topic, set as Response Topic on everything we publish.
    topic: String,
}

impl Mtp for MqttMtp {
    type Address = String;
    async fn send(&self, topic: &String, record: Vec<u8>) -> Result<(), MtpError> {
        let props = PublishProperties {
            response_topic: Some(self.topic.clone()),
            content_type: Some("usp.msg".into()),
            ..PublishProperties::default()
        };
        self.client
            .publish_with_properties(topic.clone(), QoS::AtLeastOnce, false, record, props)
            .await
            .map_err(|e| MtpError::Transport(e.to_string()))
    }
}

/// Connects to the broker and processes incoming records until the process exits.
pub async fn start(state: AppState, cfg: MqttConfig) {
    let mut opts = MqttOptions::new(
        format!("ferroacs-{}", state.node_id),
        cfg.host.clone(),
        cfg.port,
    );
    opts.set_keep_alive(Duration::from_secs(30));
    if let (Some(u), Some(p)) = (&cfg.username, &cfg.password) {
        opts.set_credentials(u.clone(), p.clone());
    }
    let (client, mut eventloop) = AsyncClient::new(opts, 1024);
    let _ = state.usp.mqtt.set(MqttMtp {
        client: client.clone(),
        topic: cfg.topic.clone(),
    });
    let shared = format!("$share/ferroacs/{}", cfg.topic);
    loop {
        match eventloop.poll().await {
            Ok(Event::Incoming(Packet::ConnAck(_))) => {
                tracing::info!(host = %cfg.host, topic = %cfg.topic, "MQTT MTP connected");
                if let Err(e) = client.subscribe(shared.clone(), QoS::AtLeastOnce).await {
                    tracing::error!(error = %e, "MQTT subscribe failed");
                }
            }
            Ok(Event::Incoming(Packet::Publish(p))) => {
                let response_topic = p
                    .properties
                    .as_ref()
                    .and_then(|pr| pr.response_topic.clone());
                let st = state.clone();
                tokio::spawn(async move {
                    let fut = Box::pin(super::handle_record(
                        &st,
                        &p.payload,
                        super::Via::Mqtt { response_topic },
                    ));
                    if let Err(e) = fut.await {
                        tracing::warn!(error = %format!("{e:#}"), "USP/MQTT record handling failed");
                    }
                });
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "MQTT connection error; retrying");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}
