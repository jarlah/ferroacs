//! A USP agent that connects again over WebSocket while the server has not yet read, or got
//! answers to, everything on its old connection. Two raw connections play the one agent, so
//! the order of messages is the test's to choose.
use crate::common;

use std::time::Duration;

use ferroacs_model::ids::EndpointId;
use ferroacs_usp::{message, pb, record};
use futures_util::{SinkExt as _, StreamExt as _};
use prost::Message as _;
use sqlx::PgPool;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const AGENT: &str = "os::00D09E-RC0001";

struct Connection {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
    agent: EndpointId,
    controller: EndpointId,
}

impl Connection {
    /// Opens a WebSocket without saying anything on it.
    async fn open(server: &common::TestServer) -> Self {
        let url = format!("{}/usp", server.base.replace("http://", "ws://"));
        let mut request = url.into_client_request().unwrap();
        request
            .headers_mut()
            .insert("sec-websocket-protocol", "v1.usp".parse().unwrap());
        let (socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
        Self {
            socket,
            agent: EndpointId::try_from(AGENT).unwrap(),
            controller: EndpointId::default_controller(),
        }
    }

    async fn send(&mut self, record: Vec<u8>) {
        self.socket
            .send(Message::Binary(record.into()))
            .await
            .unwrap();
    }

    async fn connect_record(&mut self) {
        let record = record::encode_ws_connect(&self.agent, &self.controller);
        self.send(record).await;
    }

    async fn message(&mut self, payload: Vec<u8>) {
        let record =
            record::encode_msg(&self.agent, &self.controller, record::USP_VERSION, payload);
        self.send(record).await;
    }

    /// The type and id of the next message from the server.
    async fn receive(&mut self) -> (pb::header::MsgType, String) {
        let next = tokio::time::timeout(Duration::from_secs(10), self.socket.next())
            .await
            .expect("a message from the server")
            .expect("open socket")
            .unwrap();
        let record::Inbound::Msg { payload, .. } =
            record::decode(&next.into_data(), &self.agent).unwrap()
        else {
            panic!("not a message record");
        };
        let header = pb::Msg::decode(payload.as_slice()).unwrap().header.unwrap();
        (header.msg_type(), header.msg_id)
    }

    /// Reports a finished download, which the server acknowledges.
    async fn download_completed(&mut self, command_key: &str) {
        let done = pb::notify::OperationComplete {
            obj_path: "Device.DeviceInfo.FirmwareImage.2.".into(),
            command_name: "Download()".into(),
            command_key: command_key.into(),
            operation_resp: None,
        };
        let notification = pb::notify::Notification::OperComplete(done);
        let payload = message::encode_notify(command_key, "ferroacs-opcomplete", notification);
        self.message(payload).await;
    }

    async fn answer_get(&mut self, msg_id: &str) {
        let response = pb::response::RespType::GetResp(pb::GetResp {
            req_path_results: Vec::new(),
        });
        let payload = message::encode_response(msg_id, pb::header::MsgType::GetResp, response);
        self.message(payload).await;
    }
}

/// Waits until `query`, which returns one boolean, is true.
async fn eventually(pool: &PgPool, query: &'static str) {
    for _ in 0..200 {
        if sqlx::query_scalar::<_, bool>(query)
            .fetch_one(pool)
            .await
            .unwrap()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never true: {query}");
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_new_connection_takes_over_from_the_old_one(pool: PgPool) {
    use pb::header::MsgType::{Get, NotifyResp};

    let server = common::start(pool.clone(), common::config()).await;
    let mut old = Connection::open(&server).await;
    old.connect_record().await;
    let (kind, unanswered) = old.receive().await;
    assert_eq!(kind, Get);
    old.download_completed("first").await;
    assert_eq!(old.receive().await.0, NotifyResp);
    eventually(
        &pool,
        "SELECT bool_or(state::text LIKE '%TransferComplete%') FROM usp_requests",
    )
    .await;

    // The unanswered request does not hold back a round for the new connection, which also
    // learns of the finished download.
    let mut new = Connection::open(&server).await;
    new.connect_record().await;
    let (kind, request) = new.receive().await;
    assert_eq!(kind, Get);
    assert_ne!(request, unanswered);
    eventually(
        &pool,
        "SELECT bool_or(state::text LIKE '%TransferComplete%') FROM usp_requests
         WHERE NOT superseded",
    )
    .await;

    // Something read late from the old connection: replies still go to the new one.
    old.download_completed("late").await;
    assert_eq!(new.receive().await, (NotifyResp, "late".to_owned()));
    // Nor does the route other nodes read go back to the old connection, the first one opened.
    let stored: i64 =
        sqlx::query_scalar("SELECT (usp_reply_to ->> 'connection')::bigint FROM devices")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 2);

    // A late answer on the old connection still continues its round, over the new one.
    old.answer_get(&unanswered).await;
    let (_, next) = new.receive().await;
    let prefix = unanswered.rsplit_once('-').unwrap().0;
    assert!(next.starts_with(prefix), "{next} continues {unanswered}");

    // With the new connection gone, the old one is the agent's again.
    new.socket.close(None).await.unwrap();
    eventually(&pool, "SELECT bool_and(usp_reply_to IS NULL) FROM devices").await;
    old.download_completed("after").await;
    assert_eq!(old.receive().await, (NotifyResp, "after".to_owned()));
}
