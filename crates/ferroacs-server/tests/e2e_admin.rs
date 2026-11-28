//! Administrative operations through the REST API: device comment/inspection message, moving
//! between profiles, provisioning modes, files, syslog search, job lifecycle with retry of
//! failed devices, unit type export, and cascade delete.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

mod common;

use ferroacs_model::ids::{DeviceId, JobId, Username};
use ferroacs_model::job::DeviceJobStatus;
use ferroacs_storage::users::{self, Role};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;

struct Api {
    base: String,
    token: String,
    c: reqwest::Client,
}

impl Api {
    async fn new(server: &common::TestServer, pool: &PgPool) -> Self {
        let hash = ferroacs_server::api::hash_password("admin-pass").unwrap();
        users::create(
            pool,
            &Username::try_from("admin").unwrap(),
            "Admin",
            &hash,
            Role::Admin,
        )
        .await
        .unwrap();
        let c = reqwest::Client::new();
        let base = format!("{}/api/v1", server.base);
        let tok: Value = c
            .post(format!("{base}/tokens"))
            .basic_auth("admin", Some("admin-pass"))
            .json(&json!({"name": "admin-test"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        Self {
            base,
            token: tok["token"].as_str().unwrap().to_owned(),
            c,
        }
    }
    async fn send(
        &self,
        m: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut r = self
            .c
            .request(m, format!("{}{path}", self.base))
            .bearer_auth(&self.token);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let resp = r.send().await.unwrap();
        let status = resp.status();
        let text = resp.text().await.unwrap();
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }
    async fn get(&self, path: &str) -> Value {
        let (s, v) = self.send(reqwest::Method::GET, path, None).await;
        assert_eq!(s, StatusCode::OK, "GET {path}: {v}");
        v
    }
    async fn post(&self, path: &str, body: Value) -> Value {
        let (s, v) = self.send(reqwest::Method::POST, path, Some(body)).await;
        assert!(s.is_success(), "POST {path}: {s} {v}");
        v
    }
}

fn find<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    match v {
        Value::Object(m) => m.get(key).or_else(|| m.values().find_map(|x| find(x, key))),
        Value::Array(a) => a.iter().find_map(|x| find(x, key)),
        _ => None,
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn admin_operations(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let api = Api::new(&server, &pool).await;
    for s in ["ADM0001", "ADM0002"] {
        common::cpe(&server, s).session(&[]).await.unwrap();
    }
    let uts = api.get("/unit-types").await;
    let ut = uts
        .as_array()
        .unwrap()
        .iter()
        .find(|u| find(u, "name") == Some(&json!("SimGW")))
        .and_then(|u| find(u, "id"))
        .and_then(Value::as_i64)
        .unwrap();
    let dev = "00D09E-SimGW-ADM0001";

    // P-22 / P-24: comment and inspection message.
    api.post(
        &format!("/devices/{dev}/action"),
        json!({"action": "comment", "comment": "rack 4", "inspection_message": "check PSU"}),
    )
    .await;
    let d = api.get(&format!("/devices/{dev}")).await;
    assert_eq!(find(&d, "comment"), Some(&json!("rack 4")), "{d}");
    assert_eq!(find(&d, "inspection_message"), Some(&json!("check PSU")));

    // D-07: move to another profile.
    let gold = api
        .post(
            &format!("/unit-types/{ut}/profiles"),
            json!({"name": "gold"}),
        )
        .await;
    let gold = find(&gold, "id").and_then(Value::as_i64).unwrap();
    api.post(
        &format!("/devices/{dev}/action"),
        json!({"action": "move", "profile_id": gold}),
    )
    .await;
    let d = api.get(&format!("/devices/{dev}")).await;
    assert_eq!(find(&d, "profile_id"), Some(&json!(gold)), "{d}");

    // Provisioning modes.
    api.post(
        &format!("/devices/{dev}/action"),
        json!({"action": "mode", "mode": "read_all"}),
    )
    .await;
    let d = api.get(&format!("/devices/{dev}")).await;
    assert!(d.to_string().contains("read_all"), "{d}");

    // F-01 / F-03: upload, list, download, delete a file.
    let content = b"firmware-bytes-2.0.0".to_vec();
    let up: Value = api
        .c
        .post(format!(
            "{}/unit-types/{ut}/files?name=fw-2.0.0.bin&kind=firmware&version=2.0.0",
            api.base
        ))
        .bearer_auth(&api.token)
        .body(content.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let file = find(&up, "id").and_then(Value::as_i64).unwrap();
    let files = api.get(&format!("/unit-types/{ut}/files")).await;
    assert!(files.to_string().contains("fw-2.0.0.bin"), "{files}");
    let bytes = api
        .c
        .get(format!("{}/files/{file}", api.base))
        .bearer_auth(&api.token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(bytes.as_ref(), content.as_slice());
    let (s, _) = api
        .send(reqwest::Method::DELETE, &format!("/files/{file}"), None)
        .await;
    assert!(s.is_success());
    let (s, _) = api
        .send(reqwest::Method::GET, &format!("/files/{file}"), None)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // S-08: syslog search with filters.
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to = *server.state.syslog_addr.get().unwrap();
    for line in [
        format!("<11>Nov 28 12:00:00 cpe [{dev}] wan link down"),
        format!("<14>Nov 28 12:00:01 cpe [{dev}] dhcp lease renewed"),
    ] {
        sock.send_to(line.as_bytes(), to).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    let rows = api
        .get(&format!(
            "/syslog?unit_type={ut}&contains=link&max_severity=3"
        ))
        .await;
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].to_string().contains("wan link down"));

    // J-15 / D-16: job lifecycle, failed devices listed and retried.
    let g = api
        .post(
            &format!("/unit-types/{ut}/groups"),
            json!({"name": "all", "description": "", "parent_id": null, "profile_id": null, "filter": []}),
        )
        .await;
    let g = find(&g, "id").and_then(Value::as_i64).unwrap();
    let job = api
        .post(
            &format!("/unit-types/{ut}/jobs"),
            json!({"name": "reboot-all", "description": "", "group_id": g, "kind": "restart", "class": null,
                   "file_id": null, "params": {}, "stop_rules": "", "unconfirmed_timeout_secs": 3600,
                   "depends_on": null, "repeat_count": null, "repeat_interval_secs": null, "stages": []}),
        )
        .await;
    let job = find(&job, "id").and_then(Value::as_i64).unwrap();
    for st in ["started", "paused", "started"] {
        api.post(&format!("/jobs/{job}/status"), json!({"status": st}))
            .await;
        let j = api.get(&format!("/jobs/{job}")).await;
        assert_eq!(find(&j, "status"), Some(&json!(st)), "{j}");
    }
    // The device takes the job in its next session, then fails it.
    common::cpe(&server, "ADM0002").session(&[]).await.unwrap();
    let failed_dev = DeviceId::try_from("00D09E-SimGW-ADM0002").unwrap();
    let mut tx = pool.begin().await.unwrap();
    let changed = ferroacs_storage::jobs::finish_device(
        &mut tx,
        JobId(job),
        &failed_dev,
        DeviceJobStatus::ConfirmedFailed,
        Some("simulated"),
        time::OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(changed, "the device should have been running the job");
    let failed = api
        .get(&format!("/jobs/{job}/devices?status=confirmed_failed"))
        .await;
    assert!(failed.to_string().contains("ADM0002"), "{failed}");
    let r = api
        .post(&format!("/jobs/{job}/retry-failed"), json!({}))
        .await;
    assert_eq!(find(&r, "retried"), Some(&json!(1)), "{r}");
    let failed = api
        .get(&format!("/jobs/{job}/devices?status=confirmed_failed"))
        .await;
    assert_eq!(failed.as_array().map(Vec::len), Some(0), "{failed}");
    api.post(
        &format!("/jobs/{job}/status"),
        json!({"status": "completed"}),
    )
    .await;

    // D-15: set multiple overrides, then clear all with `DELETE /devices/{dev}/overrides/*`.
    for (path, val) in [
        ("Device.Time.NTPServer1", "ntp1.test"),
        ("Device.WiFi.SSID.1.SSID", "override-ssid"),
    ] {
        let (s, v) = api
            .send(
                reqwest::Method::PUT,
                &format!("/devices/{dev}/overrides/{path}"),
                Some(json!({"t": "string", "v": val})),
            )
            .await;
        assert!(s.is_success(), "PUT override {path}: {s} {v}");
    }
    let d = api.get(&format!("/devices/{dev}")).await;
    assert_eq!(
        d["overrides"].as_object().map(serde_json::Map::len),
        Some(2)
    );
    let (s, _) = api
        .send(
            reqwest::Method::DELETE,
            &format!("/devices/{dev}/overrides/*"),
            None,
        )
        .await;
    assert!(s.is_success());
    let d = api.get(&format!("/devices/{dev}")).await;
    assert_eq!(
        d["overrides"].as_object().map(serde_json::Map::len),
        Some(0)
    );

    // D-13: export carries parameters, quirks, profiles and parent/child groups; import clones it.
    let (s, _) = api
        .send(
            reqwest::Method::PUT,
            &format!("/unit-types/{ut}/quirks"),
            Some(
                json!({"quirks": ["xml_char_filter", "next_level_0_in_gpn"], "version_quirks": {}}),
            ),
        )
        .await;
    assert!(s.is_success());
    api.post(
        &format!("/unit-types/{ut}/groups"),
        json!({"name": "child", "description": "", "parent_id": g, "profile_id": gold, "filter": []}),
    )
    .await;
    let export = api.get(&format!("/unit-types/{ut}/export")).await;
    let e = export.to_string();
    assert!(
        e.contains("gold") && e.contains("\"all\"") && e.contains("Device."),
        "{e}"
    );
    let imported = api
        .post("/unit-types/import?name=SimGW-Clone", export)
        .await;
    let clone_id = find(&imported, "id").and_then(Value::as_i64).unwrap();
    assert_ne!(clone_id, ut);
    let clone_ut = api.get(&format!("/unit-types/{clone_id}")).await;
    assert_eq!(find(&clone_ut, "name"), Some(&json!("SimGW-Clone")));
    assert!(clone_ut["quirks"].to_string().contains("xml_char_filter"));
    let clone_groups = api.get(&format!("/unit-types/{clone_id}/groups")).await;
    let cg = clone_groups.as_array().unwrap();
    assert_eq!(cg.len(), 2, "{cg:?}");
    let child_group = cg.iter().find(|x| x["name"] == "child").unwrap();
    assert!(child_group["parent_id"].as_i64().is_some());
    assert!(child_group["profile_id"].as_i64().is_some());
    // Clean up clone so cascade delete check below sees 0 devices cleanly.
    let (s, _) = api
        .send(
            reqwest::Method::DELETE,
            &format!("/unit-types/{clone_id}"),
            None,
        )
        .await;
    assert!(s.is_success());

    // D-14: delete refuses while devices exist, cascade removes everything.
    let (s, _) = api
        .send(reqwest::Method::DELETE, &format!("/unit-types/{ut}"), None)
        .await;
    assert!(s.is_client_error(), "plain delete must refuse: {s}");
    let (s, v) = api
        .send(
            reqwest::Method::DELETE,
            &format!("/unit-types/{ut}?cascade=true"),
            None,
        )
        .await;
    assert!(s.is_success(), "cascade delete: {s} {v}");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM devices")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}
