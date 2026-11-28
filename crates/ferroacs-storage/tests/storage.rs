//! Storage tests against a real PostgreSQL + TimescaleDB (one fresh database per test).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use ferroacs_model::device::Protocol;
use ferroacs_model::group::{Condition, GroupFilter, NumOp, TextOp};
use ferroacs_model::ids::{DeviceId, GroupName, ProfileName, UnitTypeName};
use ferroacs_model::param::{ParamEntry, ParamType, ParameterPath, ParameterTree, TypedValue};
use ferroacs_model::schema::{ParamDef, ParamFlags};
use ferroacs_storage::devices::{self, DeviceQuery, NewDevice, SessionEnd};
use ferroacs_storage::groups::{self, GroupInput};
use ferroacs_storage::unit_types::{self, NewUnitType};
use ferroacs_storage::{profiles, sessions};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, TestRunner};
use sqlx::PgPool;

fn p(s: &str) -> ParameterPath {
    ParameterPath::try_from(s).unwrap()
}

async fn setup(
    pool: &PgPool,
) -> (
    ferroacs_model::ids::UnitTypeId,
    ferroacs_model::ids::ProfileId,
) {
    let ut = unit_types::create(
        pool,
        &NewUnitType {
            name: UnitTypeName::try_from("HGW").unwrap(),
            vendor: "Acme".into(),
            description: String::new(),
            protocol: Protocol::Cwmp,
        },
    )
    .await
    .unwrap();
    let prof = profiles::create(pool, ut, &ProfileName::try_from("default").unwrap())
        .await
        .unwrap();
    (ut, prof)
}

async fn add_device(
    pool: &PgPool,
    ut: ferroacs_model::ids::UnitTypeId,
    prof: ferroacs_model::ids::ProfileId,
    id: &str,
    params: &[(&str, &str)],
) -> DeviceId {
    let id = DeviceId::try_from(id).unwrap();
    devices::create(
        pool,
        &NewDevice {
            device_id: id.clone(),
            protocol: Protocol::Cwmp,
            unit_type_id: ut,
            profile_id: prof,
            oui: None,
            product_class: None,
            serial: None,
            cr_username: None,
            cr_password: None,
        },
    )
    .await
    .unwrap();
    let tree: ParameterTree = params
        .iter()
        .map(|(k, v)| {
            (
                p(k),
                ParamEntry {
                    v: (*v).to_owned(),
                    t: ParamType::String,
                    w: None,
                },
            )
        })
        .collect();
    let mut tx = pool.begin().await.unwrap();
    devices::end_session(
        &mut tx,
        &id,
        &SessionEnd {
            params: Some(tree),
            ..SessionEnd::default()
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    id
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn bundle_roundtrip(pool: PgPool) {
    let (ut, prof) = setup(&pool).await;
    unit_types::upsert_params(
        &pool,
        ut,
        &[ParamDef {
            path: p("Device.WiFi.SSID.1.SSID"),
            ty: ParamType::String,
            flags: ParamFlags::READ_WRITE,
            constraint: None,
        }],
    )
    .await
    .unwrap();
    profiles::set_param(
        &pool,
        prof,
        &p("Device.WiFi.SSID.1.SSID"),
        &TypedValue::string("ferro"),
    )
    .await
    .unwrap();
    let id = add_device(
        &pool,
        ut,
        prof,
        "000000-HGW-1",
        &[("Device.DeviceInfo.SoftwareVersion", "1.0")],
    )
    .await;

    let b = devices::load_bundle(&pool, &id).await.unwrap().unwrap();
    assert_eq!(b.profile_params.len(), 1);
    assert_eq!(
        b.active_jobs,
        [] as [ferroacs_storage::devices::ActiveJob; 0]
    );
    assert!(b.first_seen_at.is_some());
    let ut_row = unit_types::get(&pool, ut).await.unwrap();
    assert_eq!(ut_row.schema.len(), 1);
    let params = devices::load_params(&pool, &id).await.unwrap();
    assert_eq!(
        params.value(&p("Device.DeviceInfo.SoftwareVersion")),
        Some("1.0")
    );
    assert!(
        devices::load_bundle(&pool, &DeviceId::try_from("nope").unwrap())
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn sessions_survive_and_expire(pool: PgPool) {
    let (ut, prof) = setup(&pool).await;
    let dev = add_device(&pool, ut, prof, "d1", &[]).await;
    let sid = sessions::SessionId::new();
    sessions::insert(
        &pool,
        sid,
        &dev,
        Some("10.0.0.1"),
        &serde_json::json!({"x": 1}),
    )
    .await
    .unwrap();
    let s: sessions::Loaded<serde_json::Value> = sessions::load(&pool, sid).await.unwrap().unwrap();
    assert_eq!(s.state["x"], 1);
    let by_ip: sessions::Loaded<serde_json::Value> = sessions::load_by_ip(&pool, "10.0.0.1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_ip.id, sid);
    let swept = sessions::sweep_expired(
        &pool,
        time::OffsetDateTime::now_utc() + time::Duration::hours(1),
    )
    .await
    .unwrap();
    assert_eq!(swept, 1);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn group_hierarchy_and_counts(pool: PgPool) {
    let (ut, prof) = setup(&pool).await;
    add_device(
        &pool,
        ut,
        prof,
        "a",
        &[("Device.X.Model", "X1"), ("Device.X.N", "5")],
    )
    .await;
    add_device(
        &pool,
        ut,
        prof,
        "b",
        &[("Device.X.Model", "x1"), ("Device.X.N", "50")],
    )
    .await;
    add_device(&pool, ut, prof, "c", &[("Device.X.Model", "Y2")]).await;
    let parent = groups::create(
        &pool,
        ut,
        &GroupInput {
            name: GroupName::try_from("x1").unwrap(),
            description: String::new(),
            parent_id: None,
            profile_id: None,
            filter: GroupFilter(vec![Condition::Text {
                path: p("Device.X.Model"),
                op: TextOp::Eq,
                value: "X1".into(),
            }]),
        },
    )
    .await
    .unwrap();
    let child_input = GroupInput {
        name: GroupName::try_from("x1-big").unwrap(),
        description: String::new(),
        parent_id: Some(parent),
        profile_id: None,
        filter: GroupFilter(vec![Condition::Number {
            path: p("Device.X.N"),
            op: NumOp::Gt,
            value: 10,
        }]),
    };
    let child = groups::create(&pool, ut, &child_input).await.unwrap();
    assert_eq!(groups::count_devices(&pool, parent).await.unwrap(), 2);
    assert_eq!(groups::count_devices(&pool, child).await.unwrap(), 1);
    // Cycle rejected.
    let mut cyc = child_input.clone();
    cyc.name = GroupName::try_from("x1").unwrap();
    cyc.parent_id = Some(child);
    let err = groups::update(
        &pool,
        parent,
        &GroupInput {
            parent_id: Some(child),
            ..cyc
        },
    )
    .await;
    assert!(err.is_err());
    // Changing the parent's filter propagates.
    groups::update(
        &pool,
        parent,
        &GroupInput {
            name: GroupName::try_from("x1").unwrap(),
            description: String::new(),
            parent_id: None,
            profile_id: None,
            filter: GroupFilter::all(),
        },
    )
    .await
    .unwrap();
    assert_eq!(groups::count_devices(&pool, child).await.unwrap(), 1);
    assert_eq!(groups::count_devices(&pool, parent).await.unwrap(), 3);
    let listed = devices::list(
        &pool,
        &DeviceQuery {
            unit_type: Some(ut),
            filter: groups::get(&pool, child).await.unwrap().effective_filter,
            limit: 100,
            ..DeviceQuery::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].device_id.as_str(), "b");
}

// --- jsonpath rendering agrees with the Rust evaluator (ADR-0005) ----------------------------

const PATHS: [&str; 3] = ["Device.A.T", "Device.A.N", "Device.A.M"];

fn arb_value() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        Just(None),
        "[a-cA-C_%. ]{0,4}".prop_map(Some),
        (-20i64..20).prop_map(|n| Some(n.to_string())),
        Just(Some(" 7 ".to_owned())),
        Just(Some("1.5".to_owned())),
    ]
}

fn arb_condition() -> impl Strategy<Value = Condition> {
    let path = (0usize..3).prop_map(|i| p(PATHS[i]));
    prop_oneof![
        (
            path.clone(),
            prop_oneof![
                Just(TextOp::Eq),
                Just(TextOp::Ne),
                Just(TextOp::Like),
                Just(TextOp::NotLike)
            ],
            "[a-cA-C_%. ]{0,4}"
        )
            .prop_map(|(path, op, value)| Condition::Text { path, op, value }),
        (
            path.clone(),
            prop_oneof![
                Just(NumOp::Eq),
                Just(NumOp::Ne),
                Just(NumOp::Lt),
                Just(NumOp::Le),
                Just(NumOp::Gt),
                Just(NumOp::Ge)
            ],
            -20i64..20
        )
            .prop_map(|(path, op, value)| Condition::Number { path, op, value }),
        path.clone().prop_map(|path| Condition::Exists { path }),
        path.prop_map(|path| Condition::Missing { path }),
    ]
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn jsonpath_matches_rust_evaluation(pool: PgPool) {
    let (ut, prof) = setup(&pool).await;
    // A fixed population of devices with varied values.
    let mut runner = TestRunner::deterministic();
    let mut trees = BTreeMap::new();
    for i in 0..40 {
        let vals: Vec<Option<String>> = (0..3)
            .map(|_| arb_value().new_tree(&mut runner).unwrap().current())
            .collect();
        let pairs: Vec<(&str, &str)> = PATHS
            .iter()
            .zip(&vals)
            .filter_map(|(k, v)| v.as_deref().map(|v| (*k, v)))
            .collect();
        let id = add_device(&pool, ut, prof, &format!("dev{i:02}"), &pairs).await;
        trees.insert(id.clone(), devices::load_params(&pool, &id).await.unwrap());
    }
    let handle = tokio::runtime::Handle::current();
    let pool2 = pool.clone();
    tokio::task::spawn_blocking(move || {
        let mut runner = TestRunner::new(Config {
            cases: 150,
            ..Config::default()
        });
        runner
            .run(&proptest::collection::vec(arb_condition(), 1..3), |conds| {
                let filter = GroupFilter(conds);
                let in_db: Vec<String> = handle
                    .block_on(devices::list(
                        &pool2,
                        &DeviceQuery {
                            unit_type: Some(ut),
                            filter: filter.clone(),
                            limit: 1000,
                            ..DeviceQuery::default()
                        },
                    ))
                    .unwrap()
                    .into_iter()
                    .map(|d| d.device_id.into_inner())
                    .collect();
                let in_rust: Vec<String> = trees
                    .iter()
                    .filter(|(_, t)| filter.matches(t))
                    .map(|(id, _)| id.as_str().to_owned())
                    .collect();
                prop_assert_eq!(in_db, in_rust, "filter {}", filter.to_jsonpath());
                Ok(())
            })
            .unwrap();
    })
    .await
    .unwrap();
}
