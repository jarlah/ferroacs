#![allow(clippy::unwrap_used, clippy::panic)]

use ferroacs_model::param::{ParamEntry, ParamType, ParameterPath, ParameterTree};
use ferroacs_model::schema::{ParamConstraint, ParamDef, ParamFlags, Schema};
use ferroacs_rules::{Context, compile};
use proptest::prelude::*;

fn p(s: &str) -> ParameterPath {
    ParameterPath::try_from(s).unwrap()
}

fn schema() -> Schema {
    let d = |path: &str, ty, flags: &str, c| ParamDef {
        path: p(path),
        ty,
        flags: flags.parse::<ParamFlags>().unwrap(),
        constraint: c,
    };
    Schema::new([
        d("Device.DeviceInfo.ModelName", ParamType::String, "R", None),
        d(
            "Device.DeviceInfo.UpTime",
            ParamType::UnsignedInt,
            "R",
            None,
        ),
        d("Device.WiFi.SSID.2.SSID", ParamType::String, "RW", None),
        d("Device.WiFi.SSID.2.Enable", ParamType::Boolean, "RW", None),
        d("Device.X.Signed", ParamType::Int, "RW", None),
        d("Device.X.Unsigned", ParamType::UnsignedInt, "RW", None),
        d(
            "Device.X.Mode",
            ParamType::String,
            "RW",
            Some(ParamConstraint::Enum(vec!["a".into(), "b".into()])),
        ),
        d("Device.X.When", ParamType::DateTime, "RW", None),
    ])
}

fn tree(model: Option<&str>) -> ParameterTree {
    let mut t = ParameterTree::new();
    if let Some(m) = model {
        t.insert(
            p("Device.DeviceInfo.ModelName"),
            ParamEntry {
                v: m.into(),
                t: ParamType::String,
                w: Some(false),
            },
        );
    }
    t.insert(
        p("Device.DeviceInfo.UpTime"),
        ParamEntry {
            v: "3600".into(),
            t: ParamType::UnsignedInt,
            w: Some(false),
        },
    );
    t
}

fn cx<'a>(t: &'a ParameterTree, sw: &'a str) -> Context<'a> {
    Context {
        params: t,
        device_id: "00D09E-SimGW-SN1",
        serial: "SN1",
        oui: "00D09E",
        product_class: "SimGW",
        software_version: sw,
        hardware_version: "HW1",
        ip: "10.0.0.1",
        unit_type: "SimGW",
        profile: "default",
    }
}

const EXAMPLE: &str = r#"
# guest network on X1 models with recent firmware
rule "guest wifi" priority 10
when param("Device.DeviceInfo.ModelName") ?? "" == "X1" and version(software_version) >= version("2.0")
set "Device.WiFi.SSID.2.SSID" = concat("guest-", serial)
set "Device.WiFi.SSID.2.Enable" = true

rule "default off" priority 1
set "Device.WiFi.SSID.2.Enable" = false
set "Device.X.Unsigned" = len(serial)
"#;

#[test]
fn evaluates_example() {
    let rs = compile(EXAMPLE, &schema()).unwrap();
    assert_eq!(
        rs.names().collect::<Vec<_>>(),
        vec!["default off", "guest wifi"]
    );
    let t = tree(Some("X1"));
    let out = rs.evaluate(&cx(&t, "10.1"));
    assert_eq!(out[&p("Device.WiFi.SSID.2.SSID")].value(), "guest-SN1");
    assert_eq!(out[&p("Device.WiFi.SSID.2.Enable")].value(), "true");
    assert_eq!(out[&p("Device.X.Unsigned")].value(), "3");
    // Older firmware ("9.0" < "10.1" numerically; lexically it would be greater).
    let out = rs.evaluate(&cx(&t, "1.9"));
    assert_eq!(out[&p("Device.WiFi.SSID.2.Enable")].value(), "false");
    assert!(!out.contains_key(&p("Device.WiFi.SSID.2.SSID")));
    // Missing parameter → default via `??`.
    let t = tree(None);
    assert!(
        !rs.evaluate(&cx(&t, "10.1"))
            .contains_key(&p("Device.WiFi.SSID.2.SSID"))
    );
}

#[test]
fn load_time_errors() {
    let s = schema();
    let bad = [
        (r#"rule "a" set "Device.Nope" = "x""#, "unknown parameter"),
        (
            r#"rule "a" set "Device.DeviceInfo.ModelName" = "x""#,
            "read-only",
        ),
        (
            r#"rule "a" set "Device.WiFi.SSID.2.Enable" = "yes""#,
            "is bool",
        ),
        (r#"rule "a" set "Device.X.Unsigned" = -1"#, "uint32"),
        (r#"rule "a" set "Device.X.Signed" = 3000000000"#, "int32"),
        (
            r#"rule "a" set "Device.X.Signed" = param("Device.DeviceInfo.UpTime") ?? 0"#,
            "int32",
        ),
        (
            r#"rule "a" set "Device.WiFi.SSID.2.SSID" = param("Device.DeviceInfo.ModelName")"#,
            "optional",
        ),
        (
            r#"rule "a" when param("Device.DeviceInfo.ModelName") == "x" set "Device.WiFi.SSID.2.SSID" = "y""#,
            "unwrap",
        ),
        (
            r#"rule "a" when serial > "a" set "Device.WiFi.SSID.2.SSID" = "y""#,
            "version",
        ),
        (
            r#"rule "a" when matches(serial, "(") set "Device.WiFi.SSID.2.SSID" = "y""#,
            "invalid regex",
        ),
        (r#"rule "a" set "Device.X.Mode" = "c""#, "constraint"),
        (r#"rule "a" set "Device.X.Mode" = serial"#, "literal"),
        (r#"rule "a" set "Device.X.When" = "2026""#, "cannot set"),
        (
            r#"rule "a" when nope set "Device.WiFi.SSID.2.SSID" = "y""#,
            "unknown variable",
        ),
        (
            r#"rule "a" when frob(1) set "Device.WiFi.SSID.2.SSID" = "y""#,
            "unknown function",
        ),
        (r#"rule "a""#, "at least one"),
        (
            r#"rule "a" set "Device.X.Mode" = "a" rule "a" set "Device.X.Mode" = "b""#,
            "duplicate",
        ),
        (r#"rule "a" set "Device.X.Mode" = "a"#, "unterminated"),
    ];
    for (src, needle) in bad {
        let e = compile(src, &s).unwrap_err();
        assert!(e.message.contains(needle), "{src}: {e}");
    }
    // Widening is fine: uint32 param into a long target would be allowed, int literal in range too.
    compile(
        r#"rule "a" set "Device.X.Signed" = -5 set "Device.X.Mode" = "b""#,
        &s,
    )
    .unwrap();
    compile(
        r#"rule "a" set "Device.X.Unsigned" = param("Device.DeviceInfo.UpTime") ?? 0"#,
        &s,
    )
    .unwrap();
}

proptest! {
    #[test]
    fn compile_never_panics(src in ".{0,200}") {
        let _ = compile(&src, &schema());
    }

    #[test]
    fn evaluation_is_total(model in proptest::option::of(".{0,10}"), sw in ".{0,10}", serial in "[A-Z0-9]{0,8}") {
        let rs = compile(EXAMPLE, &schema()).unwrap();
        let t = tree(model.as_deref());
        let mut c = cx(&t, &sw);
        c.serial = &serial;
        let out = rs.evaluate(&c);
        // Every rule output is a valid value for its parameter.
        for (path, v) in &out {
            let def = schema().get(path).cloned().unwrap();
            prop_assert!(def.check_value(v.value()).is_ok());
        }
        prop_assert!(out.contains_key(&p("Device.WiFi.SSID.2.Enable")));
    }
}
