//! Property tests for the SOAP codec.
#![allow(clippy::unwrap_used)]

use ferroacs_cwmp::message::{Body, CwmpVersion, Envelope, Header, ParamValue, parse, write};
use ferroacs_model::param::{ParamType, ParameterPath};
use proptest::prelude::*;

fn xml_text() -> impl Strategy<Value = String> {
    // Any XML 1.0 character except CR (normalised to LF by every XML parser).
    proptest::collection::vec(
        prop_oneof![
            Just('\t'),
            Just('\n'),
            proptest::char::range(' ', '\u{D7FF}'),
            proptest::char::range('\u{E000}', '\u{FFFD}'),
        ],
        0..40,
    )
    .prop_map(|v| v.into_iter().collect())
}

proptest! {
    #[test]
    fn gpv_response_roundtrips(values in proptest::collection::vec(("[A-Za-z][A-Za-z0-9]{0,8}", xml_text()), 0..20),
                               id in xml_text()) {
        let env = Envelope {
            version: CwmpVersion::V1_4,
            header: Header { id: Some(id.trim().to_owned()), hold_requests: false },
            body: Body::GetParameterValuesResponse {
                values: values.into_iter().map(|(n, v)| ParamValue {
                    path: ParameterPath::try_from(format!("Device.X.{n}")).unwrap(),
                    value: v,
                    ty: ParamType::String,
                }).collect(),
            },
            warnings: vec![],
        };
        let back = parse(&write(&env), false).unwrap();
        prop_assert_eq!(back, env);
    }

    #[test]
    fn parser_never_panics(s in ".{0,400}") {
        let _ = parse(&s, false);
        let _ = parse(&s, true);
    }
}
