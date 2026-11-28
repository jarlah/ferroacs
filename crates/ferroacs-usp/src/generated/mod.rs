//! prost output for the vendored BBF protobufs (ADR-0012). Regenerate with `just proto`.
#![allow(clippy::all, clippy::pedantic, missing_docs, unreachable_pub)]

pub mod usp {
    include!("usp.rs");
}

pub mod usp_record {
    include!("usp_record.rs");
}
