//! Protocol-agnostic domain model for ferroacs.
//!
//! Nothing in this crate knows about CWMP or USP wire formats. It is compiled for both the
//! server and the wasm UI, so it has no I/O and no async.

pub mod ids;
pub mod param;
pub mod schema;
pub mod window;

pub use ids::*;
pub use param::*;
pub mod api;
pub mod device;
pub mod group;
pub mod job;
pub mod provision;
pub mod syslog_expr;
pub mod trigger;
