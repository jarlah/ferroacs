//! TR-069 (CWMP) adapter: SOAP codec and typestate session.

pub mod message;
pub mod session;
pub mod xml;

pub use message::{Body, CwmpVersion, Envelope, parse, write};
