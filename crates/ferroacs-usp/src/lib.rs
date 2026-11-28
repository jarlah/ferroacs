//! TR-369 (USP) adapter: records, messages, a typestate controller round, and the MTP trait.
//!
//! Nothing outside this crate and the server's `usp` module knows USP exists.

pub mod generated;
pub mod message;
pub mod mtp;
pub mod record;
pub mod round;

pub use generated::usp as pb;
pub use generated::usp_record as pbr;
