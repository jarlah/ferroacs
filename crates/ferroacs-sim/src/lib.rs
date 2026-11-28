//! ferroacs CPE simulator: TR-069 CPEs (and USP agents, see `usp`) for e2e and load tests.
//!
//! Note (ADR-0015): this simulator reuses ferroacs' own codec, so it cannot catch a spec
//! misreading shared by both sides; the interop suite runs third-party clients for that.

pub mod cr;
pub mod cwmp;
pub mod load;
pub mod usp;
