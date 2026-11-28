//! USP controller (TR-369). See `usp/` for the MTPs.

use ferroacs_model::ids::DeviceId;

use crate::app::AppState;
use crate::cr::KickResult;

/// "Kick" for a USP agent: the controller can reach a connected agent at any time, so a kick
/// starts a provisioning round over its MTP.
#[allow(clippy::unused_async)] // becomes async with the MTPs
pub async fn kick(_state: &AppState, id: &DeviceId) -> KickResult {
    KickResult {
        ok: false,
        method: "usp",
        detail: format!("{id}: agent not connected"),
    }
}
