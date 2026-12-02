use axum::extract::State;
use axum::Json;
use serde::Serialize;

use crate::AppState;

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    #[serde(flatten)]
    pub mode: ModeHealth,
    pub platform: Option<String>,
    pub cache: CacheStats,
    pub token_issuer: bool,
}

/// The mode chosen at startup and, in site mode, the lowercase hex SHA-256 of
/// the generation file it loaded.
#[derive(Serialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum ModeHealth {
    Stock,
    Site { generation: String },
}

#[derive(Serialize)]
pub struct CacheStats {
    /// Pieces of collateral held.
    pub collateral: u64,
}

pub async fn handler(State(state): State<AppState>) -> Json<HealthResponse> {
    // Service discovery is memoized, so health checks do not re-open devices.
    let platform = {
        #[cfg(target_os = "linux")]
        {
            state.mode.detect_platform().ok().map(|p| format!("{p}"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    };

    let cache_stats = CacheStats {
        collateral: state.mode.held_collateral(),
    };

    Json(HealthResponse {
        status: "ok",
        mode: state.mode.health(),
        platform,
        cache: cache_stats,
        token_issuer: state.token_issuer.is_some(),
    })
}
