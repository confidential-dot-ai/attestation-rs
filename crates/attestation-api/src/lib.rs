use std::sync::Arc;

pub mod admission;
pub mod api;
pub mod config;
pub mod error;
pub mod middleware;
pub mod mode;
pub mod server;
pub mod site;
pub mod token;

use config::Config;
use mode::Mode;
use token::issuer::TokenIssuer;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub token_issuer: Option<Arc<TokenIssuer>>,
    pub mode: Mode,
    pub admission: Arc<admission::Admission>,
}
