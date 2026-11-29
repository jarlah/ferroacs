//! OpenID Connect relying party (ADR-0018, design/OIDC.md).
//!
//! ferroacs never issues identities: operators point it at their own IdPs. This module holds
//! the provider configuration, the per-provider discovery/JWKS cache, token validation, UI
//! login and the matching of IdP identities to users. Bearer access tokens are validated and
//! routed to a provider, but no request is authenticated with them yet.

pub mod cache;
pub mod config;
pub mod id_token;
pub mod jws;
pub mod login;
pub mod resolve;
pub mod token;

pub use config::{OidcConfig, ProviderConfig};
pub use token::{Providers, TokenError, VerifiedToken, looks_like_jwt};
