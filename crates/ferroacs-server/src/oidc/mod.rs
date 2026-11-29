//! OpenID Connect relying party (ADR-0018, design/OIDC.md).
//!
//! ferroacs never issues identities: operators point it at their own IdPs. This module holds
//! the provider configuration, the per-provider discovery/JWKS cache, access token validation
//! and routing of bearer tokens to a provider. No request uses the tokens yet: authentication
//! works as it did before.

pub mod cache;
pub mod config;
pub mod jws;
pub mod token;

pub use config::{OidcConfig, ProviderConfig};
pub use token::{BearerError, Providers, VerifiedToken, looks_like_jwt};
