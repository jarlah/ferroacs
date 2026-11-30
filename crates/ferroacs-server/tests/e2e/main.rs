//! Consolidated end-to-end integration test suite for `ferroacs-server`.
//!
//! Keeping all e2e suites as submodules of a single integration test binary avoids linking
//! `ferroacs-server` and its dependency graph ten separate times.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

mod admin;
mod api;
mod cli;
mod commands;
mod cr;
mod cwmp;
mod docs;
mod identity;
mod jobs;
mod oidc;
mod oidc_api;
mod oidc_backchannel;
mod oidc_flow;
mod oidc_scopes;
mod ops;
mod sessions;
mod syslog;
mod tls;
mod ui;
mod usp;
mod usp_reconnect;
