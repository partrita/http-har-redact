//! http-har-redact — audit and redact secrets in browser-exported .har HTTP Archive files, pure Rust.

pub mod cli;
pub mod engine;
pub mod glob;
pub mod har;
pub mod json;
pub mod masker;
pub mod render;
pub mod rules;
pub mod sha256;
pub mod urlparse;

/// Crate version (kept in sync with `Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// CLI tool name used in help, reports and error messages.
pub const TOOL_NAME: &str = "http-har-redact";
