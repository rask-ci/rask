//! Shared portable modules for `rask-init-windows`.
//!
//! Exposed as a library module so `config` compiles and runs its unit tests on Linux hosts
//! without triggering dead-code warnings or `#[allow(...)]` attributes.

pub mod config;
