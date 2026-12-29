//! msgboard — native Rust implementation of the msgboard HTTP and SQLite contracts.
#![recursion_limit = "512"]
use rusqlite::{Connection, OptionalExtension, named_params, params, params_from_iter};
use serde_json::{Value, json};
mod core;
use core::*;
mod access;
use access::*;
mod presence;
use presence::attach_presence;
mod activity;
pub mod board;
pub mod client;
mod files;
pub mod local;
mod messages;
mod people;
pub mod replica;
pub mod server;
pub mod space;
mod transfer;
mod validation;
