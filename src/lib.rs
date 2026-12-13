//! deadhop: on-chain bitcoin payments served only over ContextVM (MCP over Nostr).
pub mod app;
pub mod challenge;
pub mod config;
pub mod db;
pub mod electrum;
pub mod error;
pub mod fresh;
#[cfg(test)]
mod freshtests;
pub mod gap;
pub mod handshake;
pub mod i2p;
pub mod invoicekeys;
pub mod keyholder;
pub mod keys;
pub mod manage;
pub mod mcp;
pub mod nethost;
pub mod netruntime;
pub mod network;
pub mod platform;
#[cfg(test)]
mod pooltests;
pub mod pow;
pub mod privacy;
pub mod proxypool;
pub mod puzzle;
pub mod ratelimit;
pub mod recycle;
#[cfg(test)]
mod recycletests;
pub mod recycletools;
pub mod relay;
pub mod relayhealth;
pub mod routes;
pub mod service;
pub mod settings;
pub mod setup;
pub mod shield;
pub mod shieldsettings;
#[cfg(test)]
mod shieldtests;
pub mod shieldtools;
#[cfg(test)]
mod snapshot;
pub mod wallet;
