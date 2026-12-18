//! Passive packet analysis shared by the capture pipeline, offline reader and TUI.
pub mod buffer;
pub mod dashboard;
pub mod detail;
pub mod export;
pub mod filter;
pub mod flow;
pub mod function;
pub mod live;
pub mod model;
pub mod offline;
pub mod parse;
pub mod pcap_io;
pub mod profile;
pub mod spill;
pub mod stream;
pub mod testall;
pub mod view;
