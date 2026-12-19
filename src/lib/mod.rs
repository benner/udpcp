// SPDX-FileCopyrightText: 2026 Nerijus Bendžiūnas
// SPDX-License-Identifier: MIT

//! UDP file copy — blast-and-NACK protocol with SHA-256 integrity.

mod chunk_set;
mod mtu;
mod protocol;
mod recv;
mod report;
mod send;

pub use mtu::{chunk_size_for_mtu, largest_chunk_size_for};
pub use protocol::{
    DEFAULT_CHUNK_SIZE, DEFAULT_LINGER_SECONDS, ProtocolVersion, RecvConfig, RecvLimits,
    SendConfig, SendLimits, validate_chunk_size, validate_nack_size,
};
pub use recv::{receive_loop, run_receive};
pub use report::{NullReporter, TransferEvent, TransferReporter};
pub use send::{packet_delay, run_send};
