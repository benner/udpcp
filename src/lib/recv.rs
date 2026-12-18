// SPDX-FileCopyrightText: 2026 Nerijus Bendžiūnas
// SPDX-License-Identifier: MIT

//! Receiver: assemble chunks to disk, NACK gaps, verify SHA-256, FIN.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use socket2::{Domain, Socket, Type};

use crate::chunk_set::ChunkSet;
use crate::protocol::*;
use crate::report::{TransferEvent, TransferReporter};

struct ReceiveState<'a> {
    file: File,
    tmp_path: PathBuf,
    final_path: PathBuf,
    received: ChunkSet,
    total: u32,
    size: u64,
    chunk_size: u32,
    nack_size: u32,
    hash: [u8; SHA256_DIGEST_SIZE],
    count: u32,
    start: Instant,
    reporter: &'a dyn TransferReporter,
    version: ProtocolVersion,
    frontier: u32,
    oldest_gap_at: Option<Instant>,
    nack_budget: usize,
}

struct InitHeader {
    version: ProtocolVersion,
    size: u64,
    chunk_size: u32,
    total: u32,
    hash: [u8; SHA256_DIGEST_SIZE],
    final_path: PathBuf,
}

fn validate_output_path(out: &str) -> Result<(), String> {
    if out.is_empty() {
        return Err("output path is empty".to_string());
    }
    if out.ends_with('/') && !Path::new(out).is_dir() {
        return Err(format!("output directory {} does not exist", out));
    }

    Ok(())
}

fn sender_file_name(name_bytes: &[u8]) -> Result<&str, String> {
    let end = name_bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_bytes.len());
    let raw =
        std::str::from_utf8(&name_bytes[..end]).map_err(|e| format!("invalid filename: {}", e))?;
    let candidate_file_name = Path::new(raw)
        .file_name()
        .and_then(|component| component.to_str())
        .unwrap_or("");
    if candidate_file_name.is_empty() || candidate_file_name == "." || candidate_file_name == ".." {
        return Err("invalid filename in init packet".to_string());
    }
    // Reject control characters: ESC, newline, etc. would be forwarded
    // to the user's terminal by the "receiving {name}" println.
    if candidate_file_name.chars().any(|c| c.is_control()) {
        return Err("filename contains control characters".to_string());
    }

    Ok(candidate_file_name)
}

fn parse_init(payload: &[u8], out: Option<&str>) -> Result<InitHeader, String> {
    if payload.len() < NAME_OFFSET {
        return Err(format!("init payload too short: {} bytes", payload.len()));
    }

    let version = ProtocolVersion::try_from(payload[0]).map_err(|_| {
        format!(
            "protocol version mismatch: got {}, want {} or {}",
            payload[0],
            ProtocolVersion::V1 as u8,
            ProtocolVersion::V2 as u8
        )
    })?;
    let size = u64::from_be_bytes(
        payload[SIZE_OFFSET..CHUNK_SIZE_OFFSET]
            .try_into()
            .map_err(|_| "init payload: bad size field".to_string())?,
    );
    let chunk_size = u32::from_be_bytes(
        payload[CHUNK_SIZE_OFFSET..HASH_OFFSET]
            .try_into()
            .map_err(|_| "init payload: bad chunk_size field".to_string())?,
    );
    validate_chunk_size(chunk_size, version)?;

    let mut hash = [0u8; SHA256_DIGEST_SIZE];
    hash.copy_from_slice(&payload[HASH_OFFSET..HASH_OFFSET + SHA256_DIGEST_SIZE]);

    let total_u64 = size.div_ceil(chunk_size as u64);
    if total_u64 > MAX_TOTAL_CHUNKS {
        return Err(format!(
            "transfer too large: {} chunks exceeds limit {}",
            total_u64, MAX_TOTAL_CHUNKS
        ));
    }
    let total = total_u64 as u32;

    let final_path: PathBuf = match out {
        Some(out) if Path::new(out).is_dir() => {
            Path::new(out).join(sender_file_name(&payload[NAME_OFFSET..])?)
        }
        Some(out) => PathBuf::from(out),
        None => PathBuf::from(sender_file_name(&payload[NAME_OFFSET..])?),
    };

    Ok(InitHeader {
        version,
        size,
        chunk_size,
        total,
        hash,
        final_path,
    })
}

const TEMPORARY_NAME_HASH_BYTES: usize = 8;

fn sibling_temporary_path(final_path: &Path, hash: &[u8; SHA256_DIGEST_SIZE]) -> PathBuf {
    let hash_prefix: String = hash[..TEMPORARY_NAME_HASH_BYTES]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();

    final_path.with_file_name(format!(".udpcp-{hash_prefix}.tmp"))
}

fn create_temporary_file(path: &Path, size: u64) -> Result<File, String> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("create {}: {}", path.display(), e))?;
    file.set_len(size)
        .map_err(|e| format!("set_len {}: {}", path.display(), e))?;

    Ok(file)
}

impl<'a> ReceiveState<'a> {
    fn new(
        payload: &[u8],
        out: Option<&str>,
        reporter: &'a dyn TransferReporter,
        nack_size: Option<u32>,
    ) -> Result<Self, String> {
        let InitHeader {
            version,
            size,
            chunk_size,
            total,
            hash,
            final_path,
        } = parse_init(payload, out)?;

        let tmp_path = sibling_temporary_path(&final_path, &hash);
        let file = create_temporary_file(&tmp_path, size)?;

        let received = ChunkSet::new(total);

        reporter.report(TransferEvent::Receiving {
            path: final_path.as_path(),
            bytes: size,
            chunks: total,
            chunk_size,
        });

        Ok(ReceiveState {
            file,
            tmp_path,
            final_path,
            received,
            total,
            size,
            chunk_size,
            nack_size: nack_size.unwrap_or(chunk_size),
            hash,
            count: 0,
            start: Instant::now(),
            reporter,
            version,
            frontier: 0,
            oldest_gap_at: None,
            nack_budget: 0,
        })
    }

    fn store(&mut self, seq: u32, data: &[u8]) -> io::Result<()> {
        if seq >= self.total || self.received.contains(seq) {
            return Ok(());
        }

        let offset = seq as u64 * self.chunk_size as u64;
        let expected = (self.size - offset).min(self.chunk_size as u64) as usize;
        if data.len() != expected {
            return Ok(());
        }

        self.file.write_all_at(data, offset)?;

        self.received.insert(seq);
        self.count += 1;
        self.frontier = self.frontier.max(seq + 1);
        self.refresh_gap_clock();

        self.reporter.report(TransferEvent::Progress {
            done: self.count,
            total: self.total,
            chunk_size: self.chunk_size,
            elapsed: self.start.elapsed(),
        });

        Ok(())
    }

    fn refresh_gap_clock(&mut self) {
        self.oldest_gap_at = self
            .has_open_gap()
            .then(|| self.oldest_gap_at.unwrap_or_else(Instant::now));
    }

    fn accept_data(&mut self, seq: u32, payload: &[u8]) -> io::Result<()> {
        match self.verified_body(payload) {
            Some(body) => self.store(seq, body),
            None => Ok(()),
        }
    }

    fn verified_body<'p>(&self, payload: &'p [u8]) -> Option<&'p [u8]> {
        if !self.version.verifies() {
            return Some(payload);
        }

        let (want, body) = payload.split_at_checked(SHA256_DIGEST_SIZE)?;
        let got: [u8; SHA256_DIGEST_SIZE] = Sha256::digest(body).into();
        (got.as_slice() == want).then_some(body)
    }

    fn full(&self) -> bool {
        self.count == self.total
    }

    // Every stored chunk sits below the frontier, so a shortfall there is a gap.
    fn has_open_gap(&self) -> bool {
        self.count < self.frontier
    }

    fn collect_missing(&self, upto: u32, limit: usize) -> Vec<u32> {
        self.received
            .absent_below(upto.min(self.total))
            .take(limit)
            .collect()
    }

    fn credit_received(&mut self, datagram_len: usize) {
        self.nack_budget = self
            .nack_budget
            .saturating_add(datagram_len.saturating_mul(NACK_AMPLIFICATION_LIMIT));
    }

    fn nacks_per_packet(&self) -> usize {
        (self.nack_size as usize / SEQUENCE_BYTES).max(1)
    }

    fn affordable_nacks(&self) -> usize {
        let nacks_per_packet = self.nacks_per_packet();
        let full_packet_size = HEADER_SIZE + nacks_per_packet * SEQUENCE_BYTES;
        let full_packets = self.nack_budget / full_packet_size;
        let partial_packet = self.nack_budget % full_packet_size;

        full_packets * nacks_per_packet
            + partial_packet.saturating_sub(HEADER_SIZE) / SEQUENCE_BYTES
    }

    fn emit_nacks(
        &mut self,
        sock: &UdpSocket,
        addr: SocketAddr,
        missing: &[u32],
    ) -> io::Result<()> {
        for batch in missing.chunks(self.nacks_per_packet()) {
            let payload = encode_nack_payload(batch);
            self.nack_budget = self.nack_budget.saturating_sub(HEADER_SIZE + payload.len());
            send_packet(
                sock,
                addr,
                &PacketHeader {
                    packet_type: PacketType::Nack,
                    seq: batch.len() as u32,
                    payload_len: payload.len() as u16,
                },
                &payload,
            )?;
        }

        Ok(())
    }

    fn send_nacks(&mut self, sock: &UdpSocket, addr: SocketAddr) -> io::Result<()> {
        self.reporter.report(TransferEvent::MissingChunks {
            count: (self.total - self.count) as usize,
        });

        let missing = self.collect_missing(self.total, self.affordable_nacks());

        self.emit_nacks(sock, addr, missing.as_slice())
    }

    fn next_nack_deadline(
        &self,
        holdoff: Duration,
        last_nack_at: Option<Instant>,
    ) -> Option<Instant> {
        let mut at = self.oldest_gap_at? + holdoff;
        if let Some(last) = last_nack_at {
            at = at.max(last + NACK_REISSUE_INTERVAL);
        }

        Some(at)
    }

    fn nack_gaps(&mut self, sock: &UdpSocket, addr: SocketAddr) -> io::Result<()> {
        let missing = self.collect_missing(self.frontier, self.affordable_nacks());
        if missing.is_empty() {
            return Ok(());
        }

        self.emit_nacks(sock, addr, missing.as_slice())
    }

    fn read_timeout(
        &self,
        last_data_at: Instant,
        last_nack_at: Option<Instant>,
        limits: RecvLimits,
    ) -> Duration {
        let mut deadline = last_data_at + limits.idle_timeout;
        if let Some(nack_at) = self.next_nack_deadline(limits.nack_holdoff, last_nack_at) {
            deadline = deadline.min(nack_at);
        }

        deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1))
    }

    fn nack_due_gaps(
        &mut self,
        sock: &UdpSocket,
        addr: SocketAddr,
        last_nack_at: Option<Instant>,
        holdoff: Duration,
    ) -> io::Result<Option<Instant>> {
        let now = Instant::now();
        let due = self
            .next_nack_deadline(holdoff, last_nack_at)
            .is_some_and(|deadline| now >= deadline);
        if !due {
            return Ok(None);
        }

        self.nack_gaps(sock, addr)?;
        Ok(Some(now))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.finalize().inspect_err(|_| {
            let _ = fs::remove_file(&self.tmp_path);
        })
    }

    fn finalize(&mut self) -> io::Result<()> {
        self.file.sync_all()?;

        let got = file_hash(&mut File::open(&self.tmp_path)?)?;
        if got != self.hash {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "integrity check failed: SHA-256 mismatch",
            ));
        }

        fs::rename(&self.tmp_path, &self.final_path)?;

        self.reporter.report(TransferEvent::Saved {
            path: self.final_path.as_path(),
            bytes: self.size,
            elapsed: self.start.elapsed(),
        });

        Ok(())
    }

    fn handle_done(&mut self, sock: &UdpSocket, addr: SocketAddr) -> io::Result<DoneOutcome> {
        if !self.full() {
            self.send_nacks(sock, addr)?;
            return Ok(DoneOutcome::Incomplete);
        }

        with_keepalive(sock, addr, FINALIZE_KEEPALIVE_INTERVAL, || self.flush())?;
        Ok(DoneOutcome::Complete)
    }
}

enum DoneOutcome {
    Incomplete,
    Complete,
}

impl Drop for ReceiveState<'_> {
    fn drop(&mut self) {
        // Clean up the sibling tmp on abandoned receives (idle timeout, error).
        // After finalize() the tmp has already been renamed, so this is a no-op.
        let _ = fs::remove_file(&self.tmp_path);
    }
}

fn check_idle(last_data_at: Instant, idle_timeout: Duration) -> io::Result<()> {
    if last_data_at.elapsed() >= idle_timeout {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "idle timeout: sender disappeared",
        ));
    }

    Ok(())
}

fn with_keepalive<T>(
    sock: &UdpSocket,
    addr: SocketAddr,
    interval: Duration,
    work: impl FnOnce() -> T,
) -> T {
    let (work_finished, wait_for_work) = mpsc::channel::<()>();

    std::thread::scope(|scope| {
        scope.spawn(move || {
            while wait_for_work.recv_timeout(interval) == Err(RecvTimeoutError::Timeout) {
                let _ = send_control(sock, addr, PacketType::Ack, 0);
            }
        });

        let result = work();
        drop(work_finished);

        result
    })
}

fn linger(
    sock: &UdpSocket,
    sender: SocketAddr,
    linger_timeout: Duration,
    buf: &mut [u8],
) -> io::Result<()> {
    let mut linger_deadline = Instant::now() + linger_timeout;

    loop {
        let now = Instant::now();
        if now >= linger_deadline {
            break;
        }

        sock.set_read_timeout(Some(linger_deadline - now))?;
        match sock.recv_from(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
            Ok((_, from)) if from != sender => {}
            Ok((n, _)) => match parse_packet(buf, n).map(|(h, _)| h.packet_type) {
                // The sender confirmed it received our FIN; no need to wait out
                // the grace window for a retransmitted DONE that won't come.
                Some(PacketType::FinAck) => break,
                Some(PacketType::Done) => {
                    let _ = send_control(sock, sender, PacketType::Fin, 0);
                    linger_deadline = Instant::now() + linger_timeout;
                }
                _ => {}
            },
        }
    }

    Ok(())
}

fn reset_listening<'a>(
    sock: &UdpSocket,
    reporter: &dyn TransferReporter,
    state: &mut Option<ReceiveState<'a>>,
    sender: &mut Option<SocketAddr>,
    last_nack_at: &mut Option<Instant>,
) -> io::Result<()> {
    *state = None;
    *sender = None;
    *last_nack_at = None;
    sock.set_read_timeout(None)?;

    reporter.report(TransferEvent::Listening {
        addr: sock.local_addr()?,
    });

    Ok(())
}

fn abandon_transfer<'a>(
    error: io::Error,
    serve: bool,
    reporter: &dyn TransferReporter,
    sock: &UdpSocket,
    state: &mut Option<ReceiveState<'a>>,
    sender: &mut Option<SocketAddr>,
    last_nack_at: &mut Option<Instant>,
) -> io::Result<()> {
    if !serve {
        return Err(error);
    }

    reporter.report(TransferEvent::Failed {
        reason: &error.to_string(),
    });

    reset_listening(sock, reporter, state, sender, last_nack_at)
}

pub fn receive_loop(sock: &UdpSocket, out: Option<&str>, config: RecvConfig<'_>) -> io::Result<()> {
    let RecvConfig {
        serve,
        linger_timeout,
        reporter,
        limits,
    } = config;

    if let Some(nack_size) = limits.nack_size {
        validate_nack_size(nack_size)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    if let Some(out) = out {
        validate_output_path(out).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }

    reporter.report(TransferEvent::Listening {
        addr: sock.local_addr()?,
    });

    let mut buf = [0u8; MAX_UDP_PAYLOAD];
    let mut state: Option<ReceiveState<'_>> = None;
    let mut sender: Option<SocketAddr> = None;
    let mut last_data_at = Instant::now();
    let mut last_nack_at: Option<Instant> = None;

    'transfer: loop {
        if let (Some(ctx), Some(sndr)) = (&mut state, sender) {
            match ctx.nack_due_gaps(sock, sndr, last_nack_at, limits.nack_holdoff) {
                Ok(Some(at)) => last_nack_at = Some(at),
                Ok(None) => {}
                Err(e) => abandon_transfer(
                    e,
                    serve,
                    reporter,
                    sock,
                    &mut state,
                    &mut sender,
                    &mut last_nack_at,
                )?,
            }
        }

        if let Some(ctx) = &state {
            let timeout = ctx.read_timeout(last_data_at, last_nack_at, limits);
            sock.set_read_timeout(Some(timeout))?;
        }

        let (n, from) = match sock.recv_from(&mut buf) {
            Err(e) if is_timeout(&e) => {
                if state.is_some()
                    && let Err(e) = check_idle(last_data_at, limits.idle_timeout)
                {
                    abandon_transfer(
                        e,
                        serve,
                        reporter,
                        sock,
                        &mut state,
                        &mut sender,
                        &mut last_nack_at,
                    )?;
                }
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
            Ok(r) => r,
        };

        if let Some(s) = sender
            && from != s
        {
            continue;
        }

        last_data_at = Instant::now();
        if let Some(ctx) = &mut state {
            ctx.credit_received(n);
        }

        let Some((header, payload_end)) = parse_packet(&buf, n) else {
            continue;
        };

        match header.packet_type {
            PacketType::Init => {
                if state.is_none() {
                    let payload = &buf[HEADER_SIZE..payload_end];
                    match ReceiveState::new(payload, out, reporter, limits.nack_size) {
                        Err(e) => {
                            reporter.report(TransferEvent::BadInit { reason: &e });
                            continue;
                        }
                        Ok(mut ctx) => {
                            ctx.credit_received(n);
                            sender = Some(from);
                            state = Some(ctx);
                            last_nack_at = None;
                        }
                    }
                }

                if let Err(e) = send_control(sock, from, PacketType::Ack, 0) {
                    abandon_transfer(
                        e,
                        serve,
                        reporter,
                        sock,
                        &mut state,
                        &mut sender,
                        &mut last_nack_at,
                    )?;
                }
            }
            PacketType::Data => {
                let stored = match &mut state {
                    Some(ctx) => ctx.accept_data(header.seq, &buf[HEADER_SIZE..payload_end]),
                    None => Ok(()),
                };
                if let Err(e) = stored {
                    abandon_transfer(
                        e,
                        serve,
                        reporter,
                        sock,
                        &mut state,
                        &mut sender,
                        &mut last_nack_at,
                    )?;
                }
            }
            PacketType::Done => {
                let Some(sndr) = sender else { continue };
                let Some(ctx) = state.as_mut() else { continue };

                match ctx.handle_done(sock, sndr) {
                    Ok(DoneOutcome::Incomplete) => {
                        last_nack_at = Some(Instant::now());
                        continue;
                    }
                    Ok(DoneOutcome::Complete) => {}
                    Err(e) => {
                        abandon_transfer(
                            e,
                            serve,
                            reporter,
                            sock,
                            &mut state,
                            &mut sender,
                            &mut last_nack_at,
                        )?;
                        continue;
                    }
                }

                state.take();
                let _ = send_control(sock, sndr, PacketType::Fin, 0);
                linger(sock, sndr, linger_timeout, &mut buf)?;

                if !serve {
                    return Ok(());
                }

                reset_listening(sock, reporter, &mut state, &mut sender, &mut last_nack_at)?;
                continue 'transfer;
            }
            _ => {}
        }
    }
}

fn bind_listening_socket(port: u16) -> io::Result<UdpSocket> {
    match bind_dual_stack(port) {
        Err(error) if ipv6_is_unavailable(&error) => UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)),
        result => result,
    }
}

fn bind_dual_stack(port: u16) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
    socket.set_only_v6(false)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;

    Ok(socket.into())
}

fn ipv6_is_unavailable(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

pub fn run_receive(port: u16, out: Option<&str>, config: RecvConfig<'_>) -> io::Result<()> {
    let sock = bind_listening_socket(port)?;
    install_shutdown_handler(&sock)?;

    let result = receive_loop(&sock, out, config);

    // The error that ended receive_loop was our own socket shutdown; re-raise
    // the signal so the exit status reads killed-by-signal, not socket error.
    let signal = SHUTDOWN_SIGNAL.load(Ordering::SeqCst);
    if signal != 0 {
        let _ = signal_hook::low_level::emulate_default_handler(signal);
    }

    result
}

static SHUTDOWN_SIGNAL: AtomicI32 = AtomicI32::new(0);

// On SIGINT/SIGTERM, shut down the socket so the blocked recv_from in
// receive_loop returns; the loop exits and ReceiveState's Drop removes the
// .tmp file. shutdown(2) is async-signal-safe, but we still route it through
// a signal-hook thread rather than call it from the handler.
fn install_shutdown_handler(sock: &UdpSocket) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    let mut signals = Signals::new([SIGINT, SIGTERM])?;

    std::thread::spawn(move || {
        if let Some(signal) = signals.forever().next() {
            SHUTDOWN_SIGNAL.store(signal, Ordering::SeqCst);
            unsafe {
                libc::shutdown(fd, libc::SHUT_RDWR);
            }
        }
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::NullReporter;
    use crate::send::run_send;
    use std::time::Duration;
    use tempfile::tempdir;

    const OVERSIZED_PAYLOAD_LEN: u16 = 9999;

    fn make_init_payload(filename_bytes: &[u8]) -> Vec<u8> {
        let mut payload = vec![0u8; NAME_OFFSET + filename_bytes.len() + 1];
        payload[0] = ProtocolVersion::V1 as u8;
        payload[9..13].copy_from_slice(&DEFAULT_CHUNK_SIZE.to_be_bytes());
        payload[NAME_OFFSET..NAME_OFFSET + filename_bytes.len()].copy_from_slice(filename_bytes);

        payload
    }

    #[test]
    fn version_mismatch_rejected() {
        let mut payload = vec![0u8; NAME_OFFSET + 2];
        payload[0] = 255; // unsupported version
        payload[9..13].copy_from_slice(&DEFAULT_CHUNK_SIZE.to_be_bytes());
        payload[NAME_OFFSET] = b'x';

        let err = ReceiveState::new(&payload, None, &NullReporter, None)
            .err()
            .unwrap();

        assert!(
            err.contains("version mismatch"),
            "expected version mismatch error, got: {}",
            err
        );
    }

    #[test]
    fn filename_with_escape_sequence_rejected() {
        let payload = make_init_payload(b"\x1b[2Jevil");

        let err = ReceiveState::new(&payload, None, &NullReporter, None)
            .err()
            .unwrap();

        assert!(
            err.contains("control characters"),
            "expected control-characters error, got: {}",
            err
        );
    }

    #[test]
    fn filename_with_newline_rejected() {
        let payload = make_init_payload(b"foo\nbar");

        let err = ReceiveState::new(&payload, None, &NullReporter, None)
            .err()
            .unwrap();

        assert!(
            err.contains("control characters"),
            "expected control-characters error, got: {}",
            err
        );
    }

    #[test]
    fn init_payload_too_short_rejected() {
        let err = ReceiveState::new(&[ProtocolVersion::V1 as u8; 10], None, &NullReporter, None)
            .err()
            .unwrap();

        assert!(err.contains("too short"), "got: {}", err);
    }

    #[test]
    fn init_chunk_size_zero_rejected() {
        let mut payload = vec![0u8; NAME_OFFSET + 2];
        payload[0] = ProtocolVersion::V1 as u8;
        payload[NAME_OFFSET] = b'x';

        let err = ReceiveState::new(&payload, None, &NullReporter, None)
            .err()
            .unwrap();

        assert!(err.contains("chunk size must be in"), "got: {}", err);
    }

    #[test]
    fn init_chunk_size_over_max_rejected() {
        let mut payload = vec![0u8; NAME_OFFSET + 2];
        payload[0] = ProtocolVersion::V1 as u8;
        payload[CHUNK_SIZE_OFFSET..HASH_OFFSET]
            .copy_from_slice(&(MAX_CHUNK_SIZE + 1).to_be_bytes());
        payload[NAME_OFFSET] = b'x';

        let err = ReceiveState::new(&payload, None, &NullReporter, None)
            .err()
            .unwrap();

        assert!(err.contains("chunk size must be in"), "got: {}", err);
    }

    #[test]
    fn init_v2_chunk_size_over_verify_max_rejected() {
        // MAX_CHUNK_SIZE is valid in v1 but leaves no room for the 32-byte
        // per-chunk hash in v2, so the receiver must reject it like the sender.
        let mut payload = vec![0u8; NAME_OFFSET + 2];
        payload[0] = ProtocolVersion::V2 as u8;
        payload[CHUNK_SIZE_OFFSET..HASH_OFFSET].copy_from_slice(&MAX_CHUNK_SIZE.to_be_bytes());
        payload[NAME_OFFSET] = b'x';

        let err = ReceiveState::new(&payload, None, &NullReporter, None)
            .err()
            .unwrap();

        assert!(err.contains("chunk size must be in"), "got: {}", err);
    }

    #[test]
    fn init_transfer_too_large_rejected() {
        let mut payload = vec![0u8; NAME_OFFSET + 2];
        payload[0] = ProtocolVersion::V1 as u8;
        payload[SIZE_OFFSET..CHUNK_SIZE_OFFSET]
            .copy_from_slice(&(MAX_TOTAL_CHUNKS + 1).to_be_bytes());
        payload[CHUNK_SIZE_OFFSET..HASH_OFFSET].copy_from_slice(&1u32.to_be_bytes());
        payload[NAME_OFFSET] = b'x';

        let err = ReceiveState::new(&payload, None, &NullReporter, None)
            .err()
            .unwrap();

        assert!(err.contains("transfer too large"), "got: {}", err);
    }

    #[test]
    fn init_at_the_chunk_limit_accepted() {
        let mut payload = vec![0u8; NAME_OFFSET + 2];
        payload[0] = ProtocolVersion::V1 as u8;
        payload[SIZE_OFFSET..CHUNK_SIZE_OFFSET].copy_from_slice(&MAX_TOTAL_CHUNKS.to_be_bytes());
        payload[CHUNK_SIZE_OFFSET..HASH_OFFSET].copy_from_slice(&1u32.to_be_bytes());
        payload[NAME_OFFSET] = b'x';

        let init = parse_init(&payload, None).unwrap();

        assert_eq!(u64::from(init.total), MAX_TOTAL_CHUNKS);
    }

    #[test]
    fn directory_outfile_keeps_the_sender_file_name() {
        let dir = tempdir().unwrap();
        let payload = make_init_payload(b"../../report.bin");

        let init = parse_init(&payload, Some(dir.path().to_str().unwrap())).unwrap();

        assert_eq!(init.final_path, dir.path().join("report.bin"));
    }

    #[test]
    fn directory_outfile_still_rejects_an_unusable_sender_name() {
        let dir = tempdir().unwrap();
        let payload = make_init_payload(b"..");

        let err = parse_init(&payload, Some(dir.path().to_str().unwrap()))
            .err()
            .unwrap();

        assert!(err.contains("invalid filename"), "got: {}", err);
    }

    #[test]
    fn file_outfile_ignores_the_sender_file_name() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("chosen.bin");
        let payload = make_init_payload(b"report.bin");

        let init = parse_init(&payload, Some(out.to_str().unwrap())).unwrap();

        assert_eq!(init.final_path, out);
    }

    #[test]
    fn receive_loop_rejects_an_unusable_outfile_before_listening() {
        let dir = tempdir().unwrap();
        let missing_directory = format!("{}/missing/", dir.path().display());

        for outfile in ["", missing_directory.as_str()] {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let config = RecvConfig {
                serve: false,
                linger_timeout: Duration::from_millis(200),
                reporter: &NullReporter,
                limits: RecvLimits::default(),
            };

            let err = receive_loop(&sock, Some(outfile), config).unwrap_err();

            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "outfile {outfile:?}"
            );
        }
    }

    #[test]
    fn init_traversal_filename_rejected() {
        // ".." has no final path component, so the derived output name is empty.
        let payload = make_init_payload(b"..");

        let err = ReceiveState::new(&payload, None, &NullReporter, None)
            .err()
            .unwrap();

        assert!(err.contains("invalid filename"), "got: {}", err);
    }

    #[test]
    fn finalize_rejects_hash_mismatch_and_removes_tmp() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.bin");
        let tmp = sibling_temporary_path(&out, &[0u8; SHA256_DIGEST_SIZE]);
        let data = b"hello world";

        // INIT hash field is left zeroed, which no real content hashes to.
        let mut payload = vec![0u8; NAME_OFFSET + 8];
        payload[0] = ProtocolVersion::V1 as u8;
        payload[SIZE_OFFSET..CHUNK_SIZE_OFFSET].copy_from_slice(&(data.len() as u64).to_be_bytes());
        payload[CHUNK_SIZE_OFFSET..HASH_OFFSET].copy_from_slice(&DEFAULT_CHUNK_SIZE.to_be_bytes());
        payload[NAME_OFFSET..NAME_OFFSET + 7].copy_from_slice(b"out.bin");

        let mut state =
            ReceiveState::new(&payload, Some(out.to_str().unwrap()), &NullReporter, None).unwrap();
        state.store(0, data).unwrap();

        let err = state.flush().unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!tmp.exists(), "tmp must be removed when integrity fails");
    }

    fn make_transfer_payload(content: &[u8]) -> (Vec<u8>, [u8; SHA256_DIGEST_SIZE]) {
        let hash: [u8; SHA256_DIGEST_SIZE] = Sha256::digest(content).into();

        let mut payload = make_init_payload(b"out.bin");
        payload[SIZE_OFFSET..CHUNK_SIZE_OFFSET]
            .copy_from_slice(&(content.len() as u64).to_be_bytes());
        payload[HASH_OFFSET..HASH_OFFSET + SHA256_DIGEST_SIZE].copy_from_slice(&hash);

        (payload, hash)
    }

    #[test]
    fn temporary_name_comes_from_the_file_hash_not_the_file_name() {
        let mut hash = [0u8; SHA256_DIGEST_SIZE];
        hash[..TEMPORARY_NAME_HASH_BYTES]
            .copy_from_slice(&[0x3f, 0xa9, 0x1c, 0x07, 0xb2, 0xe4, 0xd6, 0xa8]);

        let tmp = sibling_temporary_path(Path::new("incoming/notes"), &hash);

        assert_eq!(tmp, Path::new("incoming/.udpcp-3fa91c07b2e4d6a8.tmp"));
    }

    #[test]
    fn completed_transfer_leaves_a_tmp_named_sibling_alone() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.bin");
        let bystander = dir.path().join("out.bin.tmp");
        std::fs::write(&bystander, b"not ours").unwrap();
        let content = b"hello world";
        let (payload, _) = make_transfer_payload(content);

        let mut state =
            ReceiveState::new(&payload, Some(out.to_str().unwrap()), &NullReporter, None).unwrap();
        state.store(0, content).unwrap();
        state.flush().unwrap();
        drop(state);

        assert_eq!(std::fs::read(&out).unwrap(), content);
        assert_eq!(std::fs::read(&bystander).unwrap(), b"not ours");
    }

    #[test]
    fn abandoned_transfer_leaves_a_tmp_named_sibling_alone() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.bin");
        let bystander = dir.path().join("out.bin.tmp");
        std::fs::write(&bystander, b"not ours").unwrap();
        let (payload, hash) = make_transfer_payload(b"hello world");

        let state =
            ReceiveState::new(&payload, Some(out.to_str().unwrap()), &NullReporter, None).unwrap();
        drop(state);

        assert_eq!(std::fs::read(&bystander).unwrap(), b"not ours");
        assert!(!sibling_temporary_path(&out, &hash).exists());
    }

    #[test]
    fn symlink_at_the_temporary_path_is_refused_not_followed() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.bin");
        let target = dir.path().join("target.txt");
        std::fs::write(&target, b"precious").unwrap();
        let (payload, hash) = make_transfer_payload(b"hello world");
        let tmp = sibling_temporary_path(&out, &hash);
        std::os::unix::fs::symlink(&target, &tmp).unwrap();

        let err = ReceiveState::new(&payload, Some(out.to_str().unwrap()), &NullReporter, None)
            .err()
            .unwrap();

        assert!(err.starts_with("create "), "got: {}", err);
        assert_eq!(std::fs::read(&target).unwrap(), b"precious");
        assert!(tmp.is_symlink(), "a refused symlink must stay in place");
    }

    #[test]
    fn leftover_temporary_file_is_reused() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.bin");
        let content = b"hello world";
        let (payload, hash) = make_transfer_payload(content);
        std::fs::write(
            sibling_temporary_path(&out, &hash),
            b"stale and longer than the new content",
        )
        .unwrap();

        let mut state =
            ReceiveState::new(&payload, Some(out.to_str().unwrap()), &NullReporter, None).unwrap();
        state.store(0, content).unwrap();
        state.flush().unwrap();

        assert_eq!(std::fs::read(&out).unwrap(), content);
    }

    #[test]
    fn wrong_size_payload_is_ignored_and_chunk_stays_requestable() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("out.bin");
        let content = b"AAAABBBB";
        let chunk_size: u32 = 4;
        let hash: [u8; SHA256_DIGEST_SIZE] = Sha256::digest(content).into();

        let mut payload = vec![0u8; NAME_OFFSET + 8];
        payload[0] = ProtocolVersion::V1 as u8;
        payload[SIZE_OFFSET..CHUNK_SIZE_OFFSET]
            .copy_from_slice(&(content.len() as u64).to_be_bytes());
        payload[CHUNK_SIZE_OFFSET..HASH_OFFSET].copy_from_slice(&chunk_size.to_be_bytes());
        payload[HASH_OFFSET..HASH_OFFSET + SHA256_DIGEST_SIZE].copy_from_slice(&hash);
        payload[NAME_OFFSET..NAME_OFFSET + 7].copy_from_slice(b"out.bin");

        let mut state =
            ReceiveState::new(&payload, Some(out.to_str().unwrap()), &NullReporter, None).unwrap();

        // Oversized would clobber chunk 1's slot; truncated would otherwise be
        // marked received and never re-requested.
        state.store(0, b"AAAAXXXX").unwrap();
        state.store(1, b"BB").unwrap();

        assert_eq!(state.count, 0, "wrong-size payloads must not be stored");

        state.store(0, b"AAAA").unwrap();
        state.store(1, b"BBBB").unwrap();
        state.flush().unwrap();

        assert_eq!(std::fs::read(&out).unwrap(), content);
    }

    #[test]
    fn linger_returns_at_once_on_fin_ack() {
        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender_addr = sender.local_addr().unwrap();

        // The sender confirms the close; UDP buffers it until linger reads it.
        let mut fin_ack = [0u8; HEADER_SIZE];
        fin_ack[0] = PacketType::FinAck as u8;
        sender.send_to(&fin_ack, recv_addr).unwrap();

        let mut buf = [0u8; MAX_UDP_PAYLOAD];
        let start = Instant::now();
        linger(&recv_sock, sender_addr, Duration::from_secs(5), &mut buf).unwrap();

        assert!(
            start.elapsed() < Duration::from_secs(1),
            "FIN-ACK should end linger immediately, took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn receiver_ignores_malformed_packets() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("s.bin");
        let dst = dir.path().join("d.bin");
        let want = vec![7u8; 2000];
        std::fs::write(&src, &want).unwrap();

        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let dst_str = dst.to_str().unwrap().to_string();
        let handle = std::thread::spawn(move || {
            receive_loop(
                &recv_sock,
                Some(&dst_str),
                RecvConfig {
                    serve: false,
                    linger_timeout: Duration::from_secs(5),
                    reporter: &NullReporter,
                    limits: RecvLimits::default(),
                },
            )
        });

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.send_to(&[1, 2, 3], recv_addr).unwrap();

        let mut overrun = vec![0u8; HEADER_SIZE];
        overrun[0] = PacketType::Data as u8;
        overrun[5..7].copy_from_slice(&OVERSIZED_PAYLOAD_LEN.to_be_bytes());
        client.send_to(&overrun, recv_addr).unwrap();

        let mut bad_init = vec![0u8; HEADER_SIZE + NAME_OFFSET + 2];
        bad_init[0] = PacketType::Init as u8;
        bad_init[5..7].copy_from_slice(&((NAME_OFFSET + 2) as u16).to_be_bytes());
        bad_init[HEADER_SIZE] = 99;
        client.send_to(&bad_init, recv_addr).unwrap();

        // Let the receiver drain the junk before the real transfer arrives, so
        // the bad INIT is processed while no transfer is in progress.
        std::thread::sleep(Duration::from_millis(50));
        run_send(
            src.to_str().unwrap(),
            &recv_addr.to_string(),
            SendConfig {
                chunk_size: 1400,
                delay: None,
                version: ProtocolVersion::V1,
                reporter: &NullReporter,
                limits: SendLimits::default(),
            },
        )
        .unwrap();

        handle.join().unwrap().unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), want);
    }

    #[test]
    fn receiver_times_out_when_sender_disappears() {
        let dir = tempdir().unwrap();
        let dst = dir.path().join("d.bin");
        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let dst_str = dst.to_str().unwrap().to_string();
        let config = RecvConfig {
            serve: false,
            linger_timeout: Duration::from_secs(5),
            reporter: &NullReporter,
            limits: RecvLimits {
                idle_timeout: Duration::from_millis(150),
                nack_holdoff: NACK_HOLDOFF,
                nack_size: None,
            },
        };
        let handle = std::thread::spawn(move || receive_loop(&recv_sock, Some(&dst_str), config));

        // Complete only the INIT handshake, then go silent so the idle timer fires.
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut init = vec![0u8; HEADER_SIZE + NAME_OFFSET + 2];
        init[0] = PacketType::Init as u8;
        init[5..7].copy_from_slice(&((NAME_OFFSET + 2) as u16).to_be_bytes());
        let p = HEADER_SIZE;
        init[p] = ProtocolVersion::V1 as u8;
        init[p + SIZE_OFFSET..p + CHUNK_SIZE_OFFSET].copy_from_slice(&1400u64.to_be_bytes());
        init[p + CHUNK_SIZE_OFFSET..p + HASH_OFFSET]
            .copy_from_slice(&DEFAULT_CHUNK_SIZE.to_be_bytes());
        init[p + NAME_OFFSET] = b'd';
        client.send_to(&init, recv_addr).unwrap();

        let err = handle.join().unwrap().unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("idle timeout"), "got: {}", err);
    }

    #[test]
    fn serve_mode_resets_after_hash_mismatch() {
        let dir = tempdir().unwrap();
        let dst = dir.path().join("d.bin");
        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let dst_str = dst.to_str().unwrap().to_string();
        let config = RecvConfig {
            serve: true,
            linger_timeout: Duration::from_millis(200),
            reporter: &NullReporter,
            limits: RecvLimits::default(),
        };
        std::thread::spawn(move || {
            let _ = receive_loop(&recv_sock, Some(&dst_str), config);
        });

        // A complete transfer whose INIT declared a zero hash: the receiver
        // accepts every chunk, then fails the final integrity check.
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; MAX_UDP_PAYLOAD];
        let data = b"data";

        let mut init = vec![0u8; NAME_OFFSET + 1];
        init[0] = ProtocolVersion::V1 as u8;
        init[SIZE_OFFSET..CHUNK_SIZE_OFFSET].copy_from_slice(&(data.len() as u64).to_be_bytes());
        init[CHUNK_SIZE_OFFSET..HASH_OFFSET].copy_from_slice(&DEFAULT_CHUNK_SIZE.to_be_bytes());
        init[NAME_OFFSET] = b'd';
        send_packet(
            &client,
            recv_addr,
            &PacketHeader {
                packet_type: PacketType::Init,
                seq: 0,
                payload_len: init.len() as u16,
            },
            &init,
        )
        .unwrap();
        let (n, _) = client.recv_from(&mut buf).unwrap();
        assert!(decode_header(&buf[..n]).unwrap().packet_type == PacketType::Ack);

        send_packet(
            &client,
            recv_addr,
            &PacketHeader {
                packet_type: PacketType::Data,
                seq: 0,
                payload_len: data.len() as u16,
            },
            data,
        )
        .unwrap();
        send_control(&client, recv_addr, PacketType::Done, 1).unwrap();
        std::thread::sleep(Duration::from_millis(100));

        // The receiver must have reset instead of exiting: a well-formed
        // transfer right after must still land.
        let src = dir.path().join("s.bin");
        let want = vec![9u8; 3000];
        std::fs::write(&src, &want).unwrap();
        run_send(
            src.to_str().unwrap(),
            &recv_addr.to_string(),
            SendConfig {
                chunk_size: 1400,
                delay: None,
                version: ProtocolVersion::V1,
                reporter: &NullReporter,
                limits: SendLimits::default(),
            },
        )
        .unwrap();

        assert_eq!(std::fs::read(&dst).unwrap(), want);
        assert!(
            !sibling_temporary_path(&dst, &[0u8; SHA256_DIGEST_SIZE]).exists(),
            "abandoned transfer must not leave a .tmp behind"
        );
    }

    #[test]
    fn serve_mode_resets_after_idle_timeout() {
        let dir = tempdir().unwrap();
        let dst = dir.path().join("d.bin");
        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let dst_str = dst.to_str().unwrap().to_string();
        let config = RecvConfig {
            serve: true,
            linger_timeout: Duration::from_millis(200),
            reporter: &NullReporter,
            limits: RecvLimits {
                idle_timeout: Duration::from_millis(150),
                nack_holdoff: NACK_HOLDOFF,
                nack_size: None,
            },
        };
        std::thread::spawn(move || {
            let _ = receive_loop(&recv_sock, Some(&dst_str), config);
        });

        // Open a transfer, then go silent until the idle timer fires.
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let payload = make_init_payload(b"d");
        let mut init = vec![0u8; HEADER_SIZE + payload.len()];
        init[0] = PacketType::Init as u8;
        init[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        init[HEADER_SIZE..].copy_from_slice(&payload);
        client.send_to(&init, recv_addr).unwrap();
        std::thread::sleep(Duration::from_millis(400));

        let src = dir.path().join("s.bin");
        let want = vec![3u8; 2000];
        std::fs::write(&src, &want).unwrap();
        run_send(
            src.to_str().unwrap(),
            &recv_addr.to_string(),
            SendConfig {
                chunk_size: 1400,
                delay: None,
                version: ProtocolVersion::V1,
                reporter: &NullReporter,
                limits: SendLimits::default(),
            },
        )
        .unwrap();

        assert_eq!(std::fs::read(&dst).unwrap(), want);
    }

    // shutdown(SHUT_WR) kills only the write half of the socket: INIT still
    // arrives, but the ACK reply fails with EPIPE.
    fn kill_write_half(sock: &UdpSocket) {
        unsafe { libc::shutdown(sock.as_raw_fd(), libc::SHUT_WR) };
    }

    fn send_init(client: &UdpSocket, recv_addr: SocketAddr) {
        let payload = make_init_payload(b"d");
        let mut init = vec![0u8; HEADER_SIZE + payload.len()];
        init[0] = PacketType::Init as u8;
        init[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        init[HEADER_SIZE..].copy_from_slice(&payload);

        client.send_to(&init, recv_addr).unwrap();
    }

    #[test]
    fn serve_mode_survives_ack_send_error() {
        let dir = tempdir().unwrap();
        let dst_str = dir.path().join("d.bin").to_str().unwrap().to_string();
        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        kill_write_half(&recv_sock);
        let config = RecvConfig {
            serve: true,
            linger_timeout: Duration::from_millis(200),
            reporter: &NullReporter,
            limits: RecvLimits::default(),
        };
        let handle = std::thread::spawn(move || {
            let _ = receive_loop(&recv_sock, Some(&dst_str), config);
        });

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        send_init(&client, recv_addr);
        std::thread::sleep(Duration::from_millis(200));

        assert!(
            !handle.is_finished(),
            "serve loop must reset, not exit, when the ACK send fails"
        );
    }

    #[test]
    fn one_shot_receive_aborts_on_ack_send_error() {
        let dir = tempdir().unwrap();
        let dst = dir.path().join("d.bin");
        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        kill_write_half(&recv_sock);

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        send_init(&client, recv_addr);

        let config = RecvConfig {
            serve: false,
            linger_timeout: Duration::from_millis(200),
            reporter: &NullReporter,
            limits: RecvLimits::default(),
        };
        let err = receive_loop(&recv_sock, Some(dst.to_str().unwrap()), config).unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn done_nacks_start_the_reissue_clock() {
        let dir = tempdir().unwrap();
        let dst = dir.path().join("d.bin");
        let data = b"abcde";
        let chunk_size: u32 = 2;
        let total: u32 = (data.len() as u32).div_ceil(chunk_size);
        let hash: [u8; SHA256_DIGEST_SIZE] = Sha256::digest(data).into();

        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let dst_str = dst.to_str().unwrap().to_string();
        let config = RecvConfig {
            serve: false,
            linger_timeout: Duration::from_millis(200),
            reporter: &NullReporter,
            limits: RecvLimits {
                idle_timeout: Duration::from_secs(5),
                nack_holdoff: Duration::from_millis(50),
                nack_size: None,
            },
        };
        let handle = std::thread::spawn(move || receive_loop(&recv_sock, Some(&dst_str), config));

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; MAX_UDP_PAYLOAD];

        let mut init = vec![0u8; NAME_OFFSET + 1];
        init[0] = ProtocolVersion::V1 as u8;
        init[SIZE_OFFSET..CHUNK_SIZE_OFFSET].copy_from_slice(&(data.len() as u64).to_be_bytes());
        init[CHUNK_SIZE_OFFSET..HASH_OFFSET].copy_from_slice(&chunk_size.to_be_bytes());
        init[HASH_OFFSET..HASH_OFFSET + SHA256_DIGEST_SIZE].copy_from_slice(&hash);
        init[NAME_OFFSET] = b'd';
        send_packet(
            &client,
            recv_addr,
            &PacketHeader {
                packet_type: PacketType::Init,
                seq: 0,
                payload_len: init.len() as u16,
            },
            &init,
        )
        .unwrap();
        let (n, _) = client.recv_from(&mut buf).unwrap();
        assert!(decode_header(&buf[..n]).unwrap().packet_type == PacketType::Ack);

        let send_data = |seq: u32| {
            let start = seq as usize * chunk_size as usize;
            let end = (start + chunk_size as usize).min(data.len());
            send_packet(
                &client,
                recv_addr,
                &PacketHeader {
                    packet_type: PacketType::Data,
                    seq,
                    payload_len: (end - start) as u16,
                },
                &data[start..end],
            )
            .unwrap();
        };

        // Leave a gap at seq 1 and declare DONE before the holdoff elapses,
        // so the DONE-triggered NACK is the first one out.
        send_data(0);
        send_data(2);
        send_control(&client, recv_addr, PacketType::Done, total).unwrap();

        let (n, _) = client.recv_from(&mut buf).unwrap();
        assert!(decode_header(&buf[..n]).unwrap().packet_type == PacketType::Nack);

        // The gap clock (holdoff 50 ms) must not re-NACK right after the
        // DONE-triggered batch; the next reissue is a full interval away.
        client
            .set_read_timeout(Some(Duration::from_millis(400)))
            .unwrap();
        let duplicate = client.recv_from(&mut buf);
        assert!(
            duplicate.is_err(),
            "expected silence after the DONE-triggered NACK, got a duplicate"
        );

        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        send_data(1);
        send_control(&client, recv_addr, PacketType::Done, total).unwrap();

        loop {
            let (n, _) = client.recv_from(&mut buf).unwrap();
            if decode_header(&buf[..n]).unwrap().packet_type == PacketType::Fin {
                break;
            }
        }

        handle.join().unwrap().unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), data);
    }

    #[test]
    fn streaming_nack_requests_gap_before_done() {
        let dir = tempdir().unwrap();
        let dst = dir.path().join("d.bin");
        let data = b"abcdefg";
        let chunk_size: u32 = 2;
        let total: u32 = (data.len() as u32).div_ceil(chunk_size);
        let hash: [u8; SHA256_DIGEST_SIZE] = Sha256::digest(data).into();

        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let dst_str = dst.to_str().unwrap().to_string();
        let config = RecvConfig {
            serve: false,
            linger_timeout: Duration::from_millis(200),
            reporter: &NullReporter,
            limits: RecvLimits {
                idle_timeout: Duration::from_secs(5),
                nack_holdoff: Duration::from_millis(10),
                nack_size: None,
            },
        };
        let handle = std::thread::spawn(move || receive_loop(&recv_sock, Some(&dst_str), config));

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; MAX_UDP_PAYLOAD];

        let mut init = vec![0u8; NAME_OFFSET + 1];
        init[0] = ProtocolVersion::V1 as u8;
        init[SIZE_OFFSET..CHUNK_SIZE_OFFSET].copy_from_slice(&(data.len() as u64).to_be_bytes());
        init[CHUNK_SIZE_OFFSET..HASH_OFFSET].copy_from_slice(&chunk_size.to_be_bytes());
        init[HASH_OFFSET..HASH_OFFSET + SHA256_DIGEST_SIZE].copy_from_slice(&hash);
        init[NAME_OFFSET] = b'd';
        send_packet(
            &client,
            recv_addr,
            &PacketHeader {
                packet_type: PacketType::Init,
                seq: 0,
                payload_len: init.len() as u16,
            },
            &init,
        )
        .unwrap();

        let (n, _) = client.recv_from(&mut buf).unwrap();
        assert!(decode_header(&buf[..n]).unwrap().packet_type == PacketType::Ack);

        let send_data = |seq: u32| {
            let start = seq as usize * chunk_size as usize;
            let end = (start + chunk_size as usize).min(data.len());
            send_packet(
                &client,
                recv_addr,
                &PacketHeader {
                    packet_type: PacketType::Data,
                    seq,
                    payload_len: (end - start) as u16,
                },
                &data[start..end],
            )
            .unwrap();
        };

        send_data(0);
        send_data(1);
        send_data(3);

        let (n, _) = client.recv_from(&mut buf).unwrap();
        let header = decode_header(&buf[..n]).unwrap();
        assert!(header.packet_type == PacketType::Nack);

        let nacked: Vec<u32> = (0..header.seq as usize)
            .map(|i| {
                let off = HEADER_SIZE + i * SEQUENCE_BYTES;
                u32::from_be_bytes(buf[off..off + SEQUENCE_BYTES].try_into().unwrap())
            })
            .collect();
        assert_eq!(
            nacked,
            vec![2],
            "streaming NACK should ask only for the open gap"
        );

        send_data(2);
        send_control(&client, recv_addr, PacketType::Done, total).unwrap();

        loop {
            let (n, _) = client.recv_from(&mut buf).unwrap();
            if decode_header(&buf[..n]).unwrap().packet_type == PacketType::Fin {
                break;
            }
        }

        handle.join().unwrap().unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), data);
    }

    const SPOOFED_CHUNK_COUNT: u32 = 100_000;

    fn spawn_short_lived_receiver(
        dir: &Path,
        nack_size: Option<u32>,
    ) -> (SocketAddr, std::thread::JoinHandle<io::Result<()>>) {
        let dst_str = dir.join("d.bin").to_str().unwrap().to_string();
        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let recv_addr = recv_sock.local_addr().unwrap();
        let config = RecvConfig {
            serve: false,
            linger_timeout: Duration::from_millis(200),
            reporter: &NullReporter,
            limits: RecvLimits {
                idle_timeout: Duration::from_secs(1),
                nack_holdoff: Duration::from_millis(10),
                nack_size,
            },
        };
        let handle = std::thread::spawn(move || receive_loop(&recv_sock, Some(&dst_str), config));

        (recv_addr, handle)
    }

    fn send_one_byte_chunk_init(client: &UdpSocket, recv_addr: SocketAddr) -> usize {
        send_hashless_init(client, recv_addr, u64::from(SPOOFED_CHUNK_COUNT), 1)
    }

    fn send_hashless_init(
        client: &UdpSocket,
        recv_addr: SocketAddr,
        size: u64,
        chunk_size: u32,
    ) -> usize {
        let mut init = vec![0u8; NAME_OFFSET + 1];
        init[0] = ProtocolVersion::V1 as u8;
        init[SIZE_OFFSET..CHUNK_SIZE_OFFSET].copy_from_slice(&size.to_be_bytes());
        init[CHUNK_SIZE_OFFSET..HASH_OFFSET].copy_from_slice(&chunk_size.to_be_bytes());
        init[NAME_OFFSET] = b'd';
        send_packet(
            client,
            recv_addr,
            &PacketHeader {
                packet_type: PacketType::Init,
                seq: 0,
                payload_len: init.len() as u16,
            },
            &init,
        )
        .unwrap();

        let mut buf = [0u8; MAX_UDP_PAYLOAD];
        let (n, _) = client.recv_from(&mut buf).unwrap();
        assert!(decode_header(&buf[..n]).unwrap().packet_type == PacketType::Ack);

        HEADER_SIZE + init.len()
    }

    fn drain_nack_bytes(client: &UdpSocket) -> usize {
        let mut buf = [0u8; MAX_UDP_PAYLOAD];
        let mut nack_bytes = 0;

        while let Ok((n, _)) = client.recv_from(&mut buf) {
            if decode_header(&buf[..n]).unwrap().packet_type == PacketType::Nack {
                nack_bytes += n;
            }
        }

        nack_bytes
    }

    #[test]
    fn done_nacks_stay_within_the_amplification_limit() {
        let dir = tempdir().unwrap();
        let (recv_addr, handle) = spawn_short_lived_receiver(dir.path(), None);
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();

        let mut sent_bytes = send_one_byte_chunk_init(&client, recv_addr);
        send_control(&client, recv_addr, PacketType::Done, SPOOFED_CHUNK_COUNT).unwrap();
        sent_bytes += HEADER_SIZE;

        let first_round = drain_nack_bytes(&client);
        let single_nack_packet_size = HEADER_SIZE + SEQUENCE_BYTES;
        let affordable_packets = sent_bytes * NACK_AMPLIFICATION_LIMIT / single_nack_packet_size;
        assert_eq!(first_round, affordable_packets * single_nack_packet_size);

        send_control(&client, recv_addr, PacketType::Done, SPOOFED_CHUNK_COUNT).unwrap();
        sent_bytes += HEADER_SIZE;

        let second_round = drain_nack_bytes(&client);
        assert!(second_round > 0, "more received bytes must buy more NACKs");
        assert!(first_round + second_round <= sent_bytes * NACK_AMPLIFICATION_LIMIT);

        let err = handle.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn nack_packets_are_no_larger_than_a_data_packet() {
        const CHUNK_SIZE: u32 = 8;
        const CHUNK_COUNT: u32 = 5;

        let dir = tempdir().unwrap();
        let (recv_addr, handle) = spawn_short_lived_receiver(dir.path(), None);
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();

        send_hashless_init(
            &client,
            recv_addr,
            u64::from(CHUNK_SIZE * CHUNK_COUNT),
            CHUNK_SIZE,
        );
        send_control(&client, recv_addr, PacketType::Done, CHUNK_COUNT).unwrap();

        let mut buf = [0u8; MAX_UDP_PAYLOAD];
        let mut nacked = Vec::new();
        let mut packets = 0;

        while let Ok((n, _)) = client.recv_from(&mut buf) {
            let header = decode_header(&buf[..n]).unwrap();
            assert!(header.packet_type == PacketType::Nack);
            assert!(n <= HEADER_SIZE + CHUNK_SIZE as usize);

            decode_nack_payload(header.seq as usize, &buf[HEADER_SIZE..n], &mut nacked);
            packets += 1;
        }

        assert_eq!(nacked, (0..CHUNK_COUNT).collect::<Vec<u32>>());
        assert_eq!(packets, 3);

        let err = handle.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn configured_nack_size_overrides_the_chunk_size() {
        const CHUNK_SIZE: u32 = 2;
        const CHUNK_COUNT: u32 = 5;
        const NACK_SIZE: u32 = 12;

        let dir = tempdir().unwrap();
        let (recv_addr, handle) = spawn_short_lived_receiver(dir.path(), Some(NACK_SIZE));
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();

        send_hashless_init(
            &client,
            recv_addr,
            u64::from(CHUNK_SIZE * CHUNK_COUNT),
            CHUNK_SIZE,
        );
        send_control(&client, recv_addr, PacketType::Done, CHUNK_COUNT).unwrap();

        let mut buf = [0u8; MAX_UDP_PAYLOAD];
        let mut packet_sizes = Vec::new();

        while let Ok((n, _)) = client.recv_from(&mut buf) {
            assert!(decode_header(&buf[..n]).unwrap().packet_type == PacketType::Nack);
            packet_sizes.push(n);
        }

        let full_packet = HEADER_SIZE + NACK_SIZE as usize;
        let last_packet = HEADER_SIZE + 2 * SEQUENCE_BYTES;
        assert_eq!(packet_sizes, vec![full_packet, last_packet]);

        let err = handle.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn receive_loop_rejects_an_out_of_range_nack_size() {
        let dir = tempdir().unwrap();
        let (_, handle) = spawn_short_lived_receiver(dir.path(), Some(MAX_CHUNK_SIZE + 1));

        let err = handle.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn gap_nacks_stay_within_the_amplification_limit() {
        let dir = tempdir().unwrap();
        let (recv_addr, handle) = spawn_short_lived_receiver(dir.path(), None);
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();

        let mut sent_bytes = send_one_byte_chunk_init(&client, recv_addr);
        send_packet(
            &client,
            recv_addr,
            &PacketHeader {
                packet_type: PacketType::Data,
                seq: SPOOFED_CHUNK_COUNT - 1,
                payload_len: 1,
            },
            &[0u8],
        )
        .unwrap();
        sent_bytes += HEADER_SIZE + 1;

        let nack_bytes = drain_nack_bytes(&client);
        assert!(nack_bytes > 0, "the gap below the frontier must be NACKed");
        assert!(nack_bytes <= sent_bytes * NACK_AMPLIFICATION_LIMIT);

        let err = handle.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn gap_is_nacked_while_packets_keep_arriving() {
        let dir = tempdir().unwrap();
        let (recv_addr, handle) = spawn_short_lived_receiver(dir.path(), None);
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        send_one_byte_chunk_init(&client, recv_addr);
        client.set_nonblocking(true).unwrap();

        let mut buf = [0u8; MAX_UDP_PAYLOAD];
        let mut nacked_mid_blast = false;
        let blast_end = Instant::now() + Duration::from_millis(500);

        while Instant::now() < blast_end && !nacked_mid_blast {
            send_packet(
                &client,
                recv_addr,
                &PacketHeader {
                    packet_type: PacketType::Data,
                    seq: 1,
                    payload_len: 1,
                },
                &[0u8],
            )
            .unwrap();
            std::thread::sleep(Duration::from_micros(200));

            nacked_mid_blast = client.recv_from(&mut buf).is_ok_and(|(n, _)| {
                decode_header(&buf[..n]).unwrap().packet_type == PacketType::Nack
            });
        }

        assert!(
            nacked_mid_blast,
            "a steady packet stream must not postpone the gap NACK"
        );

        let err = handle.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn keepalive_acks_flow_only_while_the_work_runs() {
        let recv_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_addr = client.local_addr().unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        let result = with_keepalive(&recv_sock, client_addr, Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_millis(180));
            7
        });
        assert_eq!(result, 7);

        let mut buf = [0u8; MAX_UDP_PAYLOAD];
        let mut acks = 0;
        while let Ok((n, _)) = client.recv_from(&mut buf) {
            assert!(decode_header(&buf[..n]).unwrap().packet_type == PacketType::Ack);
            acks += 1;
        }

        assert!(
            (1..=3).contains(&acks),
            "expected up to one ACK per 50 ms of a 180 ms job, got {acks}"
        );
    }

    #[test]
    fn listening_socket_accepts_ipv4_senders() {
        let sock = bind_listening_socket(0).unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        assert!(!socket2::SockRef::from(&sock).only_v6().unwrap());

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.send_to(b"ping", ("127.0.0.1", port)).unwrap();

        let mut buf = [0u8; 8];
        let (n, _) = sock.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
    }

    #[test]
    fn only_a_missing_ipv6_stack_falls_back_to_ipv4() {
        let unavailable = io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
        assert!(ipv6_is_unavailable(&unavailable));

        for errno in [libc::EADDRINUSE, libc::EACCES] {
            assert!(!ipv6_is_unavailable(&io::Error::from_raw_os_error(errno)));
        }
    }
}
