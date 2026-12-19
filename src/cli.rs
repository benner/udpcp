// SPDX-FileCopyrightText: 2026 Nerijus Bendžiūnas
// SPDX-License-Identifier: MIT

use std::io;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use udpcp::{
    DEFAULT_LINGER_SECONDS, ProtocolVersion, RecvConfig, RecvLimits, SendConfig, SendLimits,
    TransferReporter, largest_chunk_size_for, packet_delay, run_receive, run_send,
    validate_chunk_size, validate_nack_size,
};

use crate::bandwidth::Bandwidth;
use crate::chunk_choice::ChunkChoice;
use crate::jsonl_reporter::JsonlReporter;
use crate::text_reporter::TextReporter;

const DEFAULT_BANDWIDTH: Bandwidth = Bandwidth::from_kib_per_second(512);

fn make_reporter(jsonl: bool, progress: bool) -> Box<dyn TransferReporter> {
    if jsonl {
        Box::new(JsonlReporter::new(progress))
    } else {
        Box::new(TextReporter::new(progress))
    }
}

#[derive(Parser)]
#[command(name = "udpcp", about = "UDP file copy — blast-and-NACK protocol")]
pub struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Send a file to a remote receiver
    Send {
        file: String,
        target: String,
        #[command(flatten)]
        args: SendArgs,
    },

    /// Receive a file on a local port
    Recv {
        port: u16,
        outfile: Option<String>,
        #[command(flatten)]
        args: RecvArgs,
    },
}

#[derive(Args)]
struct SendArgs {
    /// Bandwidth limit, e.g. 512, 10MiB/s or 100Mbps (bare number = KiB/s, 0 = unlimited)
    #[arg(long, value_name = "RATE", default_value_t = DEFAULT_BANDWIDTH)]
    bw: Bandwidth,

    /// Chunk size in bytes (1–65500; max 65468 with --verify), `auto` to fit
    /// the route MTU up to 1400, or `max` to fill the route MTU
    #[arg(long, value_name = "BYTES", default_value_t = ChunkChoice::Auto)]
    chunk: ChunkChoice,

    /// Show transfer progress bar
    #[arg(long)]
    progress: bool,

    /// Emit one JSON object per line (JSON Lines) instead of human output
    #[arg(long)]
    jsonl: bool,

    /// Prepend SHA-256 to each DATA chunk so the receiver can detect and
    /// retransmit corrupt packets (protocol v2)
    #[arg(long)]
    verify: bool,

    /// INIT handshake attempts before giving up
    #[arg(long, value_name = "COUNT", default_value_t = SendLimits::default().handshake_attempts)]
    handshake_attempts: usize,

    /// Blast/NACK passes before giving up
    #[arg(long, value_name = "COUNT", default_value_t = SendLimits::default().retransmit_passes)]
    retransmit_passes: usize,

    /// Per-attempt wait for ACK/feedback
    #[arg(long, value_name = "DURATION", default_value_t = SendLimits::default().retransmit_timeout.into())]
    retransmit_timeout: humantime::Duration,

    /// Extra wait after the first NACK to batch more
    #[arg(long, value_name = "DURATION", default_value_t = SendLimits::default().nack_collection_timeout.into())]
    nack_timeout: humantime::Duration,

    /// Longest wait for the receiver to verify the file after the last chunk
    #[arg(long, value_name = "DURATION", default_value_t = SendLimits::default().verify_timeout.into())]
    verify_timeout: humantime::Duration,
}

#[derive(Args)]
struct RecvArgs {
    /// Show transfer progress bar
    #[arg(long)]
    progress: bool,

    /// Emit one JSON object per line (JSON Lines) instead of human output
    #[arg(long)]
    jsonl: bool,

    /// Keep listening after each transfer completes
    #[arg(long)]
    serve: bool,

    /// Re-send FIN after transfer in case the sender missed it
    #[arg(long, value_name = "DURATION", default_value_t = Duration::from_secs(DEFAULT_LINGER_SECONDS).into())]
    linger: humantime::Duration,

    /// Wait for the next packet before declaring the sender gone
    #[arg(long, value_name = "DURATION", default_value_t = RecvLimits::default().idle_timeout.into())]
    idle_timeout: humantime::Duration,

    /// Gap persistence before it is NACKed, to absorb reordering
    #[arg(long, value_name = "DURATION", default_value_t = RecvLimits::default().nack_holdoff.into())]
    nack_holdoff: humantime::Duration,

    /// NACK list bytes per packet (4–65500) [default: the sender's chunk size]
    #[arg(long, value_name = "BYTES", value_parser = parse_nack_size)]
    nack_size: Option<u32>,
}

fn parse_nack_size(value: &str) -> Result<u32, String> {
    let nack_size = value.parse().map_err(|e| format!("{e}"))?;
    validate_nack_size(nack_size)?;

    Ok(nack_size)
}

impl SendArgs {
    fn chunk_size(&self, target: &str) -> u32 {
        let largest_fitting = self
            .chunk
            .needs_route_mtu()
            .then(|| largest_chunk_size_for(target, ProtocolVersion::for_verify(self.verify)))
            .flatten();

        self.chunk.resolve(largest_fitting)
    }

    fn into_config(self, chunk_size: u32, reporter: &dyn TransferReporter) -> SendConfig<'_> {
        SendConfig {
            chunk_size,
            delay: packet_delay(self.bw.bytes_per_second(), chunk_size),
            version: ProtocolVersion::for_verify(self.verify),
            reporter,
            limits: SendLimits {
                handshake_attempts: self.handshake_attempts,
                retransmit_passes: self.retransmit_passes,
                retransmit_timeout: self.retransmit_timeout.into(),
                nack_collection_timeout: self.nack_timeout.into(),
                verify_timeout: self.verify_timeout.into(),
            },
        }
    }
}

impl RecvArgs {
    fn into_config(self, reporter: &dyn TransferReporter) -> RecvConfig<'_> {
        RecvConfig {
            serve: self.serve,
            linger_timeout: self.linger.into(),
            reporter,
            limits: RecvLimits {
                idle_timeout: self.idle_timeout.into(),
                nack_holdoff: self.nack_holdoff.into(),
                nack_size: self.nack_size,
            },
        }
    }
}

impl Cli {
    /// Validate the parsed arguments and dispatch to the matching transfer.
    pub fn run(self) -> io::Result<()> {
        match self.cmd {
            Cmd::Send { file, target, args } => {
                // Guard the chunk size before `into_config` runs `packet_delay`,
                // which divides by it.
                let chunk_size = args.chunk_size(&target);
                validate_chunk_size(chunk_size, ProtocolVersion::for_verify(args.verify))
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

                let reporter = make_reporter(args.jsonl, args.progress);
                run_send(
                    &file,
                    &target,
                    args.into_config(chunk_size, reporter.as_ref()),
                )
            }
            Cmd::Recv {
                port,
                outfile,
                args,
            } => {
                let reporter = make_reporter(args.jsonl, args.progress);
                run_receive(
                    port,
                    outfile.as_deref(),
                    args.into_config(reporter.as_ref()),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use udpcp::DEFAULT_CHUNK_SIZE;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn send_flags_map_to_limits() {
        let cli = Cli::try_parse_from([
            "udpcp",
            "send",
            "file.bin",
            "host:9999",
            "--handshake-attempts",
            "9",
            "--retransmit-passes",
            "4",
            "--retransmit-timeout",
            "250ms",
            "--nack-timeout",
            "30ms",
            "--verify-timeout",
            "2h",
        ])
        .unwrap();

        match cli.cmd {
            Cmd::Send { args, .. } => {
                assert_eq!(args.handshake_attempts, 9);
                assert_eq!(args.retransmit_passes, 4);
                assert_eq!(*args.retransmit_timeout, Duration::from_millis(250));
                assert_eq!(*args.nack_timeout, Duration::from_millis(30));
                assert_eq!(*args.verify_timeout, Duration::from_secs(2 * 60 * 60));
            }
            Cmd::Recv { .. } => panic!("expected send subcommand"),
        }
    }

    fn send_bandwidth(arguments: &[&str]) -> u64 {
        let cli =
            Cli::try_parse_from([&["udpcp", "send", "file.bin", "host:9999"], arguments].concat())
                .unwrap();

        match cli.cmd {
            Cmd::Send { args, .. } => args.bw.bytes_per_second(),
            Cmd::Recv { .. } => panic!("expected send subcommand"),
        }
    }

    #[test]
    fn send_bw_accepts_units_and_keeps_bare_numbers_as_kib() {
        assert_eq!(send_bandwidth(&[]), 512 * 1024);
        assert_eq!(send_bandwidth(&["--bw", "16"]), 16 * 1024);
        assert_eq!(send_bandwidth(&["--bw", "10MiB/s"]), 10 * 1024 * 1024);
        assert_eq!(send_bandwidth(&["--bw", "100Mbps"]), 12_500_000);
        assert_eq!(send_bandwidth(&["--bw", "0"]), 0);
    }

    #[test]
    fn send_bw_rejects_an_ambiguous_unit() {
        let result = Cli::try_parse_from(["udpcp", "send", "f", "h:1", "--bw", "10M"]);

        assert!(result.is_err());
    }

    fn send_arguments(arguments: &[&str]) -> SendArgs {
        let cli =
            Cli::try_parse_from([&["udpcp", "send", "file.bin", "host:9999"], arguments].concat())
                .unwrap();

        match cli.cmd {
            Cmd::Send { args, .. } => args,
            Cmd::Recv { .. } => panic!("expected send subcommand"),
        }
    }

    #[test]
    fn send_chunk_is_picked_automatically_unless_set() {
        assert_eq!(send_arguments(&[]).chunk, ChunkChoice::Auto);
        assert_eq!(
            send_arguments(&[]).chunk_size("not a target"),
            DEFAULT_CHUNK_SIZE
        );
        assert_eq!(
            send_arguments(&["--chunk", "980"]).chunk_size("not a target"),
            980
        );
        assert_eq!(send_arguments(&["--chunk", "max"]).chunk, ChunkChoice::Max);
    }

    #[test]
    fn send_flags_default_to_module_constants() {
        let cli = Cli::try_parse_from(["udpcp", "send", "file.bin", "host:9999"]).unwrap();
        let defaults = SendLimits::default();

        match cli.cmd {
            Cmd::Send { args, .. } => {
                assert_eq!(args.handshake_attempts, defaults.handshake_attempts);
                assert_eq!(args.retransmit_passes, defaults.retransmit_passes);
                assert_eq!(*args.retransmit_timeout, defaults.retransmit_timeout);
                assert_eq!(*args.nack_timeout, defaults.nack_collection_timeout);
                assert_eq!(*args.verify_timeout, defaults.verify_timeout);
            }
            Cmd::Recv { .. } => panic!("expected send subcommand"),
        }
    }

    #[test]
    fn recv_idle_timeout_defaults_to_module_constant() {
        let cli = Cli::try_parse_from(["udpcp", "recv", "9999"]).unwrap();

        match cli.cmd {
            Cmd::Recv { args, .. } => {
                assert_eq!(*args.idle_timeout, RecvLimits::default().idle_timeout);
            }
            Cmd::Send { .. } => panic!("expected recv subcommand"),
        }
    }

    #[test]
    fn recv_nack_size_follows_the_sender_unless_set() {
        let nack_size_of = |extra: &[&str]| {
            let cli = Cli::try_parse_from([&["udpcp", "recv", "9999"], extra].concat()).unwrap();

            match cli.cmd {
                Cmd::Recv { args, .. } => args.into_config(&udpcp::NullReporter).limits.nack_size,
                Cmd::Send { .. } => panic!("expected recv subcommand"),
            }
        };

        assert_eq!(nack_size_of(&[]), None);
        assert_eq!(nack_size_of(&["--nack-size", "980"]), Some(980));
    }

    #[test]
    fn recv_rejects_out_of_range_nack_size() {
        assert!(Cli::try_parse_from(["udpcp", "recv", "9999", "--nack-size", "3"]).is_err());
        assert!(Cli::try_parse_from(["udpcp", "recv", "9999", "--nack-size", "65501"]).is_err());
        assert!(Cli::try_parse_from(["udpcp", "recv", "9999", "--nack-size", "abc"]).is_err());
    }

    #[test]
    fn recv_rejects_non_port_values() {
        assert!(Cli::try_parse_from(["udpcp", "recv", "70000"]).is_err());
        assert!(Cli::try_parse_from(["udpcp", "recv", "abc"]).is_err());
    }

    #[test]
    fn send_subcommand_parses_positionals() {
        let cli = Cli::try_parse_from(["udpcp", "send", "file.bin", "host:9999"]).unwrap();

        match cli.cmd {
            Cmd::Send { file, target, .. } => {
                assert_eq!(file, "file.bin");
                assert_eq!(target, "host:9999");
            }
            Cmd::Recv { .. } => panic!("expected send subcommand"),
        }
    }
}
