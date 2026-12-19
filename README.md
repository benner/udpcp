# udpcp

[![lint](https://github.com/benner/udpcp/actions/workflows/lint.yml/badge.svg)](https://github.com/benner/udpcp/actions/workflows/lint.yml)
[![test](https://github.com/benner/udpcp/actions/workflows/test.yml/badge.svg)](https://github.com/benner/udpcp/actions/workflows/test.yml)
[![integration](https://github.com/benner/udpcp/actions/workflows/integration.yml/badge.svg)](https://github.com/benner/udpcp/actions/workflows/integration.yml)

UDP file copy — blast-and-NACK protocol with SHA-256 end-to-end integrity.

The sender blasts every chunk over UDP without waiting for per-chunk
acknowledgements; the receiver reports only what it missed; missing chunks are
retransmitted in later passes until an end-to-end SHA-256 check passes. This
helps on lossy or high-latency links where TCP's per-ack round-trips limit
throughput.

Written in Rust with a clap-based CLI; ships static musl binaries and Debian
packages for x86\_64 and aarch64 Linux.

## Architecture

```mermaid
---
config:
  themeVariables:
    lineColor: "#768390"
---
graph TB
    subgraph Sender
        F[File] --> H[SHA-256]
        H --> B[Chunk blaster]
    end
    subgraph Receiver
        A[Chunk assembler] --> V[SHA-256 verify]
        V --> O[Output file]
    end
    B -->|"DATA (UDP)"| A
    A -->|"ACK / NACK / FIN (UDP)"| B
```

## Protocol

### Packet flow

```mermaid
---
config:
  themeVariables:
    actorLineColor: "#768390"
    signalColor: "#768390"
    signalTextColor: "#768390"
    loopTextColor: "#768390"
    labelBoxBorderColor: "#768390"
---
sequenceDiagram
    participant S as Sender
    participant R as Receiver

    S->>R: INIT (version | size | chunk_sz | sha256 | name)
    R->>S: ACK

    loop blast pass (max 60)
        S->>R: DATA(0) · DATA(1) · … · DATA(N−1)
        S->>R: DONE(total=N)
        alt chunks missing
            R->>S: NACK(missing seq list)
        else all received
            Note over R: SHA-256 verify → atomic write
            R-->>S: ACK every 1 s while verifying
            R->>S: FIN
            S->>R: FIN_ACK
        end
    end

    Note over R: linger exits on FIN_ACK, else re-FIN per DONE up to 15 s idle
    opt --serve
        Note over R: reset → await next sender
    end
```

### Sender states

```mermaid
---
config:
  themeVariables:
    lineColor: "#768390"
---
stateDiagram-v2
    [*] --> Handshake
    Handshake --> Blasting : ACK received
    Handshake --> [*] : 60 × 3 s timeout
    Blasting --> Blasting : NACK drained mid-blast → requeue
    Blasting --> Feedback : queue drained → DONE sent
    Feedback --> Blasting : NACK — retransmit missing chunks
    Feedback --> Feedback : ACK — receiver is verifying, keep waiting
    Feedback --> [*] : still verifying after --verify-timeout
    Feedback --> [*] : FIN received ✓
    Feedback --> [*] : 60 passes exhausted
```

### Receiver states

```mermaid
---
config:
  themeVariables:
    lineColor: "#768390"
---
stateDiagram-v2
    [*] --> Waiting
    Waiting --> Receiving : valid INIT
    Receiving --> Receiving : DATA stored, gaps → NACK
    Receiving --> Linger : complete → FIN sent
    Receiving --> [*] : failed
    Receiving --> Waiting : failed [--serve]
    Linger --> Linger : DONE → re-FIN
    Linger --> [*] : FIN_ACK or idle
    Linger --> Waiting : same [--serve]
```

- **gaps → NACK**: a gap is NACKed once it has persisted past
  `--nack-holdoff`, and again on a `DONE` while chunks are still missing.
- **complete → FIN sent**: a `DONE` with every chunk stored; the file passes
  the SHA-256 check before `FIN` goes out.
- **failed**: 30 s idle, a write or send error, or a SHA-256 mismatch.
- **DONE → re-FIN**: a repeated `DONE` means the `FIN` was lost, so it is
  sent again and the linger window restarts.
- **FIN_ACK or idle**: linger ends on `FIN_ACK`, or after 15 s without a
  `DONE`.

### Wire format

All packets share a 7-byte header:

| Offset | Field | Size | Notes |
| ------ | ----- | ---- | ----- |
| 0 | `typ` | 1 B | Packet type (1–7) |
| 1–4 | `seq` | 4 B | Chunk index or chunk count (big-endian) |
| 5–6 | `pay_len` | 2 B | Payload length in bytes (big-endian) |

Packet types:

| Value | Name | Direction | `seq` | Payload |
| ----- | ---- | --------- | ----- | ------- |
| 1 | `INIT` | S → R | 0 | File metadata (see below) |
| 2 | `ACK` | R → S | 0 | — (answers `INIT`; repeated every 1 s while verifying) |
| 3 | `DATA` | S → R | chunk index | Chunk bytes |
| 4 | `DONE` | S → R | total chunks | — |
| 5 | `NACK` | R → S | missing count | Missing chunk indices (4 B BE each) |
| 6 | `FIN` | R → S | 0 | — |
| 7 | `FIN_ACK` | S → R | 0 | — |

`INIT` payload layout:

| Offset | Field | Size | Notes |
| ------ | ----- | ---- | ----- |
| 0 | `version` | 1 B | Protocol version — `1`, or `2` with `--verify` |
| 1–8 | `size` | 8 B | File size in bytes (big-endian) |
| 9–12 | `chunk_sz` | 4 B | Chunk size in bytes (big-endian) |
| 13–44 | `hash` | 32 B | SHA-256 of the complete file |
| 45+ | `name` | var | Original filename, NUL-terminated UTF-8 |

The receiver learns the chunk size from `INIT` and adapts; the `--chunk` flag
is sender-only. The output file is written atomically via a hidden temporary
file in the same directory, `.udpcp-<hash>.tmp`, where `<hash>` is the first 16
hex digits of the file's SHA-256. It is renamed to the final name only after
SHA-256 verification succeeds. A receiver that is killed outright (`SIGKILL`,
power loss) can leave this file behind; receiving the same file again reuses
it.

## Quick start

```sh
# from repo root
cargo build --release
# binary: target/release/udpcp

# receiver
./target/release/udpcp recv 9000

# sender
./target/release/udpcp send archive.tar.gz 203.0.113.10:9000
```

## CLI reference

```text
udpcp send <file> <host:port> [send flags]
udpcp recv <port> [outfile] [recv flags]
```

Every flag belongs to the subcommand it affects and goes after it, e.g.
`udpcp send --chunk 980 file host:9000` or `udpcp recv 9000 --serve`.

Where `recv` saves the file depends on `outfile`:

| `outfile` | Saved as |
| --------- | -------- |
| not given | the sender's file name, in the working directory |
| an existing directory | the sender's file name, inside that directory |
| anything else | exactly that path |

An empty `outfile`, or one that ends in `/` without being an existing
directory, is refused before the receiver starts listening.

`recv` listens on all addresses, IPv4 and IPv6, whatever
`net.ipv6.bindv6only` says. On a host without IPv6 it listens on IPv4 only.

`send` flags:

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--bw` | 512KiB/s | Throttle, as a rate with a unit (see below); 0 = unlimited |
| `--chunk` | auto | File bytes per `DATA` packet (1–65500), `auto` or `max`; see [MTU tuning](#mtu-tuning) |
| `--progress` | off | Print live progress during transfer |
| `--jsonl` | off | Emit one JSON object per line instead of human output |
| `--verify` | off | Prepend SHA-256 to each chunk so the receiver can detect corruption (protocol v2) |
| `--handshake-attempts` | 60 | INIT attempts before giving up |
| `--retransmit-passes` | 60 | Blast/NACK passes before giving up |
| `--retransmit-timeout` | 3s | Per-attempt wait for ACK/feedback |
| `--nack-timeout` | 500ms | Extra wait after first NACK to batch more |
| `--verify-timeout` | 10m | Longest wait for the receiver to verify the file after the last chunk |

`--bw` takes a number and an optional unit; upper and lower case both work:

| Unit | Meaning | Example |
| ---- | ------- | ------- |
| none | KiB per second | `--bw 512` |
| `B`, `KiB`, `MiB`, `GiB` | bytes per second, steps of 1024 | `--bw 10MiB/s` |
| `KB`, `MB`, `GB` | bytes per second, steps of 1000 | `--bw 10MB/s` |
| `bps`, `Kbps`, `Mbps`, `Gbps` | bits per second, steps of 1000 | `--bw 100Mbps` |

The `/s` after a byte unit is optional, and fractions such as `1.5MiB/s` are
accepted. A bare `K`, `M` or `G` is refused, because it does not say whether
it means 1000 or 1024.

`recv` flags:

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `--progress` | off | Print live progress during transfer |
| `--jsonl` | off | Emit one JSON object per line instead of human output |
| `--serve` | off | Loop after each transfer |
| `--linger` | 15s | How long to re-send FIN after transfer |
| `--idle-timeout` | 30s | How long to wait for the next packet before declaring the sender gone |
| `--nack-holdoff` | 20ms | How long a gap may persist before it is NACKed, to absorb reordering |
| `--nack-size` | sender's chunk size | Bytes of missing-chunk list per NACK packet (4–65500), counted like `--chunk` |

Duration flags accept a unit suffix (`20ms`, `3s`, `2m`); a bare number is
rejected. Raise `--idle-timeout` when a bandwidth-limited sender may pause
longer than 30 s between passes.

With `--jsonl`, status is emitted as [JSON Lines](https://jsonlines.org) on
stdout — one object per line, each tagged with an `"event"` field
(`sending`/`receiving`/`completed`/`saved`/`bad_init`/…) — for piping into `jq`
or a monitoring tool. Like the human output, `--progress` controls the noisier
events: adding it includes `progress` (throttled to one line per whole percent),
`pass`, and `missing`.

When a transfer finishes, the sender prints how it went:

```text
✓ transfer complete  2 passes  765 packets  15 resent (2.0%)  0.70 s  1.43 MiB/s
```

`packets` counts every `DATA` packet sent and `resent` the ones sent a second
time or more, so the percentage is the loss the sender saw (it also counts
packets that only arrived late). A high value means `--bw` is too fast for the
path or `--chunk` is too big for its MTU. The `completed` JSONL event carries
the same numbers as `bytes`, `passes`, `packets_sent`, `packets_resent` and
`elapsed_ms`.

The receiver NACKs a gap as soon as it has persisted past `--nack-holdoff`
rather than waiting for the sender's end-of-pass `DONE`, and the sender folds
those NACKs into the blast it is still sending. On a high-latency path this
overlaps loss recovery with the initial blast instead of paying a round-trip
per pass. Lowering the holdoff recovers loss sooner at the cost of more
redundant retransmits when packets are merely reordered.

### Serve mode

Without `--serve` the receiver exits after delivering one file. With `--serve`
it resets once the sender confirms the close (a `FIN_ACK`, or the linger window
elapses) and listens for the next sender, so back-to-back transfers work without
restarting the process. Stray `DONE` packets from a previous sender are absorbed
during linger and do not disturb the reset state.

A failed transfer — idle timeout, write or send error, or SHA-256 mismatch —
does not stop a serving receiver either: it reports the failure
(`transfer failed: …` on stderr, or a `failed` JSONL event), discards the
partial `.tmp` file, and goes back to listening. Without `--serve` the same
failure exits with an error.

```sh
udpcp recv 9000 --serve          # loop indefinitely
udpcp recv 9000 incoming/ --serve  # keep every file under its own name
```

## Security model

udpcp has no authentication or encryption. Any host that can reach the
receiver's UDP port can deliver a file: the filename is sanitized (path
components and control characters are rejected), but the content and its
SHA-256 are supplied by the sender — the integrity check protects against
transport corruption, not against a malicious peer. A sender can create or
overwrite `<name>` in the receiver's working directory or in the output
directory, or the explicit output path. Next to it the receiver only ever
writes its own `.udpcp-<hash>.tmp` file, and it refuses to start a transfer if
that name is a symlink.

Source addresses are not verified either, so a forged `INIT` can point the
receiver's replies at a third party. To keep the receiver from being used as
a traffic amplifier, the NACK bytes it sends in a transfer never exceed three
times the bytes it has received from that sender; a NACK list that does not
fit is cut short and the rest is requested in a later round.

Run the receiver only on trusted networks or inside an encrypted tunnel such
as WireGuard.

> **Planned**: pre-shared-key INIT authentication (HMAC-SHA256 over the INIT
> payload) so a receiver only accepts transfers from peers holding the key.

## File size limit

A transfer holds at most 268,435,456 chunks (2^28), so the largest file
depends on the chunk size:

| `--chunk` | Largest file |
| --------- | ------------ |
| 980 | 245 GiB |
| 1400 (default) | 350 GiB |
| 65500 | 16 TiB |

A larger file is refused before anything is sent; raise `--chunk` if the path
allows it. Both sides keep one bit per chunk in memory, 32 MiB at the limit.

Receivers up to version 0.107.0 accept only 16,777,216 chunks (21.9 GiB at
the default chunk size) and ignore a larger transfer, which the sender
reports as a handshake timeout.

## MTU tuning

Link MTU varies by path. Standard Ethernet is 1500 B, a WireGuard tunnel
defaults to 1420 B, and some paths are as low as **1024 B**.

A `DATA` packet has to fit in one link MTU. The largest chunk that fits is:

```text
chunk = MTU − IP header − 8 (UDP) − 7 (udpcp header) − 32 (SHA-256, only with --verify)
```

The IP header is 20 B for IPv4 and 40 B for IPv6. For example, IPv4 at link
MTU 1024 gives `1024 − 20 − 8 − 7 = 989 B`, and `989 − 32 = 957 B` with
`--verify`.

Largest `--chunk` per link MTU:

| Link MTU | IPv4 | IPv4 with `--verify` | IPv6 | IPv6 with `--verify` |
| -------- | ---- | -------------------- | ---- | -------------------- |
| 1500 | 1465 | 1433 | 1445 | 1413 |
| 1420 | 1385 | 1353 | 1365 | 1333 |
| 1280 | 1245 | 1213 | 1225 | 1193 |
| 1024 | 989 | 957 | — | — |

IPv6 needs a link MTU of at least 1280 B, so the last row has no IPv6 values.

By default (`--chunk auto`) the sender asks the kernel for the MTU of the
route to the target and uses the largest chunk that fits, but never more than
1400 B. On standard Ethernet that is 1400; on a WireGuard tunnel with MTU 1420
it is 1385. The `sending` line shows the value in use:

```text
sending archive.tar.gz  4194304 bytes  4241 chunks  chunk=989
```

`--chunk max` drops the 1400 B limit and fills the route MTU (1465 on
Ethernet, 65500 on loopback). Use it only when every hop of the path is known
to carry that size.

The kernel knows the outgoing interface and any smaller path MTU it has
already learned, not a smaller hop further along that it has never seen. The
detection works on Linux; elsewhere, or when the kernel reports nothing, the
chunk is 1400. When a path still needs a smaller value, set it by hand, with
some margin below the table:

```sh
udpcp send --chunk 1300 archive.tar.gz 203.0.113.10:9000          # MTU 1420
udpcp send --chunk 980 archive.tar.gz 203.0.113.10:9000           # MTU 1024
udpcp send --chunk 950 --verify archive.tar.gz 203.0.113.10:9000  # MTU 1024
```

Oversized chunks fragment silently — fragmented UDP datagrams are frequently
dropped by firewalls and NAT devices, causing unnecessary retransmit passes with
no indication of why. The `--chunk` flag tunes this per path without recompiling.

The receiver sizes its NACK packets from the chunk size the sender announces:
with a chunk of 4 bytes or more, a NACK is never larger than a `DATA` packet
of the same transfer, and a longer list of missing chunks is split over
several NACKs. A `--chunk` that fits the path therefore keeps the return
traffic unfragmented too.

When the path back to the sender has a smaller MTU than the forward path, set
the receiver's `--nack-size` instead of relying on the sender's chunk size. It
counts bytes the way `--chunk` does, so `--nack-size 980` makes NACK packets
as large as the `DATA` packets of `--chunk 980`.

> **Planned**: MTU auto-detection (query the outbound interface at send time) and
> chunk-size negotiation (receiver advertises its limit in the ACK packet).

## Building

```sh
cargo build --release                  # native binary
```

### Static builds

```sh
just build-static    # static x86_64 Linux    → dist/udpcp-linux-x86_64
just build-rpi       # static aarch64 Linux   → dist/udpcp-linux-aarch64
just dist            # both cross-compiled targets
```

### Debian packages

```sh
just deb-amd64    # → dist/udpcp_<version>_amd64.deb
just deb-arm64    # → dist/udpcp_<version>_arm64.deb
just deb          # both architectures
```

The `.deb` packages install the statically-linked musl binary to `/usr/bin/udpcp`
and have no runtime dependencies, so they work on any Debian or Ubuntu release.

One-time setup:

```sh
# musl target for static x86_64 builds
rustup target add x86_64-unknown-linux-musl
sudo pacman -S musl      # Arch; adjust for your distro

# cross for aarch64 builds (needs podman or docker)
cargo install cross

# cargo-deb for .deb packaging
cargo install cargo-deb
```

## Testing

### Unit tests

```sh
cargo test
```

The suite includes an in-process chaos proxy — a UDP relay that injects
configurable packet loss and latency — exercising empty files, single-byte
files, exact-chunk boundaries, multi-chunk transfers, and combined loss+latency
scenarios. No root or container runtime required.

### Coverage

Line coverage is measured with [`cargo-llvm-cov`](https://github.com/taiki-e/cargo-llvm-cov):

```sh
cargo llvm-cov
```

Every pull request gets a coverage comment comparing it against the latest
`main` baseline. The comment is posted from the base repository after the PR's
test run finishes, so it works for forks without granting them write access.

### Container integration tests

Sender and receiver run in separate Alpine containers on an isolated bridge
network. `tc netem` is applied inside both containers (`NET_ADMIN`
capability), so the delay and loss below hit every packet in both directions:
DATA on the way to the receiver, ACK/NACK/FIN on the way back. Each scenario
sends a 500-chunk (700 kB) file. Auto-detects `podman` (preferred) or
`docker`; override with `CONTAINER_RUNTIME=docker`.

```sh
./scripts/netem-tests.sh
```

| Scenario | Delay | Loss | Sender flags |
| -------- | ----: | ---: | ------------ |
| `basic` | — | — | |
| `delay_20ms` | 20 ms | — | |
| `delay_100ms` | 100 ms | — | |
| `loss_5pct` | — | 5% | |
| `loss_15pct` | — | 15% | |
| `delay_20ms_loss10` | 20 ms | 10% | |
| `loss_5pct_verify` | — | 5% | `--verify` |

Four more scenarios set the MTU of the container network and check the chunk
size the sender picks, as printed in its `sending` line:

| Scenario | Link MTU | Sender flags | Expected chunk |
| -------- | -------: | ------------ | -------------: |
| `mtu_1024_auto` | 1024 | | 989 |
| `mtu_1024_auto_verify` | 1024 | `--verify` | 957 |
| `mtu_9000_auto` | 9000 | | 1400 |
| `mtu_9000_max` | 9000 | `--chunk max` | 8965 |
