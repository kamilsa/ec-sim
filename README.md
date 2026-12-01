# ec-sim

Minimal Rust + rust-libp2p payload-propagation simulator that runs under
[Shadow](https://shadow.github.io/) (Docker or native). Same `uv run` launcher
UX as blobsim (`--rebuild`, `--clean`, `--dry-run`), without an execution layer,
blobs, slot ticker, or zk-attesters.

One propagation mode per run. Connections warm up, the builder publishes a
**single payload**, every node observes, then exits. Hybrid mode assigns a
subset of nodes an additional chunk-subscriber role.

## Modes

| `--mode` / `[sim].mode` | Wire | Reconstruct |
|---|---|---|
| `gossipsub` | Topic `/ec/payload/1`, one full message | First full message |
| `gossipsub-chunked` | Topic `/ec/payload_chunked/1`, configurable raw chunks (default 64) | All chunks, then SHA-256 verification |
| `gossipsub-rs` | Topic `/ec/payload_rs/1`, one message per RS shard | Any `data` of `total` RS shards |
| `rs-partial` | Topic `/ec/payload_chunks/1`, gossipsub 1.3 partials | Any 64 of 128 RS shards |
| `rs-subnets` | Topics `/ec/payload_column/{0..127}/1` | Any 64 of 128 RS shards |
| `chunk-subnets` | Topics `/ec/payload_chunk_subnet/{i}/1`, one raw chunk per subnet | All chunks, then SHA-256 verification |
| `hybrid` | Every node: `/ec/payload/1`; selected nodes: all 128 RS column topics | First full payload or any 64 shards; chunk reconstruction re-gossips the full payload |
| `rlnc` | Custom `/ec-sim/rlnc/1.0.0` push | Rank `N` (default 10) |
| `waggle` | Waggle `/waggle/1.0`, topic `/ec/waggle_payload/1`, 64 raw chunks with Merkle proofs (Lighthouse EIP-8411) | All chunks, each proven against the payload's Merkle root |

All nine modes are implemented. Flip `[sim].mode` and rerun the same topology
to compare time-to-N% reach and bytes sent.

### Hybrid roles

Set `[sim].hybrid_selection` to `fraction` to select a deterministic random
portion of nodes via `[sim].hybrid_rs_subnet_fraction`, or `supernodes` to
select every generated supernode. The builder is always included so it can
seed the subnet meshes with shards. The selected fraction and the supernode
selection must produce at least two chunk subscribers.

The builder publishes both the full payload and all RS shards. A hybrid node
that reconstructs from 64 shards publishes the recovered payload on
`/ec/payload/1` and emits `payload_bridged`. Since ordinary payload gossip can
reconstruct every node independently, use `shard_received`, `payload_bridged`,
and the per-node role recorded in `bandwidths.json` to evaluate the chunk path.

### Topic Mesh Degrees

Configure each gossipsub topic class independently with the four `D` values:
`execution_mesh_*` controls `/ec/payload/1`, `subnet_mesh_*` controls every
`/ec/payload_column/{0..127}/1` topic, and `partial_mesh_*` controls
`/ec/payload_chunks/1`. `chunked_mesh_*` controls `/ec/payload_chunked/1`,
`chunk_subnet_mesh_*` controls every `/ec/payload_chunk_subnet/{i}/1` topic, and
`gossipsub_rs_mesh_*` controls `/ec/payload_rs/1`.
Each profile supplies `_n`, `_n_low`, `_n_high`, and `_outbound_min`, and must
satisfy `outbound_min <= n_low <= n <= n_high` plus `2 * outbound_min <= n`.
The old generic `mesh_*` settings are rejected.

### Chunked Gossipsub

`gossipsub-chunked` sends the origin payload as contiguous normal-Gossipsub
messages on `/ec/payload_chunked/1`. Set `[sim].gossipsub_chunk_count` to
choose the number of chunks (default 64); when the payload is smaller than the
requested count, it uses one non-empty chunk per payload byte. Every receiver
needs all chunks and verifies the final SHA-256 commitment before reporting
reconstruction. `[sim].chunked_gossip_lazy` configures its `D_lazy`; the global
`gossip_factor` remains applicable to all Gossipsub modes. Set
`[sim].chunked_send_idontwant = true` to send `IDONTWANT` to mesh peers after
each newly accepted chunk.

### Chunk Subnets

`chunk-subnets` sends the same raw chunks as `gossipsub-chunked`, but publishes
chunk `i` on its own topic `/ec/payload_chunk_subnet/{i}/1` — the per-chunk
topic split of `rs-subnets`, without the Reed-Solomon coding. It reuses
`[sim].gossipsub_chunk_count` (capped at 512, one gossipsub topic per chunk) and
`[sim].chunked_send_idontwant`, which sends `IDONTWANT` on that chunk's own
subnet mesh. Every node subscribes to every chunk subnet, because all chunks are
required to reconstruct.

Comparing `chunk-subnets` against `gossipsub-chunked` at the same chunk count
isolates the effect of per-chunk topic separation; comparing it against
`rs-subnets` isolates erasure coding. Note that `rs-subnets` can suppress all
128 shards the moment it decodes, while an all-of-N mode has nothing left to
suppress once it holds every chunk.

### Simulated chunk signing

Set `[sim].sign_chunks = true` in `waggle`, `gossipsub-chunked`, or
`chunk-subnets` to send a Merkle authentication path and a mock signature
with every chunk. `[sim].chunk_signature_size` defaults to 2400 bytes.
The equivalent node flags are `--sign-chunks --chunk-signature-size 2400`;
use the same settings on every node in the run.

The simulator generates deterministic bytes from the chunk tree root and
repeats them on each chunk to model signature bandwidth. Waggle reuses its
existing proof and places the signature outside Snappy compression. In the
raw Gossipsub modes, the path adds 32 bytes per tree level on top of the
signature. Both additions are included in wire metrics.

With Waggle signing enabled, set `[sim].waggle_reuse_signature = true`
(`--waggle-reuse-signature`) to send a signature only on the first chunk
queued to a peer on its ordered topic stream. A peer that already advertised
or sent a valid chunk can receive later chunks without the signature. A receiver
checks every Merkle path and accepts an omitted signature only after
verifying one for that payload. All nodes in a run need the same setting.
`waggle_stats` reports `signatures_sent` and `signatures_omitted`.

### Gossipsub RS

`gossipsub-rs` is `gossipsub-chunked` with erasure coding: the payload is
Reed-Solomon extended and every shard is published as an ordinary Gossipsub
message on the single topic `/ec/payload_rs/1`. A node reconstructs from any
`[sim].gossipsub_rs_data_shards` of `[sim].gossipsub_rs_total_shards`, then
regenerates the full shard set and sends one IDONTWANT per mesh peer covering
*every* shard id — including shards it never received.

The rate is the bandwidth dial. `total / data` is the wire multiplier: the
64-of-128 default puts 2x the payload on the mesh, while 64-of-80 costs 1.25x
and still tolerates 16 missing shards. `total_shards` may not exceed 256, the
GF(2^8) limit of the Reed-Solomon implementation.

This mode completes the 2x2: `gossipsub-chunked` (raw, one topic),
`chunk-subnets` (raw, topic per chunk), `gossipsub-rs` (coded, one topic), and
`rs-subnets` (coded, topic per shard). Holding the chunk count fixed, the row
comparison isolates topic separation and the column comparison isolates coding.
`[sim].chunked_send_idontwant` additionally enables per-shard IDONTWANT here.

### Waggle

`waggle` reproduces how Lighthouse's EIP-8411 branch (sigp/lighthouse
`waggle-eip-8411`, 5f71a0896) disseminates execution payloads. It runs the same
waggle library revision Lighthouse pins — dknopik/waggle `alternate-design`
f437548, vendored in `patch/waggle` with every source file unchanged and only
its libp2p dependency switched to ec-sim's fork — and `src/waggle_payload.rs`
ports Lighthouse's `PayloadDisseminationService`, which decides everything that
library leaves to the application.

- **Commitment.** The payload is split into `[sim].waggle_chunk_count` (64)
  contiguous chunks of `ceil(len / 64)` bytes. Their SHA-256 hashes form a
  depth-6 Merkle tree whose root is `payload_chunks_root`. Each chunk travels
  as SSZ `{index, chunk, proof}`, snappy compressed, and is checked against
  that root on first receipt. Payloads are limited to `MAX_PAYLOAD_SIZE`
  (10 MiB).
- **No block.** In Lighthouse the root comes with the beacon block, and a node
  only tracks the payload — announces, pushes, requests and accepts its
  chunks — once it has the block. No block is simulated: every node knows the
  root and tracks the payload from the start, as if the block had arrived
  before the builder publishes the chunks.
- **Peers.** Waggle has no mesh: every node subscribes on every connection, and
  every mutually subscribed peer is a candidate, so `[topology].peers_per_node`
  sets the fan-in. As in Lighthouse, a peer keeps one connection, so the
  launcher dials each peer pair once in this mode (the peer graph is the same).
- **Announce.** A node sends its have-bitmap (SSZ `{slot, have, request}`) to
  all mutual peers when it starts tracking, then coalesced at most every
  `[sim].waggle_announce_interval_ms` (50), and at once when complete. A peer's
  first metadata is what marks it as tracking the payload.
- **Push.** Each newly valid chunk goes to `[sim].waggle_push_peers` (2)
  tracking peers not known to have it, the one with the shortest send queue
  first, random among equals; no peer gets more than
  `[sim].waggle_max_push_share` (2) times its even share,
  `ceil(64 * 2 * 2 / peers)`. Relays push only for `[sim].waggle_push_phase_ms`
  (250) after their first chunk; the builder pushes whenever a peer starts
  tracking.
- **Pull.** `[sim].waggle_request_delay_ms` (100) after tracking starts,
  missing chunks are requested rarest first, each from one peer that announced
  it, at most `[sim].waggle_max_requests_per_peer` (1) outstanding per peer.
  Requests time out after `[sim].waggle_request_timeout_ms` (500) plus
  `[sim].waggle_request_timeout_per_byte_us` (16) per chunk byte, and peers
  with `[sim].waggle_max_unanswered_requests` (1) timed-out requests are not
  asked. Requested chunks are served at once.
- **Turn-taking** (`[sim].waggle_turn_taking = true`; off by default, not in
  Lighthouse). Adapted from leansim's signature-propagation report: for each
  chunk, a SHA-256 hash of the payload root, the chunk index and the two peer
  ids names the one end of each link that may push the chunk over it. The other
  end, the waiting end, never pushes it there and only announces it in its
  have-bitmap. A peer requests a chunk from the waiting end only
  `[sim].waggle_turn_request_delay_ms` (200) after it announced the chunk, and
  only if the chunk didn't arrive from elsewhere meanwhile; chunks announced by
  the pushing end are requested as before. The builder follows the same rule.
  `waggle_stats` counts the requests sent to waiting ends as `turn_requests`.

Not ported: slot tracking windows and block lookups for announced payloads
(the run has one payload, which every node tracks), and peer-manager
scoring (a misbehaving peer is ignored for the payload and a `waggle_penalty`
event is emitted). The mode emits `waggle_payload_tracked`,
`chunk_received` (with `index` and `from`), `waggle_reassembled`, and at the end
`waggle_stats` (chunks pushed, served, requested, retried, requested from a
waiting end, duplicates, send queue errors). Waggle bytes are counted per protobuf frame at the channels the
library hands to the application, and NetVis `wire_send` events are emitted
when a message is queued, not when it is flushed.

## Run

```text
uv run shadow-sim.py                 # build (if needed) + run with ecsim.toml
uv run shadow-sim.py --dry-run       # generate shadow.yaml / topology.gml only
uv run shadow-sim.py --rebuild       # force docker build first
uv run shadow-sim.py --netviz-trace  # also export a NetVis trace after each run
uv run shadow-sim.py --clean         # wipe shadow.data/, run history, NetVis traces, and summary.html
uv run shadow-sim.py --serve         # run, snapshot history, serve interactive HTML
uv run shadow-sim.py --serve-only --overlay other-output
```

Default config (`ecsim.toml`): **128 nodes**, **256 KiB** payload, node 0 is the
builder, EIP-7870 bandwidth (50 Mbit down / 25 Mbit up) with 5% 1 Gbit
supernodes, blobsim geo latency matrix.

Results: `<output.dir>/shadow.data/hosts/<host>/ec-sim.1000.stdout`.

### NetVis propagation trace

Pass `--netviz-trace` to `uv run shadow-sim.py` to export a NetVis trace after
each completed run. Without the flag, no new NetVis trace is produced; existing
traces are left in place. The output is `ec-sim.netviz.ndjson` in the output
directory (`ec-sim-<run_index>.netviz.ndjson` for multiple runs). Load this
file in NetVis;
the bundled `ec-sim` decoder animates actual peer-to-peer propagation for all
nine modes, with reconstruction progress and per-transfer send/arrival times.
The Gossipsub trace hook records data messages (including forwarded messages,
duplicates and partials) after successful stream flush / at stream read;
RLNC records requests at codec write/read; Waggle records every message that
carries a chunk when it is queued for / received from a peer. Times are on Shadow's shared clock
with microsecond resolution. Each particle's position between the two endpoints
is interpolated between observed send and receive times. Unmatched sends and
receives are not rendered as deliveries; the exporter reports their counts.
Control traffic is not rendered as payload transfers.
The NetVis graph shows links with observed transfers; older traces without
wire events show configured QUIC peer links instead.

Existing output can be exported manually with
`python3 scripts/export_netviz.py shadow-output [destination.ndjson]`.
Runs made before the wire event hooks were added still display node progress,
but cannot show in-flight transfers. When using the Docker runner, rebuild the
image (`uv run shadow-sim.py --rebuild`) to include the new wire hooks.

Each node emits structured `EVENT kind=... t_ms=...` lines on Shadow's shared
realtime clock (`warmup_complete`, `payload_published`, `payload_received`,
`payload_reconstructed`, `bytes`, `run_end`).

Every successful run is appended to `<output.dir>/runs-history.json` and the
self-contained `summary.html` is rewritten from that history. Click a table row
to select a run and see its reconstruction CDF, per-node sent and received byte
distributions, and a selectable node's sent and received bytes. Supernode bars
use a distinct color, and distribution titles include mean and median bytes.
`--clean` wipes the history table and NetVis traces so a new campaign starts empty. `--overlay DIR`
imports extra output dirs into the same history (skipped if that dir + seed +
`run_index` is already recorded).

`--serve` prints time-to-50/95/99% reconstruction, a bytes summary, and serves
the page at http://0.0.0.0:4321/summary.html. `--serve-only` rebuilds HTML from
existing history without duplicating the current dir.
