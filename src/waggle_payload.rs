//! Waggle payload dissemination (mode `waggle`), ported from Lighthouse.
//!
//! The source is Lighthouse's EIP-8411 `PayloadDisseminationService`
//! (`beacon_node/network/src/waggle_handlers/payload.rs` on sigp/lighthouse
//! branch `waggle-eip-8411`, commit 5f71a0896) and its chunk type
//! (`consensus/types/src/execution/payload_chunk.rs`). It runs over the same
//! waggle revision Lighthouse pins (dknopik/waggle f437548, `patch/waggle`),
//! which only moves bytes: subscribing hands us one receiver for the topic, and
//! every peer that subscribes to us hands us a send queue. Everything below
//! decides what goes to whom.
//!
//! The payload is split into `chunk_count` (64) contiguous chunks. A Merkle
//! root over their SHA-256 hashes, `payload_chunks_root`, commits to them. In
//! Lighthouse it comes with the proposer-signed beacon block, and a node only
//! tracks the payloads of blocks it received. No block is simulated: every
//! node knows the root and tracks the payload from the start, as if the block
//! had arrived before the builder reveals the chunks.
//!
//! Per payload:
//!
//! - **Announce.** Our have-bitmap goes to every mutually subscribed peer when
//!   we start tracking, then coalesced at most every `announce_interval`, and
//!   right away once complete. A peer's first metadata about a payload is what
//!   tells us that it tracks it.
//! - **Push.** A chunk that just became valid is pushed to `push_peers` peers
//!   that track the payload and aren't known to have it, the one with the
//!   shortest send queue first (random among equals), each peer getting at
//!   most `max_push_share` times its even share. Relays only push during
//!   `push_phase` after their first valid chunk; the publisher always pushes.
//! - **Pull.** `request_delay` after tracking starts, missing chunks are
//!   requested, rarest first, each from one peer that announced it, with at
//!   most `max_requests_per_peer` outstanding per peer, skipping peers with
//!   `max_unanswered_requests` timed-out requests. A request is our metadata
//!   with request bits set; peers serve requested chunks right away.
//!
//! - **Turn-taking** (`turn_taking`, not in Lighthouse; leansim's
//!   signature-propagation report). For each chunk, a hash of the payload,
//!   the chunk index and the two peer ids names the end of a link that may
//!   push the chunk over it. The other end, the waiting end, never pushes it
//!   there and only announces it in its have-bitmap. A peer requests a chunk
//!   from the waiting end only `turn_request_delay` after the waiting end
//!   announced it, if it didn't get it elsewhere meanwhile.
//!
//! What differs from Lighthouse, as a simulator has a single payload and no
//! chain: there is no slot tracking window or cleanup, announcements of
//! payloads we don't track are ignored (every node tracks the one payload),
//! and a penalty bans the peer for the payload and emits an event instead of
//! reporting it to a peer manager. Byte counters and NetVis wire
//! events are taken where waggle hands messages to and from the application, so
//! a send is traced when it is queued, not when it is flushed.

use std::cmp::Ordering;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use libp2p::{swarm::ConnectionId, PeerId};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::SeedableRng;
use sha2::{Digest, Sha256};
use tokio::select;
use tokio::sync::mpsc;
use tokio::task::coop::consume_budget;
use tokio::time::{sleep_until, Instant};
use tracing::{debug, warn};
use waggle::handler::{ObjectPieces, PieceSender, TopicEvent};

use crate::chunk_signing::{mock_signature, root_from_proof, ChunkTree, Root, ROOT_LEN};
use crate::events::{hex_bytes, now_ms, now_us};
use crate::payload_chunks::CellBitmap;

/// `MAX_PAYLOAD_SIZE` (10 MiB): the largest serialized envelope that fits the
/// chunks, as `MAX_PAYLOAD_CHUNK_SIZE = MAX_PAYLOAD_SIZE / chunk_count`.
pub const MAX_PAYLOAD_SIZE: usize = 10 * 1024 * 1024;

/// Lighthouse `WAGGLE_MESSAGE_OVERHEAD`: room in a waggle message besides the
/// chunk (object id, metadata, protobuf framing).
const WAGGLE_MESSAGE_OVERHEAD: usize = 1024;
const CHUNK_LENGTH_PREFIX: usize = size_of::<u32>();

/// Lighthouse `MESSAGE_QUEUE_SIZE`: the service's queue of payloads and peer
/// subscriptions.
const MESSAGE_QUEUE_SIZE: usize = 1_024;

/// The dissemination parameters. Defaults are Lighthouse's constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaggleParams {
    /// `TOTAL_EXECUTION_PAYLOAD_CHUNKS`: a power of two, at most 256.
    pub chunk_count: usize,
    /// Mock signature bytes appended to each chunk, zero when disabled.
    pub signature_size: usize,
    /// Send the signature only to peers that still need it.
    pub reuse_signature: bool,
    /// `PUSH_PEERS`.
    pub push_peers: usize,
    /// `PUSH_PHASE`.
    pub push_phase: Duration,
    /// `MAX_PUSH_SHARE`.
    pub max_push_share: usize,
    /// `REQUEST_DELAY`.
    pub request_delay: Duration,
    /// `REQUEST_TIMEOUT`.
    pub request_timeout: Duration,
    /// `REQUEST_TIMEOUT_PER_BYTE`.
    pub request_timeout_per_byte: Duration,
    /// `ANNOUNCE_INTERVAL`.
    pub announce_interval: Duration,
    /// `REQUEST_RETRY_DELAY`.
    pub request_retry_delay: Duration,
    /// `MAX_REQUESTS_PER_PEER`.
    pub max_requests_per_peer: usize,
    /// `MAX_UNANSWERED_REQUESTS`.
    pub max_unanswered_requests: usize,
    /// Turn-taking: per chunk, only one end of each link may push it.
    pub turn_taking: bool,
    /// Turn-taking: wait after the waiting end of a link announces a chunk
    /// before requesting it from that end.
    pub turn_request_delay: Duration,
}

impl Default for WaggleParams {
    fn default() -> Self {
        Self {
            chunk_count: 64,
            signature_size: 0,
            reuse_signature: false,
            push_peers: 2,
            push_phase: Duration::from_millis(250),
            max_push_share: 2,
            request_delay: Duration::from_millis(100),
            request_timeout: Duration::from_millis(500),
            request_timeout_per_byte: Duration::from_micros(16),
            announce_interval: Duration::from_millis(50),
            request_retry_delay: Duration::from_millis(100),
            max_requests_per_peer: 1,
            max_unanswered_requests: 1,
            turn_taking: false,
            turn_request_delay: Duration::from_millis(200),
        }
    }
}

impl WaggleParams {
    pub fn validate(&self) -> Result<(), String> {
        if !self.chunk_count.is_power_of_two() || self.chunk_count > 256 {
            return Err(format!(
                "waggle chunk count must be a power of two of at most 256 (u8 chunk index), got {}",
                self.chunk_count
            ));
        }
        if self.max_push_share == 0 {
            return Err("waggle max push share must be positive".to_string());
        }
        if self.max_requests_per_peer == 0 {
            return Err("waggle max requests per peer must be positive".to_string());
        }
        if self.max_unanswered_requests == 0 {
            return Err("waggle max unanswered requests must be positive".to_string());
        }
        if self.reuse_signature && self.signature_size == 0 {
            return Err("Waggle signature reuse requires chunk signing".to_string());
        }
        // The frame buffer must also fit the protobuf varint length prefix.
        if self.max_message_size() > isize::MAX as usize - usize::BITS.div_ceil(7) as usize {
            return Err("signed chunk exceeds the Waggle frame size limit".to_string());
        }
        Ok(())
    }

    /// `CHUNK_INCLUSION_PROOF_DEPTH`.
    pub fn proof_depth(&self) -> usize {
        self.chunk_count.trailing_zeros() as usize
    }

    /// `MAX_PAYLOAD_CHUNK_SIZE`.
    pub fn max_chunk_size(&self) -> usize {
        MAX_PAYLOAD_SIZE / self.chunk_count
    }

    /// Length of the SSZ `PayloadChunk` with the longest chunk.
    pub fn max_chunk_ssz_len(&self) -> usize {
        chunk_fixed_len(self.proof_depth()) + self.max_chunk_size()
    }

    /// The largest waggle message we accept: the largest chunk, compressed as
    /// badly as snappy can, plus the rest of the message.
    pub fn max_message_size(&self) -> usize {
        let prefix = usize::from(self.reuse_signature) * CHUNK_LENGTH_PREFIX;
        (snap::raw::max_compress_len(self.max_chunk_ssz_len()) + WAGGLE_MESSAGE_OVERHEAD + prefix)
            .saturating_add(self.signature_size)
    }

    /// The request timeout for a chunk with `chunk_len` payload bytes.
    fn request_timeout_for(&self, chunk_len: usize) -> Duration {
        let chunk_len =
            u32::try_from(chunk_len.saturating_add(self.signature_size)).unwrap_or(u32::MAX);
        self.request_timeout
            .saturating_add(self.request_timeout_per_byte.saturating_mul(chunk_len))
    }

    /// Lighthouse `max_pushes_per_peer`: `max_push_share` times what each of
    /// `peer_count` peers would get if `push_peers` pushes per chunk were
    /// spread evenly over them.
    fn max_pushes_per_peer(&self, peer_count: usize) -> usize {
        self.chunk_count
            .saturating_mul(self.push_peers)
            .saturating_mul(self.max_push_share)
            .div_ceil(peer_count.max(1))
    }
}

/// Turn-taking: the chunks of payload `object_id` that `peer`, not `local`,
/// may push over their link. Both ends hash the same inputs, so for each chunk
/// exactly one end pushes and the other waits.
fn waiting_turns(object_id: &Root, local: &PeerId, peer: &PeerId, count: usize) -> CellBitmap {
    let (local, peer) = (local.to_bytes(), peer.to_bytes());
    let local_is_low = local <= peer;
    let (low, high) = if local_is_low {
        (&local, &peer)
    } else {
        (&peer, &local)
    };
    let mut waits = CellBitmap::with_len(count);
    for index in 0..count {
        let mut hasher = Sha256::new();
        hasher.update(object_id);
        hasher.update((index as u32).to_le_bytes());
        hasher.update(low);
        hasher.update(high);
        let low_pushes = hasher.finalize()[0] & 1 == 0;
        if low_pushes != local_is_low {
            waits.set(index);
        }
    }
    waits
}

/// The waggle configuration Lighthouse runs: peers may only subscribe to our
/// topic, once, and messages are bounded by the largest chunk.
pub fn waggle_config(params: &WaggleParams, topic: &str) -> waggle::config::Config {
    waggle::config::Config::default()
        .set_max_topic_subscription(1)
        .set_topic_whitelist(Some(HashSet::from([topic.as_bytes().to_vec()])))
        .set_max_protobuf_size(params.max_message_size())
}

// ---------------------------------------------------------------------------
// Chunks and their commitment (Lighthouse `payload_chunk.rs`)
// ---------------------------------------------------------------------------

/// SSZ fixed part of a `PayloadChunk`: index, chunk offset, proof.
fn chunk_fixed_len(depth: usize) -> usize {
    1 + 4 + ROOT_LEN * depth
}

/// A chunk of the payload with its inclusion proof, as gossiped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadChunk {
    pub index: u8,
    pub chunk: Vec<u8>,
    pub proof: Vec<Root>,
}

impl PayloadChunk {
    /// Spec `verify_payload_chunk_inclusion_proof`. Only the low `depth` bits
    /// of `index` are checked, so the caller bounds the index.
    pub fn verify_inclusion_proof(&self, root: &Root) -> bool {
        root_from_proof(&self.chunk, self.index as usize, self.proof.iter().copied()) == *root
    }

    /// SSZ: `index: uint8`, `chunk: List[byte]` (offset), `proof: Vector[Bytes32]`.
    pub fn to_ssz(&self) -> Vec<u8> {
        let fixed = chunk_fixed_len(self.proof.len());
        let mut out = Vec::with_capacity(fixed + self.chunk.len());
        out.push(self.index);
        out.extend_from_slice(&(fixed as u32).to_le_bytes());
        for node in &self.proof {
            out.extend_from_slice(node);
        }
        out.extend_from_slice(&self.chunk);
        out
    }

    pub fn from_ssz(bytes: &[u8], params: &WaggleParams) -> Option<Self> {
        let depth = params.proof_depth();
        let fixed = chunk_fixed_len(depth);
        if bytes.len() < fixed {
            return None;
        }
        let offset = u32::from_le_bytes(bytes[1..5].try_into().ok()?) as usize;
        if offset != fixed || bytes.len() - fixed > params.max_chunk_size() {
            return None;
        }
        let proof = bytes[5..fixed].as_chunks::<ROOT_LEN>().0.to_vec();
        Some(Self {
            index: bytes[0],
            chunk: bytes[fixed..].to_vec(),
            proof,
        })
    }
}

/// Spec `compute_payload_chunks`: `chunk_count` chunks of
/// `ceil(len / chunk_count)` bytes, unpadded, so trailing chunks can be short
/// or empty.
pub fn split_into_chunks(data: &[u8], params: &WaggleParams) -> Result<Vec<Vec<u8>>, String> {
    let count = params.chunk_count;
    let chunk_size = data.len().div_ceil(count);
    if chunk_size > params.max_chunk_size() {
        return Err(format!(
            "payload of {} bytes doesn't fit {count} chunks of at most {} bytes",
            data.len(),
            params.max_chunk_size()
        ));
    }
    Ok((0..count)
        .map(|index| {
            let start = (index * chunk_size).min(data.len());
            let end = (start + chunk_size).min(data.len());
            data[start..end].to_vec()
        })
        .collect())
}

/// Lighthouse `PayloadChunk::build_payload_chunks`: the chunk messages
/// publishing `payload` and the `payload_chunks_root` they verify against,
/// i.e. the `hash_tree_root` of `Vector[Bytes32, chunk_count]` of chunk hashes.
pub fn build_payload_chunks(
    payload: &[u8],
    params: &WaggleParams,
) -> Result<(Vec<Arc<PayloadChunk>>, Root), String> {
    let chunks = split_into_chunks(payload, params)?;
    let tree = ChunkTree::new(chunks.iter());
    let root = tree.root();
    let chunks = chunks
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| {
            Arc::new(PayloadChunk {
                index: index as u8,
                chunk,
                proof: tree.proof(index).collect(),
            })
        })
        .collect();
    Ok((chunks, root))
}

/// Lighthouse `ExecutionPayloadEnvelope::from_payload_chunks`: reassembles the
/// payload if the chunks are split as `split_into_chunks` splits it. Valid
/// inclusion proofs alone don't tell, as a builder can commit to another split.
pub fn reassemble(chunks: &[&[u8]], params: &WaggleParams) -> Option<Vec<u8>> {
    if chunks.len() != params.chunk_count {
        return None;
    }
    let data_len: usize = chunks.iter().map(|chunk| chunk.len()).sum();
    let chunk_size = data_len.div_ceil(params.chunk_count);
    let mut data = Vec::with_capacity(data_len);
    for chunk in chunks {
        if chunk.len() != chunk_size.min(data_len - data.len()) {
            return None;
        }
        data.extend_from_slice(chunk);
    }
    Some(data)
}

/// Cache one encoding; with reuse, its prefix is also the frame without a signature.
fn encode_chunk(
    chunk: &PayloadChunk,
    signature: &[u8],
    reuse_signature: bool,
) -> Result<Bytes, snap::Error> {
    let mut encoded = snap::raw::Encoder::new().compress_vec(&chunk.to_ssz())?;
    if reuse_signature {
        let compressed_len = u32::try_from(encoded.len()).expect("Waggle chunk fits in u32");
        encoded.splice(..0, compressed_len.to_le_bytes());
    }
    encoded.extend_from_slice(signature);
    Ok(encoded.into())
}

/// Decodes a chunk encoded with `encode_chunk`, checking the lengths before
/// decompressing so that peers can't make us allocate more than the largest
/// chunk takes.
fn decode_chunk(data: &[u8], params: &WaggleParams) -> Result<PayloadChunk, String> {
    let len = snap::raw::decompress_len(data).map_err(|e| e.to_string())?;
    if len > params.max_chunk_ssz_len() {
        return Err(format!("chunk decompresses to {len} bytes"));
    }
    if data.len() > snap::raw::max_compress_len(len) {
        return Err(format!("compressed chunk of {} bytes", data.len()));
    }
    let ssz = snap::raw::Decoder::new()
        .decompress_vec(data)
        .map_err(|e| e.to_string())?;
    PayloadChunk::from_ssz(&ssz, params).ok_or_else(|| "malformed chunk".to_string())
}

/// `ChunkMetadata { slot, have, request }`, SSZ: `uint64` and two bitvectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkMetadata {
    pub slot: u64,
    pub have: CellBitmap,
    pub request: CellBitmap,
}

impl ChunkMetadata {
    pub fn to_ssz(&self) -> Vec<u8> {
        let mut out = self.slot.to_le_bytes().to_vec();
        out.extend_from_slice(self.have.as_bytes());
        out.extend_from_slice(self.request.as_bytes());
        out
    }

    pub fn from_ssz(bytes: &[u8], count: usize) -> Option<Self> {
        let bits = count.div_ceil(8);
        if bytes.len() != 8 + 2 * bits {
            return None;
        }
        Some(Self {
            slot: u64::from_le_bytes(bytes[..8].try_into().ok()?),
            have: CellBitmap::from_bytes(count, &bytes[8..8 + bits])?,
            request: CellBitmap::from_bytes(count, &bytes[8 + bits..])?,
        })
    }
}

// ---------------------------------------------------------------------------
// Wire accounting and tracing
// ---------------------------------------------------------------------------

fn varint_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Length of a protobuf `bytes` field, key included.
fn field_len(len: usize) -> usize {
    1 + varint_len(len) + len
}

/// Bytes of a length-prefixed `ObjectPieces` frame on the wire.
pub fn object_pieces_frame_len(pieces: &ObjectPieces) -> usize {
    let body = field_len(pieces.object_id.len())
        + pieces.metadata.as_ref().map_or(0, |m| field_len(m.len()))
        + pieces.pieces.as_ref().map_or(0, |p| field_len(p.len()));
    varint_len(body) + body
}

/// Bytes of the length-prefixed `TopicSubscription` frame opening a stream.
pub fn subscription_frame_len(topic: &str) -> usize {
    let body = field_len(topic.len());
    varint_len(body) + body
}

/// Emits a `wire_send` / `wire_recv` event for a message carrying a chunk, in
/// the shape ec-sim's gossipsub patch uses. The id hashes the whole message,
/// so the two ends of one transfer share it.
fn trace_wire(kind: &str, peer: &PeerId, topic: &str, message: &ObjectPieces, index: Option<u8>) {
    let Some(pieces) = message.pieces.as_deref() else {
        return;
    };
    let metadata = message.metadata.as_deref().unwrap_or_default();
    let mut hash = Sha256::new();
    for field in [topic.as_bytes(), &message.object_id[..], metadata, pieces] {
        hash.update((field.len() as u64).to_le_bytes());
        hash.update(field);
    }
    let index = index.map_or_else(|| "NA".to_string(), |i| i.to_string());
    tracing::info!(target: "event",
        "EVENT kind={} t_ms={} t_us={} peer={} id={:x} topic={} bytes={} index={}",
        kind, now_ms(), now_us(), peer, hash.finalize(), topic,
        pieces.len() + metadata.len(), index);
}

/// Counters shared with the event loop, which reports them at the end.
#[derive(Debug, Default)]
pub struct WaggleStats {
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    /// Peers we are mutually subscribed with, which warmup waits for.
    pub mutual_peers: AtomicUsize,
    pub chunks_pushed: AtomicU64,
    pub chunks_served: AtomicU64,
    pub signatures_sent: AtomicU64,
    pub signatures_omitted: AtomicU64,
    pub chunks_requested: AtomicU64,
    pub requests_retried: AtomicU64,
    /// Turn-taking: chunks requested from the waiting end of their link.
    pub turn_requests: AtomicU64,
    pub announcements: AtomicU64,
    pub chunks_valid: AtomicU64,
    pub chunks_duplicate: AtomicU64,
    pub chunks_dropped: AtomicU64,
    pub send_errors: AtomicU64,
    pub penalties: AtomicU64,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, AtomicOrdering::Relaxed);
}

impl WaggleStats {
    pub fn tx(&self) -> u64 {
        self.tx_bytes.load(AtomicOrdering::Relaxed)
    }

    pub fn rx(&self) -> u64 {
        self.rx_bytes.load(AtomicOrdering::Relaxed)
    }

    pub fn mutual_peers(&self) -> usize {
        self.mutual_peers.load(AtomicOrdering::Relaxed)
    }

    pub fn emit(&self) {
        let get = |c: &AtomicU64| c.load(AtomicOrdering::Relaxed);
        event!(
            "waggle_stats",
            tx = self.tx(),
            rx = self.rx(),
            pushed = get(&self.chunks_pushed),
            served = get(&self.chunks_served),
            signatures_sent = get(&self.signatures_sent),
            signatures_omitted = get(&self.signatures_omitted),
            requested = get(&self.chunks_requested),
            retried = get(&self.requests_retried),
            turn_requests = get(&self.turn_requests),
            announcements = get(&self.announcements),
            valid = get(&self.chunks_valid),
            duplicate = get(&self.chunks_duplicate),
            dropped = get(&self.chunks_dropped),
            send_errors = get(&self.send_errors),
            penalties = get(&self.penalties),
            mutual_peers = self.mutual_peers()
        );
    }
}

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

/// A message to the service.
#[derive(Debug)]
pub enum ServiceMessage {
    /// A peer subscribed to the topic on `connection_id`; pieces queued on
    /// `sender` go to it.
    PeerSubscribed {
        peer_id: PeerId,
        connection_id: ConnectionId,
        sender: PieceSender,
    },
    NewPayload(NewPayload),
}

/// A payload to track.
#[derive(Debug, Clone)]
pub struct NewPayload {
    pub payload_chunks_root: Root,
    pub block_root: Root,
    pub slot: u64,
    /// The chunks, if we have them already, as when publishing.
    pub chunks: Option<Vec<Arc<PayloadChunk>>>,
}

/// What the service tells the event loop.
#[derive(Debug)]
pub enum ServiceEvent {
    /// Every chunk of the payload arrived and reassembled.
    Reassembled { payload: Vec<u8> },
}

/// Handle to a running service.
pub struct WaggleHandle {
    pub messages: mpsc::Sender<ServiceMessage>,
    pub events: mpsc::UnboundedReceiver<ServiceEvent>,
    pub stats: Arc<WaggleStats>,
}

/// A peer on the topic, as of its newest connection. Events of a newer
/// connection replace what we know; those of an older one are ignored.
struct Peer {
    connection_id: ConnectionId,
    /// Queues pieces for the peer, if it is subscribed to us.
    sender: Option<PieceSender>,
    /// Whether our subscription stream to the peer is open.
    subscribed: bool,
    /// Requests the peer let time out, less the chunks we lacked it sent since.
    unanswered_requests: usize,
}

impl Peer {
    fn new(connection_id: ConnectionId) -> Self {
        Self {
            connection_id,
            sender: None,
            subscribed: false,
            unanswered_requests: 0,
        }
    }

    fn request_timed_out(&mut self) {
        self.unanswered_requests = self.unanswered_requests.saturating_add(1);
    }

    fn sent_new_chunk(&mut self) {
        self.unanswered_requests = self.unanswered_requests.saturating_sub(1);
    }

    /// The send queue, if the subscription is mutual and open.
    fn sender(&self) -> Option<&PieceSender> {
        match &self.sender {
            Some(sender) if self.subscribed && !sender.is_closed() => Some(sender),
            _ => None,
        }
    }
}

type TopicPeers = HashMap<PeerId, Peer>;

/// Lighthouse `peer_on_connection`: what we know about `peer_id` on
/// `connection_id`, or `None` if the event is of an older connection.
fn peer_on_connection(
    peers: &mut TopicPeers,
    peer_id: PeerId,
    connection_id: ConnectionId,
) -> Option<&mut Peer> {
    match peers.entry(peer_id) {
        Entry::Vacant(entry) => Some(entry.insert(Peer::new(connection_id))),
        Entry::Occupied(entry) => {
            let peer = entry.into_mut();
            match connection_id.cmp(&peer.connection_id) {
                Ordering::Greater => {
                    *peer = Peer::new(connection_id);
                    Some(peer)
                }
                Ordering::Equal => Some(peer),
                Ordering::Less => None,
            }
        }
    }
}

/// Removes `peer_id` as our stream to it on `connection_id` ended, unless it
/// has a newer connection. Dropping its sender ends its subscription to us.
fn remove_peer_on_connection(peers: &mut TopicPeers, peer_id: PeerId, connection_id: ConnectionId) {
    if peers
        .get(&peer_id)
        .is_some_and(|peer| peer.connection_id == connection_id)
    {
        peers.remove(&peer_id);
    }
}

/// A chunk of a payload. Only valid chunks are kept.
#[derive(Clone)]
enum Chunk {
    Unknown {
        /// The peer we last requested the chunk from, and when.
        requested: Option<(PeerId, Instant)>,
    },
    Valid {
        chunk: Arc<PayloadChunk>,
        /// Our own encoding, made once and shared by every send.
        encoded: Option<Bytes>,
        /// The peers we pushed the chunk to.
        pushes: usize,
    },
}

impl Chunk {
    fn unknown() -> Self {
        Chunk::Unknown { requested: None }
    }

    fn valid(chunk: Arc<PayloadChunk>) -> Self {
        Chunk::Valid {
            chunk,
            encoded: None,
            pushes: 0,
        }
    }
}

struct PayloadPeer {
    /// What the peer last told us it has; `Some` once it tracks the payload.
    has: Option<CellBitmap>,
    sent_to: CellBitmap,
    received_from: CellBitmap,
    /// The ordered send stream on which we've queued this payload's signature.
    signature_sent_on: Option<async_channel::WeakSender<ObjectPieces>>,
    /// What we last told the peer we have.
    announced: Option<CellBitmap>,
    /// Chunks we pushed to the peer, see `max_pushes_per_peer`.
    pushes: usize,
    banned: bool,
    /// Turn-taking: the chunks we may not push to the peer, if it is on.
    we_wait: Option<CellBitmap>,
    /// When the peer first told us it has each chunk.
    has_since: Vec<Option<Instant>>,
}

impl PayloadPeer {
    fn new(count: usize, we_wait: Option<CellBitmap>) -> Self {
        Self {
            has: None,
            sent_to: CellBitmap::with_len(count),
            received_from: CellBitmap::with_len(count),
            signature_sent_on: None,
            announced: None,
            pushes: 0,
            banned: false,
            we_wait,
            has_since: vec![None; count],
        }
    }

    /// Turn-taking: whether the peer is the waiting end for chunk `index`.
    fn waits(&self, index: usize) -> bool {
        self.we_wait.as_ref().is_some_and(|we_wait| !we_wait.get(index))
    }

    /// Records that the peer has `have`, as of `now`.
    fn update_has(&mut self, have: CellBitmap, now: Instant) {
        for index in have.ones() {
            if let Some(since) = self.has_since.get_mut(index) {
                since.get_or_insert(now);
            }
        }
        self.has = Some(have);
    }

    fn needs_signature(&self, sender: &PieceSender) -> bool {
        // Receiving or advertising a valid chunk implies the peer has verified
        // the payload's signature. Peers keep valid chunks for the payload's life.
        self.has.as_ref().is_none_or(|has| has.num_set_bits() == 0)
            && self.received_from.num_set_bits() == 0
            && !self
                .signature_sent_on
                .as_ref()
                .and_then(|queued_on| queued_on.upgrade())
                .is_some_and(|queued_on| queued_on.same_channel(sender))
    }

    /// Turn-taking: when chunk `index` may be requested from the peer, if it
    /// has it. The waiting end gets `delay` to let the chunk arrive elsewhere.
    fn requestable_at(&self, index: usize, delay: Duration) -> Option<Instant> {
        let since = (*self.has_since.get(index)?)?;
        if self.waits(index) {
            since.checked_add(delay)
        } else {
            Some(since)
        }
    }

    /// The chunks the peer has that we may request from it at `now`.
    fn requestable(&self, now: Instant, delay: Duration) -> Option<CellBitmap> {
        let has = self.has.as_ref()?;
        if self.we_wait.is_none() {
            return Some(has.clone());
        }
        let mut requestable = CellBitmap::with_len(has.len());
        for index in has.ones() {
            if self.requestable_at(index, delay).is_some_and(|at| at <= now) {
                requestable.set(index);
            }
        }
        Some(requestable)
    }

    /// Whether the peer is known to have the chunk at `index`.
    fn knows(&self, index: usize) -> bool {
        index >= self.sent_to.len()
            || self.has.as_ref().is_some_and(|has| has.get(index))
            || self.sent_to.get(index)
            || self.received_from.get(index)
    }

    /// The chunks the peer is known to have, if it tracks the payload.
    fn known_chunks(&self) -> Option<CellBitmap> {
        let has = self.has.as_ref()?;
        Some(has.union(&self.sent_to).union(&self.received_from))
    }
}

fn new_payload_peer(
    params: &WaggleParams,
    object_id: &Root,
    local: &PeerId,
    peer: &PeerId,
) -> PayloadPeer {
    let count = params.chunk_count;
    let we_wait = params
        .turn_taking
        .then(|| waiting_turns(object_id, local, peer, count));
    PayloadPeer::new(count, we_wait)
}

struct PushCandidate<'a> {
    peer_id: PeerId,
    sender: &'a PieceSender,
    queued: usize,
    remaining_pushes: usize,
    skip: CellBitmap,
}

struct RequestCandidate<'a> {
    peer_id: PeerId,
    sender: &'a PieceSender,
    has: CellBitmap,
    unanswered: usize,
    outstanding: usize,
    request: CellBitmap,
}

/// What `Payload::send` sends along with our metadata.
struct Outgoing<'a> {
    request: Option<&'a CellBitmap>,
    chunk: Option<usize>,
    kind: &'static str,
}

struct Payload {
    params: WaggleParams,
    local_peer_id: PeerId,
    topic: Arc<str>,
    stats: Arc<WaggleStats>,
    block_root: Root,
    object_id: Bytes,
    /// Our encoded metadata without requests for what we have, shared by the
    /// messages announcing it.
    announcement: Option<(CellBitmap, Bytes)>,
    payload_chunks_root: Root,
    signature: Vec<u8>,
    signature_verified: bool,
    slot: u64,
    chunks: Vec<Chunk>,
    /// When we registered the payload.
    registered: Instant,
    peers: HashMap<PeerId, PayloadPeer>,
    complete: bool,
    announcement_pending: bool,
    last_announced: Option<Instant>,
    /// When the first chunk a peer sent us became valid, see `push_phase`.
    first_chunk_at: Option<Instant>,
    request_retry_at: Option<Instant>,
}

impl Payload {
    fn new(
        params: WaggleParams,
        local_peer_id: PeerId,
        topic: Arc<str>,
        stats: Arc<WaggleStats>,
        payload_chunks_root: Root,
        block_root: Root,
        slot: u64,
    ) -> Self {
        Self {
            object_id: Bytes::copy_from_slice(&block_root),
            chunks: vec![Chunk::unknown(); params.chunk_count],
            params,
            local_peer_id,
            topic,
            stats,
            block_root,
            announcement: None,
            payload_chunks_root,
            signature: mock_signature(payload_chunks_root, params.signature_size),
            signature_verified: false,
            slot,
            registered: Instant::now(),
            peers: HashMap::new(),
            complete: false,
            announcement_pending: false,
            last_announced: None,
            first_chunk_at: None,
            request_retry_at: None,
        }
    }

    fn payload_peer(&mut self, peer_id: PeerId) -> &mut PayloadPeer {
        let (params, local, object_id) = (self.params, self.local_peer_id, self.block_root);
        self.peers
            .entry(peer_id)
            .or_insert_with(|| new_payload_peer(&params, &object_id, &local, &peer_id))
    }

    fn announcement_due(&self, now: Instant) -> bool {
        self.complete
            || self.last_announced.is_none_or(|last| {
                now.saturating_duration_since(last) >= self.params.announce_interval
            })
    }

    fn next_wake(&self, now: Instant) -> Option<Instant> {
        let announce_at = self
            .last_announced
            .filter(|_| self.announcement_pending && !self.announcement_due(now))
            .and_then(|last| last.checked_add(self.params.announce_interval));
        [announce_at, self.next_request_at(now)]
            .into_iter()
            .flatten()
            .min()
    }

    fn next_request_at(&self, now: Instant) -> Option<Instant> {
        if self.complete {
            return None;
        }
        let request_at = self.registered.checked_add(self.params.request_delay)?;
        if now < request_at {
            return Some(request_at);
        }
        let request_timeout = self.request_timeout();
        // Turn-taking: when a chunk we lack becomes requestable from the
        // waiting end that announced it.
        let turn_delay = self.params.turn_request_delay;
        let turns_at = self.peers.values().flat_map(|peer| {
            self.chunks
                .iter()
                .enumerate()
                .filter(|(index, chunk)| {
                    matches!(chunk, Chunk::Unknown { .. }) && peer.waits(*index)
                })
                .filter_map(move |(index, _)| peer.requestable_at(index, turn_delay))
        });
        self.chunks
            .iter()
            .filter_map(|chunk| match chunk {
                Chunk::Unknown {
                    requested: Some((_, requested_at)),
                } => requested_at.checked_add(request_timeout),
                _ => None,
            })
            .chain(self.request_retry_at)
            .chain(turns_at)
            .filter(|at| *at > now)
            .min()
    }

    fn have(&self) -> CellBitmap {
        let mut have = CellBitmap::with_len(self.params.chunk_count);
        for (index, chunk) in self.chunks.iter().enumerate() {
            if matches!(chunk, Chunk::Valid { .. }) {
                have.set(index);
            }
        }
        have
    }

    fn valid_count(&self) -> usize {
        self.chunks
            .iter()
            .filter(|chunk| matches!(chunk, Chunk::Valid { .. }))
            .count()
    }

    /// Disseminates the chunk at `index`, which just became valid, and
    /// reassembles the payload once every chunk is valid.
    fn on_chunk_valid(
        &mut self,
        index: usize,
        peers: &TopicPeers,
        rng: &mut StdRng,
        events: &mpsc::UnboundedSender<ServiceEvent>,
    ) {
        self.first_chunk_at.get_or_insert_with(Instant::now);
        self.push_chunks(vec![index], peers, rng);
        self.announcement_pending = true;

        if self.complete || self.valid_count() < self.chunks.len() {
            return;
        }
        self.complete = true;
        let chunks: Vec<&[u8]> = self
            .chunks
            .iter()
            .filter_map(|chunk| match chunk {
                Chunk::Valid { chunk, .. } => Some(chunk.chunk.as_slice()),
                Chunk::Unknown { .. } => None,
            })
            .collect();
        match reassemble(&chunks, &self.params) {
            Some(payload) => {
                event!(
                    "waggle_reassembled",
                    block_root = hex_bytes(&self.block_root),
                    since_tracked_ms = self.registered.elapsed().as_millis()
                );
                let _ = events.send(ServiceEvent::Reassembled { payload });
            }
            // The chunks match the commitment, so the builder committed to a
            // non-canonical split. No peer is at fault.
            None => warn!("reassembled payload is not canonically chunked"),
        }
    }

    /// Our encoding of the valid chunk at `index`, made when first sent.
    fn encoded_chunk(&mut self, index: usize, include_signature: bool) -> Option<Bytes> {
        let Some(Chunk::Valid { chunk, encoded, .. }) = self.chunks.get_mut(index) else {
            return None;
        };
        if encoded.is_none() {
            match encode_chunk(chunk, &self.signature, self.params.reuse_signature) {
                Ok(bytes) => *encoded = Some(bytes),
                Err(err) => {
                    warn!(%err, index, "unable to encode payload chunk");
                    return None;
                }
            }
        }
        let mut bytes = encoded.clone()?;
        if !include_signature {
            bytes.truncate(bytes.len() - self.signature.len());
        }
        Some(bytes)
    }

    fn valid_chunk(&self, index: usize, chunk: &PayloadChunk, signature: &[u8]) -> bool {
        let signature_ok = if self.params.reuse_signature && signature.is_empty() {
            self.signature_verified
        } else {
            signature == self.signature
        };
        signature_ok
            && match &self.chunks[index] {
                Chunk::Valid { chunk: known, .. } => known.as_ref() == chunk,
                Chunk::Unknown { .. } => chunk.verify_inclusion_proof(&self.payload_chunks_root),
            }
    }

    /// Queues a message for `peer_id`: the chunk, if any, and our metadata
    /// (that we have `have`, and request `request`). The metadata is left out
    /// if it is no news to the peer. Returns whether the message was queued.
    fn send(
        &mut self,
        peer_id: PeerId,
        sender: &PieceSender,
        have: &CellBitmap,
        out: Outgoing<'_>,
    ) -> bool {
        let include_signature = out.chunk.is_some()
            && !self.signature.is_empty()
            && (!self.params.reuse_signature
                || self.peers.get(&peer_id).is_none_or(|peer| peer.needs_signature(sender)));
        let encoded_chunk = match out.chunk {
            Some(index) => match self.encoded_chunk(index, include_signature) {
                Some(bytes) => Some(bytes),
                None => return false,
            },
            None => None,
        };
        let announce = out.request.is_some()
            || self
                .peers
                .get(&peer_id)
                .and_then(|peer| peer.announced.as_ref())
                != Some(have);
        let metadata = announce.then(|| match (out.request, &self.announcement) {
            (None, Some((announced, metadata))) if announced == have => metadata.clone(),
            _ => {
                let metadata = Bytes::from(
                    ChunkMetadata {
                        slot: self.slot,
                        have: have.clone(),
                        request: out
                            .request
                            .cloned()
                            .unwrap_or_else(|| CellBitmap::with_len(self.params.chunk_count)),
                    }
                    .to_ssz(),
                );
                if out.request.is_none() {
                    self.announcement = Some((have.clone(), metadata.clone()));
                }
                metadata
            }
        });
        let message = ObjectPieces {
            object_id: self.object_id.clone(),
            metadata,
            pieces: encoded_chunk,
        };
        let frame_len = object_pieces_frame_len(&message);
        // Fields are `Bytes`: the clone shares their content.
        let traced = message.clone();
        if let Err(err) = sender.try_send(message) {
            debug!(%err, %peer_id, kind = out.kind, index = ?out.chunk, "unable to send message");
            bump(&self.stats.send_errors);
            return false;
        }
        self.stats
            .tx_bytes
            .fetch_add(frame_len as u64, AtomicOrdering::Relaxed);
        trace_wire(
            "wire_send",
            &peer_id,
            &self.topic,
            &traced,
            out.chunk.map(|index| index as u8),
        );

        if include_signature {
            bump(&self.stats.signatures_sent);
        } else if out.chunk.is_some() && self.params.reuse_signature {
            bump(&self.stats.signatures_omitted);
        }
        let reuse_signature = self.params.reuse_signature;
        let payload_peer = self.payload_peer(peer_id);
        if let Some(index) = out.chunk {
            payload_peer.sent_to.set(index);
            if reuse_signature && include_signature {
                payload_peer.signature_sent_on = Some(sender.downgrade());
            }
        }
        if announce {
            payload_peer.announced = Some(have.clone());
        }
        true
    }

    fn send_chunk(
        &mut self,
        index: usize,
        peer_id: PeerId,
        sender: &PieceSender,
        have: &CellBitmap,
    ) -> bool {
        let out = Outgoing {
            request: None,
            chunk: Some(index),
            kind: "chunk",
        };
        self.send(peer_id, sender, have, out)
    }

    /// Lighthouse `push_chunks`: pushes the valid chunks at `indices` to peers
    /// that track the payload and aren't known to have them, one peer at a
    /// time, until each went to `push_peers` peers. The chunks pushed to the
    /// fewest peers go first, randomly among them, and the candidate with the
    /// shortest send queue is picked, randomly among equals.
    fn push_chunks(&mut self, mut indices: Vec<usize>, peers: &TopicPeers, rng: &mut StdRng) {
        let push_phase = self.params.push_phase;
        if self
            .first_chunk_at
            .is_some_and(|first_chunk_at| first_chunk_at.elapsed() >= push_phase)
        {
            return;
        }
        let push_peers = self.params.push_peers;
        indices.retain(|index| {
            matches!(self.chunks.get(*index), Some(Chunk::Valid { pushes, .. }) if *pushes < push_peers)
        });
        if indices.is_empty() {
            return;
        }

        let peer_count = peers.values().filter(|peer| peer.sender().is_some()).count();
        let max_pushes = self.params.max_pushes_per_peer(peer_count);
        let single_index = match indices.as_slice() {
            [index] => Some(*index),
            _ => None,
        };
        let count = self.params.chunk_count;
        let mut candidates = peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                let sender = peer.sender()?;
                let payload_peer = self.peers.get(peer_id)?;
                if payload_peer.banned {
                    return None;
                }
                let remaining_pushes = max_pushes.saturating_sub(payload_peer.pushes);
                if remaining_pushes == 0 {
                    return None;
                }
                let mut skip = match single_index {
                    Some(index) => {
                        payload_peer.has.as_ref()?;
                        if payload_peer.knows(index) {
                            return None;
                        }
                        CellBitmap::with_len(count)
                    }
                    None => payload_peer.known_chunks()?,
                };
                // Turn-taking: the chunks the peer pushes over our link, not us.
                if let Some(we_wait) = &payload_peer.we_wait {
                    if single_index.is_some_and(|index| we_wait.get(index)) {
                        return None;
                    }
                    skip = skip.union(we_wait);
                }
                Some(PushCandidate {
                    peer_id: *peer_id,
                    sender,
                    queued: sender.len(),
                    remaining_pushes,
                    skip,
                })
            })
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return;
        }
        // `peers` is a HashMap: sort before shuffling so a seed reproduces.
        candidates.sort_by_key(|candidate| candidate.peer_id);
        candidates.shuffle(rng);

        let have = self.have();
        for _ in 0..push_peers {
            indices.shuffle(rng);
            let chunks = &self.chunks;
            indices.sort_by_key(|index| match chunks.get(*index) {
                Some(Chunk::Valid { pushes, .. }) => *pushes,
                _ => usize::MAX,
            });
            indices.retain(|index| self.push_chunk_to_one(*index, &mut candidates, &have));
            if indices.is_empty() {
                break;
            }
        }
    }

    /// Pushes the chunk at `index` to the candidate with the shortest queue
    /// that may get another push. Returns whether it was pushed.
    fn push_chunk_to_one(
        &mut self,
        index: usize,
        candidates: &mut [PushCandidate<'_>],
        have: &CellBitmap,
    ) -> bool {
        let push_peers = self.params.push_peers;
        if !matches!(self.chunks.get(index), Some(Chunk::Valid { pushes, .. }) if *pushes < push_peers)
        {
            return false;
        }
        loop {
            let Some(candidate) = candidates
                .iter_mut()
                .filter(|candidate| candidate.remaining_pushes > 0 && !candidate.skip.get(index))
                .min_by_key(|candidate| candidate.queued)
            else {
                return false;
            };
            candidate.skip.set(index);
            if self.send_chunk(index, candidate.peer_id, candidate.sender, have) {
                bump(&self.stats.chunks_pushed);
                candidate.queued += 1;
                candidate.remaining_pushes -= 1;
                if let Some(peer) = self.peers.get_mut(&candidate.peer_id) {
                    peer.pushes += 1;
                }
                if let Some(Chunk::Valid { pushes, .. }) = self.chunks.get_mut(index) {
                    *pushes += 1;
                }
                return true;
            }
        }
    }

    fn push_pending_chunks(&mut self, peers: &TopicPeers, rng: &mut StdRng) {
        self.push_chunks((0..self.chunks.len()).collect(), peers, rng);
    }

    /// Announces our metadata to every mutually subscribed peer.
    fn announce(&mut self, peers: &TopicPeers) {
        let have = self.have();
        for (peer_id, peer) in peers {
            if let Some(sender) = peer.sender() {
                self.announce_to(*peer_id, sender, &have);
            }
        }
    }

    fn announce_to(&mut self, peer_id: PeerId, sender: &PieceSender, have: &CellBitmap) {
        let payload_peer = self.payload_peer(peer_id);
        if payload_peer.banned || payload_peer.announced.as_ref() == Some(have) {
            return;
        }
        let out = Outgoing {
            request: None,
            chunk: None,
            kind: "announcement",
        };
        if self.send(peer_id, sender, have, out) {
            bump(&self.stats.announcements);
        }
    }

    fn request_timeout(&self) -> Duration {
        let chunk_len = self
            .chunks
            .iter()
            .filter_map(|chunk| match chunk {
                Chunk::Valid { chunk, .. } => Some(chunk.chunk.len()),
                Chunk::Unknown { .. } => None,
            })
            .max()
            .unwrap_or_default();
        self.params.request_timeout_for(chunk_len)
    }

    /// Lighthouse `request_missing_chunks`: requests the chunks we lack, rarest
    /// first, each from one peer that has it, preferring the peers that left
    /// the fewest requests unanswered, then the fewest outstanding.
    fn request_missing_chunks(&mut self, peers: &mut TopicPeers, now: Instant, rng: &mut StdRng) {
        if now.saturating_duration_since(self.registered) < self.params.request_delay {
            return;
        }
        self.request_retry_at = None;

        let request_timeout = self.request_timeout();
        let mut missing = vec![];
        let mut outstanding = HashMap::<PeerId, usize>::new();
        for (index, chunk) in self.chunks.iter().enumerate() {
            let Chunk::Unknown { requested } = chunk else {
                continue;
            };
            match requested {
                Some((peer_id, requested_at))
                    if now.saturating_duration_since(*requested_at) < request_timeout =>
                {
                    *outstanding.entry(*peer_id).or_default() += 1;
                }
                _ => missing.push(index),
            }
        }
        if missing.is_empty() {
            return;
        }
        let count = self.params.chunk_count;
        let mut missing_chunks = CellBitmap::with_len(count);
        for index in &missing {
            missing_chunks.set(*index);
        }

        let max_unanswered = self.params.max_unanswered_requests;
        let mut candidates = peers
            .iter()
            .filter_map(|(peer_id, peer)| {
                let sender = peer.sender()?;
                let payload_peer = self.peers.get(peer_id)?;
                let unanswered = peer.unanswered_requests;
                if payload_peer.banned || unanswered >= max_unanswered {
                    return None;
                }
                let has = payload_peer.requestable(now, self.params.turn_request_delay)?;
                if has.intersection(&missing_chunks).num_set_bits() == 0 {
                    return None;
                }
                Some(RequestCandidate {
                    peer_id: *peer_id,
                    sender,
                    has,
                    unanswered,
                    outstanding: outstanding.get(peer_id).copied().unwrap_or_default(),
                    request: CellBitmap::with_len(count),
                })
            })
            .collect::<Vec<_>>();
        let max_requests = self.params.max_requests_per_peer;
        if candidates
            .iter()
            .all(|candidate| candidate.outstanding >= max_requests)
        {
            return;
        }
        candidates.sort_by_key(|candidate| candidate.peer_id);
        candidates.shuffle(rng);
        missing.shuffle(rng);
        // Rarest first: otherwise a peer that has them could be asked for
        // chunks other peers have too, and have no requests left.
        missing.sort_by_cached_key(|index| {
            candidates
                .iter()
                .filter(|candidate| candidate.has.get(*index))
                .count()
        });

        for index in missing {
            let timed_out = match self.chunks.get(index) {
                Some(Chunk::Unknown {
                    requested: Some((peer_id, _)),
                }) => Some(*peer_id),
                _ => None,
            };
            let chosen = candidates
                .iter_mut()
                .filter(|candidate| candidate.outstanding < max_requests && candidate.has.get(index))
                .min_by_key(|candidate| {
                    (
                        Some(candidate.peer_id) == timed_out,
                        candidate.unanswered,
                        candidate.outstanding,
                    )
                });
            let Some(candidate) = chosen else {
                continue;
            };
            candidate.outstanding += 1;
            candidate.request.set(index);
        }

        let have = self.have();
        let mut unanswered_by = vec![];
        for candidate in &candidates {
            if candidate.request.num_set_bits() == 0 {
                continue;
            }
            let out = Outgoing {
                request: Some(&candidate.request),
                chunk: None,
                kind: "request",
            };
            if !self.send(candidate.peer_id, candidate.sender, &have, out) {
                // Nobody tells us once the queue has room: try again later.
                self.request_retry_at = now.checked_add(self.params.request_retry_delay);
                continue;
            }
            let waiting_end = self.peers.get(&candidate.peer_id);
            for index in candidate.request.ones() {
                if waiting_end.is_some_and(|peer| peer.waits(index)) {
                    bump(&self.stats.turn_requests);
                }
                if let Some(Chunk::Unknown { requested }) = self.chunks.get_mut(index) {
                    bump(&self.stats.chunks_requested);
                    if let Some((previous_peer, _)) = requested {
                        bump(&self.stats.requests_retried);
                        unanswered_by.push(*previous_peer);
                    }
                    *requested = Some((candidate.peer_id, now));
                }
            }
        }
        for peer_id in unanswered_by {
            if let Some(peer) = peers.get_mut(&peer_id) {
                peer.request_timed_out();
            }
        }
    }
}

/// A waggle message about a payload, decoded.
struct Message {
    block_root: Root,
    metadata: Option<ChunkMetadata>,
    chunk: Option<Arc<PayloadChunk>>,
    signature: Bytes,
}

impl Message {
    fn decode(pieces: &ObjectPieces, params: &WaggleParams) -> Result<Self, String> {
        let block_root: Root = pieces
            .object_id
            .as_ref()
            .try_into()
            .map_err(|_| "invalid object id size".to_string())?;
        let metadata = pieces
            .metadata
            .as_ref()
            .map(|metadata| {
                ChunkMetadata::from_ssz(metadata, params.chunk_count)
                    .ok_or_else(|| "malformed metadata".to_string())
            })
            .transpose()?;
        let (chunk, signature) = if let Some(bytes) = &pieces.pieces {
            let (start, end) = if params.reuse_signature {
                let header = bytes
                    .first_chunk::<CHUNK_LENGTH_PREFIX>()
                    .ok_or_else(|| "missing compressed chunk length".to_string())?;
                let len = u32::from_le_bytes(*header) as usize;
                let end = CHUNK_LENGTH_PREFIX
                    .checked_add(len)
                    .filter(|end| *end <= bytes.len())
                    .ok_or_else(|| "invalid compressed chunk length".to_string())?;
                let suffix_len = bytes.len() - end;
                if suffix_len != 0 && suffix_len != params.signature_size {
                    return Err("invalid chunk signature length".to_string());
                }
                (CHUNK_LENGTH_PREFIX, end)
            } else {
                let end = bytes
                    .len()
                    .checked_sub(params.signature_size)
                    .ok_or_else(|| "missing chunk signature".to_string())?;
                (0, end)
            };
            let chunk = decode_chunk(&bytes[start..end], params)?;
            (Some(Arc::new(chunk)), bytes.slice(end..))
        } else {
            (None, Bytes::new())
        };
        Ok(Self {
            block_root,
            metadata,
            chunk,
            signature,
        })
    }
}

/// Disseminates the payloads of the topic. Lighthouse
/// `PayloadDisseminationService`, minus the chain.
pub struct WaggleService {
    params: WaggleParams,
    local_peer_id: PeerId,
    topic: Arc<str>,
    message_recv: mpsc::Receiver<ServiceMessage>,
    topic_events: async_channel::Receiver<TopicEvent>,
    events: mpsc::UnboundedSender<ServiceEvent>,
    stats: Arc<WaggleStats>,
    requests_pending: bool,
    peers: TopicPeers,
    payloads: HashMap<Root, Payload>,
    rng: StdRng,
}

impl WaggleService {
    /// Spawns the service of `topic`, whose events arrive on `topic_events`.
    pub fn spawn(
        params: WaggleParams,
        local_peer_id: PeerId,
        topic: &str,
        topic_events: async_channel::Receiver<TopicEvent>,
        seed: u64,
    ) -> WaggleHandle {
        let (messages, message_recv) = mpsc::channel(MESSAGE_QUEUE_SIZE);
        let (events, events_recv) = mpsc::unbounded_channel();
        let stats = Arc::new(WaggleStats::default());
        let service = WaggleService {
            params,
            local_peer_id,
            topic: Arc::from(topic),
            message_recv,
            topic_events,
            events,
            stats: stats.clone(),
            requests_pending: false,
            peers: HashMap::new(),
            payloads: HashMap::new(),
            rng: StdRng::seed_from_u64(seed ^ 0x7761_6767_6c65),
        };
        tokio::spawn(service.run());
        WaggleHandle {
            messages,
            events: events_recv,
            stats,
        }
    }

    async fn run(mut self) {
        loop {
            // Yield once the task's budget is used up: `topic_events` is no
            // tokio channel, so taking from it uses none of the budget.
            consume_budget().await;

            let wake_at = self.next_wake(Instant::now());
            select! {
                // Biased, so that chunks are only requested and announcements
                // only made once there is nothing else to do.
                biased;
                message = self.message_recv.recv() => {
                    let Some(message) = message else { break };
                    self.handle_application_message(message);
                }
                topic_event = self.topic_events.recv() => {
                    let Ok(topic_event) = topic_event else { break };
                    self.handle_waggle_event(topic_event);
                }
                _ = sleep_until(wake_at) => self.request_missing_chunks(),
                _ = std::future::ready(()), if self.requests_pending || self.announcements_pending() => {
                    // Requests first: they carry our metadata, which saves
                    // announcing it to the peers we request from.
                    if std::mem::take(&mut self.requests_pending) {
                        self.request_missing_chunks();
                    }
                    self.flush_announcements();
                }
            }
            let mutual = self.peers.values().filter(|p| p.sender().is_some()).count();
            self.stats.mutual_peers.store(mutual, AtomicOrdering::Relaxed);
        }
    }

    /// When there is next something to do that no message or event makes us
    /// do: request chunks, or announce news that is held back.
    fn next_wake(&self, now: Instant) -> Instant {
        self.payloads
            .values()
            .filter_map(|payload| payload.next_wake(now))
            .min()
            .unwrap_or_else(|| now + Duration::from_secs(3600))
    }

    fn handle_application_message(&mut self, message: ServiceMessage) {
        match message {
            ServiceMessage::PeerSubscribed {
                peer_id,
                connection_id,
                sender,
            } => {
                // The peer's subscription frame opened its stream to us.
                self.stats.rx_bytes.fetch_add(
                    subscription_frame_len(&self.topic) as u64,
                    AtomicOrdering::Relaxed,
                );
                if let Some(peer) = peer_on_connection(&mut self.peers, peer_id, connection_id) {
                    peer.sender = Some(sender);
                    self.try_inform_new_peer(peer_id);
                }
            }
            ServiceMessage::NewPayload(NewPayload {
                payload_chunks_root,
                block_root,
                slot,
                chunks,
            }) => {
                let (params, local, topic, stats) =
                    (self.params, self.local_peer_id, self.topic.clone(), self.stats.clone());
                let payload = self.payloads.entry(block_root).or_insert_with(|| {
                    event!("waggle_payload_tracked", block_root = hex_bytes(&block_root));
                    Payload::new(params, local, topic, stats, payload_chunks_root, block_root, slot)
                });
                if let Some(chunks) = chunks {
                    if chunks.len() != payload.chunks.len() {
                        warn!(len = chunks.len(), "unexpected number of chunks");
                        return;
                    }
                    let mut new_chunks = vec![];
                    for (index, (chunk, new_chunk)) in
                        payload.chunks.iter_mut().zip(chunks).enumerate()
                    {
                        if new_chunk.index as usize != index {
                            warn!("chunk index mismatch");
                            return;
                        }
                        if matches!(chunk, Chunk::Valid { .. }) {
                            continue;
                        }
                        *chunk = Chunk::valid(new_chunk);
                        new_chunks.push(index);
                    }
                    payload.complete = true;
                    // The builder has the signature before publishing its chunks.
                    payload.signature_verified = true;
                    // Peers that don't track the payload yet get the chunks
                    // pushed once they tell us that they do.
                    payload.push_chunks(new_chunks, &self.peers, &mut self.rng);
                }
                // Tell our peers that we track the payload and what we have, so
                // they tell us what they have and push chunks to us.
                payload.announce(&self.peers);
            }
        }
    }

    fn handle_waggle_event(&mut self, event: TopicEvent) {
        match event {
            TopicEvent::Opened {
                peer_id,
                connection_id,
            } => {
                // Our subscription frame went out on the new stream.
                self.stats.tx_bytes.fetch_add(
                    subscription_frame_len(&self.topic) as u64,
                    AtomicOrdering::Relaxed,
                );
                if let Some(peer) = peer_on_connection(&mut self.peers, peer_id, connection_id) {
                    peer.subscribed = true;
                    self.try_inform_new_peer(peer_id);
                }
            }
            TopicEvent::Pieces {
                peer_id,
                connection_id,
                pieces,
            } => {
                self.stats.rx_bytes.fetch_add(
                    object_pieces_frame_len(&pieces) as u64,
                    AtomicOrdering::Relaxed,
                );
                if self
                    .peers
                    .get(&peer_id)
                    .is_some_and(|peer| peer.connection_id > connection_id)
                {
                    // Sent on a previous connection, delivered late.
                    return;
                }
                let message = match Message::decode(&pieces, &self.params) {
                    Ok(message) => message,
                    Err(err) => {
                        debug!(%err, %peer_id, "malformed waggle message");
                        self.penalize_peer(peer_id, None, "waggle_malformed_message");
                        return;
                    }
                };
                trace_wire(
                    "wire_recv",
                    &peer_id,
                    &self.topic,
                    &pieces,
                    message.chunk.as_ref().map(|chunk| chunk.index),
                );
                // Whatever the peer tells us may make chunks requestable.
                self.requests_pending = true;
                self.handle_message(peer_id, message);
            }
            TopicEvent::Closed {
                peer_id,
                connection_id,
            } => remove_peer_on_connection(&mut self.peers, peer_id, connection_id),
        }
    }

    fn handle_message(&mut self, peer_id: PeerId, message: Message) {
        let count = self.params.chunk_count;
        let Some(payload) = self.payloads.get_mut(&message.block_root) else {
            if message.chunk.is_some() {
                // Peers only send chunks of payloads we told them we track.
                bump(&self.stats.chunks_dropped);
                self.penalize_peer(peer_id, None, "waggle_chunk_of_untracked_payload");
            }
            return;
        };
        if payload.payload_peer(peer_id).banned {
            if message.chunk.is_some() {
                bump(&self.stats.chunks_dropped);
            }
            return;
        }

        let carried_chunk = message.chunk.is_some();
        if let Some(message_chunk) = message.chunk {
            let index = message_chunk.index as usize;
            let peer = payload.payload_peer(peer_id);
            if index >= count || peer.received_from.get(index) {
                // Sent this chunk already, or out of bounds.
                bump(&self.stats.chunks_dropped);
                self.penalize_peer(peer_id, Some(message.block_root), "waggle_duplicate_chunk");
                return;
            }
            if !payload.valid_chunk(index, &message_chunk, &message.signature) {
                bump(&self.stats.chunks_dropped);
                self.penalize_peer(peer_id, Some(message.block_root), "waggle_invalid_chunk");
                return;
            }
            payload.payload_peer(peer_id).received_from.set(index);
            payload.signature_verified |= !message.signature.is_empty();
            if let Chunk::Unknown { requested } = payload.chunks[index] {
                bump(&self.stats.chunks_valid);
                // The peer we requested the chunk from, if it let the request
                // time out and another peer sent the chunk.
                let request_timeout = self.params.request_timeout_for(message_chunk.chunk.len());
                let unanswered_by = requested
                    .filter(|(from, at)| *from != peer_id && at.elapsed() >= request_timeout)
                    .map(|(from, _)| from);
                if let Some(peer) = unanswered_by.and_then(|peer| self.peers.get_mut(&peer)) {
                    peer.request_timed_out();
                }
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.sent_new_chunk();
                }
                payload.chunks[index] = Chunk::valid(message_chunk);
                event!(
                    "chunk_received",
                    index = index,
                    distinct = payload.valid_count(),
                    chunks = count,
                    from = peer_id
                );
                payload.on_chunk_valid(index, &self.peers, &mut self.rng, &self.events);
            } else {
                bump(&self.stats.chunks_duplicate);
            }
        }

        let Some(metadata) = message.metadata else {
            return;
        };
        if metadata.slot != payload.slot {
            self.penalize_peer(peer_id, Some(message.block_root), "waggle_wrong_slot");
            return;
        }
        let (params, local, object_id) = (payload.params, payload.local_peer_id, payload.block_root);
        let peer = payload
            .peers
            .entry(peer_id)
            .or_insert_with(|| new_payload_peer(&params, &object_id, &local, &peer_id));
        if peer
            .has
            .as_ref()
            .is_some_and(|has| has.difference(&metadata.have).num_set_bits() != 0)
        {
            self.penalize_peer(peer_id, Some(message.block_root), "waggle_lost_chunk");
            return;
        }
        // The peer dropped what we told it before it tracked the payload.
        let first_metadata = peer.has.is_none();
        if first_metadata {
            peer.announced = None;
        }
        peer.update_has(metadata.have.clone(), Instant::now());

        // Serve requests right away. We never send a peer a chunk twice.
        let mut send = vec![];
        for index in metadata.request.ones() {
            if metadata.have.get(index) || peer.received_from.get(index) {
                self.penalize_peer(
                    peer_id,
                    Some(message.block_root),
                    "waggle_request_for_held_chunk",
                );
                return;
            }
            if matches!(payload.chunks[index], Chunk::Valid { .. }) && !peer.sent_to.get(index) {
                send.push(index);
            }
        }
        if !send.is_empty() {
            if let Some(sender) = self.peers.get(&peer_id).and_then(Peer::sender) {
                let have = payload.have();
                for index in send {
                    if !payload.send_chunk(index, peer_id, sender, &have) {
                        break;
                    }
                    bump(&self.stats.chunks_served);
                }
            }
        }

        // Tell the peer what we have if it doesn't know yet. A peer pushing
        // chunks sends its metadata with each: answering each would defeat
        // coalescing our announcements, so leave it to the next flush.
        if carried_chunk && !first_metadata {
            payload.announcement_pending = true;
        } else if let Some(sender) = self.peers.get(&peer_id).and_then(Peer::sender) {
            let have = payload.have();
            payload.announce_to(peer_id, sender, &have);
        }

        // The peer tracks the payload now: push it what we didn't push to
        // enough peers yet.
        if first_metadata {
            payload.push_pending_chunks(&self.peers, &mut self.rng);
        }
    }

    fn try_inform_new_peer(&mut self, peer_id: PeerId) {
        let Some(sender) = self.peers.get(&peer_id).and_then(Peer::sender) else {
            // No sender yet, or the subscription isn't mutual yet.
            return;
        };
        for payload in self.payloads.values_mut() {
            // The peer may have reconnected, and forgotten what we told it.
            if let Some(payload_peer) = payload.peers.get_mut(&peer_id) {
                payload_peer.announced = None;
            }
            let have = payload.have();
            payload.announce_to(peer_id, sender, &have);
        }
        self.requests_pending = true;
    }

    fn announcements_pending(&self) -> bool {
        let now = Instant::now();
        self.payloads
            .values()
            .any(|payload| payload.announcement_pending && payload.announcement_due(now))
    }

    /// Announces the payloads with news. Waiting until there is nothing else
    /// to do coalesces the announcements of chunks received in a burst.
    fn flush_announcements(&mut self) {
        let now = Instant::now();
        for payload in self.payloads.values_mut() {
            if payload.announcement_pending && payload.announcement_due(now) {
                payload.announcement_pending = false;
                payload.last_announced = Some(now);
                payload.announce(&self.peers);
            }
        }
    }

    fn request_missing_chunks(&mut self) {
        let now = Instant::now();
        for payload in self.payloads.values_mut() {
            payload.request_missing_chunks(&mut self.peers, now, &mut self.rng);
        }
    }

    /// Ignores `peer_id` for the rest of the payload of `block_root`, if any,
    /// and requests elsewhere what we requested from it.
    fn penalize_peer(&mut self, peer_id: PeerId, block_root: Option<Root>, reason: &'static str) {
        bump(&self.stats.penalties);
        event!("waggle_penalty", peer = peer_id, reason = reason);
        let Some(payload) = block_root.and_then(|root| self.payloads.get_mut(&root)) else {
            return;
        };
        payload.payload_peer(peer_id).banned = true;
        for chunk in &mut payload.chunks {
            if let Chunk::Unknown { requested } = chunk {
                if requested.is_some_and(|(from, _)| from == peer_id) {
                    *requested = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunk_signing::hash_pair;
    use crate::coding::sha256;

    fn params() -> WaggleParams {
        WaggleParams::default()
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn default_params_are_lighthouses() {
        let p = params();
        assert!(p.validate().is_ok());
        assert_eq!(p.proof_depth(), 6);
        assert_eq!(p.max_chunk_size(), 163_840);
        // Lighthouse: 1 + 4 + 6 * 32 + 163840, then snappy worst case + 1024.
        assert_eq!(p.max_chunk_ssz_len(), 164_037);
        assert_eq!(p.max_message_size(), 192_432);
        // Per-peer push cap with 200 and 50 peers.
        assert_eq!(p.max_pushes_per_peer(200), 2);
        assert_eq!(p.max_pushes_per_peer(50), 6);
    }

    #[test]
    fn non_power_of_two_chunk_counts_are_rejected() {
        for chunk_count in [0, 3, 63, 512] {
            let p = WaggleParams {
                chunk_count,
                ..params()
            };
            assert!(p.validate().is_err(), "{chunk_count}");
        }
    }

    #[test]
    fn chunks_verify_and_reassemble() {
        for len in [0, 1, 63, 64, 65, 100_000] {
            let data = payload(len);
            let (chunks, root) = build_payload_chunks(&data, &params()).unwrap();
            assert_eq!(chunks.len(), 64);
            for chunk in &chunks {
                assert!(chunk.verify_inclusion_proof(&root));
                let encoded = encode_chunk(chunk, &[], false).unwrap();
                let decoded = decode_chunk(&encoded, &params()).unwrap();
                assert_eq!(&decoded, chunk.as_ref());
            }
            let parts: Vec<&[u8]> = chunks.iter().map(|c| c.chunk.as_slice()).collect();
            assert_eq!(reassemble(&parts, &params()).unwrap(), data);
        }
    }

    #[test]
    fn signed_chunks_add_raw_bytes_to_the_waggle_frame() {
        let p = WaggleParams {
            signature_size: 2400,
            chunk_count: 2,
            ..params()
        };
        let unsigned = WaggleParams {
            signature_size: 0,
            ..p
        };
        let (chunks, root) = build_payload_chunks(&payload(1024), &p).unwrap();
        let mut tracked = Payload::new(
            p,
            PeerId::random(),
            Arc::from("/test"),
            Arc::default(),
            root,
            root,
            1,
        );
        let mut frame = ObjectPieces {
            object_id: Bytes::copy_from_slice(&root),
            metadata: None,
            pieces: Some(encode_chunk(&chunks[0], &[], false).unwrap()),
        };
        let unsigned_len = frame.pieces.as_ref().unwrap().len();
        assert!(Message::decode(&frame, &p).is_err());
        assert_eq!(p.max_message_size(), unsigned.max_message_size() + 2400);
        assert_eq!(
            p.request_timeout_for(512) - unsigned.request_timeout_for(512),
            p.request_timeout_per_byte * 2400,
        );

        frame.pieces = Some(encode_chunk(&chunks[0], &tracked.signature, false).unwrap());
        assert_eq!(frame.pieces.as_ref().unwrap().len(), unsigned_len + 2400);
        let message = Message::decode(&frame, &p).unwrap();
        let chunk = message.chunk.unwrap();
        assert_eq!(chunk, chunks[0]);
        assert!(tracked.valid_chunk(0, &chunk, &message.signature));
        let mut wrong_signature = message.signature.to_vec();
        wrong_signature[0] ^= 1;
        assert!(!tracked.valid_chunk(0, &chunk, &wrong_signature));
        tracked.chunks[0] = Chunk::valid(chunk);
        assert_eq!(tracked.encoded_chunk(0, true), frame.pieces);
    }

    #[test]
    fn signature_reuse_follows_queued_streams_and_peer_announcements() {
        let params = WaggleParams {
            signature_size: 2400,
            reuse_signature: true,
            chunk_count: 4,
            ..params()
        };
        assert!(params.validate().is_ok());
        let (chunks, root) = build_payload_chunks(&payload(4096), &params).unwrap();
        let make_payload = || {
            Payload::new(
                params,
                PeerId::random(),
                Arc::from("/test"),
                Arc::default(),
                root,
                root,
                1,
            )
        };
        let mut source = make_payload();
        source.chunks = chunks.into_iter().map(Chunk::valid).collect();
        let have = source.have();
        let peer = PeerId::random();
        let (sender, queue) = async_channel::bounded(1);
        sender
            .try_send(ObjectPieces {
                object_id: Bytes::new(),
                metadata: None,
                pieces: None,
            })
            .unwrap();
        assert!(!source.send_chunk(0, peer, &sender, &have));
        queue.try_recv().unwrap();

        assert!(source.send_chunk(0, peer, &sender, &have));
        let full_frame = queue.try_recv().unwrap();
        let full = Message::decode(&full_frame, &params).unwrap();
        assert_eq!(full.signature.len(), 2400);
        assert!(source.send_chunk(1, peer, &sender, &have));
        let short_frame = queue.try_recv().unwrap();
        let short = Message::decode(&short_frame, &params).unwrap();
        assert!(short.signature.is_empty());

        let mut receiver = make_payload();
        let short_chunk = short.chunk.unwrap();
        assert!(!receiver.valid_chunk(1, &short_chunk, &[]));
        assert!(receiver.valid_chunk(0, &full.chunk.unwrap(), &full.signature));
        receiver.signature_verified = true;
        assert!(receiver.valid_chunk(1, &short_chunk, &[]));
        let mut damaged = short_chunk.as_ref().clone();
        damaged.proof[0][0] ^= 1;
        assert!(!receiver.valid_chunk(1, &damaged, &[]));

        let (fresh_sender, fresh_queue) = async_channel::bounded(1);
        assert!(source.send_chunk(2, peer, &fresh_sender, &have));
        let reconnected = Message::decode(&fresh_queue.try_recv().unwrap(), &params).unwrap();
        assert_eq!(reconnected.signature, full.signature);

        let already_has_one = PeerId::random();
        let mut advertised = CellBitmap::with_len(params.chunk_count);
        advertised.set(0);
        source
            .payload_peer(already_has_one)
            .update_has(advertised, Instant::now());
        assert!(source.send_chunk(3, already_has_one, &fresh_sender, &have));
        let announced = Message::decode(&fresh_queue.try_recv().unwrap(), &params).unwrap();
        assert!(announced.signature.is_empty());
        assert_eq!(source.stats.signatures_sent.load(AtomicOrdering::Relaxed), 2);
        assert_eq!(source.stats.signatures_omitted.load(AtomicOrdering::Relaxed), 2);
    }

    #[test]
    fn root_is_hash_tree_root_of_chunk_hashes() {
        // Two chunks: root = sha256(sha256(c0) || sha256(c1)).
        let p = WaggleParams {
            chunk_count: 2,
            ..params()
        };
        let (chunks, root) = build_payload_chunks(b"abcd", &p).unwrap();
        assert_eq!(root, hash_pair(&sha256(b"ab"), &sha256(b"cd")));
        assert_eq!(chunks[1].proof, vec![sha256(b"ab")]);
    }

    #[test]
    fn exactly_one_end_of_a_link_pushes_each_chunk() {
        let (a, b) = (PeerId::random(), PeerId::random());
        let root = sha256(b"payload");
        let a_waits = waiting_turns(&root, &a, &b, 64);
        let b_waits = waiting_turns(&root, &b, &a, 64);
        for index in 0..64 {
            assert_ne!(a_waits.get(index), b_waits.get(index), "chunk {index}");
        }
        // About half each: a fair hash gives both ends a share.
        assert!((16..=48).contains(&a_waits.num_set_bits()), "{}", a_waits.num_set_bits());
        // Another payload orders the turns differently.
        assert_ne!(waiting_turns(&sha256(b"other"), &a, &b, 64), a_waits);
    }

    #[test]
    fn the_waiting_end_is_asked_only_after_the_turn_delay() {
        let (local, peer) = (PeerId::random(), PeerId::random());
        let p = WaggleParams {
            turn_taking: true,
            ..params()
        };
        let root = sha256(b"payload");
        let mut payload_peer = new_payload_peer(&p, &root, &local, &peer);
        let waits = (0..64).find(|index| payload_peer.waits(*index)).unwrap();
        let pushes = (0..64).find(|index| !payload_peer.waits(*index)).unwrap();
        let mut have = CellBitmap::with_len(64);
        have.set(waits);
        have.set(pushes);
        let start = Instant::now();
        payload_peer.update_has(have.clone(), start);

        let delay = p.turn_request_delay;
        let early = payload_peer.requestable(start + delay / 2, delay).unwrap();
        assert!(early.get(pushes) && !early.get(waits));
        let late = payload_peer.requestable(start + delay, delay).unwrap();
        assert!(late.get(pushes) && late.get(waits));
        // A repeated announcement doesn't restart the wait.
        payload_peer.update_has(have, start + delay);
        assert_eq!(payload_peer.requestable_at(waits, delay), Some(start + delay));

        // Without turn-taking every announced chunk is requestable at once.
        let mut plain = new_payload_peer(&params(), &root, &local, &peer);
        let mut have = CellBitmap::with_len(64);
        have.set(waits);
        plain.update_has(have, start);
        assert!(plain.requestable(start, delay).unwrap().get(waits));
    }

    #[test]
    fn tampered_chunks_fail_their_proof() {
        let (chunks, root) = build_payload_chunks(&payload(10_000), &params()).unwrap();
        let mut wrong_chunk = (*chunks[5]).clone();
        wrong_chunk.chunk = chunks[6].chunk.clone();
        assert!(!wrong_chunk.verify_inclusion_proof(&root));
        let mut wrong_index = (*chunks[5]).clone();
        wrong_index.index = 6;
        assert!(!wrong_index.verify_inclusion_proof(&root));
    }

    #[test]
    fn non_canonical_splits_do_not_reassemble() {
        let (chunks, _) = build_payload_chunks(&payload(10_000), &params()).unwrap();
        let mut parts: Vec<Vec<u8>> = chunks.iter().map(|c| c.chunk.clone()).collect();
        let moved = parts[0].pop().unwrap();
        parts[1].insert(0, moved);
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        assert!(reassemble(&refs, &params()).is_none());
        assert!(reassemble(&refs[..63], &params()).is_none());
    }

    #[test]
    fn oversized_payloads_are_rejected() {
        assert!(split_into_chunks(&vec![0; MAX_PAYLOAD_SIZE + 64], &params()).is_err());
        assert!(split_into_chunks(&vec![0; MAX_PAYLOAD_SIZE], &params()).is_ok());
    }

    #[test]
    fn metadata_roundtrips() {
        let mut have = CellBitmap::with_len(64);
        have.set(3);
        let mut request = CellBitmap::with_len(64);
        request.set(63);
        let metadata = ChunkMetadata {
            slot: 7,
            have,
            request,
        };
        let bytes = metadata.to_ssz();
        assert_eq!(bytes.len(), 24);
        assert_eq!(ChunkMetadata::from_ssz(&bytes, 64), Some(metadata));
        assert_eq!(ChunkMetadata::from_ssz(&bytes[..23], 64), None);
    }

    #[test]
    fn frame_lengths_count_keys_and_varints() {
        // object id: 1 + 1 + 32; metadata: 1 + 1 + 24; pieces: 1 + 2 + 200.
        let message = ObjectPieces {
            object_id: vec![1u8; 32].into(),
            metadata: Some(vec![2u8; 24].into()),
            pieces: Some(vec![3u8; 200].into()),
        };
        let body = 34 + 26 + 203;
        assert_eq!(object_pieces_frame_len(&message), 2 + body);
        // A metadata-only message with a one-byte length prefix.
        let announcement = ObjectPieces {
            pieces: None,
            ..message
        };
        assert_eq!(object_pieces_frame_len(&announcement), 1 + 34 + 26);
        assert_eq!(subscription_frame_len("/ec/waggle_payload/1"), 1 + 1 + 1 + 20);
    }
}
