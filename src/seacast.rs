//! Mode `seacast`: SEACAST's tier 4 broadcast of the payload (`seacast.md`
//! §6.2: one colour, interest `ALL`, duty `FORWARD`, every node decodes at
//! `K`) over the gossipsub binding (`seacast-bindings.md` §4), driven by
//! gattaca-com/seacast-rs's `SeacastNode`.
//!
//! The chunk topic is delegated in the patched gossipsub
//! (`Behaviour::delegate_topic`): the router keeps the subscriptions, the
//! mesh and the signatures, and this host does the rest. A chunk is a signed
//! gossipsub message whose data is the chunk's frame; offers, holdings and
//! asks are the binding's strings in IHAVE, IDONTWANT and IWANT. The relation
//! is the topic's mesh (`TypeParams::host_relations`), told to the node on
//! every change.
//!
//! The codec is simulated. Frames have the specification's `Chunk` layout and
//! size (`slot | root | group | descriptor | index | offsets | proof | data`,
//! with a proof of zeros), but no Merkle proof, Reed-Solomon parity or hash is
//! computed or checked: every node builds the same frames from the shared
//! payload seed, a chunk is accepted on its shape, and a group is decoded the
//! moment `K` of its chunks are held, by handing out the frames built at
//! start. There is no block: every node knows the group from the start.

use std::{
    cmp::Reverse,
    collections::{BTreeSet, BinaryHeap, HashMap},
    sync::Arc,
};

use libp2p::{
    gossipsub::{self, ControlKind, DelegatedOut, MessageId, RawMessage, TopicHash},
    PeerId, Swarm,
};
use seacast_codec::{
    chunk_id, group_id, proof_len, SegmentDescriptor, Sha256, MAX_CODED_BODY, UNIT,
};
use seacast_core::{
    BoundedDeferredStore, Bytes32, ChunkMsg, DispatchOutcome, GroupId, NodeConfig, NodeId,
    PenaltyReason, PreallocVec, QueueEntry, Rpc, RuntimeEnv, SeacastNode, Shape, SplitMix64,
    TimerEvent, Timestamp, TypeCodec, TypeId, ValidationResult,
};
use seacast_gossipsub::{
    chunk_id_of, message_id_of, payload_group, read_holding, read_offer, read_want, topic_join,
    write_entry, Inbound, Layout, PayloadCatalog, PayloadHost, CONTEXT_BYTES, PAYLOAD,
};
use tokio::time::{Duration, Instant};
use tracing::warn;

use crate::network::SimBehaviour;

/// A chunk's bytes, shared between the node's tables and the messages.
pub type Buf = Arc<[u8]>;
type Slot = seacast_core::PeerId;
type Catalog = PayloadCatalog<SimHost, SimCodec>;

/// Connections the node keeps state for (`CapacityConfig::max_peers`).
pub const MAX_PEERS: usize = 256;
/// The slot the simulated payload names. No block is gossiped.
const SLOT: u64 = 1;
/// RPCs a peer's gossipsub queue may hold before the node is asked for more:
/// the node chooses what to send at the last moment (`seacast.md` §4.12).
pub const QUEUE_DEPTH: usize = 2;
/// How soon a writer whose queue was full is tried again.
pub const WRITE_RETRY: Duration = Duration::from_millis(2);

/// The longest payload this mode carries: a coded group of at most 256
/// chunks of `UNIT` (`seacast-codec::MAX_CODED_BODY`).
pub const MAX_PAYLOAD: usize = MAX_CODED_BODY;

/// The group every node of the run derives from the shared payload, with its
/// frames, built once at start.
pub struct Template {
    pub group: GroupId,
    pub shape: Shape,
    pub chunks: Vec<ChunkMsg<Buf>>,
    pub payload: Buf,
}

impl Template {
    /// A coded group (`version = 2`, `N = 2K`) of `UNIT` segments, as
    /// `seacast-lite.md` §1 cuts a payload, with zero parity and a proof of
    /// zeros: only the sizes are the specification's.
    pub fn build(payload: &[u8]) -> Self {
        assert!(!payload.is_empty() && payload.len() <= MAX_PAYLOAD);
        let k = payload.len().div_ceil(UNIT) as u32;
        let n = 2 * k;
        let mut root = Sha256::new();
        root.update(payload);
        let descriptor = SegmentDescriptor {
            version: 2,
            hash_id: 0,
            encoding: 0,
            count: n,
            segment_size: UNIT as u32,
            total_length: payload.len() as u64,
            root: root.finalize(),
        };
        debug_assert!(descriptor.is_valid());
        let mut context = [0u8; CONTEXT_BYTES];
        context[..8].copy_from_slice(&SLOT.to_le_bytes());
        let key = Layout::Payload.group_key(&group_id(&descriptor), &context);
        let group = payload_group(key);
        let proof = vec![[0u8; 32]; proof_len(n)];
        let parity = vec![0u8; UNIT];
        let chunks = (0..n)
            .map(|index| {
                let data = match index < k {
                    true => {
                        let at = index as usize * UNIT;
                        &payload[at..(at + UNIT).min(payload.len())]
                    }
                    false => &parity[..],
                };
                let frame = Layout::Payload.build(&context, &key, &descriptor, index, &proof, data);
                sim_chunk(group, index, frame)
            })
            .collect();
        Self {
            group,
            shape: Shape { n, k },
            chunks,
            payload: Arc::from(payload),
        }
    }
}

/// A chunk as the node keeps it. Its id's content is zero: nothing is hashed,
/// and the group and index alone tell honest chunks apart.
fn sim_chunk(group: GroupId, index: u32, frame: Vec<u8>) -> ChunkMsg<Buf> {
    ChunkMsg {
        group,
        index,
        cached_id: chunk_id(&group, index, &[0; 32]),
        frame: Arc::from(frame),
        memo: [0; 32],
        wire_len: 0,
    }
}

/// A received message's data as a chunk: `None` where it is no `Chunk`.
fn read_chunk(data: Vec<u8>) -> Option<ChunkMsg<Buf>> {
    let (key, index) = {
        let f = Layout::Payload.split(&data, &[])?;
        (f.group, f.index)
    };
    Some(sim_chunk(payload_group(key), index, data))
}

/// The simulated codec: level 1 reads the frame's shape only, and level 2 is
/// the template.
pub struct SimCodec {
    template: Template,
}

impl TypeCodec<Buf> for SimCodec {
    fn shape(&self, chunk: &ChunkMsg<Buf>) -> Option<Shape> {
        let f = Layout::Payload.split(&chunk.frame, &[])?;
        Some(Shape {
            n: f.descriptor.n(),
            k: f.descriptor.k(),
        })
    }

    fn check(&self, chunk: &ChunkMsg<Buf>) -> bool {
        Layout::Payload.split(&chunk.frame, &[]).is_some_and(|f| {
            f.descriptor.is_valid()
                && f.index == chunk.index
                && f.index < f.descriptor.n()
                && f.group == chunk.group.key
        })
    }

    /// Simulated: no proof is checked.
    fn check_proof(&mut self, _chunk: &ChunkMsg<Buf>) -> ValidationResult {
        ValidationResult::Accept
    }

    fn header_id(&self, chunk: &ChunkMsg<Buf>) -> Bytes32 {
        Layout::Payload
            .split(&chunk.frame, &[])
            .map_or([0; 32], |f| group_id(&f.descriptor))
    }

    fn context<'a>(&self, chunk: &'a ChunkMsg<Buf>) -> &'a [u8] {
        &chunk.frame[..CONTEXT_BYTES.min(chunk.frame.len())]
    }

    /// Simulated: any `K` chunks of the group give every chunk and the body.
    fn decode(
        &mut self,
        group: &GroupId,
        available: &[ChunkMsg<Buf>],
        _shape: &Shape,
        out_rebuilt: &mut PreallocVec<ChunkMsg<Buf>>,
    ) -> Option<Buf> {
        let t = &self.template;
        if *group != t.group || (available.len() as u32) < t.shape.k {
            return None;
        }
        for chunk in &t.chunks {
            out_rebuilt.push(chunk.clone());
        }
        Some(t.payload.clone())
    }
}

/// The domain: the one group of the run is authentic, nothing else is.
pub struct SimHost {
    group: GroupId,
    node_ids: Vec<NodeId>,
}

impl PayloadHost for SimHost {
    fn authenticate(&mut self, group: &GroupId, _: &Bytes32, _: &[u8]) -> ValidationResult {
        match *group == self.group {
            true => ValidationResult::Accept,
            false => ValidationResult::Reject,
        }
    }

    fn authenticable(&self, group: &GroupId) -> bool {
        *group == self.group
    }

    fn node_id(&self, peer: Slot) -> NodeId {
        self.node_ids[peer as usize]
    }
}

/// Timers, the writers to wake and what a call left to do.
struct Env {
    start: Instant,
    timers: BinaryHeap<Reverse<(u64, u64, TimerEvent)>>,
    seq: u64,
    to_write: BTreeSet<Slot>,
    to_decode: Vec<GroupId>,
    delivered: Vec<(GroupId, Buf)>,
    penalties: HashMap<PenaltyReason, u64>,
}

impl Env {
    fn at(&self, t: Timestamp) -> Instant {
        self.start + Duration::from_secs_f64(t.max(0.0))
    }

    fn pop_due(&mut self) -> Option<TimerEvent> {
        let now = self.now().to_bits();
        match self.timers.peek() {
            Some(Reverse((due, ..))) if *due <= now => self.timers.pop().map(|Reverse(t)| t.2),
            _ => None,
        }
    }

    fn next_due(&self) -> Option<Instant> {
        self.timers
            .peek()
            .map(|Reverse((due, ..))| self.at(f64::from_bits(*due)))
    }
}

impl RuntimeEnv<Buf> for Env {
    fn now(&self) -> Timestamp {
        self.start.elapsed().as_secs_f64()
    }

    fn schedule_after(&mut self, delay: f64, event: TimerEvent) {
        self.seq += 1;
        // Non-negative doubles order as their bits do.
        let due = (self.now() + delay.max(0.0)).to_bits();
        self.timers.push(Reverse((due, self.seq, event)));
    }

    fn wake_writer(&mut self, peer: Slot) {
        self.to_write.insert(peer);
    }

    /// Level 2 runs after the node's call returns (`decode_group`).
    fn start_decode(&mut self, group: GroupId, _job: seacast_core::DecodeJob<'_, Buf>) {
        if !self.to_decode.contains(&group) {
            self.to_decode.push(group);
        }
    }

    fn deliver(&mut self, group: GroupId, object: Buf) {
        self.delivered.push((group, object));
    }

    fn penalise(&mut self, _peer: Slot, reason: PenaltyReason) {
        *self.penalties.entry(reason).or_default() += 1;
    }
}

/// What this node sent and received on the chunk topic.
#[derive(Default, Debug)]
pub struct SeacastStats {
    /// Chunk messages received; the first copy of an index not yet held;
    /// the rest (duplicates, and copies of chunks rebuilt by the decode).
    pub chunks_rx: u64,
    pub chunks_rx_new: u64,
    pub chunks_rx_dup: u64,
    /// Chunk messages written: unsolicited (pushes, the source's included)
    /// and answers to asks.
    pub pushes_tx: u64,
    pub answers_tx: u64,
    /// Strings written: offers (IHAVE) to mesh peers and to the others (the
    /// heartbeat's gossip), asks (IWANT) and holdings (IDONTWANT).
    pub offers_tx_mesh: u64,
    pub offers_tx_gossip: u64,
    pub offer_bytes_gossip: u64,
    pub wants_tx: u64,
    pub holdings_tx: u64,
    /// Chunks the decode gave that had not been received.
    pub rebuilt: u64,
    /// Writes put off because the peer's gossipsub queue was full.
    pub queue_waits: u64,
}

/// What `write_entry` gives, gathered for one peer.
#[derive(Default)]
struct Out {
    ihave: Vec<MessageId>,
    iwant: Vec<MessageId>,
    idontwant: Vec<MessageId>,
}

impl seacast_gossipsub::RpcOut<Buf> for Out {
    /// The chunk is written from the entry, as a message of ours.
    fn message(&mut self, _chunk: &ChunkMsg<Buf>) {}

    fn ihave(&mut self, _object_type: TypeId, entry: &[u8]) {
        self.ihave.push(MessageId::new(entry));
    }

    fn iwant(&mut self, entry: &[u8]) {
        self.iwant.push(MessageId::new(entry));
    }

    fn idontwant(&mut self, entry: &[u8]) {
        self.idontwant.push(MessageId::new(entry));
    }
}

/// The node of mode `seacast` and what it keeps of the swarm's peers.
pub struct SeacastHost {
    node: SeacastNode<Buf>,
    env: Env,
    catalog: Catalog,
    rng: SplitMix64,
    deferred: BoundedDeferredStore,
    topic: TopicHash,
    heartbeat: f64,
    slots: HashMap<PeerId, Slot>,
    peers: Vec<Option<PeerId>>,
    free: Vec<Slot>,
    meshed: Vec<bool>,
    joined: Vec<bool>,
    related: Vec<bool>,
    /// Writers whose gossipsub queue was full.
    blocked: BTreeSet<Slot>,
    /// Our signed message of each chunk, built once and sent to every peer.
    messages: HashMap<u32, RawMessage>,
    /// Indices received, for the duplicate count.
    received: Vec<bool>,
    pub stats: SeacastStats,
    delivered: Option<Buf>,
}

impl SeacastHost {
    /// `uplink_bps` is the node's configured uplink (`NodeConfig::uplink_bps`):
    /// it sizes the byte window and gives a fast node `R_FAST` and a source of
    /// 1 Gbit/s striped publishing.
    pub fn new(topic: TopicHash, payload: &[u8], uplink_bps: f64, seed: u64) -> Self {
        let template = Template::build(payload);
        let group = template.group;
        let n = template.shape.n as usize;
        let mut config = NodeConfig {
            uplink_bps,
            ..NodeConfig::default()
        };
        config.capacities.max_peers = MAX_PEERS;
        let mut key = Sha256::new();
        key.update(b"ec-sim seacast order key");
        key.update(&seed.to_le_bytes());
        config.order_key = key.finalize();
        let heartbeat = config.heartbeat;
        let mut env = Env {
            start: Instant::now(),
            timers: BinaryHeap::new(),
            seq: 0,
            to_write: BTreeSet::new(),
            to_decode: Vec::new(),
            delivered: Vec::new(),
            penalties: HashMap::new(),
        };
        env.schedule_after(heartbeat, TimerEvent::Heartbeat);
        let host = SimHost {
            group,
            node_ids: vec![[0; 32]; MAX_PEERS],
        };
        let catalog = PayloadCatalog::new(host, SimCodec { template }, [0; 4]);
        Self {
            node: SeacastNode::new(config),
            env,
            catalog,
            rng: SplitMix64::new(seed),
            deferred: BoundedDeferredStore::with_capacity(MAX_PEERS, 256, 4096),
            topic,
            heartbeat,
            slots: HashMap::new(),
            peers: vec![None; MAX_PEERS],
            free: (0..MAX_PEERS as Slot).rev().collect(),
            meshed: vec![false; MAX_PEERS],
            joined: vec![false; MAX_PEERS],
            related: vec![false; MAX_PEERS],
            blocked: BTreeSet::new(),
            messages: HashMap::new(),
            received: vec![false; n],
            stats: SeacastStats::default(),
            delivered: None,
        }
    }

    pub fn group(&self) -> GroupId {
        self.catalog.codec.template.group
    }

    pub fn shape(&self) -> Shape {
        self.catalog.codec.template.shape
    }

    /// The payload, once decoded (or published), the first time asked.
    pub fn take_delivered(&mut self) -> Option<Buf> {
        self.delivered.take()
    }

    fn slot(&mut self, swarm: &mut Swarm<SimBehaviour>, peer: PeerId) -> Option<Slot> {
        if let Some(&slot) = self.slots.get(&peer) {
            return Some(slot);
        }
        self.connect(swarm, peer);
        self.slots.get(&peer).copied()
    }

    /// A first connection to `peer`.
    pub fn connect(&mut self, swarm: &mut Swarm<SimBehaviour>, peer: PeerId) {
        if self.slots.contains_key(&peer) {
            return;
        }
        let Some(slot) = self.free.pop() else {
            warn!(%peer, "seacast: no slot for the peer, past MAX_PEERS");
            return;
        };
        let mut id = Sha256::new();
        id.update(&peer.to_bytes());
        self.catalog.host.node_ids[slot as usize] = id.finalize();
        self.slots.insert(peer, slot);
        self.peers[slot as usize] = Some(peer);
        self.node
            .connect_peer(slot, true, &mut self.env, &self.catalog);
        self.settle(swarm);
    }

    /// The last connection to `peer` closed.
    pub fn disconnect(&mut self, swarm: &mut Swarm<SimBehaviour>, peer: PeerId) {
        let Some(slot) = self.slots.remove(&peer) else {
            return;
        };
        self.node
            .disconnect_peer(slot, &mut self.env, &mut self.deferred);
        let i = slot as usize;
        (self.meshed[i], self.joined[i], self.related[i]) = (false, false, false);
        self.peers[i] = None;
        self.blocked.remove(&slot);
        self.env.to_write.remove(&slot);
        self.free.push(slot);
        self.settle(swarm);
    }

    /// The relation with `slot` follows the mesh, once the peer has joined.
    fn relate(&mut self, slot: Slot) {
        let i = slot as usize;
        let related = self.meshed[i] && self.joined[i];
        if related == self.related[i] {
            return;
        }
        if related {
            self.related[i] =
                self.node
                    .relation_added(slot, PAYLOAD, 0, 0, &mut self.env, &self.catalog);
        } else {
            self.node.relation_removed(slot, PAYLOAD, 0, 0);
            self.related[i] = false;
        }
    }

    /// A gossipsub event of the chunk topic. Others are not this mode's.
    pub fn on_gossipsub(&mut self, swarm: &mut Swarm<SimBehaviour>, event: gossipsub::Event) {
        match event {
            gossipsub::Event::Delegated {
                peer_id,
                messages,
                ihave,
                iwant,
                idontwant,
            } => {
                self.on_rpc(swarm, peer_id, messages, ihave, iwant, idontwant);
            }
            gossipsub::Event::DelegatedMesh {
                peer_id,
                topic,
                meshed,
            } if topic == self.topic => {
                if let Some(slot) = self.slot(swarm, peer_id) {
                    self.meshed[slot as usize] = meshed;
                    self.relate(slot);
                    self.settle(swarm);
                }
            }
            gossipsub::Event::Subscribed { peer_id, topic, .. } if topic == self.topic => {
                if let Some(slot) = self.slot(swarm, peer_id) {
                    self.joined[slot as usize] = true;
                    let mut rpc = Rpc::default();
                    let _ = rpc.joins.push(topic_join(PAYLOAD, [0; 4]));
                    self.node.on_frame(
                        slot,
                        rpc,
                        &mut self.env,
                        &mut self.catalog,
                        &mut self.rng,
                        &mut self.deferred,
                    );
                    self.relate(slot);
                    self.settle(swarm);
                }
            }
            gossipsub::Event::Unsubscribed { peer_id, topic } if topic == self.topic => {
                if let Some(&slot) = self.slots.get(&peer_id) {
                    self.joined[slot as usize] = false;
                    self.node.on_leave(slot, PAYLOAD);
                    self.relate(slot);
                    self.settle(swarm);
                }
            }
            _ => {}
        }
    }

    /// The parts of one received RPC that are SEACAST's, in the order the
    /// node takes a frame: chunks, offers, asks, holdings.
    fn on_rpc(
        &mut self,
        swarm: &mut Swarm<SimBehaviour>,
        peer: PeerId,
        messages: Vec<RawMessage>,
        ihave: Vec<(TopicHash, Vec<MessageId>)>,
        iwant: Vec<MessageId>,
        idontwant: Vec<MessageId>,
    ) {
        let Some(slot) = self.slot(swarm, peer) else {
            return;
        };
        let route_hops = self.catalog.params.route_hops;
        let Self {
            node,
            env,
            catalog,
            rng,
            deferred,
            stats,
            received,
            topic,
            ..
        } = self;
        let mut sink =
            |rpc, offered| node.on_frame_part(slot, rpc, offered, env, catalog, rng, deferred);
        let mut frame = Inbound::new();
        for message in messages {
            if message.topic != *topic {
                continue;
            }
            let Some(chunk) = read_chunk(message.data) else {
                continue;
            };
            stats.chunks_rx += 1;
            let i = chunk.index as usize;
            // Held: received before, or rebuilt by the decode.
            let held = received.get(i).copied().unwrap_or(true);
            if held {
                stats.chunks_rx_dup += 1;
            } else {
                received[i] = true;
                stats.chunks_rx_new += 1;
            }
            frame.chunk(chunk, &mut sink);
        }
        for (t, entries) in ihave {
            if t != *topic {
                continue;
            }
            for entry in entries {
                if let Some(offer) = read_offer(&entry.0) {
                    frame.offer(offer, &mut sink);
                }
            }
        }
        for entry in iwant {
            if let Some(want) = read_want(&entry.0, route_hops) {
                frame.want(want, &mut sink);
            }
        }
        let mut unwanted = Vec::new();
        for entry in idontwant {
            if let Some(holding) = read_holding(&entry.0) {
                frame.holding(holding, &mut sink);
            } else if let Some(id) = chunk_id_of(&entry.0) {
                unwanted.push(id);
            }
        }
        frame.finish(&mut sink);
        for id in unwanted {
            self.node.note_unwanted(slot, id);
        }
        self.settle(swarm);
    }

    /// Publishes the payload as its source (`seacast.md` §4.7).
    pub fn publish(&mut self, swarm: &mut Swarm<SimBehaviour>) {
        let t = &self.catalog.codec.template;
        let (group, shape, chunks) = (t.group, t.shape, t.chunks.clone());
        self.received.iter_mut().for_each(|r| *r = true);
        self.node.publish(
            group,
            shape,
            &chunks,
            &mut self.env,
            &self.catalog,
            &mut self.rng,
        );
        self.delivered = Some(self.catalog.codec.template.payload.clone());
        self.settle(swarm);
    }

    /// When the host is next due: a timer, or a writer whose queue was full.
    pub fn next_wake(&self) -> Option<Instant> {
        let retry = (!self.blocked.is_empty()).then(|| Instant::now() + WRITE_RETRY);
        match (self.env.next_due(), retry) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The timers due, and the writers to try again.
    pub fn on_wake(&mut self, swarm: &mut Swarm<SimBehaviour>) {
        while let Some(event) = self.env.pop_due() {
            if event == TimerEvent::Heartbeat {
                self.env
                    .schedule_after(self.heartbeat, TimerEvent::Heartbeat);
            }
            self.node.on_timer(
                event,
                &mut self.env,
                &mut self.catalog,
                &mut self.rng,
                &mut self.deferred,
            );
        }
        self.env.to_write.extend(std::mem::take(&mut self.blocked));
        self.settle(swarm);
    }

    /// What a call to the node left to do: level 2, delivery, the writes.
    fn settle(&mut self, swarm: &mut Swarm<SimBehaviour>) {
        while let Some(group) = self.env.to_decode.pop() {
            let before = self.received.iter().filter(|r| **r).count() as u64;
            self.node
                .decode_group(group, &mut self.env, &mut self.catalog, &mut self.rng);
            if self.node.group_state(&group) == Some(seacast_core::GroupState::Complete) {
                self.stats.rebuilt += self.shape().n as u64 - before;
                self.received.iter_mut().for_each(|r| *r = true);
            }
        }
        for (group, body) in std::mem::take(&mut self.env.delivered) {
            if group == self.group() && self.delivered.is_none() {
                self.delivered = Some(body);
            }
        }
        self.write(swarm);
    }

    /// Writes what the node has queued, to each woken peer whose gossipsub
    /// queue has room, at most `QUEUE_DEPTH` RPCs deep.
    fn write(&mut self, swarm: &mut Swarm<SimBehaviour>) {
        // A write can wake other writers: a bounded number of passes.
        for _ in 0..8 {
            let woken = std::mem::take(&mut self.env.to_write);
            if woken.is_empty() {
                return;
            }
            for slot in woken {
                let Some(peer) = self.peers[slot as usize] else {
                    continue;
                };
                loop {
                    let queued = swarm.behaviour().gossipsub.queued_rpcs(&peer);
                    if queued.is_none_or(|q| q >= QUEUE_DEPTH) {
                        if queued.is_some() {
                            self.stats.queue_waits += 1;
                            self.blocked.insert(slot);
                        }
                        break;
                    }
                    match self.node.next_to_send(slot, &mut self.env, &self.catalog) {
                        DispatchOutcome::Send(entry) => self.send(swarm, slot, peer, entry),
                        DispatchOutcome::Wait | DispatchOutcome::Empty => break,
                    }
                }
            }
        }
    }

    fn send(
        &mut self,
        swarm: &mut Swarm<SimBehaviour>,
        slot: Slot,
        peer: PeerId,
        entry: QueueEntry<Buf>,
    ) {
        let gs = &mut swarm.behaviour_mut().gossipsub;
        let mut out = Out::default();
        write_entry(&entry, &mut out);
        if let Some(chunk) = &entry.chunk {
            let message = match self.messages.get(&chunk.index) {
                Some(message) => Some(message.clone()),
                None => match gs.delegated_message(self.topic.clone(), chunk.frame.to_vec()) {
                    Ok(message) => {
                        self.messages.insert(chunk.index, message.clone());
                        Some(message)
                    }
                    Err(err) => {
                        warn!(%err, "seacast: chunk message not built");
                        None
                    }
                },
            };
            if let Some(message) = message {
                let id = MessageId::new(&message_id_of(&chunk.cached_id));
                if gs.send_delegated(&peer, DelegatedOut::Message { id, message }) {
                    match entry.solicited {
                        true => self.stats.answers_tx += 1,
                        false => self.stats.pushes_tx += 1,
                    }
                }
            }
        }
        if !out.ihave.is_empty() {
            let n = out.ihave.len() as u64;
            match self.meshed[slot as usize] {
                true => self.stats.offers_tx_mesh += n,
                false => {
                    self.stats.offers_tx_gossip += n;
                    self.stats.offer_bytes_gossip +=
                        out.ihave.iter().map(|id| id.0.len() as u64).sum::<u64>();
                }
            }
            let topic = self.topic.clone();
            gs.send_delegated(
                &peer,
                DelegatedOut::IHave {
                    topic,
                    ids: out.ihave,
                },
            );
        }
        if !out.iwant.is_empty() {
            self.stats.wants_tx += out.iwant.len() as u64;
            let topic = self.topic.clone();
            gs.send_delegated(
                &peer,
                DelegatedOut::IWant {
                    topic,
                    ids: out.iwant,
                },
            );
        }
        if !out.idontwant.is_empty() {
            self.stats.holdings_tx += out.idontwant.len() as u64;
            let topic = self.topic.clone();
            gs.send_delegated(
                &peer,
                DelegatedOut::IDontWant {
                    topic,
                    ids: out.idontwant,
                },
            );
        }
    }

    /// Penalties the node gave, all reasons.
    pub fn penalties(&self) -> u64 {
        self.env.penalties.values().sum()
    }

    /// The chunk topic's bytes sent, by class: chunk messages, IHAVE, IWANT,
    /// IDONTWANT, and the rest (subscriptions, GRAFT, PRUNE).
    pub fn topic_tx(&self, swarm: &Swarm<SimBehaviour>) -> [u64; 5] {
        let stats = swarm.behaviour().gossipsub.traffic();
        let Some(tx) = stats.per_topic.get(&self.topic).map(|d| d.tx) else {
            return [0; 5];
        };
        let kind = |k: ControlKind| tx.control_bytes[k.index()];
        let (ihave, iwant, idontwant) = (
            kind(ControlKind::IHave),
            kind(ControlKind::IWant),
            kind(ControlKind::IDontWant),
        );
        let rest = tx.control_bytes_total() - ihave - iwant - idontwant + tx.meta_bytes;
        [tx.data_bytes, ihave, iwant, idontwant, rest]
    }

    /// Whether `slot`'s peer is in the chunk topic's relation.
    #[cfg(test)]
    fn is_related(&self, peer: &PeerId) -> bool {
        self.slots
            .get(peer)
            .is_some_and(|&s| self.related[s as usize])
    }

    /// Whether the node holds chunk `index` of the group.
    #[cfg(test)]
    fn holds(&self, index: u32) -> bool {
        self.node.held(seacast_core::Ask::new(self.group(), index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Several real swarms over QUIC on localhost, each with a host as `main`
    /// drives it: the builder publishes, and every other node decodes the
    /// payload from the chunks the protocol moves (pushes, offers, asks).
    #[tokio::test(flavor = "current_thread")]
    async fn every_node_decodes_over_real_swarms() {
        use crate::network::SimBehaviourEvent;
        use crate::network::{build_swarm, seacast_topic, GossipTuning, MeshTuning};
        use futures::StreamExt;
        use libp2p::swarm::SwarmEvent;

        const NODES: usize = 6;
        let payload: Vec<u8> = (0..40 * UNIT + 123).map(|i| (i * 7 % 253) as u8).collect();
        let tuning = GossipTuning {
            seacast: MeshTuning {
                mesh_n: 3,
                mesh_n_low: 2,
                mesh_n_high: 4,
                mesh_outbound_min: 1,
            },
            ..GossipTuning::default()
        };
        let topic = seacast_topic();
        let mut swarms = Vec::new();
        let mut hosts = Vec::new();
        for i in 0..NODES {
            let waggle = waggle::config::Config::default();
            let (mut swarm, _) = build_swarm(1000 + i as u64, 0, &tuning, waggle, None);
            let gs = &mut swarm.behaviour_mut().gossipsub;
            gs.delegate_topic(topic.hash(), seacast_gossipsub::is_seacast);
            gs.subscribe(&topic).unwrap();
            let uplink = if i == 0 { 25e6 } else { 50e6 };
            hosts.push(SeacastHost::new(topic.hash(), &payload, uplink, i as u64));
            swarms.push(swarm);
        }
        // Wait for each listen address, then connect every pair once.
        let mut addrs = Vec::new();
        for swarm in swarms.iter_mut() {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                    if address.to_string().contains("127.0.0.1") {
                        addrs.push(address);
                        break;
                    }
                }
            }
        }
        for i in 0..NODES {
            for j in (i + 1)..NODES {
                swarms[i].dial(addrs[j].clone()).unwrap();
            }
        }

        let mut published = false;
        let mut done = vec![false; NODES];
        done[0] = true;
        let start = Instant::now();
        let deadline = start + Duration::from_secs(60);
        let mut routed_by_gossipsub = 0usize;
        while Instant::now() < deadline && !done.iter().all(|d| *d) {
            // Publish once every node has its mesh of the chunk topic.
            if !published && start.elapsed() > Duration::from_secs(3) {
                let meshes: Vec<usize> = swarms
                    .iter()
                    .map(|s| s.behaviour().gossipsub.mesh_peers(&topic.hash()).count())
                    .collect();
                if meshes.iter().all(|&m| m >= 2) {
                    hosts[0].publish(&mut swarms[0]);
                    published = true;
                }
            }
            for i in 0..NODES {
                let swarm = &mut swarms[i];
                let host = &mut hosts[i];
                // Drain what is ready without blocking on any one swarm.
                while let Some(Some(event)) = futures::FutureExt::now_or_never(swarm.next()) {
                    match event {
                        SwarmEvent::Behaviour(SimBehaviourEvent::Gossipsub(event)) => {
                            if matches!(event, gossipsub::Event::Message { .. }) {
                                routed_by_gossipsub += 1;
                            }
                            host.on_gossipsub(swarm, event);
                        }
                        SwarmEvent::ConnectionEstablished {
                            peer_id,
                            num_established,
                            ..
                        } => {
                            if num_established.get() == 1 {
                                host.connect(swarm, peer_id);
                            }
                        }
                        SwarmEvent::ConnectionClosed {
                            peer_id,
                            num_established,
                            ..
                        } => {
                            if num_established == 0 {
                                host.disconnect(swarm, peer_id);
                            }
                        }
                        _ => {}
                    }
                }
                if host.next_wake().is_some_and(|at| at <= Instant::now()) {
                    host.on_wake(swarm);
                }
                if let Some(body) = host.take_delivered() {
                    assert_eq!(&body[..], &payload[..], "node {i} decodes the payload");
                    done[i] = true;
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(published, "every node built its mesh");
        assert_eq!(done, vec![true; NODES], "every node decoded");
        assert_eq!(
            routed_by_gossipsub, 0,
            "gossipsub routed no message of the topic"
        );
        // The relation followed the mesh, and the protocol ran.
        for (i, host) in hosts.iter().enumerate() {
            let mesh: Vec<PeerId> = swarms[i]
                .behaviour()
                .gossipsub
                .mesh_peers(&topic.hash())
                .copied()
                .collect();
            assert!(
                mesh.iter().all(|p| host.is_related(p)),
                "node {i}: relation = mesh"
            );
            assert!(
                (0..host.shape().n).all(|j| host.holds(j)),
                "node {i} holds every chunk"
            );
        }
        let pushes: u64 = hosts.iter().map(|h| h.stats.pushes_tx).sum();
        let holdings: u64 = hosts.iter().map(|h| h.stats.holdings_tx).sum();
        assert!(pushes >= hosts[0].shape().k as u64 && holdings > 0);
        let received: u64 = hosts.iter().map(|h| h.stats.chunks_rx).sum();
        let new: u64 = hosts.iter().map(|h| h.stats.chunks_rx_new).sum();
        let dup: u64 = hosts.iter().map(|h| h.stats.chunks_rx_dup).sum();
        assert_eq!(received, new + dup);
        eprintln!(
            "seacast e2e: {NODES} nodes in {:?}; chunks rx {received} (new {new}, dup {dup}), \
             pushes {pushes}, answers {}, holdings {holdings}, rebuilt {}",
            start.elapsed(),
            hosts.iter().map(|h| h.stats.answers_tx).sum::<u64>(),
            hosts.iter().map(|h| h.stats.rebuilt).sum::<u64>(),
        );
    }

    #[test]
    fn the_template_is_a_coded_group_of_unit_chunks() {
        let payload: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        let t = Template::build(&payload);
        assert_eq!((t.shape.k, t.shape.n), (64, 128));
        let codec = SimCodec {
            template: Template::build(&payload),
        };
        for (i, chunk) in t.chunks.iter().enumerate() {
            assert_eq!(chunk.index as usize, i);
            assert!(codec.check(chunk), "chunk {i} passes level 1");
            assert_eq!(codec.shape(chunk), Some(t.shape));
            // slot|root 40, group 32, descriptor 51, index+offsets 12, proof 7x32.
            assert_eq!(chunk.frame.len(), 40 + 32 + 51 + 12 + 7 * 32 + UNIT);
        }
        // A data chunk carries its slice of the payload.
        let f = Layout::Payload.split(&t.chunks[3].frame, &[]).unwrap();
        assert_eq!(f.data, &payload[3 * UNIT..4 * UNIT]);
        // Read back from the wire, a frame is the same chunk.
        let back = read_chunk(t.chunks[70].frame.to_vec()).unwrap();
        assert_eq!(back, t.chunks[70]);
        // Every node builds the same group from the same payload.
        assert_eq!(Template::build(&payload).group, t.group);
    }

    #[test]
    fn a_short_last_chunk_and_a_wrong_group_are_told_apart() {
        let payload = vec![9u8; 3 * UNIT + 100];
        let t = Template::build(&payload);
        assert_eq!((t.shape.k, t.shape.n), (4, 8));
        let codec = SimCodec {
            template: Template::build(&payload),
        };
        assert!(codec.check(&t.chunks[3]));
        let mut other = t.chunks[0].clone();
        other.group.key[0] ^= 1;
        assert!(!codec.check(&other));
    }
}
