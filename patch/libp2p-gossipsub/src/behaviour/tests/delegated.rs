//! Tests for delegated topics (`Behaviour::delegate_topic`): the router keeps
//! the mesh and hands every message and SEACAST entry of the topic to the
//! application, and a topic not delegated is untouched.

use libp2p_identity::PeerId;
use libp2p_swarm::{ConnectionId, NetworkBehaviour, ToSwarm};

use super::DefaultBehaviourTestBuilder;
use crate::{
    DelegatedOut, Event,
    config::Config,
    handler::HandlerEvent,
    topic::TopicHash,
    transform::DataTransform,
    types::{ControlAction, IDontWant, IHave, IWant, MessageId, RawMessage, RpcIn, RpcOut},
};

/// Entries of the application start with this byte.
fn ours(entry: &[u8]) -> bool {
    entry.first() == Some(&0xAA)
}

fn message(source: PeerId, topic: &TopicHash, seq: u64) -> RawMessage {
    RawMessage {
        source: Some(source),
        data: vec![7u8; 2048],
        sequence_number: Some(seq),
        topic: topic.clone(),
        signature: None,
        key: None,
        validated: false,
    }
}

fn receive<D, F>(gs: &mut crate::Behaviour<D, F>, from: PeerId, rpc: RpcIn)
where
    D: crate::transform::DataTransform + Send + 'static,
    F: crate::subscription_filter::TopicSubscriptionFilter + Send + 'static,
{
    gs.on_connection_handler_event(
        from,
        ConnectionId::new_unchecked(0),
        HandlerEvent::Message {
            rpc,
            invalid_messages: vec![],
        },
    );
}

fn delegated_events<D, F>(gs: &mut crate::Behaviour<D, F>) -> Vec<Event> {
    gs.events
        .drain(..)
        .filter_map(|e| match e {
            ToSwarm::GenerateEvent(e @ Event::Delegated { .. }) => Some(e),
            _ => None,
        })
        .collect()
}

/// A message on a delegated topic reaches the application every time it
/// arrives, with its sender, and the router neither forwards it nor sends
/// IDONTWANT nor caches it for IWANT.
#[test]
fn delegated_messages_are_handed_over_and_not_routed() {
    let (mut gs, peers, queues, topics) = DefaultBehaviourTestBuilder::default()
        .peer_no(6)
        .topics(vec![String::from("seacast")])
        .to_subscribe(true)
        .gs_config(Config::default())
        .create_network();
    gs.delegate_topic(topics[0].clone(), ours);
    gs.events.clear();
    let queues = super::flush_events(&mut gs, queues);

    let msg = message(peers[5], &topics[0], 1);
    for from in [peers[0], peers[1]] {
        receive(
            &mut gs,
            from,
            RpcIn {
                messages: vec![msg.clone()],
                subscriptions: vec![],
                control_msgs: vec![],
                #[cfg(feature = "partial-messages")]
                partial_message: None,
            },
        );
    }
    let events = delegated_events(&mut gs);
    assert_eq!(events.len(), 2, "both copies reach the application");
    for (event, from) in events.iter().zip([peers[0], peers[1]]) {
        let Event::Delegated {
            peer_id, messages, ..
        } = event
        else {
            unreachable!()
        };
        assert_eq!(*peer_id, from);
        assert_eq!(messages.len(), 1);
    }
    for (_, queue) in queues {
        assert!(queue.is_empty(), "nothing forwarded, no IDONTWANT");
    }
    // Not cached for IWANT and not in the duplicate cache.
    let id = gs
        .config
        .message_id(&gs.data_transform.inbound_transform(msg).unwrap());
    assert!(gs.mcache.get(&id).is_none());
    assert!(!gs.duplicate_cache.contains(&id));
}

/// IHAVEs of the topic and claimed IWANT/IDONTWANT entries go to the
/// application; other entries in the same frames stay with the router.
#[test]
fn delegated_entries_are_split_from_the_routers() {
    let (mut gs, peers, queues, topics) = DefaultBehaviourTestBuilder::default()
        .peer_no(4)
        .topics(vec![String::from("seacast"), String::from("plain")])
        .to_subscribe(true)
        .gs_config(Config::default())
        .create_network();
    gs.delegate_topic(topics[0].clone(), ours);
    gs.events.clear();
    let _queues = super::flush_events(&mut gs, queues);

    let entry = |tag: u8| MessageId::new(&[0xAA, tag]);
    let theirs = MessageId::new(&[0x01, 0x02]);
    receive(
        &mut gs,
        peers[0],
        RpcIn {
            messages: vec![],
            subscriptions: vec![],
            control_msgs: vec![
                ControlAction::IHave(IHave {
                    topic_hash: topics[0].clone(),
                    message_ids: vec![entry(1)],
                }),
                ControlAction::IWant(IWant {
                    message_ids: vec![entry(2), theirs.clone()],
                }),
                ControlAction::IDontWant(IDontWant {
                    message_ids: vec![entry(3), theirs.clone()],
                }),
            ],
            #[cfg(feature = "partial-messages")]
            partial_message: None,
        },
    );
    let events = delegated_events(&mut gs);
    let [
        Event::Delegated {
            ihave,
            iwant,
            idontwant,
            messages,
            ..
        },
    ] = events.as_slice()
    else {
        panic!("one delegated event, got {events:?}");
    };
    assert!(messages.is_empty());
    assert_eq!(ihave, &vec![(topics[0].clone(), vec![entry(1)])]);
    assert_eq!(iwant, &vec![entry(2)]);
    assert_eq!(idontwant, &vec![entry(3)]);
    // The stock IDONTWANT entry still reached the router.
    let peer = gs.connected_peers.get(&peers[0]).unwrap();
    assert!(peer.dont_send.contains_key(&theirs));
    assert!(!peer.dont_send.contains_key(&entry(3)));
}

/// A topic that is not delegated is routed as before: forwarded once to the
/// mesh, a duplicate dropped, no delegated event.
#[test]
fn a_topic_not_delegated_is_routed_as_before() {
    let (mut gs, peers, queues, topics) = DefaultBehaviourTestBuilder::default()
        .peer_no(6)
        .topics(vec![String::from("seacast"), String::from("plain")])
        .to_subscribe(true)
        .gs_config(Config::default())
        .create_network();
    gs.delegate_topic(topics[0].clone(), ours);
    gs.events.clear();
    let queues = super::flush_events(&mut gs, queues);

    let mut msg = message(peers[5], &topics[1], 9);
    msg.validated = true;
    for _ in 0..2 {
        receive(
            &mut gs,
            peers[0],
            RpcIn {
                messages: vec![msg.clone()],
                subscriptions: vec![],
                control_msgs: vec![],
                #[cfg(feature = "partial-messages")]
                partial_message: None,
            },
        );
    }
    assert!(delegated_events(&mut gs).is_empty());
    let forwards: usize = queues
        .into_values()
        .map(|mut q| {
            let mut n = 0;
            while let Some(rpc) = q.try_pop() {
                n += matches!(rpc, RpcOut::Publish { .. }) as usize;
            }
            n
        })
        .sum();
    let mesh = gs.mesh.get(&topics[1]).unwrap().len();
    assert_eq!(
        forwards,
        mesh - 1,
        "forwarded once to the mesh, not the sender"
    );
}

/// Sending on a delegated topic goes to the one peer named and is counted
/// under the topic; the mesh changes are reported.
#[test]
fn send_delegated_and_mesh_events() {
    let (mut gs, peers, queues, topics) = DefaultBehaviourTestBuilder::default()
        .peer_no(4)
        .topics(vec![String::from("seacast")])
        .to_subscribe(true)
        .gs_config(Config::default())
        .create_network();
    gs.delegate_topic(topics[0].clone(), ours);
    gs.sync_delegated_mesh();
    let meshed: Vec<PeerId> = gs
        .events
        .drain(..)
        .filter_map(|e| match e {
            ToSwarm::GenerateEvent(Event::DelegatedMesh {
                peer_id,
                meshed: true,
                ..
            }) => Some(peer_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        meshed.len(),
        gs.mesh.get(&topics[0]).unwrap().len(),
        "every mesh peer reported"
    );
    let mut queues = super::flush_events(&mut gs, queues);

    let raw = gs
        .delegated_message(topics[0].clone(), vec![1u8; 100])
        .unwrap();
    assert!(gs.send_delegated(
        &peers[2],
        DelegatedOut::Message {
            id: MessageId::new(&[0xAA]),
            message: raw,
        }
    ));
    assert!(gs.send_delegated(
        &peers[2],
        DelegatedOut::IWant {
            topic: topics[0].clone(),
            ids: vec![MessageId::new(&[0xAA, 9])],
        }
    ));
    assert_eq!(gs.queued_rpcs(&peers[2]), Some(2));
    assert_eq!(gs.queued_rpcs(&peers[1]), Some(0));
    let q = queues.get_mut(&peers[2]).unwrap();
    assert!(matches!(q.try_pop(), Some(RpcOut::Publish { .. })));
    assert!(matches!(q.try_pop(), Some(RpcOut::IWant(_))));
    let counted = gs.traffic().per_topic.get(&topics[0]).unwrap().tx;
    assert!(counted.data_bytes > 100 && counted.control_bytes_total() > 0);

    // A topic not delegated cannot be sent on this way.
    assert!(!gs.send_delegated(
        &peers[2],
        DelegatedOut::IHave {
            topic: TopicHash::from_raw("plain"),
            ids: vec![],
        }
    ));
}
