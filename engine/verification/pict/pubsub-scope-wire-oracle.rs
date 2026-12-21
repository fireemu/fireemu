// Run against the Rust fireemu reference, prost 0.13.5 and base64 0.22.1. Report the scoped snapshot byte counts with and without spare capacity.
use base64::Engine;
use fireemu_core_pubsub::{
    Filter, PubSubState, PubsubMessage, PushConfig, SubscriptionConfig, SubscriptionName, TopicName,
};
use fireemu_core_types::time::LogicalInstant;
use fireemu_proto_pubsub::google::pubsub::v1 as pb;
use prost::Message;
fn bytes(msg: PubsubMessage) -> u64 {
    let mut s = PubSubState::new(42);
    let topic = TopicName::new("owned", "main").unwrap();
    s.create_topic(topic.clone(), Default::default()).unwrap();
    let sub = SubscriptionName::new("owned", "queue").unwrap();
    s.create_subscription(SubscriptionConfig {
        name: sub,
        topic: topic.clone(),
        ack_deadline_seconds: 10,
        labels: Default::default(),
        expiration_policy: None,
        retain_acked_messages: false,
        message_retention_duration: None,
        enable_message_ordering: false,
        filter: Filter::always(),
        dead_letter_policy: None,
        retry_policy: None,
        push_config: PushConfig::default(),
    })
    .unwrap();
    s.publish(&topic, vec![msg], LogicalInstant::from_nanos(100))
        .unwrap();
    s.capture_scope(|_| true).retained_bytes()
}
fn main() {
    for data in ["YQ==", "YWE=", "YWFh", "", "YWFhYWFhYQ=="] {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(data)
            .unwrap();
        let len = decoded.len();
        let exact = bytes(PubsubMessage {
            data: decoded.clone(),
            ordering_key: "a".into(),
            attributes: [("k".into(), "v".into())].into(),
        });
        let actual = bytes(PubsubMessage {
            data: decoded,
            ordering_key: "a".into(),
            attributes: [("k".into(), "v".into())].into(),
        });
        println!("REST {data:?} bytes={len} exact={exact} actual={actual}");
    }
    for (scalar, map_replaced) in [
        ("absent", false),
        ("shrink", false),
        ("absent", true),
        ("shrink", true),
        ("grow", false),
        ("grow", true),
    ] {
        let mut raw = Vec::new();
        if scalar == "grow" {
            raw.extend_from_slice(&[10, 1, b'z']);
        }
        if scalar != "absent" {
            raw.extend_from_slice(&[10, 9, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i']);
        }
        raw.extend_from_slice(&[10, 1, b'a', 42, 1, b'a']);
        if map_replaced {
            raw.extend_from_slice(&[
                18, 16, 10, 9, b'o', b'l', b'd', b'l', b'e', b'n', b'g', b't', b'h', 10, 1, b'k',
                18, 0,
            ]);
        }
        raw.extend_from_slice(&[18, 6, 10, 1, b'k', 18, 1, b'v']);
        let p = pb::PubsubMessage::decode(raw.as_slice()).unwrap();
        println!(
            "gRPC payload={}/{} ordering={}/{} attrs={:?}",
            p.data.len(),
            p.data.capacity(),
            p.ordering_key.len(),
            p.ordering_key.capacity(),
            p.attributes
                .iter()
                .map(|(k, v)| (k.capacity(), v.capacity()))
                .collect::<Vec<_>>()
        );
        let msg = PubsubMessage {
            data: p.data,
            ordering_key: p.ordering_key,
            attributes: p.attributes.into_iter().collect(),
        };
        println!("gRPC exact={} actual={}", bytes(msg.clone()), bytes(msg));
    }
}
