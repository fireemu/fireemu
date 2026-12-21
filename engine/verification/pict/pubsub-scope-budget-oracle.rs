// Run against the Rust fireemu reference's fireemu-core-pubsub and fireemu-core-types crates.
use fireemu_core_pubsub::{
    Filter, PubSubState, PubsubMessage, PushConfig, SubscriptionConfig, SubscriptionName,
    TopicName, TopicOptions,
};
use fireemu_core_types::time::LogicalInstant;

fn main() {
    let table = std::fs::read_to_string("verification/pict/pubsub-scope-budget.tsv").unwrap();
    println!("Attachment\tDelivery\tHolders\tBytes");
    for row in table.lines().skip(1) {
        let fields: Vec<_> = row.split('\t').collect();
        let (attachment, delivery, holders) = (fields[0], fields[1], fields[2]);
        let mut state = PubSubState::new(42);
        let topic = if attachment == "long" {
            TopicName::new("foreign-project-with-a-long-name", "long-name").unwrap()
        } else {
            TopicName::new(
                if attachment == "external" {
                    "foreign"
                } else {
                    "owned"
                },
                "main",
            )
            .unwrap()
        };
        state
            .create_topic_with_options(
                topic.clone(),
                [("label".into(), "value".into())].into(),
                TopicOptions {
                    kms_key_name: "kms".into(),
                    tags: [("tag".into(), "value".into())].into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let mut subs = vec![SubscriptionName::new("owned", "queue").unwrap()];
        if matches!(holders, "fanout" | "shared") {
            subs.push(SubscriptionName::new("owned", "other").unwrap());
        }
        for sub in &subs {
            state
                .create_subscription(SubscriptionConfig {
                    name: sub.clone(),
                    topic: topic.clone(),
                    ack_deadline_seconds: 10,
                    labels: [("label".into(), "value".into())].into(),
                    expiration_policy: None,
                    retain_acked_messages: false,
                    message_retention_duration: None,
                    enable_message_ordering: false,
                    filter: Filter::parse("attributes.class = \"fixture\"").unwrap(),
                    dead_letter_policy: None,
                    retry_policy: None,
                    push_config: PushConfig {
                        push_endpoint: "http://localhost/push".into(),
                        attributes: [("x-goog-version".into(), "v1".into())].into(),
                    },
                })
                .unwrap();
        }
        let now = LogicalInstant::from_nanos(100);
        if delivery != "empty" {
            state
                .publish(
                    &topic,
                    vec![
                        PubsubMessage {
                            data: b"data".to_vec(),
                            ordering_key: "order".into(),
                            attributes: [("class".into(), "fixture".into())].into(),
                        },
                        PubsubMessage {
                            attributes: [("class".into(), "fixture".into())].into(),
                            ..Default::default()
                        },
                    ],
                    now,
                )
                .unwrap();
        }
        if delivery == "leased" {
            assert_eq!(state.pull(&subs[0], 1, now).unwrap().len(), 1);
        }
        if matches!(holders, "shared" | "seek") {
            state
                .create_snapshot(
                    "projects/owned/snapshots/point",
                    &subs[0],
                    [("label".into(), "value".into())].into(),
                    now,
                )
                .unwrap();
        }
        if attachment == "detached" {
            state.delete_topic(&topic).unwrap();
        }
        if holders == "seek" {
            state.delete_subscription(&subs[0]).unwrap();
        }
        println!(
            "{row}\t{}",
            state.capture_scope(|p| p == "owned").retained_bytes()
        );
    }
}
