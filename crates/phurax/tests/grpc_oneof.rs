//! `oneof` in gRPC messages: the bytes match what prost (and so
//! protoc-generated code in any language) writes and reads, a set variant
//! survives even with its default value, the last variant on the wire wins,
//! and the `.proto` file and the reflection descriptors declare the group.

use phurax::prelude::*;
use prost::Message as _;

#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct Card {
    #[tag(1)]
    pub last4: String,
}

/// How the order is paid.
#[grpc_oneof]
#[derive(Clone, PartialEq)]
pub enum Payment {
    /// By card.
    #[tag(3)]
    Card(Card),
    #[tag(4)]
    Iban(String),
    #[tag(5)]
    LoyaltyPoints(u32),
}

#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct Checkout {
    #[tag(1)]
    pub id: String,
    // Fields are written in declaration order (any order is valid
    // protobuf); in tag order here, so the bytes equal prost's.
    #[tag(2)]
    pub note: Option<String>,
    #[oneof]
    pub payment: Option<Payment>,
}

#[service]
struct Shop;

#[grpc("pay.v1.Payments")]
impl Shop {
    #[rpc]
    #[permit_all]
    async fn pay(&self, request: Checkout) -> Result<Checkout> {
        Ok(request)
    }
}

/// What protoc would generate for the same `.proto`.
mod reference {
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Card {
        #[prost(string, tag = "1")]
        pub last4: String,
    }

    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Payment {
        #[prost(message, tag = "3")]
        Card(Card),
        #[prost(string, tag = "4")]
        Iban(String),
        #[prost(uint32, tag = "5")]
        LoyaltyPoints(u32),
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Checkout {
        #[prost(string, tag = "1")]
        pub id: String,
        #[prost(oneof = "Payment", tags = "3, 4, 5")]
        pub payment: Option<Payment>,
        #[prost(string, optional, tag = "2")]
        pub note: Option<String>,
    }
}

fn pairs() -> Vec<(Checkout, reference::Checkout)> {
    let ours = |payment| Checkout {
        id: "c-1".into(),
        payment,
        note: Some("n".into()),
    };
    let theirs = |payment| reference::Checkout {
        id: "c-1".into(),
        payment,
        note: Some("n".into()),
    };
    vec![
        (ours(None), theirs(None)),
        (
            ours(Some(Payment::Card(Card {
                last4: "4242".into(),
            }))),
            theirs(Some(reference::Payment::Card(reference::Card {
                last4: "4242".into(),
            }))),
        ),
        // Default values: the variant is still set.
        (
            ours(Some(Payment::Card(Card::default()))),
            theirs(Some(reference::Payment::Card(reference::Card::default()))),
        ),
        (
            ours(Some(Payment::Iban(String::new()))),
            theirs(Some(reference::Payment::Iban(String::new()))),
        ),
        (
            ours(Some(Payment::LoyaltyPoints(0))),
            theirs(Some(reference::Payment::LoyaltyPoints(0))),
        ),
    ]
}

#[test]
fn the_wire_format_is_protobufs() {
    for (ours, theirs) in pairs() {
        assert_eq!(ours.encode_to_vec(), theirs.encode_to_vec(), "{ours:?}");
        assert_eq!(ours.encoded_len(), theirs.encoded_len());
        assert_eq!(
            Checkout::decode(theirs.encode_to_vec().as_slice()).unwrap(),
            ours
        );
        assert_eq!(
            reference::Checkout::decode(ours.encode_to_vec().as_slice()).unwrap(),
            theirs
        );
    }
}

#[test]
fn the_last_variant_on_the_wire_wins() {
    let mut bytes = Checkout {
        id: "c".into(),
        payment: Some(Payment::Iban("DE00".into())),
        note: None,
    }
    .encode_to_vec();
    bytes.extend(
        Checkout {
            id: String::new(),
            payment: Some(Payment::LoyaltyPoints(7)),
            note: None,
        }
        .encode_to_vec(),
    );
    let merged = Checkout::decode(bytes.as_slice()).unwrap();
    assert_eq!(merged.id, "c");
    assert_eq!(merged.payment, Some(Payment::LoyaltyPoints(7)));
    // Two parts of the same message variant merge, as in protobuf.
    let mut bytes = Checkout {
        id: String::new(),
        payment: Some(Payment::Card(Card { last4: "1".into() })),
        note: None,
    }
    .encode_to_vec();
    bytes.extend(
        Checkout {
            id: String::new(),
            payment: Some(Payment::Card(Card::default())),
            note: None,
        }
        .encode_to_vec(),
    );
    assert_eq!(
        Checkout::decode(bytes.as_slice()).unwrap().payment,
        Some(Payment::Card(Card { last4: "1".into() }))
    );
}

#[test]
fn the_proto_file_declares_the_group() {
    let files = phurax::grpc::proto_files();
    let proto = &files["pay.v1.proto"];
    let expected = "message Checkout {\n  string id = 1;\n  optional string note = 2;\n  oneof payment {\n    // By card.\n    Card card = 3;\n    string iban = 4;\n    uint32 loyalty_points = 5;\n  }\n}";
    assert!(
        proto.contains(expected),
        "missing `{expected}` in:\n{proto}"
    );
}

#[test]
fn reflection_describes_the_group() {
    use prost_reflect::prost_types::{FileDescriptorProto, FileDescriptorSet};
    let descriptors = phurax::grpc::descriptors();
    let set = FileDescriptorSet {
        file: descriptors
            .files
            .values()
            .map(|b| FileDescriptorProto::decode(b.as_slice()).unwrap())
            .collect(),
    };
    let pool = prost_reflect::DescriptorPool::from_file_descriptor_set(set).unwrap();
    let message = pool.get_message_by_name("pay.v1.Checkout").unwrap();
    let oneofs: Vec<_> = message.oneofs().collect();
    // The group first, then the synthetic oneof of `optional note`.
    assert_eq!(oneofs[0].name(), "payment");
    assert!(!oneofs[0].is_synthetic());
    let fields: Vec<_> = oneofs[0].fields().map(|f| f.name().to_string()).collect();
    assert_eq!(fields, ["card", "iban", "loyalty_points"]);
    assert!(oneofs[1].is_synthetic());
    // A dynamic message (what grpcurl builds) reads our bytes.
    let ours = Checkout {
        id: "c".into(),
        payment: Some(Payment::LoyaltyPoints(0)),
        note: None,
    };
    let dynamic =
        prost_reflect::DynamicMessage::decode(message, ours.encode_to_vec().as_slice()).unwrap();
    assert!(dynamic.has_field_by_name("loyalty_points"));
    assert!(!dynamic.has_field_by_name("iban"));
}

#[phurax::test]
async fn a_call_carries_the_variant() {
    let app = phurax::testing::TestApp::start().await;
    let request = Checkout {
        id: "c-9".into(),
        payment: Some(Payment::Iban("DE89".into())),
        note: None,
    };
    let reply: Checkout = app
        .grpc("pay.v1.Payments/Pay")
        .call(&request)
        .await
        .unwrap();
    assert_eq!(reply, request);
}
