//! Enums and maps in gRPC messages: the bytes match what prost (and so
//! protoc-generated code in any language) writes and reads, unknown enum
//! numbers decode as the value numbered 0, and the `.proto` file declares
//! them.

use std::collections::{BTreeMap, HashMap};

use phurax::grpc::ProtoEnum;
use phurax::prelude::*;
use phurax::testing::TestApp;
use prost::Message as _;

/// Where a shipment is.
#[grpc_enum]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ShipmentState {
    /// Not set.
    Unspecified = 0,
    InTransit = 1,
    Delivered = 2,
    Returned = -1,
}

#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct Parcel {
    #[tag(1)]
    pub weight_grams: u32,
}

#[grpc_message]
#[derive(Clone, PartialEq)]
pub struct Shipment {
    #[tag(1)]
    pub state: ShipmentState,
    #[tag(2)]
    pub previous: Option<ShipmentState>,
    #[tag(3)]
    pub history: Vec<ShipmentState>,
    /// Counts per depot.
    #[tag(4)]
    pub counts: HashMap<String, i64>,
    #[tag(5)]
    pub parcels: BTreeMap<u32, Parcel>,
    #[tag(6)]
    pub states: BTreeMap<String, ShipmentState>,
    #[tag(7)]
    pub flags: HashMap<bool, Vec<u8>>,
}

/// What protoc would generate for the same `.proto`.
mod reference {
    use std::collections::{BTreeMap, HashMap};

    #[derive(Clone, Copy, PartialEq, Eq, Debug, prost::Enumeration)]
    #[repr(i32)]
    pub enum ShipmentState {
        Unspecified = 0,
        InTransit = 1,
        Delivered = 2,
        Returned = -1,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Parcel {
        #[prost(uint32, tag = "1")]
        pub weight_grams: u32,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Shipment {
        #[prost(enumeration = "ShipmentState", tag = "1")]
        pub state: i32,
        #[prost(enumeration = "ShipmentState", optional, tag = "2")]
        pub previous: Option<i32>,
        #[prost(enumeration = "ShipmentState", repeated, tag = "3")]
        pub history: Vec<i32>,
        #[prost(map = "string, int64", tag = "4")]
        pub counts: HashMap<String, i64>,
        #[prost(btree_map = "uint32, message", tag = "5")]
        pub parcels: BTreeMap<u32, Parcel>,
        #[prost(btree_map = "string, enumeration(ShipmentState)", tag = "6")]
        pub states: BTreeMap<String, i32>,
        #[prost(map = "bool, bytes", tag = "7")]
        pub flags: HashMap<bool, Vec<u8>>,
    }
}

fn shipment() -> Shipment {
    Shipment {
        state: ShipmentState::InTransit,
        previous: Some(ShipmentState::Unspecified),
        history: vec![
            ShipmentState::Returned,
            ShipmentState::Unspecified,
            ShipmentState::Delivered,
        ],
        counts: HashMap::from([("köln".into(), 3), ("".into(), -7), ("berlin".into(), 0)]),
        parcels: BTreeMap::from([
            (0, Parcel { weight_grams: 0 }),
            (7, Parcel { weight_grams: 1200 }),
        ]),
        states: BTreeMap::from([
            ("a".into(), ShipmentState::Delivered),
            ("b".into(), ShipmentState::Unspecified),
        ]),
        flags: HashMap::from([(true, vec![1, 2]), (false, vec![])]),
    }
}

fn reference() -> reference::Shipment {
    reference::Shipment {
        state: 1,
        previous: Some(0),
        history: vec![-1, 0, 2],
        counts: HashMap::from([("köln".into(), 3), ("".into(), -7), ("berlin".into(), 0)]),
        parcels: BTreeMap::from([
            (0, reference::Parcel { weight_grams: 0 }),
            (7, reference::Parcel { weight_grams: 1200 }),
        ]),
        states: BTreeMap::from([("a".into(), 2), ("b".into(), 0)]),
        flags: HashMap::from([(true, vec![1, 2]), (false, vec![])]),
    }
}

#[test]
fn the_wire_format_is_protobufs() {
    // Both ways, through the other side's decoder.
    let ours = shipment();
    let bytes = ours.encode_to_vec();
    assert_eq!(bytes.len(), ours.encoded_len());
    assert_eq!(
        reference::Shipment::decode(bytes.as_slice()).unwrap(),
        reference()
    );
    let theirs = reference().encode_to_vec();
    assert_eq!(Shipment::decode(theirs.as_slice()).unwrap(), ours);
    // Without hash maps the order is fixed, and so are the bytes.
    let (mut a, mut b) = (shipment(), reference());
    (a.counts, a.flags, b.counts, b.flags) = Default::default();
    assert_eq!(a.encode_to_vec(), b.encode_to_vec());

    // Defaults stay off the wire, as in protoc's code.
    assert!(Shipment::default().encode_to_vec().is_empty());
    assert_eq!(format!("{:?}", ShipmentState::Delivered), "Delivered");
    assert_eq!(ShipmentState::default(), ShipmentState::Unspecified);
}

#[test]
fn unknown_enum_numbers_become_the_zero_value() {
    // A newer client sends values this version does not know.
    let newer = reference::Shipment {
        state: 42,
        previous: Some(-9),
        history: vec![2, 99],
        states: BTreeMap::from([("x".into(), 1234)]),
        ..Default::default()
    };
    let got = Shipment::decode(newer.encode_to_vec().as_slice()).unwrap();
    assert_eq!(got.state, ShipmentState::Unspecified);
    assert_eq!(got.previous, Some(ShipmentState::Unspecified));
    assert_eq!(
        got.history,
        [ShipmentState::Delivered, ShipmentState::Unspecified]
    );
    assert_eq!(got.states["x"], ShipmentState::Unspecified);
    assert_eq!(
        ShipmentState::from_number(-1),
        Some(ShipmentState::Returned)
    );
    assert_eq!(ShipmentState::from_number(3), None);
}

#[test]
fn malformed_maps_are_refused() {
    // Field 4 (a map) as a varint instead of a length-delimited entry.
    let err = Shipment::decode([0x20, 0x01].as_slice()).unwrap_err();
    assert!(err.to_string().contains("Shipment.counts"), "{err}");
    // An entry longer than the message.
    assert!(Shipment::decode([0x22, 0x10, 0x0a, 0x01].as_slice()).is_err());
    // A key that is not a string.
    assert!(Shipment::decode([0x22, 0x02, 0x08, 0x01].as_slice()).is_err());
}

#[service]
struct Shipping;

#[grpc("logistics.v1.Shipping")]
impl Shipping {
    /// Moves a shipment on.
    #[rpc]
    #[permit_all]
    async fn advance(&self, mut request: Shipment) -> Result<Shipment> {
        request.history.push(request.state);
        request.state = ShipmentState::Delivered;
        *request.counts.entry("advanced".into()).or_default() += 1;
        Ok(request)
    }
}

#[phurax::test]
async fn a_tonic_client_sends_and_gets_enums_and_maps() {
    use phurax_http::http::uri::PathAndQuery;
    let app = TestApp::start().await;
    let channel = tonic::transport::Endpoint::from_shared(app.url(""))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = tonic::client::Grpc::new(channel);
    client.ready().await.unwrap();
    let reply = client
        .unary::<reference::Shipment, reference::Shipment, _>(
            tonic::Request::new(reference()),
            PathAndQuery::from_static("/logistics.v1.Shipping/Advance"),
            tonic_prost::ProstCodec::default(),
        )
        .await
        .unwrap()
        .into_inner();
    assert_eq!(reply.state, 2);
    assert_eq!(reply.history, [-1, 0, 2, 1]);
    assert_eq!(reply.counts["advanced"], 1);
    assert_eq!(reply.parcels[&7].weight_grams, 1200);
}

#[test]
fn the_proto_file_declares_enums_and_maps() {
    let files = phurax::grpc::proto_files();
    let proto = &files["logistics.v1.proto"];
    for needle in [
        "  rpc Advance (Shipment) returns (Shipment);",
        "// Where a shipment is.\nenum ShipmentState {\n  // Not set.\n  SHIPMENT_STATE_UNSPECIFIED = 0;\n  SHIPMENT_STATE_IN_TRANSIT = 1;\n  SHIPMENT_STATE_DELIVERED = 2;\n  SHIPMENT_STATE_RETURNED = -1;\n}",
        "  ShipmentState state = 1;\n  optional ShipmentState previous = 2;\n  repeated ShipmentState history = 3;",
        "  // Counts per depot.\n  map<string, int64> counts = 4;",
        "  map<uint32, Parcel> parcels = 5;",
        "  map<string, ShipmentState> states = 6;",
        "  map<bool, bytes> flags = 7;",
        "message Parcel {\n  uint32 weight_grams = 1;\n}",
    ] {
        assert!(proto.contains(needle), "missing `{needle}` in:\n{proto}");
    }
}
