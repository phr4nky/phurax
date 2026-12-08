use std::collections::HashMap;

use phurax::prelude::*;

#[grpc_message]
pub struct Prices {
    #[tag(1)]
    pub by_weight: HashMap<f64, String>,
}

fn main() {}
