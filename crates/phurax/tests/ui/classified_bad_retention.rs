use phurax::prelude::*;

#[derive(Classified)]
struct Customer {
    #[data(personal, retention = "forever")]
    email: String,
}

fn main() {}
