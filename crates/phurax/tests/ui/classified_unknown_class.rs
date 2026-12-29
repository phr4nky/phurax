use phurax::prelude::*;

#[derive(Classified)]
struct Customer {
    #[data(private)]
    email: String,
}

fn main() {}
