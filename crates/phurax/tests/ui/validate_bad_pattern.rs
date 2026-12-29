use phurax::prelude::*;

#[derive(Validate)]
struct Signup {
    #[validate(pattern = "^[a-z+$")]
    handle: String,
}

fn main() {}
