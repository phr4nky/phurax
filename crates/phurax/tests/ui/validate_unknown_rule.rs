use phurax::prelude::*;

#[derive(Validate)]
struct Signup {
    #[validate(lenght(min = 1))]
    name: String,
}

fn main() {}
