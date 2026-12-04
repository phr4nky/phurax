use phurax::prelude::*;

struct Mailer;

#[service]
struct Signup {
    #[inject]
    mailer: Mailer,
}

fn main() {}
