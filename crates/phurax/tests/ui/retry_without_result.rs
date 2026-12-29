use phurax::prelude::*;

#[retry(max = 3)]
async fn fetch() -> u32 {
    1
}

fn main() {}
