use phurax::prelude::*;

#[service]
struct Docs;

#[tools]
impl Docs {
    /// A page.
    #[resource("docs://{space}/pages/{page}")]
    #[permit_all]
    async fn page(&self, space: String) -> Result<String> {
        Ok(space)
    }
}


fn main() {}
