use phurax::prelude::*;

#[service]
struct Library;

#[graphql]
impl Library {
    /// Removes a book.
    #[mutation]
    async fn remove_book(&self, id: i64) -> Result<bool> {
        let _ = id;
        Ok(true)
    }
}

fn main() {}
