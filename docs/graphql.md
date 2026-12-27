# GraphQL

`cargo-phurax add graphql` serves a GraphQL API at `/graphql`. The schema follows the Rust types,
and every root field declares its access rule like an endpoint:

```rust
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct Book { id: i64, title: String, page_count: i32, author: Option<Author> }

#[derive(Deserialize, JsonSchema, Validate)]
#[serde(rename_all = "camelCase")]
struct NewBook { #[validate(length(min = 1, max = 100))] title: String, page_count: i32 }

#[graphql]
impl Library {
    /// All books, newest first.
    #[query]
    #[permit_all]
    async fn books(&self, first: Option<i32>) -> Result<Vec<Book>> { … }

    #[mutation(name = "addBook")]
    #[roles_allowed("librarian")]
    async fn add_book(&self, input: NewBook, user: Principal) -> Result<Book> { … }
}
```

```graphql
mutation { addBook(input: { title: "Dune", pageCount: 412 }) { id title author { name } } }
```

- Parameters become arguments (validated like request bodies; `Principal` is the caller), the
  result `Result<T>` the field type. Structs become object types (`Book`) and input types
  (`NewBookInput`), unit enums GraphQL enums, `Option` nullable; integers up to 32 bits are `Int`,
  wider ones the scalar `Long`, and maps or data-carrying enums the scalar `JSON`. Names are the
  JSON names: `#[serde(rename_all = "camelCase")]` gives the GraphQL convention.
- The access rule of a root field is checked on every call. A refused field is `null` with an error
  whose `extensions.code` is `UNAUTHENTICATED` or `FORBIDDEN` (logged to `phurax::audit`); other
  fields of the request still answer. Server errors send only an `errorId`.
- Limits against expensive queries: `max_depth` (12), `max_complexity` (1000), `max_query_bytes`
  (32 KiB), at most 16 directives, no batches. Introspection and "did you mean" hints are off in
  prod (`[graphql] introspection = true` turns them on).
- `max_root_fields` (20) and `max_root_mutations` (10) limit how many root fields one request
  runs, aliases and fragments included; more get `400` before any field runs. Keep fields that
  guess secrets (codes, tokens) out of GraphQL or rate-limit them in the service.
- Only `POST` with `Content-Type: application/json`: a cross-site form cannot reach a mutation
  with a user's session cookie.
- `cargo-phurax routes` lists the fields with their rules, `cargo-phurax verify` counts public
  ones, and the Dev UI shows the schema at `/q/dev/graphql`.
- Fields of returned objects come from the serialized value: there are no per-field resolvers, so
  load what a query may select in the root method. Subscriptions are not supported.
