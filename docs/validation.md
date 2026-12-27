# Validation

```rust
#[derive(Deserialize, JsonSchema, Validate)]
#[serde(rename_all = "camelCase")]
struct NewUser {
    #[validate(length(min = 1, max = 100), not_blank)]
    display_name: String,
    #[validate(email)]
    email: String,
    #[validate(range(min = 13, max = 150))]
    age: Option<u8>,
    #[validate(pattern = "^[a-z0-9-]+$", custom = "no_reserved_names")]
    handle: String,
    #[validate(nested, length(max = 5))]
    addresses: Vec<Address>,
}
```

- `Json<T>` and `Query<T>` parameters are validated before the handler runs, whenever `T` derives
  `Validate` – there is no extra wrapper to forget. List and optional bodies (`Json<Vec<T>>`,
  `Json<Option<T>>`, `Query<Vec<T>>`) are validated item by item; errors name the index
  (`[1].city`).
- Failures are a `422` problem response with one entry per field (`field` as JSON path, e.g.
  `addresses[1].city`, honouring `serde` renames; `code`; `message`). Messages describe the rule,
  never the submitted value. A `422` lists at most 100 field errors (`MAX_FIELD_ERRORS`), and a
  list body is not walked further once that many are found.
- Bad JSON never echoes the request either: `invalid type: string, expected u32` instead of the
  value; unknown variants and fields are not repeated; broken JSON is a `400`, the wrong
  `Content-Type` a `415`.
- The rules use the attribute syntax `schemars` reads, so `length`, `range`, `email`, `url` and
  `required` show up in the OpenAPI schema too. Invalid patterns and unknown rules are compile
  errors.
- Rules: `length(min, max, equal)` (characters or items), `range(min, max)`, `email` (dot-separated
  atoms; quoted local parts and `< > " , ; : ( ) [ ] \` are refused), `url` (http/https), `pattern =
  "regex"`, `not_blank`, `required` (for `Option`), `nested` (structs, `Option`, `Vec`), `custom =
  "path::to::fn"` (`fn(&T) -> Result<(), impl Display>`).
