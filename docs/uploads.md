# File uploads

`cargo-phurax add uploads`, then take `Uploads` as a parameter:

```rust
#[post("/documents")]
#[authenticated]
async fn upload(&self, mut uploads: Uploads) -> Result<Vec<Saved>> {
    let mut saved = Vec::new();
    while let Some(part) = uploads.next().await? {
        if part.is_file() {
            saved.push(part.save("/var/lib/app/uploads").await?);   // streamed to disk
        }
    }
    Ok(saved)   // id, file_name, content_type, bytes, sha256
}
```

```toml
[http.uploads]
max_file_bytes = 10485760        # per file (default 10 MiB)
max_request_bytes = 52428800     # the whole request (default 50 MiB)
max_files = 10
allowed_types = ["image/png", "image/jpeg", "application/pdf"]   # default: images, PDF, text, CSV
```

- **Types by their bytes.** A file is what its first bytes are (PNG, JPEG, GIF, WebP, PDF,
  ZIP-based office documents, text), not what the client says; the client's type must agree and
  the type must be allowed (`uploads.accept([..])` narrows it per endpoint), else `415`. HTML,
  SVG and XML, which browsers run, are refused unless allowed by name, also when they claim to
  be an image or plain text. They are recognised wherever they appear in a text file (any case,
  any element, comments, processing instructions), also after the first bytes while the file is
  read: text, CSV, Markdown or JSON uploads that contain HTML tags are refused with `415`. Any
  element with an event-handler attribute (`on…`) counts as markup, whatever its name. Text must
  be UTF-8 without NUL bytes and without control characters other than tab, LF and CR (ESC would
  let a browser read the file as ISO-2022-JP, where an escape inside a tag name hides the tag) to
  its end, not only in its first bytes; a text start followed by binary data is refused with
  `415` while it is read. An office type is checked in the archive,
  not taken from the client: an OpenDocument file names its type in its first entry (`mimetype`),
  an Office Open XML file holds `[Content_Types].xml` and a part in `word/`, `xl/` or `ppt/`; any
  other ZIP is only `application/zip`.
- **Limits as the bytes arrive.** Each file, the whole request, the number of files and fields
  are counted while reading (`413`), so an upload never fills memory or disk. Only endpoints that
  take `Uploads` accept bodies larger than `http.max_body_bytes`; every other endpoint keeps it,
  even when the request claims `multipart/form-data`. `Uploads` on a route the macros did not
  tag (an alias, a hand-written route) gets the `[http.uploads]` rules too, within
  `http.max_body_bytes`; on a router without the hardening layer it answers `500`.
- **No client paths.** `part.file_name()` is the last segment of the client's name without
  control or bidirectional characters (show it, never write to it). Its extension is the client's
  and may contradict the checked type (`x.html` holding a GIF): `part.safe_file_name()` and
  `saved.safe_file_name()` add the type's extension when it does (`x.html.gif`) and replace `"`,
  `\`, `;`, `,`, `=`, `*` and `%` with `_`: the name to use for a download, as the quoted
  `filename="…"` of `Content-Disposition` (send non-ASCII names also as `filename*`).
  `part.save(dir)` stores the file under a random name, returns its size and SHA-256, removes a
  partial file when anything
  fails, and logs an audit event `upload.save`; on a text field it refuses with `400` (read it
  with `part.text()`). For other storage (S3 …) read
  `part.chunk().await?` piece by piece; `part.bytes()` and `part.text()` read small parts whole.
