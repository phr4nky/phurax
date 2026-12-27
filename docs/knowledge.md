# Knowledge (RAG)

`cargo-phurax add knowledge`. Documents are split into passages, embedded and stored; questions
are answered from the passages the caller may read, with their sources (retrieval-augmented
generation).

```toml
[llm]
embedding = "voyage"

[llm.models.voyage]
provider = "voyage"
model = "voyage-4"                 # key: secret llm.models.voyage.api_key

[knowledge]
store = "postgres"                 # pgvector; or "memory" (dev, tests, small fixed corpora)
purpose = "handbook-answers"       # declared use of searches and answers
ingest_purpose = "handbook-ingest" # declared use of embedding documents
top_k = 5                          # passages per answer
min_score = 0.2                    # less similar passages are left out
index = "hnsw"                     # postgres: approximate index (default) or "exact"
ef_search = 100                    # hnsw: candidates per search (1 to 1000)
search = "hybrid"                  # meaning and words (default), or "vector"
text_search = "english"            # postgres: how words are split and stemmed (default "simple")
candidates = 30                    # passages each method finds before fusion and reranking
# rerank = false                   # default: rerank when [llm] rerank names a model
```

```rust
#[inject] knowledge: Knowledge,

self.knowledge.add(
    Document::new("refunds", "Refund policy", text)
        .tenant(&tenant)                 // without: every tenant may read it
        .roles(["support"])              // or .permissions([..]) or .public()
        .source("https://intranet/refunds"),
).await?;                                // adding the same id again replaces it

self.knowledge.add(Document::pdf("travel", "Travel policy", pdf_bytes).public()).await?;
self.knowledge.add(Document::image("board", "Q3 planning", Image::new(png_bytes)?).roles(["staff"])).await?;

let answer = self.knowledge.answer(&principal, "How fast are refunds paid?").await?;
// answer.text cites [1], [2]; answer.sources: number, doc_id, title, source, cited
let hits = self.knowledge.search(Some(&principal), "refunds", 10).await?;   // passages only
```

- **The caller reads only what it may.** Every document says who may read it; a document without
  `.roles`, `.permissions` or `.public()` is refused. A document without `.tenant(&tenant)` is
  shared by every tenant. In a multi-tenant application (`[knowledge] multi_tenant`, default: on
  when a `tenant_claim` is configured under `[auth]`) every document must say which it is,
  `.tenant(&tenant)` or `.all_tenants()`; one with neither is refused, so tenant data does not
  become everyone's by an omission (`multi_tenant = false` keeps the old behaviour, `true` turns
  the check on when tenants come from elsewhere). Searches compare only passages of the caller's
  tenant (and documents without a tenant) that it may read, in the store's query, and every result
  is checked again. Another tenant's document is never a candidate, not even with the same id and
  role.
- **Documents are data.** A document with a passage that looks like a prompt injection is refused,
  also when the phrase is split between two passages or between the title and the text, or runs
  across line breaks (`[knowledge] injection = "reject"`, the default; `"allow"` stores it and logs
  a warning). `answer` also reads the passages it found together, in the order the model gets them,
  and with `reject` leaves out a passage that completes a phrase split across documents (the first
  one is always kept). The check is the guard's fixed list of override phrases and role markers
  (with their disguises): a reworded instruction, another language or an encoding is not refused.
  Passages go to the model as untrusted text, with instructions to answer only from them and cite
  them. Nothing relevant found: `[knowledge] no_answer`, without a model call.
- **Every gateway rule**: embeddings and answers are gateway calls under the declared uses, so
  `roles` of `purpose` decide who may ask at all; budgets, personal data, kill switches, audit
  (`knowledge.add`, `knowledge.remove`).
- **Hybrid search.** Passages are found by meaning (vectors) and by their words (full text), and
  the two lists are merged by reciprocal rank fusion: a passage both find comes first, and a
  name, product code or error number the vectors miss is still found. `min_score` applies to the
  vector side; a passage with the question's words counts regardless. The full text obeys the
  same tenant and reader filters, in the store's query. `postgres` keeps a `tsvector` per passage
  with a GIN index, split by `text_search` (any PostgreSQL text search configuration; changing it
  splits the stored passages again at the next start, so give all instances the same value);
  `memory` ranks with BM25. Stores that implement only vector search still work (vectors only).
- **Reranking.** With `[llm] rerank` set, the fused candidates are ordered by the rerank model
  before the best `top_k` are taken, and `hit.score` is its score. Reranking is a gateway call
  under the knowledge `purpose`, billed to the caller's tenant.
- **PDFs and images.** `Document::pdf` extracts the text when it is added (at most `max_pdf_bytes`,
  default 20 MiB; parsed on a thread of its own with a 16 MiB stack, two at a time, within 30 s).
  The checks below refuse a hostile file before the parser runs, so that it cannot crash or stall
  the application: they bound the nesting, memory and work of the PDF libraries in the lock file
  (lopdf, pdf-extract and its CMap, Type1 and CFF parsers), as measured on those versions, and a parser
  panic is answered with `400`. Before a PDF is loaded, Phurax walks its cross-reference chain and
  measures everything the PDF library would decode, copy or parse while loading it: object and
  cross-reference streams through every filter of a chain (also LZW and ASCII85), PNG predictor
  rows, stream lengths and object-stream entries, repeats included, and at every place the library
  parses again (each cross-reference entry, `/Length` lookup or object-stream entry pointing at
  an object) what it reads there once more: white space and comments around the object, a header
  that fails, a `/Length` target that does not parse. A PDF whose streams decompress
  to more than `max_pdf_decompressed_bytes` (128 MiB), whose Form XObjects draw themselves, nest
  deeper than 32 or are drawn more than 100,000 times, whose page tree loops, or that is encrypted
  with object streams (save it without encryption), is refused with `400`; extracted text is cut at
  `max_pdf_text_bytes` (8 MiB). The work of loading and the work the parser will repeat (each
  XObject draw, each `/Contents` reference of a page, also through objects that only refer to the
  stream, fonts per page, colour profiles (a stream used twice counted twice), soft masks copied at
  every `q`, each page's `/MediaBox` and `/ArtBox`) count together against `max_pdf_work_bytes` (1 GiB); more than that or
  `max_pdf_pages` (2000) is refused with `400`. A parse peaks at about twice its work budget and two
  run at once: on Linux the budget, and `max_pdf_decompressed_bytes` with it (every stream is
  decoded once to check it), is lowered at startup, with a warning, so that both fit in half of the
  memory the process may use (64 MiB under the 512Mi of `cargo-phurax kube`): the tightest memory
  limit of its own cgroup or
  any cgroup above it (cgroup v2 or v1, found through `/proc/self/cgroup`, so a systemd
  `MemoryMax` or a container without its own cgroup namespace counts too) and the host's memory.
  Where neither can be read (not Linux) the configured budget is used as it is. Give the process
  more memory to read larger PDFs. The work limit also counts what the PDF library builds while it parses: about 150
  bytes for each number or name and 600 for each array or content operator, which is far more than
  their text. Fonts count too: pdf-extract parses a font's CMaps and Type1 program again on every
  page that uses it (charged at about a byte of work per nanosecond it takes: 1 KiB per value, 64
  bytes per hexadecimal digit, 3 KiB per value inside an array or dictionary), fills a map entry for
  every code of its `/ToUnicode` ranges (256 bytes each, held while the page is read), and looks up
  every character shown in every code range of a Type0 encoding; all of this is charged before it
  runs, with the count kept going past groups the CMap parser skips. It also builds a simple font
  again for every name a page selects it by (up to about 84 KiB of work for a core font matched
  against an encoding), and processes every character shown at every draw of the stream that shows
  it (32 bytes each, and a Form XObject's parse at every draw); a character without a width sorts
  the font's width map (8 bytes per entry). A simple font with more than 256 `/Widths` is refused.
  A simple font's CFF program (`/FontFile3`, `/Subtype /Type1C`) is parsed again at every such build
  and its charset and encoding expanded: 32 KiB plus 2 bytes per glyph and 8 per code of its
  encoding, read from the program's header (one the check cannot read is charged as the largest).
  Walking what a font or colour space refers to is counted too, once per object (about 1 KiB per
  reference). A font whose CMap or Type1 program is nested more than 64 levels deep is refused. Each page's content must fit together
  with the loaded document before it is parsed, and a PDF's parse peaks at about twice the limit.
  Files whose cross-reference table points at no object more than 4096 times are refused, and the
  PDF library's own log lines are counted rather than written to the log; its panics (which can
  quote the file) are a `400` and write nothing to stderr (a panic hook, installed at the first
  PDF, passes every other panic to the hook before it). PDFs are parsed two at a
  time, and the PDFs of one tenant one at a time (all documents without a tenant count as one
  tenant). Tenants take turns: a freed slot goes to the tenant that has waited longest, before the
  next file of the tenant that held it, so one tenant's slow files do not hold up everyone else's
  (with more tenants reading PDFs at once than slots, a tenant may wait for a turn); a parse past the 30 s timeout keeps its slot until its thread ends, so later PDFs wait
  instead of piling up. Titles are checked for injections like passages (at most 500 characters) and
  reach the model inside the untrusted block. A PDF without text (a scan) is refused: add its pages
  as images. `Document::image` (PNG, JPEG, GIF, WebP up to 5 MiB, recognised by their bytes) is read
  by a model that sees (`[knowledge] vision_model`, default `model`): it writes out the image's text
  and describes charts, tables and diagrams, and that text is found and cited. Both are checked for
  prompt injections like any document, so instructions written into an image are refused too. Images
  cannot be checked for personal data: a use with `personal_data = "block"` refuses them.
- **Stores.** `postgres` keeps passages in the table `phurax_knowledge` (created at startup with
  the `vector` extension: use a PostgreSQL with pgvector 0.8 or later, in dev
  `devservices.postgres.image = "pgvector/pgvector:pg17"`). `memory` compares every passage and
  is lost on restart. Other vector databases implement `KnowledgeStore`.
- **Index.** With `postgres`, an HNSW index (cosine) is created for each vector size, at startup
  and when the first passage of a new size is stored (up to 2000 dimensions; above, set
  `[llm.models.<name>] dimensions` or `index = "exact"`). PostgreSQL picks per search: for a
  tenant with few passages it filters first and compares exactly; for large ones it walks the
  index and keeps scanning until enough passages pass the tenant and reader filters, so the
  filters cannot leave a search short. `ef_search` trades speed for recall. Removed and replaced
  documents stay in the index until PostgreSQL vacuums the table (autovacuum does).
