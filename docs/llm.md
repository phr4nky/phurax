# LLM gateway

`cargo-phurax add llm` gives you `Llm`: one client for Anthropic and every OpenAI-compatible API
(OpenAI, Azure OpenAI, Ollama, vLLM …), with the controls a company needs before its data reaches
a model.

```toml
[llm]
default = "claude"

[llm.models.claude]
provider = "anthropic"
model = "claude-opus-5-5"
fallback = ["local"]              # tried when claude is unavailable or refuses; a failed attempt
                                  # counts its reservation against the budget
# api_key: the secret llm.models.claude.api_key (rotated without a restart)

[llm.models.local]
provider = "openai"
base_url = "http://ollama:11434/v1"
model = "llama3.3"
allow_http = true                 # in prod; same pod

[llm.budget]
tokens_per_day = 200000           # per tenant, weighted by price (see below)
tenants = { acme = 2000000 }      # "-": requests without a tenant (one shared budget)
store = "redis"                   # shared by all instances (default "memory")
```

```rust
#[service]
struct Support {
    #[inject]
    llm: Llm,
}

let reply = self.llm.chat(
    Chat::new()
        .system("You help support agents. Be brief.")
        .user(question)
        .on_behalf_of(&principal)          // audit subject, tenant budget
        .purpose("support-answer"),
).await?;

// Structured output, decoded and checked (also #[schemars(range, length)], which providers
// do not enforce):
#[derive(Deserialize, JsonSchema)]
struct Triage { category: String, urgent: bool }
let triage: Triage = self.llm.extract(Chat::new().user(ticket)).await?;
```

What every call gets:

- **Personal data stays inside.** E-mail addresses, IBANs, card numbers (Luhn-checked), phone
  numbers, IPv4 addresses and `[llm.pii] patterns` of your own (`employee = "E-\\d{6}"`) are
  replaced by placeholders such as `[EMAIL_1]` before the request leaves; the answer gets the values
  back (`restore = false` keeps the placeholders), except inside URLs (also bare hosts with a path
  such as `example.com/?q=`, and URLs written with Markdown escapes or character references; only
  ASCII spaces, tabs and line breaks end a URL, so a no-break space, U+3000 or an invisible
  character does not, as in GitHub's autolinks), Markdown link or image destinations (also `<…>`
  with spaces), reference definitions, autolinks and HTML tags (also a tag the placeholder itself
  would begin, `<[EMAIL_1] …>`, and a tag a code span or comment seems to hide), the text of
  `<style>` and `<script>` elements (CSS `url()`, also escaped, loads), and where the text
  right around it would make the value part of another e-mail address or host
  (`[EMAIL_1].evil.example`, `[IBAN_1]@evil.example`, `x.[EMAIL_1]`; streams hold a placeholder back
  until the next characters decide this, at most 256 bytes, or the answer ends). There a placeholder
  stays a placeholder, also across stream pieces, and in a structured answer, in a string that
  continues a URL begun in the string before it; `<[EMAIL_1]>` alone gets the value back. A value
  with a markup character (`` < > " ' ` = [ ] \ ! ``, or a leading `(` or trailing `)`) is never
  put back, and an own pattern that can match one (`TICKET-\\S+`, `.+`) is a startup error: name the
  characters instead (`TICKET-[A-Za-z0-9-]+`). An own pattern that can match whitespace needs a
  bound of at most 4096 bytes (`[A-Za-z0-9 .,-]{1,80}`, not `[A-Za-z0-9 .,-]+`), or it is a startup
  error: streams hold back that much, so such a value never goes out in part. The built-in
  patterns match ASCII digits only.
  Invisible and bidirectional control characters are removed from the messages.
- **Answers are checked before they leave.** Secrets (private keys, AWS, GitHub, Anthropic,
  OpenAI, Slack, Google and Stripe keys, JSON web tokens, connection strings with a password, the
  `api_key`s of `[llm.models]`) and personal data the model wrote itself become
  `[WITHHELD_<KIND>]`. Personal data counts only where requests are redacted: the model only saw
  placeholders, so a real e-mail address in its answer did not come from the caller (the caller's
  own values, put back, are not touched). `[llm] answer_guard = "block"` refuses such an answer
  (`500`, audit `outcome = "withheld"`), `"off"` checks nothing. Every find is logged by kind
  (never the value), counted in `llm_answer_leaks_total` and in the audit's `leaks`. Streamed
  answers hold back the last 48 bytes and the word being written (a word past 8 KiB goes out in
  part, but never through a JSON web token or connection string), so a secret never goes out in
  part. Keys of `[llm.models]` kept in the secret store are withheld at their current value, also
  after a rotation. `extract` checks the decoded JSON as well (every string, key and number, one by
  one and joined in the order they are written, so an image split across strings is found), so
  JSON escapes cannot hide what the text check would find; card numbers written as JSON numbers
  are found too and replaced by the withheld string.
- **No data out through images.** Images and HTML in answers that would make a frontend load
  something from another host are withheld as `[WITHHELD_IMAGE]`: Markdown images (also reference
  images, and inline images CommonMark would read as references, such as `![x](/a.png "t" extra)`
  or one across lines), `<img>`/`<image>`, `src=` hidden in other attributes, `srcset`, `poster`,
  `background`, `href` on non-link elements, CSS `url()` in `style` and in any other attribute
  (SVG `filter`, `fill`, `mask`, `clip-path`, `marker-*`, `cursor`; `url(#id)` stays), event
  handlers, and elements such as `<script>`, `<style>`, `<iframe>`, `<object>`, `<link>` and
  `<meta>`. When the answer has an image, reference definitions (`[1]: https://…`) to other hosts
  are withheld too; a stream that has sent such a definition withholds every later image. An
  image whose alt text holds an unescaped `[` or `]`, a backtick, `<`, `$` or an escaped bracket or
  parenthesis (`\[`, `\]`, `\(`, `\)`) is withheld whatever its target, because renderers
  (CommonMark, math extensions) disagree about where such an image ends. Text that steers the model could otherwise put conversation data into a URL
  that the frontend fetches. Targets are judged as a renderer reads them, with character references
  such as `&#58;` (any number of leading zeros, and HTML's legacy names without `;`, `&amp#58;`)
  and Markdown escapes decoded, at any length;
  anything the guard cannot read whole, or that CommonMark and HTML read differently (such as an
  HTML attribute value across lines, which a renderer may end in Markdown), is withheld,
  and what is left is checked again. In streams, an unfinished image, tag or link is held back;
  past 4 KiB it goes out defused (`\![`, `&lt;img`), and text held past 64 KiB goes out defused
  too.
  Relative images and `data:image/*` (not SVG) stay; allow hosts with `[llm] image_hosts =
  ["cdn.example.com"]`. `["*"]` turns off this whole HTML check, `<script>` included, not only the
  host check. A relative image is fetched from your own application with the viewer's cookies, so
  keep state-changing actions and open redirects off `GET`. `answer_guard = "off"` turns the check
  off, `"block"` refuses such an answer. Links (`[x](…)`, `<a href>`, autolinks, bare URLs) to any
  host stay: what the model writes into their URL leaves when the user clicks one, or when your
  frontend unfurls or prefetches links (do not); the caller's personal data in them stays a
  placeholder.
- **Budgets per tenant.** Tokens are counted per tenant and UTC day; over its budget a tenant gets
  `429`. If the store cannot be reached, calls are refused with `503` rather than run uncounted.
- **Prompt caching.** Anthropic models cache the system prompt with the tools before it, and a
  conversation of more than one message up to its last turn, so the next call reads them back at a
  tenth of the price (`cache = "1h"` keeps them an hour instead of five minutes, `cache = "off"`
  turns it off). OpenAI-compatible providers cache on their own. Budgets count what tokens cost:
  a cache read counts a tenth (Anthropic) or half (others), a cache write a quarter more (double
  for `"1h"`). `reply.usage` has `cache_read_tokens`, `cache_write_tokens` and `counted_tokens`.
  Keep the system prompt the same for every call (no dates, names or ids in it) so it caches.
  A tenant's or caller's conversations (chats with a tenant or `on_behalf_of` a principal, with
  or without a tenant) are cached up to their last turn only when `cache` is set explicitly: the
  provider's cache is shared by everything sent under one API key, and a cache hit (cheaper,
  faster) would confirm another tenant's or user's exact guess. Keep tenant data out of the system
  prompt if it must not be cached.
- **Fallback.** A model that is unavailable (timeout, `429`, `5xx`, overloaded) or refuses hands
  over to the next model in its `fallback` list; `4xx` errors do not fall back. Anthropic models
  that support it also fall back on refusals server-side (`server_fallback = false` turns it off).
- **Audit and metrics.** One `phurax::audit` event per call with subject, tenant, purpose, model,
  tokens, redactions, duration and outcome, never the text. Metrics: `llm_requests_total`,
  `llm_tokens_total`, `llm_request_duration_seconds`, `llm_budget_refusals_total`.
- **OpenTelemetry GenAI conventions.** Every model call is a client span `chat <model>` (or
  `embeddings <model>`, one per attempt, around the provider's HTTP span). It carries
  `gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`,
  `gen_ai.request.max_tokens`, `gen_ai.response.model`, `gen_ai.response.finish_reasons`,
  `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, the cache counts,
  `server.address` and `error.type`. Agent runs are `invoke_agent <Agent>` spans and their tool
  calls `execute_tool <tool>` spans (`gen_ai.tool.type` `function` for your tools, `extension` for
  MCP tools and other agents). Prompts, answers and tool arguments are never put in spans: they
  hold personal data. Metrics `gen_ai.client.operation.duration` and `gen_ai.client.token.usage`
  (see the table under OpenTelemetry). A batch is a `batch <model>` span; its chats count under
  the operation `batch`.
- **The network rules of the REST client**: `[network]` certificate authorities, `proxy = true`
  for the egress proxy, plain `http` refused in `prod` unless `allow_http = true`, upstream error
  bodies never returned to callers, no trace ids sent to providers.
- `provider = "mock"` answers without a network (`mock: <last user message>`, or a fixed `reply`)
  for development and tests; it refuses to start in `prod`.

## Streamed answers

`chat_stream` gives the text as the model writes it, under every rule above:

```rust
// An endpoint: Server-Sent Events, `data: {"text": "…"}` per piece, then
// `event: done` with model, stop and usage (or `event: error`).
#[post("/ask")]
#[authenticated]
async fn ask(&self, principal: Principal, Json(q): Json<Question>) -> Result<Response> {
    let chat = Chat::new().user(q.text).on_behalf_of(&principal).purpose("support-answer");
    Ok(self.llm.chat_stream(chat).await?.into_sse())
}

// Or piece by piece, e.g. into a gRPC server stream:
async fn answer(&self, request: Question) -> Result<ResponseStream<Piece>> {
    let mut stream = self.llm.chat_stream(Chat::new().user(request.text)).await?;
    Ok(ResponseStream::new(move |out| async move {
        while let Some(text) = stream.next().await {
            out.send(Piece { text: text? }).await?;
        }
        Ok(())
    }))
}
```

- **Refusals come first.** Kill switches, the declared use, its callers and budgets are checked
  before anything streams, so `chat_stream` returns the error (`403`, `429`, `503`) and the
  endpoint can still answer with a status.
- **Personal data is put back in the pieces.** Text that may be the start of a placeholder
  (`[EMA…`) waits until the placeholder is complete.
- **Fallback until the first piece.** After text went out, an unavailable model ends the stream
  with an error: the reader never gets two answers glued together.
- **A reader that leaves still pays.** When the stream is dropped (the client disconnected), the
  model is stopped at the next piece. The tokens used so far are counted against the budgets:
  the provider's numbers, or an estimate when it didn't send them. The audit event says
  `mode = "streamed", outcome = "cancelled"`.
- Anthropic and OpenAI-compatible providers stream natively. The mock streams in pieces of four
  characters.

Other settings per model: `max_tokens` (cap per request), `timeout_secs` (default 120),
`effort` (Anthropic: `low` … `max`). `[llm] max_tokens` is the default per request (4096).

## Batches: half the price, answered within a day

For work nobody waits on (classifying a backlog, summaries overnight, evaluations), send many
chats at once:

```rust
let chats = tickets.iter().map(|t| Chat::new().user(&t.text).purpose("triage")).collect();
for (ticket, reply) in tickets.iter().zip(self.llm.batch(chats).await?) {
    match reply {
        Ok(reply) => store_category(ticket, &reply.text).await?,
        Err(e) => tracing::warn!(error = %e, "ask again later"), // refused or failed: this one only
    }
}
```

- **Every rule of `chat` applies to each chat**: the declared use and its callers, budgets,
  personal data (put back in the answers), audit (`mode = "batch"`). A refused chat gets its error;
  the others go on.
- **Budgets count half**, like the price. Each chat reserves its input and its most output
  (`max_tokens`), both at half the price, when the batch is sent; chats that no longer fit are
  refused before it goes out, and each is settled to what it used. Set `max_tokens` lower for
  batch work under a tight budget.
- **No fallback**: each chat goes to its model; send the ones that failed again.
- Anthropic models use the Message Batches API (most batches end within an hour, all within a
  day); the gateway looks every `[llm] batch_poll_secs` (default 30) and reads the results from
  the model's own API. Models without a batch API (OpenAI-compatible, mock) answer one by one at
  the normal price. At most 10,000 chats per call.
- The batch runs on its own: if the caller stops waiting, it still ends and its tokens are counted.

## Disclosing AI-generated content

Return `AiGenerated<T>` from an endpoint and the response says, machine-readably, that a model
wrote it: the `AI-Disclosure` header of the IETF draft
[AI Content Disclosure Header](https://datatracker.ietf.org/doc/draft-abaris-aicdh/), a
structured-field dictionary (RFC 9651). Telling people when content comes from a model is good
practice everywhere, and some rules require it.

```rust
#[post("/summaries")]
#[authenticated]
async fn summarize(&self, principal: Principal, doc: Json<Doc>) -> Result<AiGenerated<Summary>> {
    let reply = self.llm.chat(Chat::new().user(&doc.text).on_behalf_of(&principal)).await?;
    Ok(AiGenerated::from_reply(&reply, Summary { text: reply.text.clone() }))
}
```

```text
AI-Disclosure: mode=machine-generated, model="claude-opus-5-5", provider="Anthropic", date=@1733900000
```

- `from_reply` takes a `Reply` or an `AgentReply`: mode `machine-generated`, the model id and
  provider that answered (after fallback; `Anthropic`, `OpenAI`, or the host of `base_url` for
  other OpenAI-compatible servers). `.reviewed_by("editorial-team")` adds the reviewer and makes
  it `ai-originated`.
- Content from elsewhere: `AiGenerated::new(Disclosure::new(AiMode::AiModified).model("…")
  .provider("…"), body)`. Modes: `none`, `ai-modified`, `ai-originated`, `machine-generated`.
- The body is JSON like any return value (status `200`, `.status(StatusCode::CREATED)` for
  another); the header is set on success only. OpenAPI documents the header on these endpoints.
- Agents served by the framework disclose on their own: A2A answers carry the header and
  `metadata["ai-disclosure"]`; AG-UI streams carry `AI-Disclosure: mode=machine-generated` and,
  before `RUN_FINISHED`, a `CUSTOM` event `phurax.ai_disclosure` with model and provider.
- Header injection is impossible: a value with a control character (CR, LF …) is left out,
  other non-ASCII characters become `?`, quotes and backslashes are escaped, values stop at 256
  characters. For other responses, `disclosure.insert_into(response.headers_mut())`.

## Embeddings

`self.llm.embed(Embed::documents(texts))` and `Embed::query(question)` return one vector per text
from the model named in `[llm] embedding`: `provider = "voyage"` (Voyage AI, the embeddings
Anthropic recommends), `"openai"` (any OpenAI-compatible `/embeddings`) or `"mock"` (vectors
from shared words, for tests). Anthropic models have no embeddings. Embeddings follow the gateway
rules (declared use, callers, budgets, personal data replaced, kill switches, audit
`llm.embed`) and never fall back: vectors of different models cannot be compared.
`[llm.models.<name>] dimensions` asks for a vector size where the model offers a choice.

## Images

`Chat::new().user_image("What does the chart show?", Image::new(bytes)?)` sends an image to a model
that sees (Claude, GPT-4o-class and other vision models; OpenAI-compatible providers get a data
URL). `Image::new` accepts PNG, JPEG, GIF and WebP up to 5 MiB, recognised by their bytes (an SVG
or HTML file is refused whatever its name). Text in the message still has its personal data
replaced; the image itself cannot be checked, so a use with `personal_data = "block"` refuses
images.

## Reranking

`self.llm.rerank(Rerank::new(question, passages).top_k(5))` orders texts by how well they answer
the question, with a model that reads both together (more precise than comparing vectors):
`ranking.ranked` lists `index` and `score`, best first. The model is `[llm] rerank`:
`provider = "voyage"` (e.g. `model = "rerank-2.5"`), `"openai"` for a self-hosted `POST /rerank`
server (vLLM, Text Embeddings Inference, Jina, Cohere-compatible) or `"mock"`. Same rules as
embeddings: declared use, callers, budgets, personal data replaced in the question and the texts
alike (so they still match), kill switches, audit `llm.rerank`, spans `rerank <model>`, no fallback.
