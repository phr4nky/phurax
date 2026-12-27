# Agents

An agent is a model that calls `#[tool]` methods (the same ones MCP serves) until it can
answer. Its doc comment is its instructions:

```rust
/// You answer customer questions about their orders. Look an order up before
/// you answer. Cancel an order only when the customer asks for it.
#[agent(purpose = "order-support", tools = ["order_status", "cancel_order"], max_steps = 6)]
pub struct OrderAgent;

#[service]
struct SupportDesk {
    #[inject]
    agent: OrderAgent,
}

// in an endpoint:
let reply = self.agent.run(&principal, question).await?;   // AgentReply { text, steps, usage, … }
```

- **The caller's rights, no more.** The model is offered only the tools whose access rule the
  caller passes, and every call is checked again: a model talked into calling `cancel_order`
  by a user who lacks `support-lead` gets "unknown tool", and nothing runs. Tools that take a
  `Principal` receive the caller.
- **Every gateway rule on every turn**: the declared use and its callers, budgets, personal
  data (tool results are redacted before they leave; placeholders in the arguments of local
  tools are put back before the tool runs, not with `[llm.pii] restore = false` and not for tools
  declared `#[tool(outbound)]` (they send their arguments out: an email, a chat message, a
  webhook); remote MCP tools and A2A agents get the placeholders unless `restore_pii = true`, and
  their arguments, like those of outbound tools, pass `[llm] answer_guard` first: leaks are withheld, or with `block` the call is refused), kill switches, fallback, audit. Under `personal_data = "block"`
  a tool result with personal data stops the run with `400`.
- **Tool output is data.** Results that look like a prompt injection are withheld
  (`[llm] tool_output_guard = "block"`, the default; `"sanitize"` or `"off"`); server errors
  reach the model as an error id only; results are capped at 100,000 characters.
- **Bounded and audited.** At most `max_steps` model turns (default 10), then an error, and at
  most `[llm] max_tool_calls_per_turn` tool calls of one turn (default 16, 1 to 1000; the model
  is told the others did not run). Every tool call is an audit event (`agent.tool <name>`) and counted in `llm_agent_tool_calls_total`.
- **Checked at startup**: unknown tools, models or undeclared uses, and two agents with the same
  type name (agents are found by it), stop the application with the fix. Agents appear in the
  AI register (`/q/dev/ai`).

`agent.chat(Chat::new()…)` runs it on a whole conversation. In tests, `provider = "mock"`
calls a tool when the question contains `call:<tool> {json}`.

## Reviewed tool calls

Consequential calls are reviewed before they run (human oversight), without making the agent
wait for people all the time:

```rust
#[agent(purpose = "order-support", tools = ["order_status", "cancel_order"],
        approve = ["cancel_order"], approvers = ["support-lead"])]
pub struct OrderAgent;
```

```toml
[llm.approvals]
mode = "auto"           # default in dev/test only (required elsewhere);
                        # "human": every call waits for a person
reviewer = "haiku"      # a [llm.models] key; default: the agent's model

[llm.approvals.policies]
OrderAgent = "Cancel only orders the customer names, at most one per request."
```

- **Auto mode (default).** A reviewer model decides each `cancel_order` call at once: `allow`
  runs it, `deny` refuses it and tells the model why. It sees what the user asked, the agent's
  instructions, its policy and the call (invisible characters in the arguments escaped as
  `\u…`, so it judges exactly what the tool gets), never tool results. Text a tool returned can
  still reach it through the arguments the model wrote after reading it, and such an argument can
  try to talk the reviewer into the call (claiming the user agreed, say): the reviewer is a model,
  not a proof. Use `mode = "human"` for calls that must never be argued into. A failed review
  counts as unsure. The user's own words can still talk
  a model round: outside dev and test, an agent with `approve` tools does not start while `mode`
  is left unset; set `mode = "human"`, or knowingly `mode = "auto"` to keep the reviewer.
- **A person only when unsure.** If the reviewer is unsure and the agent names `approvers`, the
  run pauses; without `approvers` an unsure call is refused and nobody ever waits.
- The reviewer's tokens count against the caller's budget and use, like every other call.

When a run waits:

```rust
let reply = self.agent.run(&principal, question).await?;
if let Some(pending) = &reply.pending {
    // pending.id, pending.tool; pending.input and pending.reason pass the answer guard here
    // (the caller may see them); the support lead reads the raw values with pending_approval
}

// later, possibly on another instance, by the support lead:
let outcome = self.agent.approve(&lead, &id).await?;        // the tool runs, the run goes on
let outcome = self.agent.reject(&lead, &id, "already shipped").await?; // the model is told why
// outcome.steps, outcome.pending: what happened; outcome.text is empty

// the caller fetches its answer, once:
let reply = self.agent.approval_reply(&principal, &id).await?;
```

- The calls before it in the same turn have run, `reply.text` holds what the model wrote.
- **The answer is the caller's.** The continued run uses the caller's rights and puts its data
  back, so `approve` and `reject` give the approver only the outcome (steps, usage, the next
  waiting call) with an empty `text`. The caller gets the full answer once with
  `approval_reply` (same subject, tenant and identity source, within `ttl_secs`; `404` for anyone
  else, before the decision and on a second fetch).
- **Four eyes.** Only a principal with one of the `approvers` roles decides, never the caller
  itself (not its subject, nor a credential with the same verified `email` claim), and only in
  the caller's tenant (`403` otherwise); a call of a caller without a tenant is decided only by
  an approver without one, also when its budget is booked to a tenant (`Chat::tenant`). Give an approver's API key the owner's `subject` (`NewApiKey::subject`)
  so it counts as the same person. `pending_approval(&lead, id)` shows the call to
  such a person.
- **Once.** A paused run is handed out a single time: a second decision, an expired or unknown id
  get `404`, so a replayed approval never runs a tool twice. The approved tool runs as the
  original caller, with its access rule checked again.
- Paused runs wait in `[llm.approvals] store = "memory"` (one instance; at most 100 waiting
  calls and 16 MiB per caller, 10 000 and 256 MiB in all, and past half full a caller that already
  waits gets a share of the room left that shrinks as the store fills, while a caller without
  waiting calls still gets one: beyond that a run that would pause ends with `429`) or `"redis"` (shared,
  feature `redis`, keys under `phurax:<app.namespace>:llm:approval:`, the same bounds for all
  instances together) for `ttl_secs` (default
  86400); with `app.store_secret` the runs carry an HMAC like sessions, so a Redis writer without
  the secret cannot plant one (in prod `store = "redis"` does not start without the secret: a
  planted run would run a tool as any caller), and the approver roles are always the agent's declared `approvers`. The caller's access token is not kept, nor the permissions
  `[auth.permissions]` added: the mapping in force when the run is decided adds them again (a run
  paused by an earlier version keeps only those the mapping still grants). A run whose caller's
  token expires can no longer be decided (`409`). Callers without a token expiry (API keys without one, passkey sessions,
  client certificates), and callers whose credential the server can revoke (API keys, browser and
  passkey sessions, even with a later expiry), can be approved for `requester_ttl_secs` (default
  3600, at most `ttl_secs`) after the call; a run continued after an approval keeps that bound.
  When the decision comes, the API key is checked again against the store (not the lookup cache:
  revoked or expired → the run is discarded with `409`), and so is the session (logged out, timed
  out or its passkey removed → `409`). If that check fails (store down), the call keeps waiting and
  the decision gets `503`. If no check is registered for an API key or session (an `Llm` built
  outside the application, or without the API-key or session extension), the decision gets `409`
  and the call keeps waiting. With `auth.session.store = "memory"` and several instances, a session
  made on another instance counts as ended (`409`): use a shared session store for approvals.
- Audit events `agent.auto_approval <tool>` (200 allowed, 403 refused),
  `agent.approval_requested <tool>`, `agent.approval <tool>` (200 approved, 403 rejected), metric
  `llm_agent_approvals_total` (`auto_approved`, `auto_rejected`, `requested`, `approved`,
  `rejected`); AG-UI streams emit a `CUSTOM` event
  `phurax.approval_required` (with `requesterRoles` and `requesterExpiresAt`). The AI-BOM lists `phurax:approval-required`, and `cargo-phurax aibom`
  notes high-risk uses whose agents call tools unreviewed.

## Tools of other MCP servers

`mcp = ["tickets"]` gives an agent the tools of another MCP server, over a REST client (its
address checks, TLS, OAuth2 or token exchange):

```toml
[rest_clients.tickets]
base_url = "https://tickets.example.com"

[mcp_clients.tickets]
client = "tickets"
path = "/mcp"                             # default
tools = ["search_tickets", "get_ticket"]  # the only tools agents see; required
roles = ["support"]                       # who may use them (default: any logged-in caller)
as_user = true                            # call as the user: needs [rest_clients.tickets.token_exchange]
restore_pii = false                       # true: send real personal data instead of placeholders
any_caller = false                        # true: no roles/as_user is intended (see below)
```

```rust
#[agent(purpose = "support", tools = ["order_status"], mcp = ["tickets"])]
pub struct SupportAgent;
```

The model sees `tickets__search_tickets`. A server you do not control is treated as untrusted:

- **Allow-list.** Only the listed tools are offered and called. A model talked into calling
  anything else gets "unknown tool", and the call never leaves the process.
- **Tool poisoning.** A description or schema that looks like a prompt injection drops the tool,
  with a warning. The definitions are read once (on first use) and kept, so a server cannot
  swap them later.
- **The same rules as local tools**: `roles`, the output guard on results, error ids for server
  errors, the audit log (`agent.tool tickets__search_tickets`) and the metrics. A server that is
  down leaves its tools out of the run instead of failing it.
- **Never reviewed.** `approve` lists only the agent's own tools: the model calls remote MCP tools
  (and A2A agents) without an approval, and startup warns once for each agent offered them. To
  review one, call it from a `#[tool]` of your own and list that tool in `approve`.
- **Open to everyone only on purpose.** Without `roles` and `as_user`, every logged-in caller of
  every tenant uses the server with the application's identity: startup logs a warning, and in
  prod, when callers can have a tenant (a `tenant_claim` of any OIDC provider, a `tenant` of an
  API key or mTLS client, or `[auth.api_keys] enabled = true`), refuses to start, unless
  `any_caller = true` (the same holds for `[a2a_clients]`).
- **As the user**, with `as_user = true`: each user gets their own MCP session and a token
  exchanged for that server (RFC 8693); the user's own token never reaches it. The server's tool
  list is read and kept per caller (tenant, subject and identity source), so one user never sees the tool
  descriptions another user was shown.
- Streamable HTTP with `Mcp-Session-Id` sessions, one per caller (tenant, subject and identity source) also
  without `as_user`, so what a server keeps in a session never passes between tenants (a session
  the server forgot is started again), JSON or SSE answers.

## Agent2Agent (A2A): publishing agents and asking remote ones

Other agents (in other teams, products or companies) reach yours over
[A2A](https://a2a-protocol.org). Only the agents you list are published:

```toml
[a2a]
url = "https://api.example.com"       # public base URL for the cards (required in prod)

[a2a.agents.OrderAgent]
description = "Answers questions about orders and their delivery."   # required
examples = ["Where is order 7?"]
```

- **Agent Card** at `/a2a/OrderAgent/.well-known/agent-card.json` (and at
  `/.well-known/agent-card.json` when only one agent is published). It shows the configured
  description, never the agent's instructions, and names the security scheme: your identity
  provider's OpenID Connect configuration, or bearer tokens.
- **`POST /a2a/OrderAgent`**, JSON-RPC `message/send`. Only logged-in callers (token or API key)
  get an answer. The agent runs with the caller's rights, under its declared use and every
  gateway rule.
- **Plain text and bounded.** Text parts only (others: `ContentTypeNotSupported`), up to 32 KiB.
  Answers are messages, not tasks (`tasks/get` gives `TaskNotFound`). There's no streaming yet
  (`UnsupportedOperation`). Internal errors carry an error id.
- `[a2a] max_runs_per_minute` (default 30, `0`: no limit) limits runs per caller (tenant and
  subject); beyond it `429`. Only `message/send` counts; `tasks/get` and other methods use up no
  runs.

Your agents ask remote agents the same way they use tools:

```toml
[rest_clients.billing]
base_url = "https://billing.example.com"

[a2a_clients.billing]
client = "billing"
card = "/a2a/BillingAgent/.well-known/agent-card.json"   # default: /.well-known/agent-card.json
roles = ["support"]          # who may use it (default: any logged-in caller)
as_user = true               # call as the user: needs [rest_clients.billing.token_exchange]
restore_pii = false          # true: send real personal data instead of placeholders
any_caller = false           # true: no roles/as_user is intended (as for MCP servers)
```

```rust
#[agent(purpose = "support", tools = ["order_status"], agents = ["billing"])]
pub struct SupportAgent;
// or directly: container.get::<A2aClients>().await?.get("billing").unwrap().send(Some(&principal), "…")
```

The model sees the tool `billing__ask`. The remote card is untrusted:

- Its endpoint must be on the REST client's own origin, so a card can't redirect calls (or the
  user's exchanged token) elsewhere.
- A description that looks like a prompt injection makes the agent unusable.
- With `as_user = true` the card is read and kept per caller (tenant, subject and identity source).
- Answers pass the output guard like any tool result. A failed task is an error the model sees.

## AG-UI: streaming agent runs to a web frontend

[AG-UI](https://docs.ag-ui.com) frontends (CopilotKit and others) watch an agent work:

```toml
[ag_ui]
agents = ["OrderAgent"]   # the agents frontends may run
tool_calls = true         # also stream tool calls and their results (default)
```

`POST /ag-ui/OrderAgent` takes a `RunAgentInput` and answers with Server-Sent Events:
`RUN_STARTED`, a `TEXT_MESSAGE_*` group per model turn, `TOOL_CALL_START` / `_ARGS` / `_END` /
`TOOL_CALL_RESULT` per tool call, then `RUN_FINISHED` or `RUN_ERROR`.

- **Logged-in callers only**, with their rights. Browsers send the session cookie with the
  CSRF token, or a bearer token.
- **The browser writes only the conversation.** Only user and assistant text is used, and
  assistant text from the client reaches the model as unverified earlier replies inside the next
  user message (an untrusted block), never as the agent's own turns, and never reaches the
  auto-approval reviewer. These are ignored, so a page
  (or an extension in it) cannot rewrite the agent's instructions, invent tool results or add
  tools:
  - `system`, `developer` and `tool` messages;
  - assistant tool calls;
  - frontend tools;
  - `state` and `context`.
- **Bounded.** At most 100 messages and 64 KiB of text, and `[ag_ui] max_runs_per_minute` runs
  per caller (default 30, `0`: no limit; `429` beyond). The run stops when the browser
  disconnects, and calls no tool after `principal.revalidate_at()` (also none the model asked for
  in the same turn: the run ends with `401`, the client starts a new one).
- Tool results are streamed as the model saw them: after the output guard, with error ids for
  server errors. `tool_calls = false` streams text only.
- Text arrives as the model writes it: one `TEXT_MESSAGE_CONTENT` per piece.

In your own code, `agent.chat_streamed(chat, sender)` sends the same steps as `AgentEvent`s
(`TextDelta` pieces, the turn's `Text`, `ToolCall`, `ToolResult`). When the receiver is dropped,
the run stops and the tokens used are still counted; after `principal.revalidate_at()` it calls
no further tool (`401`). Tool-call arguments, tool results and
approval events streamed this way (and over AG-UI) pass `[llm] answer_guard` like the answer
(structured tool results on their decoded value); the tool itself gets the real arguments.
