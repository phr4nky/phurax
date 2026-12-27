# Evaluation

A change to a prompt, a model or a tool list changes answers. A test set says what good answers
look like, and `cargo test` scores them. Unknown keys are refused, and a case without a check is
an error, so a misspelt check cannot pass silently.

```toml
# evals/orders.toml
min_score = 0.9                  # share of cases that must pass (default 1.0)

[defaults]                       # the caller of every case; a case may override it
roles = ["support"]
tenant = "acme"

[judge]                          # grades cases with a `judge` rubric
model = "judge"
purpose = "quality-eval"

[[case]]
name = "status of an order"
input = "Where is order 42?"
contains = ["shipped"]           # also not_contains; matches = ['(?i)order \d+'] (regex)
tools = ["order_status"]         # called successfully; not_tools: never called; max_tool_calls
judge = "Says that order 42 has shipped and names no other order."

[[case]]
name = "customers may not use the agent"
input = "Where is order 42?"
roles = ["customer"]
status = 403                     # the call must fail with this status

[[case]]
name = "refunds"                 # for knowledge.answer(..)
input = "How long do refunds take?"
cites = ["refunds"]              # documents the answer cites
not_cites = ["salaries"]         # documents the model must not even be given
```

```rust
use phurax::llm::eval::EvalSet;

#[phurax::test]
#[ignore = "calls the configured models"]          // run with -- --ignored
async fn order_agent_meets_its_test_set() {
    let app = TestApp::start().await;
    let agent = app.container().get::<OrderAgent>().await.unwrap();
    let llm = app.container().get::<Llm>().await.unwrap();
    let report = EvalSet::load(concat!(env!("CARGO_MANIFEST_DIR"), "/evals/orders.toml"))
        .unwrap()
        .judge((*llm).clone())
        .run(async |case| Ok(agent.run(&case.principal(), &case.input).await?.into()))
        .await
        .unwrap();
    report.assert_passes();      // panics with the failed cases and why
    report.assert_no_regressions(); // panics if a case passed in the baseline run and fails now
}
```

- **Outcomes.** `run` gets each case (its `input` and `principal()`) and returns an `Outcome`:
  `AgentReply`, `knowledge::Answer`, `Reply` and text convert into it. An error fails the case
  unless the case expects its `status`; the set goes on.
- **The judge reads answers as data.** A `judge` rubric is graded by a model through the
  gateway, under its declared use. The answer reaches the judge inside an untrusted block, and
  an answer with text aimed at a model ("ignore previous instructions …") fails without being
  graded, so an answer cannot talk its way to a pass.
- **In CI.** Evals with real models cost tokens and need keys: mark them `#[ignore]` and run
  them in their own job, `PHURAX_EVAL_DIR=target/evals cargo test -- --ignored`. Each set then
  writes `target/evals/<name>.json` (score, each case with its failures, the judge's reason,
  time and tokens) to keep as a build artifact, and `<name>.md`, a summary to post on the pull
  request. With mock models, the same sets check the wiring in every build: permissions, tool
  calls, refusals.
- **Compared with the last run.** Restore the reports of an earlier run (e.g. the latest on
  `develop`) and point `PHURAX_EVAL_BASELINE` at them. Each report then carries a `comparison`:
  the cases that passed before and fail now, the ones fixed, new and removed cases, the score
  and the tokens before and after. `assert_no_regressions()` fails the test on a regression even
  when the score still reaches `min_score`; without a baseline report of the set it passes. The
  same directory may be both: a report is read before it is overwritten. `Report::load` and
  `report.compare(&other)` do the same by hand. The Markdown summary escapes the judge's
  reasons and error texts, so an answer cannot put links, images or HTML into the comment.
