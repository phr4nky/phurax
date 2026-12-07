//! The recipes of the Phurax skill that need a database or a broker to
//! run: compiled as they are shipped, so they cannot fall behind the API.

#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/postgres.rs"]
mod postgres;

#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/events_jobs.rs"]
mod events_jobs;

#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/grpc.rs"]
mod grpc;

#[cfg(feature = "llm")]
#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/llm.rs"]
mod llm;

#[cfg(feature = "llm")]
#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/agent.rs"]
mod agent;

#[cfg(all(feature = "llm", feature = "testing"))]
#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/agent_eval.rs"]
mod agent_eval;

#[cfg(feature = "knowledge")]
#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/knowledge.rs"]
mod knowledge;

/// The test set in the doc comment of `agent_eval.rs` is a valid one.
#[cfg(feature = "llm")]
#[test]
fn the_eval_recipe_test_set_is_valid() {
    let recipe = include_str!("../../cargo-phurax/skill/recipes/agent_eval.rs");
    let toml: String = recipe
        .split("//! ```toml\n")
        .nth(1)
        .and_then(|rest| rest.split("//! ```\n").next())
        .expect("a toml block")
        .lines()
        .map(|l| {
            l.strip_prefix("//! ")
                .unwrap_or(l.trim_start_matches("//!"))
        })
        .collect::<Vec<_>>()
        .join("\n");
    let set = phurax::llm::eval::EvalSet::from_toml("orders", &toml).unwrap();
    assert_eq!(set.cases().len(), 4);
}

#[test]
fn the_recipes_compile() {}
