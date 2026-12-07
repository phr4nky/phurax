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

#[cfg(feature = "knowledge")]
#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/knowledge.rs"]
mod knowledge;

#[test]
fn the_recipes_compile() {}
