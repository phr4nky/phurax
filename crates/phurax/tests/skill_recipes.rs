//! The REST recipe of the Phurax skill (`cargo-phurax skill`) and its test
//! recipe, run as they are shipped: what agents copy is known to work.

#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/rest.rs"]
mod rest;

#[path = "../../cargo-phurax/skill/recipes/api_test.rs"]
mod api_test;

#[cfg(feature = "pagination")]
#[allow(dead_code)]
#[path = "../../cargo-phurax/skill/recipes/pagination.rs"]
mod pagination;
