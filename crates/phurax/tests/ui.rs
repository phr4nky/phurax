//! Compile-time guarantees of the macros. Regenerate the expected output with
//! `TRYBUILD=overwrite cargo test -p phurax --test ui`.

// The expected diagnostics depend on the enabled features, so the UI tests run
// with the default features only: `cargo test -p phurax --test ui`.
#[cfg(not(any(
    feature = "security",
    feature = "postgres",
    feature = "redis",
    feature = "openapi",
    feature = "ai",
    feature = "testing"
)))]
#[test]
fn ui() {
    let t = trybuild::TestCases::new();
    t.pass("tests/ui/pass_*.rs");
    t.compile_fail("tests/ui/missing_access_rule.rs");
    t.compile_fail("tests/ui/grpc_oneof_field_with_tag.rs");
    t.compile_fail("tests/ui/grpc_oneof_bad_variant.rs");
    t.compile_fail("tests/ui/with_not_a_middleware.rs");
    t.compile_fail("tests/ui/middleware_order_without_global.rs");
    t.compile_fail("tests/ui/middleware_bad_signature.rs");
    t.compile_fail("tests/ui/tool_without_access_rule.rs");
    t.compile_fail("tests/ui/resource_template_mismatch.rs");
    t.compile_fail("tests/ui/tools_without_ai.rs");
    t.compile_fail("tests/ui/graphql_without_access_rule.rs");
    t.compile_fail("tests/ui/graphql_without_feature.rs");
    t.compile_fail("tests/ui/tasks_without_feature.rs");
    t.compile_fail("tests/ui/agent_without_llm.rs");
    t.compile_fail("tests/ui/agent_without_doc.rs");
    t.compile_fail("tests/ui/agent_with_fields.rs");
    t.compile_fail("tests/ui/agent_bad_mcp.rs");
    t.compile_fail("tests/ui/agent_approve_not_in_tools.rs");
    t.compile_fail("tests/ui/agent_approvers_without_approve.rs");
    t.compile_fail("tests/ui/unknown_path_param.rs");
    t.compile_fail("tests/ui/rate_limit_bad_period.rs");
    t.compile_fail("tests/ui/idempotent_on_get.rs");
    t.compile_fail("tests/ui/idempotent_bad_ttl.rs");
    t.compile_fail("tests/ui/api_deprecated_bad_date.rs");
    t.compile_fail("tests/ui/api_deprecated_sunset_before_since.rs");
    t.compile_fail("tests/ui/api_deprecated_bad_link.rs");
    t.compile_fail("tests/ui/api_deprecated_without_since.rs");
    t.compile_fail("tests/ui/cached_principal.rs");
    t.compile_fail("tests/ui/cached_redis_max.rs");
    t.compile_fail("tests/ui/cached_redis_without_feature.rs");
    t.compile_fail("tests/ui/cached_redis_nested_option.rs");
    t.compile_fail("tests/ui/roles_without_security.rs");
    t.compile_fail("tests/ui/not_a_component.rs");
    t.compile_fail("tests/ui/scheduled_bad_period.rs");
    t.compile_fail("tests/ui/two_access_rules.rs");
    t.compile_fail("tests/ui/signed_url_without_feature.rs");
    t.compile_fail("tests/ui/signed_url_on_post.rs");
    t.compile_fail("tests/ui/signed_url_with_permit_all.rs");
    t.compile_fail("tests/ui/signed_url_on_tool.rs");
    t.compile_fail("tests/ui/mut_self_endpoint.rs");
    t.compile_fail("tests/ui/retry_without_result.rs");
    t.compile_fail("tests/ui/wildcard_permission_required.rs");
    t.compile_fail("tests/ui/consumer_without_broker.rs");
    t.compile_fail("tests/ui/consumer_wildcard_topic.rs");
    t.compile_fail("tests/ui/validate_unknown_rule.rs");
    t.compile_fail("tests/ui/validate_bad_pattern.rs");
    t.compile_fail("tests/ui/classified_unknown_class.rs");
    t.compile_fail("tests/ui/classified_bad_retention.rs");
    t.compile_fail("tests/ui/classified_without_fields.rs");
    t.compile_fail("tests/ui/grpc_missing_access_rule.rs");
    t.compile_fail("tests/ui/grpc_message_without_tag.rs");
    t.compile_fail("tests/ui/grpc_message_bad_field.rs");
    t.compile_fail("tests/ui/grpc_enum_without_zero.rs");
    t.compile_fail("tests/ui/grpc_map_bad_key.rs");
    t.compile_fail("tests/ui/grpc_without_feature.rs");
}
