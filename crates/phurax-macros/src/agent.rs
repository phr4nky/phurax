//! `#[agent(...)]` on a unit struct: an injectable agent whose doc comment
//! is its instructions and which may call the named `#[tool]`s.

use proc_macro2::TokenStream;
use quote::quote;
use syn::spanned::Spanned;
use syn::{Fields, ItemStruct, LitInt, LitStr};

use crate::controller::doc_text;
use crate::util::private;

const USAGE: &str = "use #[agent(purpose = \"order-support\", tools = [\"find_order\", \"cancel_order\"], approve = [\"cancel_order\"], approvers = [\"support-lead\"], mcp = [\"tickets\"], agents = [\"billing\"], model = \"claude\", max_steps = 10)]";

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let mut purpose: Option<LitStr> = None;
    let mut model: Option<LitStr> = None;
    let mut tools: Vec<LitStr> = Vec::new();
    let mut mcp: Vec<LitStr> = Vec::new();
    let mut remote_agents: Vec<LitStr> = Vec::new();
    let mut max_steps: u32 = 10;
    let mut approve: Vec<LitStr> = Vec::new();
    let mut approvers: Vec<LitStr> = Vec::new();
    let parser = syn::meta::parser(|meta| {
        if meta.path.is_ident("purpose") {
            let v: LitStr = meta.value()?.parse()?;
            if !valid_name(&v.value()) {
                return Err(syn::Error::new(
                    v.span(),
                    "a purpose is a key of [llm.purposes]: letters, digits, `_`, `-`, `.`",
                ));
            }
            purpose = Some(v);
        } else if meta.path.is_ident("model") {
            let v: LitStr = meta.value()?.parse()?;
            if !valid_name(&v.value()) {
                return Err(syn::Error::new(
                    v.span(),
                    "a model is a key of [llm.models]: letters, digits, `_`, `-`, `.`",
                ));
            }
            model = Some(v);
        } else if meta.path.is_ident("tools") {
            let value = meta.value()?;
            let content;
            syn::bracketed!(content in value);
            let list =
                content.parse_terminated(<LitStr as syn::parse::Parse>::parse, syn::Token![,])?;
            for t in list {
                if !valid_name(&t.value()) {
                    return Err(syn::Error::new(
                        t.span(),
                        "a tool name has 1 to 64 letters, digits, `_`, `-` or `.`",
                    ));
                }
                if tools.iter().any(|x| x.value() == t.value()) {
                    return Err(syn::Error::new(t.span(), "this tool is listed twice"));
                }
                tools.push(t);
            }
        } else if meta.path.is_ident("mcp") || meta.path.is_ident("agents") {
            let (list_of, what) = if meta.path.is_ident("mcp") {
                (&mut mcp, "an MCP server is a key of [mcp_clients]")
            } else {
                (
                    &mut remote_agents,
                    "a remote agent is a key of [a2a_clients]",
                )
            };
            let value = meta.value()?;
            let content;
            syn::bracketed!(content in value);
            let list =
                content.parse_terminated(<LitStr as syn::parse::Parse>::parse, syn::Token![,])?;
            for server in list {
                let name = server.value();
                if name.is_empty()
                    || name.contains("__")
                    || !name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                {
                    return Err(syn::Error::new(
                        server.span(),
                        format!("{what}: letters, digits, `_` and `-`"),
                    ));
                }
                if list_of.iter().any(|x| x.value() == name) {
                    return Err(syn::Error::new(server.span(), "this name is listed twice"));
                }
                list_of.push(server);
            }
        } else if meta.path.is_ident("approve") || meta.path.is_ident("approvers") {
            let is_approve = meta.path.is_ident("approve");
            let value = meta.value()?;
            let content;
            syn::bracketed!(content in value);
            let list =
                content.parse_terminated(<LitStr as syn::parse::Parse>::parse, syn::Token![,])?;
            let target = if is_approve {
                &mut approve
            } else {
                &mut approvers
            };
            for v in list {
                if v.value().trim().is_empty() || (is_approve && !valid_name(&v.value())) {
                    return Err(syn::Error::new(
                        v.span(),
                        if is_approve {
                            "approve lists tool names from tools"
                        } else {
                            "approvers lists role names, e.g. \"support-lead\""
                        },
                    ));
                }
                if target.iter().any(|x| x.value() == v.value()) {
                    return Err(syn::Error::new(v.span(), "this name is listed twice"));
                }
                target.push(v);
            }
        } else if meta.path.is_ident("max_steps") {
            let v: LitInt = meta.value()?.parse()?;
            max_steps = v.base10_parse()?;
            if max_steps == 0 {
                return Err(syn::Error::new(v.span(), "max_steps must be at least 1"));
            }
        } else {
            return Err(meta.error(format!("unknown #[agent] option: {USAGE}")));
        }
        Ok(())
    });
    syn::parse::Parser::parse2(parser, attr.clone())?;
    for t in &approve {
        if !tools.iter().any(|x| x.value() == t.value()) {
            return Err(syn::Error::new(
                t.span(),
                format!(
                    "approve lists `{}`, which is not in tools: add it to tools = [...]",
                    t.value()
                ),
            ));
        }
    }
    if !approve.is_empty() && approvers.is_empty() {
        return Err(syn::Error::new_spanned(
            &attr,
            "approve needs approvers: the roles of the people who decide, e.g. approvers = [\"support-lead\"]",
        ));
    }
    if approve.is_empty() && !approvers.is_empty() {
        return Err(syn::Error::new_spanned(
            &attr,
            "approvers without approve: list the tools whose calls wait for a decision, e.g. approve = [\"cancel_order\"]",
        ));
    }

    let s: ItemStruct = syn::parse2(item)?;
    if !matches!(s.fields, Fields::Unit) || !s.generics.params.is_empty() {
        return Err(syn::Error::new(
            s.span(),
            "#[agent] goes on a unit struct: `pub struct OrderAgent;` (what tools need is injected into their #[tools] service)",
        ));
    }
    let Some(instructions) = doc_text(&s.attrs) else {
        return Err(syn::Error::new(
            s.ident.span(),
            "#[agent] needs a doc comment: it is the agent's instructions (`/// You answer questions about orders. …`)",
        ));
    };
    let ItemStruct {
        attrs, vis, ident, ..
    } = &s;
    let p = private();
    let opt = |v: &Option<LitStr>| match v {
        Some(v) => quote!(::core::option::Option::Some(#v)),
        None => quote!(::core::option::Option::None),
    };
    let purpose = opt(&purpose);
    let model = opt(&model);
    let name = ident.to_string();
    Ok(quote! {
        ::phurax::__llm_required!();

        #(#attrs)*
        #vis struct #ident(::phurax::llm::Agent);

        impl #ident {
            const SPEC: ::phurax::llm::AgentSpec = ::phurax::llm::AgentSpec {
                name: #name,
                instructions: #instructions,
                purpose: #purpose,
                model: #model,
                tools: &[#(#tools),*],
                mcp: &[#(#mcp),*],
                agents: &[#(#remote_agents),*],
                max_steps: #max_steps,
                approve: &[#(#approve),*],
                approvers: &[#(#approvers),*],
            };
        }

        impl ::core::ops::Deref for #ident {
            type Target = ::phurax::llm::Agent;
            fn deref(&self) -> &::phurax::llm::Agent {
                &self.0
            }
        }

        impl ::phurax::core::Component for #ident {
            fn build(
                c: &::phurax::core::Container,
            ) -> ::phurax::core::BoxFuture<'_, ::phurax::Result<Self>> {
                ::std::boxed::Box::pin(async move {
                    ::std::result::Result::Ok(Self(
                        ::phurax::llm::Agent::build(c, <#ident>::SPEC).await?,
                    ))
                })
            }
        }

        #p::inventory::submit! { <#ident>::SPEC }

        #p::inventory::submit! {
            ::phurax::core::ComponentRegistration {
                type_name: ::core::concat!(::core::module_path!(), "::", ::core::stringify!(#ident)),
                init: |c| ::std::boxed::Box::pin(async move {
                    c.get::<#ident>().await.map(|_| ())
                }),
            }
        }
    })
}
