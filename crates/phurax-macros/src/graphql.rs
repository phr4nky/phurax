//! `#[graphql]` on an impl block; `#[query]` and `#[mutation]` on its
//! methods: GraphQL root fields with the same deny-by-default access rules
//! as endpoints.

use proc_macro2::TokenStream;
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{FnArg, ImplItem, ItemImpl, LitStr, Meta, ReturnType, Token};

use crate::controller::{ACCESS, AccessRule, doc_text};
use crate::util::{first_generic, last_ident, private, take_attrs};

fn parse_name(attr: &syn::Attribute, what: &str) -> syn::Result<Option<LitStr>> {
    let Meta::List(list) = &attr.meta else {
        return Ok(None);
    };
    let mut name = None;
    list.parse_args_with(|input: syn::parse::ParseStream| {
        while !input.is_empty() {
            let key: syn::Ident = input.parse()?;
            if key != "name" {
                return Err(syn::Error::new(
                    key.span(),
                    format!("unknown #[{what}] option; supported: name = \"…\""),
                ));
            }
            input.parse::<Token![=]>()?;
            name = Some(input.parse()?);
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        Ok(())
    })?;
    Ok(name)
}

/// `true` for a GraphQL name: letters, digits and `_`, not starting with a
/// digit or `__`.
fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with("__")
}

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            attr.span(),
            "#[graphql] takes no arguments; mark the methods with #[query] or #[mutation]",
        ));
    }
    let mut imp: ItemImpl = syn::parse2(item)?;
    let self_ty = imp.self_ty.clone();
    let type_name = last_ident(&self_ty).unwrap_or_else(|| "Graphql".into());
    let p = private();
    let mut registrations = Vec::new();
    let mut needs_security = false;

    for item in &mut imp.items {
        let ImplItem::Fn(method) = item else { continue };
        let kind_attrs = take_attrs(&mut method.attrs, &["query", "mutation"]);
        let access_attrs = take_attrs(&mut method.attrs, &ACCESS);
        let Some(kind_attr) = kind_attrs.first() else {
            if let Some(a) = access_attrs.first() {
                return Err(syn::Error::new(
                    a.span(),
                    "access attributes in a #[graphql] block belong to #[query] or #[mutation] methods",
                ));
            }
            continue;
        };
        if let Some(second) = kind_attrs.get(1) {
            return Err(syn::Error::new(
                second.span(),
                "a method is either a #[query] or a #[mutation]",
            ));
        }
        let mutation = kind_attr.path().is_ident("mutation");
        let label = if mutation { "mutation" } else { "query" };
        let explicit = parse_name(kind_attr, label)?;
        let sig = &method.sig;
        let ident = &sig.ident;
        let name = explicit
            .as_ref()
            .map(LitStr::value)
            .unwrap_or_else(|| ident.to_string().trim_start_matches("r#").to_string());
        if !valid_name(&name) {
            return Err(syn::Error::new(
                explicit.as_ref().map_or(ident.span(), LitStr::span),
                format!(
                    "`{name}` is not a GraphQL name: letters, digits and `_`, not starting with a digit or `__`"
                ),
            ));
        }
        let access = match AccessRule::parse(&access_attrs)? {
            Some((rule, _)) => rule,
            None => {
                return Err(syn::Error::new(
                    ident.span(),
                    format!(
                        "{label} `{name}` declares no access rule. Phurax is deny-by-default: add \
                         #[permit_all], #[authenticated], #[roles_allowed(\"role\")] or \
                         #[permissions_allowed(\"resource:action\")]"
                    ),
                ));
            }
        };
        if !matches!(access, AccessRule::Public) {
            needs_security = true;
        }
        if sig.asyncness.is_none() {
            return Err(syn::Error::new(
                sig.fn_token.span(),
                format!("{label} methods must be `async fn`"),
            ));
        }
        let output_ty = match &sig.output {
            ReturnType::Type(_, ty)
                if last_ident(ty).as_deref() == Some("Result") && first_generic(ty).is_some() =>
            {
                first_generic(ty).cloned()
            }
            _ => None,
        };
        let Some(output_ty) = output_ty else {
            return Err(syn::Error::new(
                ident.span(),
                format!("{label} methods return `Result<T>` with `T: Serialize + JsonSchema`"),
            ));
        };
        let mut inputs = sig.inputs.iter();
        match inputs.next() {
            Some(FnArg::Receiver(r))
                if matches!(r.kind, syn::ReceiverKind::Reference(_, _, None))
                    && r.mutability.is_none() => {}
            _ => {
                return Err(syn::Error::new(
                    ident.span(),
                    format!("{label} methods take `&self`"),
                ));
            }
        }
        let mut call_args = Vec::new();
        let mut takes = Vec::new();
        let mut arg_schemas = Vec::new();
        for input in inputs {
            let FnArg::Typed(pt) = input else { continue };
            let ty = &pt.ty;
            let is_principal = last_ident(ty).as_deref() == Some("Principal");
            let is_opt_principal = last_ident(ty).as_deref() == Some("Option")
                && first_generic(ty).and_then(last_ident).as_deref() == Some("Principal");
            if is_principal {
                call_args.push(quote! {
                    __principal.clone().ok_or_else(|| ::phurax::Error::unauthorized("authentication required"))?
                });
                continue;
            }
            if is_opt_principal {
                call_args.push(quote!(__principal.clone()));
                continue;
            }
            let syn::Pat::Ident(pi) = &*pt.pat else {
                return Err(syn::Error::new(
                    pt.pat.span(),
                    "GraphQL arguments are named after the parameters: use a plain name",
                ));
            };
            let arg = pi.ident.to_string().trim_start_matches("r#").to_string();
            if !valid_name(&arg) {
                return Err(syn::Error::new(
                    pi.ident.span(),
                    format!("`{arg}` is not a GraphQL argument name"),
                ));
            }
            let var = format_ident!("__arg_{}", arg);
            takes.push(quote! {
                let #var: #ty = __args.take(#arg)?;
                {
                    #[allow(unused_imports)]
                    use ::phurax::core::validate::{ViaNothing as _, ViaValidate as _};
                    (&&::phurax::core::validate::Probe(&#var)).__phurax_validate()?;
                }
            });
            call_args.push(quote!(#var));
            arg_schemas.push(quote! {
                (#arg, ::phurax::graphql::__private::schema_for::<#ty>())
            });
        }
        let description = match doc_text(&method.attrs) {
            Some(d) => quote!(::core::option::Option::Some(#d)),
            None => quote!(::core::option::Option::None),
        };
        let operation = if mutation {
            quote!(::phurax::graphql::Operation::Mutation)
        } else {
            quote!(::phurax::graphql::Operation::Query)
        };
        let access_tokens = access.tokens();
        let build_fn = format_ident!("__phurax_graphql_build_{}", ident);
        let args_fn = format_ident!("__phurax_graphql_args_{}", ident);
        let output_fn = format_ident!("__phurax_graphql_output_{}", ident);
        let handler = format!("{type_name}::{ident}");
        let span = ident.span();
        registrations.push(quote_spanned! {span=>
            #[allow(non_snake_case)]
            fn #args_fn() -> ::std::vec::Vec<(&'static str, ::phurax::graphql::__private::Value)> {
                ::std::vec![#(#arg_schemas),*]
            }
            #[allow(non_snake_case)]
            fn #output_fn() -> ::phurax::graphql::__private::Value {
                ::phurax::graphql::__private::schema_for::<#output_ty>()
            }
            #[allow(non_snake_case)]
            fn #build_fn(
                __c: &::std::sync::Arc<::phurax::core::Container>,
            ) -> ::phurax::core::BoxFuture<'_, ::phurax::Result<::phurax::graphql::Resolver>> {
                ::std::boxed::Box::pin(async move {
                    let __this = __c.get::<#self_ty>().await?;
                    ::std::result::Result::Ok(::phurax::graphql::Resolver::new(
                        move |__principal: ::core::option::Option<::phurax::Principal>,
                              mut __args: ::phurax::graphql::__private::Args| {
                            let __this = ::std::sync::Arc::clone(&__this);
                            async move {
                                let _ = (&__principal, &mut __args);
                                #(#takes)*
                                let __out = __this.#ident(#(#call_args),*).await?;
                                ::phurax::graphql::__private::encode(&__out)
                            }
                        },
                    ))
                })
            }
            #p::inventory::submit! {
                ::phurax::graphql::FieldRegistration {
                    name: #name,
                    operation: #operation,
                    description: #description,
                    access: #access_tokens,
                    args: #args_fn,
                    output: #output_fn,
                    handler: #handler,
                    build: #build_fn,
                }
            }
        });
    }

    if registrations.is_empty() {
        return Err(syn::Error::new(
            imp.self_ty.span(),
            "#[graphql] impl block without #[query] or #[mutation] methods",
        ));
    }
    let security_gate = if needs_security {
        quote!(::phurax::__security_required!();)
    } else {
        quote!()
    };
    Ok(quote! {
        #imp
        ::phurax::__graphql_required!();
        #security_gate
        const _: () = {
            #(#registrations)*
        };
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn needs_an_access_rule_and_a_result() {
        let missing = quote::quote! {
            impl Library {
                #[query]
                async fn books(&self) -> Result<Vec<Book>> { todo!() }
            }
        };
        let err = super::expand(Default::default(), missing).unwrap_err();
        assert!(err.to_string().contains("declares no access rule"), "{err}");
        let plain = quote::quote! {
            impl Library {
                #[query]
                #[permit_all]
                async fn books(&self) -> Vec<Book> { todo!() }
            }
        };
        let err = super::expand(Default::default(), plain).unwrap_err();
        assert!(err.to_string().contains("Result<T>"), "{err}");
        let ok = quote::quote! {
            impl Library {
                #[mutation(name = "addBook")]
                #[roles_allowed("librarian")]
                async fn add(&self, title: String, user: Principal) -> Result<Book> { todo!() }
            }
        };
        let out = super::expand(Default::default(), ok).unwrap().to_string();
        assert!(out.contains("\"addBook\""), "{out}");
        assert!(out.contains("__security_required"), "{out}");
        assert!(super::valid_name("addBook") && !super::valid_name("__x"));
    }
}
