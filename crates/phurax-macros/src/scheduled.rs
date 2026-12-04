//! `#[scheduled]` on an impl block; `#[every("30s")]` and `#[cron("…")]` on
//! its methods.

use proc_macro2::TokenStream;
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{FnArg, ImplItem, ItemImpl, LitStr, Meta, ReturnType, Token};

use crate::controller::doc_text;
use crate::util::{last_ident, private, take_attrs};

struct JobAttr {
    cron: bool,
    spec: LitStr,
    delay: Option<LitStr>,
    name: Option<LitStr>,
    cluster: bool,
}

/// Same grammar as `phurax_scheduler::parse_duration`.
fn valid_duration(s: &str) -> bool {
    let mut rest = s;
    if rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits == 0 || digits == rest.len() {
            return false;
        }
        rest = &rest[digits..];
        let unit_len = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        if !matches!(&rest[..unit_len], "ms" | "s" | "m" | "h" | "d") {
            return false;
        }
        rest = &rest[unit_len..];
    }
    true
}

/// Shape check; the scheduler parses the full expression at startup.
fn plausible_cron(s: &str) -> bool {
    let fields = s.split_whitespace().count();
    (fields == 5 || fields == 6)
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " */,-?".contains(c))
}

fn parse_job(attr: &syn::Attribute) -> syn::Result<JobAttr> {
    let cron = attr.path().is_ident("cron");
    let Meta::List(list) = &attr.meta else {
        return Err(syn::Error::new(
            attr.span(),
            if cron {
                "#[cron] needs an expression: #[cron(\"0 3 * * *\")]"
            } else {
                "#[every] needs a period: #[every(\"30s\")]"
            },
        ));
    };
    list.parse_args_with(|input: syn::parse::ParseStream| {
        let spec: LitStr = input.parse()?;
        let mut job = JobAttr {
            cron,
            spec,
            delay: None,
            name: None,
            cluster: false,
        };
        while input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            let key: syn::Ident = input.parse()?;
            if key == "cluster" {
                job.cluster = true;
                continue;
            }
            input.parse::<Token![=]>()?;
            let value: LitStr = input.parse()?;
            match key.to_string().as_str() {
                "name" => job.name = Some(value),
                "delay" if !cron => {
                    if !valid_duration(&value.value()) {
                        return Err(syn::Error::new(
                            value.span(),
                            "not a duration (examples: 500ms, 30s, 5m, 1h30m, 1d)",
                        ));
                    }
                    job.delay = Some(value);
                }
                _ => {
                    return Err(syn::Error::new(
                        key.span(),
                        if cron {
                            "unknown #[cron] option; supported: name = \"…\", cluster"
                        } else {
                            "unknown #[every] option; supported: delay = \"…\", name = \"…\", cluster"
                        },
                    ));
                }
            }
        }
        Ok(job)
    })
    .and_then(|job| {
        let v = job.spec.value();
        if job.cron && !plausible_cron(&v) {
            return Err(syn::Error::new(
                job.spec.span(),
                "a cron expression has 5 fields (min hour day month weekday) or 6 (seconds first)",
            ));
        }
        if !job.cron && !valid_duration(&v) {
            return Err(syn::Error::new(
                job.spec.span(),
                "not a duration (examples: 500ms, 30s, 5m, 1h30m, 1d)",
            ));
        }
        Ok(job)
    })
}

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            attr.span(),
            "#[scheduled] takes no arguments; put the schedule on the methods: #[every(\"5m\")] or #[cron(\"0 3 * * *\")]",
        ));
    }
    let mut imp: ItemImpl = syn::parse2(item)?;
    let self_ty = imp.self_ty.clone();
    let type_name = last_ident(&self_ty).unwrap_or_else(|| "Jobs".into());
    let p = private();
    let mut registrations = Vec::new();

    for item in &mut imp.items {
        let ImplItem::Fn(method) = item else { continue };
        let attrs = take_attrs(&mut method.attrs, &["every", "cron"]);
        let Some(attr) = attrs.first() else { continue };
        if attrs.len() > 1 {
            return Err(syn::Error::new(
                attrs[1].span(),
                "one schedule per method; write a second method for a second schedule",
            ));
        }
        let job = parse_job(attr)?;
        let sig = &method.sig;
        let ident = &sig.ident;
        if sig.asyncness.is_none() {
            return Err(syn::Error::new(
                sig.fn_token.span(),
                "scheduled methods must be `async fn`",
            ));
        }
        let only_self = sig.inputs.len() == 1
            && matches!(sig.inputs.first(), Some(FnArg::Receiver(r))
                if matches!(r.kind, syn::ReceiverKind::Reference(_, _, None)) && r.mutability.is_none());
        if !only_self {
            return Err(syn::Error::new(
                sig.inputs.span(),
                "scheduled methods take only `&self`: async fn cleanup(&self) -> Result<()>",
            ));
        }
        if matches!(sig.output, ReturnType::Default) {
            return Err(syn::Error::new(
                ident.span(),
                "scheduled methods return `Result<()>`, so failures are logged and counted",
            ));
        }
        let name = job
            .name
            .as_ref()
            .map(LitStr::value)
            .unwrap_or_else(|| ident.to_string());
        let spec = &job.spec;
        let cluster = job.cluster;
        let schedule = if job.cron {
            quote!(::phurax::scheduler::Schedule::Cron(#spec))
        } else {
            quote!(::phurax::scheduler::Schedule::Every(#spec))
        };
        let delay = match &job.delay {
            Some(d) => quote!(::core::option::Option::Some(#d)),
            None => quote!(::core::option::Option::None),
        };
        let description = match doc_text(&method.attrs) {
            Some(d) => quote!(::core::option::Option::Some(#d)),
            None => quote!(::core::option::Option::None),
        };
        let build_fn = format_ident!("__phurax_job_{}", ident);
        let handler = format!("{type_name}::{ident}");
        let span = ident.span();
        registrations.push(quote_spanned! {span=>
            #[allow(non_snake_case)]
            fn #build_fn(
                __c: &::std::sync::Arc<::phurax::core::Container>,
            ) -> ::phurax::core::BoxFuture<'_, ::phurax::Result<::phurax::scheduler::JobFn>> {
                ::std::boxed::Box::pin(async move {
                    let __this = __c.get::<#self_ty>().await?;
                    ::std::result::Result::Ok(::phurax::scheduler::JobFn::new(move || {
                        let __this = ::std::sync::Arc::clone(&__this);
                        async move { __this.#ident().await }
                    }))
                })
            }
            #p::inventory::submit! {
                ::phurax::scheduler::JobRegistration {
                    name: #name,
                    handler: #handler,
                    description: #description,
                    schedule: #schedule,
                    initial_delay: #delay,
                    cluster: #cluster,
                    build: #build_fn,
                }
            }
        });
    }
    if registrations.is_empty() {
        return Err(syn::Error::new(
            imp.self_ty.span(),
            "#[scheduled] impl block without #[every] or #[cron] methods",
        ));
    }
    Ok(quote! {
        #imp
        const _: () = {
            #(#registrations)*
        };
    })
}

#[cfg(test)]
mod tests {
    use super::{plausible_cron, valid_duration};

    #[test]
    fn shapes() {
        assert!(valid_duration("30s") && valid_duration("1h30m") && valid_duration("250ms"));
        assert!(!valid_duration("30") && !valid_duration("s") && !valid_duration("1.5h"));
        assert!(plausible_cron("0 3 * * *") && plausible_cron("*/15 * * * * *"));
        assert!(!plausible_cron("0 3 * *") && !plausible_cron("@daily"));
    }
}
