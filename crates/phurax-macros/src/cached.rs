//! `#[cached(ttl = "5m", max = 10_000, name = "…", store = "redis")]` on an
//! async function returning `Result<T>`: every parameter is part of the key.

use proc_macro2::TokenStream;
use quote::quote;
use syn::spanned::Spanned;
use syn::{Expr, FnArg, ItemFn, Lit, LitStr, Pat, ReturnType, Type};

use crate::fault::parse_ms;
use crate::util::{first_generic, last_ident};

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let mut ttl_ms = 60_000u64;
    let mut max = 10_000usize;
    let mut name: Option<LitStr> = None;
    let mut redis = false;
    let mut max_given: Option<proc_macro2::Span> = None;
    let parser = syn::meta::parser(|meta| {
        if meta.path.is_ident("ttl") {
            let lit: LitStr = meta.value()?.parse()?;
            ttl_ms = match parse_ms(&lit.value()) {
                Some(ms) if ms > 0 => ms,
                _ => {
                    return Err(syn::Error::new(
                        lit.span(),
                        "not a duration (examples: 500ms, 30s, 5m, 1h)",
                    ));
                }
            };
        } else if meta.path.is_ident("max") {
            max_given = Some(meta.path.span());
            let e: Expr = meta.value()?.parse()?;
            max = match &e {
                Expr::Lit(l) => match &l.lit {
                    Lit::Int(i) => i.base10_parse()?,
                    _ => return Err(syn::Error::new(e.span(), "expected a number of entries")),
                },
                _ => return Err(syn::Error::new(e.span(), "expected a number of entries")),
            };
            if max == 0 {
                return Err(meta.error("max must be at least 1"));
            }
        } else if meta.path.is_ident("name") {
            name = Some(meta.value()?.parse()?);
        } else if meta.path.is_ident("store") {
            let lit: LitStr = meta.value()?.parse()?;
            redis = match lit.value().as_str() {
                "memory" => false,
                "redis" => true,
                _ => {
                    return Err(syn::Error::new(
                        lit.span(),
                        "unknown store; supported: \"memory\" (default), \"redis\"",
                    ));
                }
            };
        } else {
            return Err(meta.error(
                "unknown #[cached] option; supported: ttl = \"5m\", max = 10_000, name = \"…\", store = \"redis\"",
            ));
        }
        Ok(())
    });
    syn::parse::Parser::parse2(parser, attr)?;
    if redis && let Some(span) = max_given {
        return Err(syn::Error::new(
            span,
            "`max` applies to memory caches; Redis evicts by its own `maxmemory` policy",
        ));
    }

    let mut f: ItemFn = syn::parse2(item)?;
    let sig = &f.sig;
    if sig.asyncness.is_none() {
        return Err(syn::Error::new(
            sig.fn_token.span(),
            "#[cached] needs an `async fn`",
        ));
    }
    if !sig.generics.params.is_empty() {
        return Err(syn::Error::new(
            sig.generics.span(),
            "#[cached] functions cannot be generic (each needs one cache)",
        ));
    }
    let value_ty = match &sig.output {
        ReturnType::Type(_, ty) if last_ident(ty).as_deref() == Some("Result") => first_generic(ty)
            .cloned()
            .ok_or_else(|| syn::Error::new(ty.span(), "#[cached] needs `Result<T>`"))?,
        _ => {
            return Err(syn::Error::new(
                sig.ident.span(),
                "#[cached] needs a function returning `Result<T>` (only Ok values are cached)",
            ));
        }
    };
    let mut key_tys = Vec::new();
    let mut key_exprs = Vec::new();
    let mut method = false;
    for input in &sig.inputs {
        match input {
            FnArg::Receiver(r) => {
                method = true;
                if r.mutability.is_some()
                    || !matches!(r.kind, syn::ReceiverKind::Reference(_, _, None))
                {
                    return Err(syn::Error::new(
                        r.span(),
                        "#[cached] works with `&self` methods",
                    ));
                }
            }
            FnArg::Typed(pt) => {
                let Pat::Ident(pi) = &*pt.pat else {
                    return Err(syn::Error::new(
                        pt.pat.span(),
                        "#[cached]: use a plain parameter name here",
                    ));
                };
                let id = &pi.ident;
                let ty = &*pt.ty;
                let base = match ty {
                    Type::Reference(r) => &*r.elem,
                    other => other,
                };
                match last_ident(base).as_deref() {
                    Some("Principal") => {
                        return Err(syn::Error::new(
                            ty.span(),
                            "#[cached] does not key by `Principal`: pass what the result depends on (the subject, a `Tenant`)",
                        ));
                    }
                    Some("Option")
                        if first_generic(base).and_then(last_ident).as_deref()
                            == Some("Principal") =>
                    {
                        return Err(syn::Error::new(
                            ty.span(),
                            "#[cached] does not key by `Principal`: pass what the result depends on (the subject, a `Tenant`)",
                        ));
                    }
                    _ => {}
                }
                if redis && let Some(nested) = nested_option(ty) {
                    return Err(syn::Error::new(
                        nested.span(),
                        "#[cached(store = \"redis\")] keys by the parameters' JSON, where \
                         `None` and `Some(None)` are both `null` and would share an entry: \
                         use an enum (or a struct) that tells them apart",
                    ));
                }
                if matches!(base, Type::ImplTrait(_)) {
                    return Err(syn::Error::new(
                        ty.span(),
                        "#[cached] needs concrete parameter types",
                    ));
                }
                match ty {
                    Type::Reference(r) => {
                        let elem = &r.elem;
                        key_tys.push(quote!(<#elem as ::std::borrow::ToOwned>::Owned));
                        key_exprs.push(quote!(::std::borrow::ToOwned::to_owned(#id)));
                    }
                    _ => {
                        key_tys.push(quote!(#ty));
                        key_exprs.push(quote!(::core::clone::Clone::clone(&#id)));
                    }
                }
            }
        }
    }
    let fn_name = sig.ident.to_string();
    // The default name of a method includes its type (`module::Type::fn`):
    // same-named methods of two types in one module must not share a cache
    // (in Redis they would serve each other's values). The static below is
    // one for every instantiation of a generic impl, which this attribute
    // cannot see: the cache is picked per `Self` type at run time (F-006).
    let owned_by = if method {
        let named = if name.is_none() {
            quote!(::core::option::Option::Some(#fn_name))
        } else {
            quote!(::core::option::Option::None)
        };
        quote!(.__owned_by(::core::any::type_name::<Self>(), #named))
    } else {
        quote!()
    };
    let name = match name {
        Some(n) => quote!(#n),
        None => quote!(::core::concat!(::core::module_path!(), "::", #fn_name)),
    };
    let block = &f.block;
    let required = if redis {
        quote!(::phurax::__redis_cache_required!();)
    } else {
        quote!()
    };
    let (cache_ty, cache_new) = if redis {
        (
            quote!(::phurax::cache::RedisCache<(#(#key_tys,)*), #value_ty>),
            quote!(::phurax::cache::RedisCache::new(#name, ::std::time::Duration::from_millis(#ttl_ms))),
        )
    } else {
        (
            quote!(::phurax::cache::Cache<(#(#key_tys,)*), #value_ty>),
            quote!(::phurax::cache::Cache::new(#name, ::std::time::Duration::from_millis(#ttl_ms), #max)),
        )
    };
    f.block = syn::parse_quote!({
        #required
        static __PHURAX_CACHE: #cache_ty = #cache_new;
        let __key = (#(#key_exprs,)*);
        __PHURAX_CACHE #owned_by .get_or_try_insert(__key, async move #block).await
    });
    Ok(quote!(#f))
}

/// The first `Option<Option<_>>` in `ty` (also inside references, tuples,
/// arrays, slices and generic arguments): its JSON does not tell `None`
/// from `Some(None)`.
fn nested_option(ty: &Type) -> Option<&Type> {
    match ty {
        Type::Path(p) => {
            if last_ident(ty).as_deref() == Some("Option")
                && first_generic(ty).and_then(last_ident).as_deref() == Some("Option")
            {
                return Some(ty);
            }
            p.path.segments.iter().find_map(|seg| match &seg.arguments {
                syn::PathArguments::AngleBracketed(args) => {
                    args.args.iter().find_map(|a| match a {
                        syn::GenericArgument::Type(t) => nested_option(t),
                        _ => None,
                    })
                }
                _ => None,
            })
        }
        Type::Reference(r) => nested_option(&r.elem),
        Type::Paren(p) => nested_option(&p.elem),
        Type::Group(g) => nested_option(&g.elem),
        Type::Tuple(t) => t.elems.iter().find_map(nested_option),
        Type::Array(a) => nested_option(&a.elem),
        Type::Slice(s) => nested_option(&s.elem),
        _ => None,
    }
}
