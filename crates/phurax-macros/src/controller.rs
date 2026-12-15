//! `#[controller]`: turns methods of a service into HTTP endpoints.
//!
//! Rules (all checked at compile time):
//! - every endpoint declares its access rule (deny by default),
//! - every `{placeholder}` in the path has a parameter of the same name,
//! - a method has at most one HTTP verb.

use std::collections::BTreeSet;

use proc_macro2::{Span, TokenStream};
use quote::{format_ident, quote, quote_spanned};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{
    Attribute, Expr, FnArg, ImplItem, ImplItemFn, ItemImpl, Lit, LitStr, Meta, Pat, ReturnType,
    Token, Type,
};

use crate::deprecation::{self, ApiDeprecation};
use crate::util::{first_generic, is_unit, last_ident, private, take_attrs, written};

const VERBS: [&str; 5] = ["get", "post", "put", "patch", "delete"];
pub(crate) const ACCESS: [&str; 5] = [
    "permit_all",
    "authenticated",
    "roles_allowed",
    "permissions_allowed",
    "signed_url",
];

#[derive(Clone)]
pub(crate) enum AccessRule {
    Public,
    Authenticated,
    Roles(Vec<LitStr>),
    Permissions(Vec<LitStr>),
    SignedUrl,
}

impl AccessRule {
    /// The rule of a tool, GraphQL field or RPC: `#[signed_url]` is refused
    /// (a link is opened by a browser with `GET`).
    pub(crate) fn parse(attrs: &[Attribute]) -> syn::Result<Option<(AccessRule, Span)>> {
        let found = Self::parse_http(attrs)?;
        if let Some((AccessRule::SignedUrl, span)) = found {
            return Err(syn::Error::new(
                span,
                "#[signed_url] is for #[get] endpoints of a #[controller]: a signed link is opened \
                 with GET. Use #[permit_all], #[authenticated], #[roles_allowed(\"role\")] or \
                 #[permissions_allowed(\"resource:action\")] here",
            ));
        }
        Ok(found)
    }

    /// The rule of an HTTP endpoint, `#[signed_url]` included.
    pub(crate) fn parse_http(attrs: &[Attribute]) -> syn::Result<Option<(AccessRule, Span)>> {
        let mut found: Option<(AccessRule, Span)> = None;
        for a in attrs {
            let rule = if a.path().is_ident("signed_url") {
                if !matches!(a.meta, Meta::Path(_)) {
                    return Err(syn::Error::new(
                        a.span(),
                        "#[signed_url] takes no arguments: keys and the longest lifetime are set \
                         under [signed_urls] in phurax.toml",
                    ));
                }
                AccessRule::SignedUrl
            } else if a.path().is_ident("permit_all") {
                AccessRule::Public
            } else if a.path().is_ident("authenticated") {
                AccessRule::Authenticated
            } else if a.path().is_ident("roles_allowed") {
                let roles: Punctuated<LitStr, Token![,]> = match &a.meta {
                    Meta::List(l) => l.parse_args_with(Punctuated::parse_terminated)?,
                    _ => Punctuated::new(),
                };
                if roles.is_empty() {
                    return Err(syn::Error::new(
                        a.span(),
                        "#[roles_allowed] needs at least one role: #[roles_allowed(\"admin\")]",
                    ));
                }
                AccessRule::Roles(roles.into_iter().collect())
            } else if a.path().is_ident("permissions_allowed") {
                let perms: Punctuated<LitStr, Token![,]> = match &a.meta {
                    Meta::List(l) => l.parse_args_with(Punctuated::parse_terminated)?,
                    _ => Punctuated::new(),
                };
                if perms.is_empty() {
                    return Err(syn::Error::new(
                        a.span(),
                        "#[permissions_allowed] needs at least one permission: #[permissions_allowed(\"documents:read\")]",
                    ));
                }
                for perm in &perms {
                    let v = perm.value();
                    if v.is_empty() || v.contains('*') || v.chars().any(char::is_whitespace) {
                        return Err(syn::Error::new(
                            perm.span(),
                            "a required permission is a concrete name like \"documents:read\" (no spaces, no `*`; wildcards belong in the granted permissions)",
                        ));
                    }
                }
                AccessRule::Permissions(perms.into_iter().collect())
            } else {
                continue;
            };
            if found.is_some() {
                return Err(syn::Error::new(
                    a.span(),
                    "only one of #[permit_all], #[authenticated], #[roles_allowed], #[permissions_allowed] or #[signed_url] per endpoint",
                ));
            }
            found = Some((rule, a.span()));
        }
        Ok(found)
    }

    pub(crate) fn tokens(&self) -> TokenStream {
        match self {
            AccessRule::Public => quote!(::phurax::core::Access::Public),
            AccessRule::Authenticated => quote!(::phurax::core::Access::Authenticated),
            AccessRule::Roles(r) => quote!(::phurax::core::Access::Roles(&[#(#r),*])),
            AccessRule::Permissions(p) => {
                quote!(::phurax::core::Access::Permissions(&[#(#p),*]))
            }
            AccessRule::SignedUrl => quote!(::phurax::core::Access::SignedUrl),
        }
    }
}

fn join_path(base: &str, sub: &str) -> String {
    let joined = format!("/{}/{}", base.trim_matches('/'), sub.trim_matches('/'));
    let mut out = String::new();
    for c in joined.chars() {
        if c == '/' && out.ends_with('/') {
            continue;
        }
        out.push(c);
    }
    if out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

fn placeholders(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        let Some(end) = rest[start..].find('}') else {
            break;
        };
        out.push(
            rest[start + 1..start + end]
                .trim_start_matches('*')
                .to_string(),
        );
        rest = &rest[start + end + 1..];
    }
    out
}

pub(crate) fn doc_text(attrs: &[Attribute]) -> Option<String> {
    let lines: Vec<String> = attrs
        .iter()
        .filter(|a| a.path().is_ident("doc"))
        .filter_map(|a| match &a.meta {
            Meta::NameValue(nv) => match &nv.value {
                Expr::Lit(syn::ExprLit {
                    lit: Lit::Str(s), ..
                }) => Some(s.value().trim().to_string()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    let text = lines.join("\n").trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn opt_str(s: &Option<String>) -> TokenStream {
    match s {
        Some(s) => quote!(::core::option::Option::Some(#s)),
        None => quote!(::core::option::Option::None),
    }
}

fn schema_of(ty: &Type) -> TokenStream {
    quote!(::phurax::__schema_of!(#ty))
}

/// How a handler's return value becomes a response.
enum ReplyKind {
    /// `()` → 204
    NoContent,
    /// passed through `IntoResponse`
    Raw,
    /// serialized as JSON with status 200
    Json,
}

fn reply_kind(ty: &Type) -> ReplyKind {
    if is_unit(ty) {
        return ReplyKind::NoContent;
    }
    if matches!(ty, Type::ImplTrait(_) | Type::Tuple(_)) {
        return ReplyKind::Raw;
    }
    if is_page(ty) {
        return ReplyKind::Raw;
    }
    match last_ident(ty).as_deref() {
        Some(
            "Response" | "Created" | "NoContent" | "Json" | "Html" | "StatusCode" | "Redirect"
            | "Sse" | "Bytes" | "String" | "str" | "Body" | "Problem" | "AiGenerated" | "Tagged",
        ) => ReplyKind::Raw,
        _ => ReplyKind::Json,
    }
}

/// `Page<T>` (the generic argument keeps an application's own `Page` type,
/// say a CMS page, a plain JSON value).
fn is_page(ty: &Type) -> bool {
    last_ident(ty).as_deref() == Some("Page") && first_generic(ty).is_some()
}

/// The schema type and success status shown in OpenAPI.
fn response_doc(ty: &Type) -> (Option<Type>, u16) {
    if is_unit(ty) {
        return (None, 204);
    }
    match last_ident(ty).as_deref() {
        Some("Created") => (first_generic(ty).cloned(), 201),
        Some("NoContent") => (None, 204),
        Some("Json" | "AiGenerated" | "Tagged") => (first_generic(ty).cloned(), 200),
        _ => match reply_kind(ty) {
            ReplyKind::Json => (Some(ty.clone()), 200),
            _ => (None, 200),
        },
    }
}

struct Route {
    verb: String,
    path: String,
    method: ImplItemFn,
    access: AccessRule,
    audited: bool,
    rate_limit: Option<(u64, u64)>,
    /// `#[idempotent]`: `(required, ttl_secs)`.
    idempotent: Option<(bool, u64)>,
    /// `#[api_deprecated(…)]` of the method, else of the controller.
    deprecation: Option<ApiDeprecation>,
    /// `#[with(…)]` of the controller, then of the method.
    with: Vec<syn::Path>,
}

/// `#[with(A, B)]` → `[A, B]`.
fn parse_with(attrs: &[syn::Attribute]) -> syn::Result<Vec<syn::Path>> {
    let mut out = Vec::new();
    for a in attrs {
        let list = a
            .parse_args_with(Punctuated::<syn::Path, syn::Token![,]>::parse_terminated)
            .map_err(|_| {
                syn::Error::new(
                    a.span(),
                    "use #[with(MiddlewareType)] or #[with(A, B)]: types with #[middleware]",
                )
            })?;
        if list.is_empty() {
            return Err(syn::Error::new(
                a.span(),
                "#[with] names at least one middleware type",
            ));
        }
        out.extend(list);
    }
    Ok(out)
}

/// `#[rate_limit(per_minute = 10)]` → `(max, period_secs)`.
pub(crate) fn parse_rate_limit(attrs: &[syn::Attribute]) -> syn::Result<Option<(u64, u64)>> {
    if attrs.len() > 1 {
        return Err(syn::Error::new(
            attrs[1].span(),
            "only one #[rate_limit] per endpoint",
        ));
    }
    let Some(attr) = attrs.first() else {
        return Ok(None);
    };
    let usage = "use #[rate_limit(per_second = N)], #[rate_limit(per_minute = N)] or #[rate_limit(per_hour = N)]";
    let mut found = None;
    attr.parse_nested_meta(|meta| {
        let period = match meta.path.get_ident().map(|i| i.to_string()).as_deref() {
            Some("per_second") => 1,
            Some("per_minute") => 60,
            Some("per_hour") => 3600,
            _ => return Err(meta.error(usage)),
        };
        let n: syn::LitInt = meta.value()?.parse()?;
        let max: u64 = n.base10_parse()?;
        if max == 0 {
            return Err(syn::Error::new(n.span(), "the limit must be at least 1"));
        }
        if found.replace((max, period)).is_some() {
            return Err(meta.error("give one period: per_second, per_minute or per_hour"));
        }
        Ok(())
    })?;
    found
        .map(Some)
        .ok_or_else(|| syn::Error::new(attr.span(), usage))
}

/// Default `ttl_secs` of `#[idempotent]`: 24 hours.
const IDEMPOTENT_TTL: u64 = 24 * 3600;
/// Longest `ttl_secs` of `#[idempotent]`: 7 days.
const IDEMPOTENT_MAX_TTL: u64 = 7 * 24 * 3600;

/// `#[idempotent]`, `#[idempotent(required)]`, `#[idempotent(ttl_secs = 3600)]`
/// → `(required, ttl_secs)`; only on endpoints that change state.
fn parse_idempotent(attrs: &[syn::Attribute], verb: &str) -> syn::Result<Option<(bool, u64)>> {
    if attrs.len() > 1 {
        return Err(syn::Error::new(
            attrs[1].span(),
            "only one #[idempotent] per endpoint",
        ));
    }
    let Some(attr) = attrs.first() else {
        return Ok(None);
    };
    if !matches!(verb, "post" | "put" | "patch" | "delete") {
        return Err(syn::Error::new(
            attr.span(),
            format!(
                "#[idempotent] is for endpoints that change state (#[post], #[put], #[patch] or #[delete]); \
                 a #[{verb}] request is safe to repeat already: remove #[idempotent]"
            ),
        ));
    }
    let (mut required, mut ttl) = (false, IDEMPOTENT_TTL);
    if matches!(attr.meta, Meta::List(_)) {
        let usage = "use #[idempotent], #[idempotent(required)] or #[idempotent(ttl_secs = 3600)]";
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("required") {
                required = true;
                Ok(())
            } else if meta.path.is_ident("ttl_secs") {
                let n: syn::LitInt = meta.value()?.parse()?;
                ttl = n.base10_parse()?;
                if !(1..=IDEMPOTENT_MAX_TTL).contains(&ttl) {
                    return Err(syn::Error::new(
                        n.span(),
                        "ttl_secs must be between 1 and 604800 (7 days); the default is 86400 (24 hours)",
                    ));
                }
                Ok(())
            } else {
                Err(meta.error(usage))
            }
        })?;
    }
    Ok(Some((required, ttl)))
}

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let base: LitStr = if attr.is_empty() {
        LitStr::new("/", Span::call_site())
    } else {
        syn::parse2(attr)?
    };
    let mut imp: ItemImpl = syn::parse2(item)?;
    if imp.trait_.is_some() {
        return Err(syn::Error::new(
            imp.span(),
            "#[controller] goes on an inherent impl block, not a trait impl",
        ));
    }
    if !imp.generics.params.is_empty() {
        return Err(syn::Error::new(
            imp.generics.span(),
            "#[controller] does not support generic impl blocks",
        ));
    }
    let class_attrs = take_attrs(&mut imp.attrs, &ACCESS);
    let class_access = AccessRule::parse_http(&class_attrs)?;
    let class_audited = !take_attrs(&mut imp.attrs, &["audited"]).is_empty();
    let class_rate_limit = parse_rate_limit(&take_attrs(&mut imp.attrs, &["rate_limit"]))?;
    let class_with = parse_with(&take_attrs(&mut imp.attrs, &["with"]))?;
    let class_deprecation = deprecation::parse(&take_attrs(&mut imp.attrs, &["api_deprecated"]))?;

    let mut routes = Vec::new();
    for item in imp.items.iter_mut() {
        let ImplItem::Fn(method) = item else { continue };
        let verbs = take_attrs(&mut method.attrs, &VERBS);
        let access_attrs = take_attrs(&mut method.attrs, &ACCESS);
        let audited_attrs = take_attrs(&mut method.attrs, &["audited"]);
        let rate_attrs = take_attrs(&mut method.attrs, &["rate_limit"]);
        let with_attrs = take_attrs(&mut method.attrs, &["with"]);
        let idempotent_attrs = take_attrs(&mut method.attrs, &["idempotent"]);
        let deprecated_attrs = take_attrs(&mut method.attrs, &["api_deprecated"]);
        if verbs.is_empty() {
            if let Some(a) = access_attrs
                .first()
                .or(audited_attrs.first())
                .or(rate_attrs.first())
                .or(with_attrs.first())
                .or(idempotent_attrs.first())
                .or(deprecated_attrs.first())
            {
                return Err(syn::Error::new(
                    a.span(),
                    "access, audit, rate-limit, #[idempotent], #[with] and #[api_deprecated] attributes need an HTTP verb such as #[get(\"/\")] on the same method",
                ));
            }
            continue;
        }
        let rate_limit = parse_rate_limit(&rate_attrs)?.or(class_rate_limit);
        let deprecation =
            deprecation::parse(&deprecated_attrs)?.or_else(|| class_deprecation.clone());
        if verbs.len() > 1 {
            return Err(syn::Error::new(
                verbs[1].span(),
                "only one HTTP verb per method",
            ));
        }
        let verb_attr = &verbs[0];
        let sub: String = match &verb_attr.meta {
            Meta::Path(_) => String::new(),
            Meta::List(l) => syn::parse2::<LitStr>(l.tokens.clone())?.value(),
            Meta::NameValue(nv) => return Err(syn::Error::new(nv.span(), "use #[get(\"/path\")]")),
        };
        let verb = verb_attr
            .path()
            .get_ident()
            .map(|i| i.to_string())
            .unwrap_or_default();
        let idempotent = parse_idempotent(&idempotent_attrs, &verb)?;
        let (access, access_span) = match AccessRule::parse_http(&access_attrs)? {
            Some(found) => found,
            None => match &class_access {
                Some(found) => found.clone(),
                None => {
                    return Err(syn::Error::new(
                        method.sig.ident.span(),
                        format!(
                            "endpoint `{}` declares no access rule. Phurax is deny-by-default: add \
                             #[permit_all], #[authenticated], #[roles_allowed(\"role\")] or #[permissions_allowed(\"resource:action\")] to the method \
                             (or after #[controller] on the impl block)",
                            method.sig.ident
                        ),
                    ));
                }
            },
        };
        if matches!(access, AccessRule::SignedUrl) && verb != "get" {
            return Err(syn::Error::new(
                access_span,
                format!(
                    "#[signed_url] works on #[get] endpoints only, not on #[{verb}] `{}`: a link \
                     in a mail or an <img> is opened with GET (and HEAD), and opening a link must \
                     never change state. Give `{}` another access rule",
                    method.sig.ident, method.sig.ident
                ),
            ));
        }
        if method.sig.asyncness.is_none() {
            return Err(syn::Error::new(
                method.sig.fn_token.span,
                "endpoint methods must be `async`",
            ));
        }
        routes.push(Route {
            verb,
            path: join_path(&base.value(), &sub),
            method: method.clone(),
            access,
            audited: class_audited || !audited_attrs.is_empty(),
            rate_limit,
            idempotent,
            deprecation,
            with: class_with
                .iter()
                .cloned()
                .chain(parse_with(&with_attrs)?)
                .collect(),
        });
    }

    let self_ty = &imp.self_ty;
    let type_name = last_ident(self_ty).unwrap_or_else(|| "Controller".into());
    // Every named middleware is resolved once per controller.
    let mut named: Vec<syn::Path> = Vec::new();
    for r in &routes {
        for w in &r.with {
            if !named
                .iter()
                .any(|n| quote!(#n).to_string() == quote!(#w).to_string())
            {
                named.push(w.clone());
            }
        }
    }
    let index_of = |w: &syn::Path| {
        named
            .iter()
            .position(|n| quote!(#n).to_string() == quote!(#w).to_string())
            .unwrap_or(0)
    };
    // Spanned on the type in `#[with(…)]`, so a type that is no middleware
    // is reported there.
    let resolve_named: Vec<TokenStream> = named
        .iter()
        .map(|n| {
            quote_spanned! {n.span()=>
                {
                    let __m: ::std::sync::Arc<dyn ::phurax::middleware::Middleware> =
                        c.get::<#n>().await?;
                    __m
                }
            }
        })
        .collect();
    let mut route_regs = Vec::new();
    let mut route_infos = Vec::new();
    for r in &routes {
        let indexes: Vec<usize> = r.with.iter().map(index_of).collect();
        let (reg, info) = expand_route(r, &type_name, &indexes)?;
        route_regs.push(reg);
        route_infos.push(info);
    }

    let p = private();
    let reg_fn = format_ident!("__phurax_router");
    let info_fn = format_ident!("__phurax_routes");
    Ok(quote! {
        #imp

        impl #self_ty {
            #[doc(hidden)]
            #[allow(unused_variables)]
            pub fn #reg_fn(
                this: ::std::sync::Arc<Self>,
                __global: &[::std::sync::Arc<dyn ::phurax::middleware::Middleware>],
                __named: &[::std::sync::Arc<dyn ::phurax::middleware::Middleware>],
            ) -> #p::axum::Router {
                #[allow(unused_mut)]
                let mut router = #p::axum::Router::new();
                #(#route_regs)*
                router
            }

            #[doc(hidden)]
            pub fn #info_fn() -> ::std::vec::Vec<::phurax::web::RouteInfo> {
                ::std::vec![#(#route_infos),*]
            }
        }

        #p::inventory::submit! {
            ::phurax::web::ControllerRegistration {
                name: #type_name,
                build: |c| ::std::boxed::Box::pin(async move {
                    let this = c.get::<#self_ty>().await?;
                    let __global = ::phurax::middleware::__global(c).await?;
                    let __named: ::std::vec::Vec<::std::sync::Arc<dyn ::phurax::middleware::Middleware>> =
                        ::std::vec![#(#resolve_named),*];
                    ::std::result::Result::Ok(<#self_ty>::#reg_fn(this, &__global, &__named))
                }),
                routes: <#self_ty>::#info_fn,
            }
        }
    })
}

fn expand_route(
    r: &Route,
    type_name: &str,
    with: &[usize],
) -> syn::Result<(TokenStream, TokenStream)> {
    let p = private();
    let m = &r.method;
    let name = &m.sig.ident;
    let span = name.span();
    let path = &r.path;
    let verb_fn = format_ident!("{}", r.verb);
    let verb_upper = r.verb.to_uppercase();
    let action = format!("{type_name}::{name}");

    // Parameters.
    let wanted: Vec<String> = placeholders(path);
    let mut has_self = false;
    let mut path_args: Vec<(String, Type)> = Vec::new();
    let mut other_args: Vec<(syn::Ident, Type)> = Vec::new();
    let mut call_args = Vec::new();
    let mut body_ty: Option<Type> = None;
    let mut query_ty: Option<Type> = None;
    let mut inputs: Vec<String> = Vec::new();
    let mut if_match = false;
    let mut paginated = false;
    let mut prepare: Vec<TokenStream> = Vec::new();
    for (i, arg) in m.sig.inputs.iter().enumerate() {
        match arg {
            FnArg::Receiver(rcv) => {
                // Only `&self`: not `self`, `mut self`, `&mut self` or `self: Type`.
                let shared_ref = matches!(rcv.kind, syn::ReceiverKind::Reference(_, _, None));
                if !shared_ref || rcv.mutability.is_some() {
                    return Err(syn::Error::new(rcv.span(), "endpoint methods take `&self`"));
                }
                has_self = true;
            }
            FnArg::Typed(pt) => {
                let ident = match &*pt.pat {
                    Pat::Ident(pi) => Some(pi.ident.to_string()),
                    _ => None,
                };
                let ty = (*pt.ty).clone();
                if let Some(id) = ident.as_ref().filter(|id| wanted.contains(id)) {
                    let local = format_ident!("{}", id);
                    call_args.push(quote!(#local));
                    path_args.push((id.clone(), ty));
                } else {
                    let local = format_ident!("__arg{}", i);
                    call_args.push(quote!(#local));
                    if let Some(input) = last_ident(&ty) {
                        inputs.push(input);
                    }
                    match last_ident(&ty).as_deref() {
                        Some("Json") => {
                            body_ty = first_generic(&ty).cloned();
                            // Extract with Phurax's JSON extractor (problem
                            // responses that never echo the body), validate,
                            // then hand the handler the type it asked for.
                            if let Some(inner) = &body_ty {
                                prepare.push(quote! {
                                    if let ::std::result::Result::Err(__err) = {
                                        #[allow(unused_imports)]
                                        use ::phurax::core::validate::{ViaNothing as _, ViaValidate as _};
                                        (&&::phurax::core::validate::Probe(&#local.0)).__phurax_validate()
                                    } {
                                        return #p::axum::response::IntoResponse::into_response(__err);
                                    }
                                    let #local: #ty = ::core::convert::From::from(#local.0);
                                });
                                other_args.push((
                                    local,
                                    syn::parse_quote!(::phurax::web::JsonBody<#inner>),
                                ));
                                continue;
                            }
                        }
                        Some("IfMatch") => if_match = true,
                        Some("PageRequest") => paginated = true,
                        Some("Query") => {
                            query_ty = first_generic(&ty).cloned();
                            prepare.push(quote! {
                                if let ::std::result::Result::Err(__err) = {
                                    #[allow(unused_imports)]
                                    use ::phurax::core::validate::{ViaNothing as _, ViaValidate as _};
                                    (&&::phurax::core::validate::Probe(&#local.0)).__phurax_validate()
                                } {
                                    return #p::axum::response::IntoResponse::into_response(__err);
                                }
                            });
                        }
                        _ => {}
                    }
                    other_args.push((local, ty));
                }
            }
        }
    }
    let present: BTreeSet<&String> = path_args.iter().map(|(n, _)| n).collect();
    for w in &wanted {
        if !present.contains(w) {
            return Err(syn::Error::new(
                span,
                format!(
                    "path `{path}` has the placeholder `{{{w}}}`, but `{name}` has no parameter named `{w}`"
                ),
            ));
        }
    }
    // Path extraction in placeholder order.
    let ordered: Vec<(syn::Ident, Type)> = wanted
        .iter()
        .map(|w| {
            let (_, ty) = path_args
                .iter()
                .find(|(n, _)| n == w)
                .expect("checked above");
            (format_ident!("{}", w), ty.clone())
        })
        .collect();
    let path_extractor = match ordered.len() {
        0 => quote!(),
        1 => {
            let (id, ty) = &ordered[0];
            quote!(#p::axum::extract::Path(#id): #p::axum::extract::Path<#ty>,)
        }
        _ => {
            let ids = ordered.iter().map(|(i, _)| i);
            let tys = ordered.iter().map(|(_, t)| t);
            quote!(#p::axum::extract::Path((#(#ids),*)): #p::axum::extract::Path<(#(#tys),*)>,)
        }
    };

    let access = r.access.tokens();
    let (principal_param, access_check, security_gate) = match r.access {
        AccessRule::Public => (
            quote!(),
            quote!(__ACCESS.check(::core::option::Option::None)),
            quote!(),
        ),
        // The guard verified the link and left its grant on the request.
        AccessRule::SignedUrl => (
            quote!(__signed: ::core::option::Option<::phurax::core::SignedUrlGrant>,),
            quote!(__ACCESS.check_request(::core::option::Option::None, __signed.as_ref())),
            quote_spanned!(span=> ::phurax::__signed_urls_required!();),
        ),
        _ => (
            quote!(__principal: ::core::option::Option<::phurax::Principal>,),
            quote!(__ACCESS.check(__principal.as_ref())),
            quote_spanned!(span=> ::phurax::__security_required!();),
        ),
    };
    let audit_meta = if r.audited {
        quote!(::core::option::Option::Some((#action, #path)))
    } else {
        quote!(::core::option::Option::None)
    };
    let other_params = other_args.iter().map(|(id, ty)| quote!(#id: #ty,));
    let call = if has_self {
        quote!(__this.#name(#(#call_args),*).await)
    } else {
        quote!(Self::#name(#(#call_args),*).await)
    };

    // Response conversion.
    let (value_ty, is_result) = match &m.sig.output {
        ReturnType::Default => (syn::parse_quote!(()), false),
        ReturnType::Type(_, ty) => {
            if last_ident(ty).as_deref() == Some("Result") {
                (
                    first_generic(ty)
                        .cloned()
                        .unwrap_or_else(|| syn::parse_quote!(())),
                    true,
                )
            } else {
                ((**ty).clone(), false)
            }
        }
    };
    let convert = match reply_kind(&value_ty) {
        ReplyKind::NoContent => quote!(::phurax::web::no_content()),
        ReplyKind::Raw => quote!(#p::axum::response::IntoResponse::into_response(__value)),
        ReplyKind::Json => quote!(::phurax::web::json(&__value)),
    };
    let bind = if matches!(reply_kind(&value_ty), ReplyKind::NoContent) {
        quote!(_)
    } else {
        quote!(__value)
    };
    let to_response = if is_result {
        quote! {
            match __result {
                ::std::result::Result::Ok(#bind) => #convert,
                ::std::result::Result::Err(__err) => #p::axum::response::IntoResponse::into_response(__err),
            }
        }
    } else {
        quote!({ let #bind = __result; #convert })
    };

    // `#[rate_limit]`: outside the access guard, so refused requests count
    // too (a brute-force attempt is limited whether it succeeds or not).
    let rate_layer = match r.rate_limit {
        Some((max, period)) => quote! {
            .route_layer(#p::axum::middleware::from_fn(
                |__req: #p::axum::extract::Request, __next: #p::axum::middleware::Next| {
                    ::phurax::rate_limit::__endpoint(
                        #action,
                        ::phurax::web::EndpointLimit { max: #max, period_secs: #period },
                        __ACCESS,
                        __req,
                        __next,
                    )
                }
            ))
        },
        None => quote!(),
    };
    // `#[idempotent]`: innermost, after the access rule and the middleware,
    // so a stored response is only replayed to a caller allowed to send the
    // request now.
    let idempotent_layer = match r.idempotent {
        Some((required, ttl)) => quote! {
            .route_layer(#p::axum::middleware::from_fn(
                |__req: #p::axum::extract::Request, __next: #p::axum::middleware::Next| {
                    ::phurax::idempotency_key::__endpoint(
                        #action,
                        #path,
                        ::phurax::web::EndpointIdempotency { required: #required, ttl_secs: #ttl },
                        __req,
                        __next,
                    )
                }
            ))
        },
        None => quote!(),
    };
    let idempotent_info = match r.idempotent {
        Some((required, ttl)) => quote! {
            ::core::option::Option::Some(::phurax::web::EndpointIdempotency { required: #required, ttl_secs: #ttl })
        },
        None => quote!(::core::option::Option::None),
    };
    let rate_info = match r.rate_limit {
        Some((max, period)) => quote! {
            ::core::option::Option::Some(::phurax::web::EndpointLimit { max: #max, period_secs: #period })
        },
        None => quote!(::core::option::Option::None),
    };

    // `#[api_deprecated]`: outside the access guard, so every response of
    // the endpoint (401 and 403 included) carries the headers; inside the
    // rate limit.
    let deprecation_layer = match &r.deprecation {
        Some(d) => {
            let d = d.tokens();
            quote! {
                .route_layer({
                    let __dep = ::phurax::deprecation::__prepare(#d, #verb_upper, #path);
                    #p::axum::middleware::from_fn(
                        move |__req: #p::axum::extract::Request, __next: #p::axum::middleware::Next| {
                            ::phurax::deprecation::__endpoint(::std::sync::Arc::clone(&__dep), __req, __next)
                        }
                    )
                })
            }
        }
        None => quote!(),
    };
    let deprecation_info = match &r.deprecation {
        Some(d) => {
            let d = d.tokens();
            quote!(::core::option::Option::Some(#d))
        }
        None => quote!(::core::option::Option::None),
    };

    // An endpoint that takes a `WsUpgrade` is the only place where a
    // WebSocket ticket authenticates the request: outermost, so the rate
    // limit, the deprecation headers and the access guard see the ticket's
    // principal. Every other endpoint leaves a ticket anonymous.
    let websocket_layer = if inputs.iter().any(|i| i == "WsUpgrade") {
        quote! {
            .route_layer(#p::axum::middleware::from_fn(::phurax::web::__websocket_route))
        }
    } else {
        quote!()
    };

    let reg = quote_spanned! {span=>
        {
            let __this = ::std::sync::Arc::clone(&this);
            const __ACCESS: ::phurax::core::Access = #access;
            router = router.route(#path, #p::axum::routing::#verb_fn(
                move |#principal_param #path_extractor #(#other_params)*| {
                    #[allow(unused_variables)]
                    let __this = ::std::sync::Arc::clone(&__this);
                    async move {
                        #security_gate
                        // Checked again here (defense in depth); the route
                        // layer below already ran it before any extractor.
                        match #access_check {
                            ::std::result::Result::Err(__err) => #p::axum::response::IntoResponse::into_response(__err),
                            ::std::result::Result::Ok(()) => {
                                #(#prepare)*
                                let __result = #call;
                                #to_response
                            }
                        }
                    }
                }
            )
            #idempotent_layer
            // Middleware: inside the access guard, so it only sees requests
            // the rule allowed, and before the extractors.
            .route_layer({
                let __chain: ::std::sync::Arc<[::std::sync::Arc<dyn ::phurax::middleware::Middleware>]> =
                    __global.iter().cloned()
                        #(.chain(::std::iter::once(::std::sync::Arc::clone(&__named[#with]))))*
                        .collect();
                #p::axum::middleware::from_fn(
                    move |__req: #p::axum::extract::Request, __next: #p::axum::middleware::Next| {
                        ::phurax::middleware::__run(::std::sync::Arc::clone(&__chain), __req, __next)
                    }
                )
            })
            .route_layer(#p::axum::middleware::from_fn(
                |__req: #p::axum::extract::Request, __next: #p::axum::middleware::Next| {
                    ::phurax::web::__guard(__ACCESS, #audit_meta, __req, __next)
                }
            ))#deprecation_layer #rate_layer #websocket_layer);
        }
    };

    // OpenAPI / Dev UI metadata.
    let doc = doc_text(&m.attrs);
    let (summary, description) = match &doc {
        Some(d) => {
            let mut parts = d.splitn(2, '\n');
            let s = parts.next().map(|s| s.trim().to_string());
            let rest = parts
                .next()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            (s, rest)
        }
        None => (None, None),
    };
    let summary = opt_str(&summary);
    let description = opt_str(&description);
    let params = ordered.iter().map(|(id, ty)| {
        let n = id.to_string();
        let s = schema_of(ty);
        quote!(::phurax::web::ParamInfo { name: #n, schema: #s })
    });
    let body = body_ty
        .as_ref()
        .map(schema_of)
        .unwrap_or_else(|| quote!(::core::option::Option::None));
    let query = query_ty
        .as_ref()
        .map(schema_of)
        .unwrap_or_else(|| quote!(::core::option::Option::None));
    let (resp_ty, status) = response_doc(&value_ty);
    let ai_disclosure = last_ident(&value_ty).as_deref() == Some("AiGenerated");
    let response = match first_generic(&value_ty).filter(|_| is_page(&value_ty)) {
        Some(item) => quote!(::phurax::__page_schema_of!(#item)),
        None => resp_ty
            .as_ref()
            .map(schema_of)
            .unwrap_or_else(|| quote!(::core::option::Option::None)),
    };
    let audited = r.audited;
    // Whether the body and query types check themselves, for the threat model.
    let checked: Vec<&Type> = body_ty.iter().chain(query_ty.iter()).collect();
    let validated = if checked.is_empty() {
        quote!(false)
    } else {
        quote! {{
            #[allow(unused_imports)]
            use ::phurax::core::validate::{TypeViaNothing as _, TypeViaValidate as _};
            true #(&& (&&::phurax::core::validate::TypeProbe::<#checked>(::core::marker::PhantomData)).__phurax_validated())*
        }}
    };
    let with_names: Vec<String> = r
        .with
        .iter()
        .map(|w| quote!(#w).to_string().replace(' ', ""))
        .collect();
    let request_types: Vec<String> = body_ty.iter().chain(query_ty.iter()).map(written).collect();
    let response_type = opt_str(&resp_ty.as_ref().map(written));
    let info = quote! {
        ::phurax::web::RouteInfo {
            method: #verb_upper,
            path: #path,
            handler: #action,
            tag: #type_name,
            access: #access,
            audited: #audited,
            summary: #summary,
            description: #description,
            path_params: ::std::vec![#(#params),*],
            query: #query,
            paginated: #paginated,
            body: #body,
            response: #response,
            status: #status,
            ai_disclosure: #ai_disclosure,
            rate_limit: #rate_info,
            idempotency: #idempotent_info,
            if_match: #if_match,
            middleware: ::std::vec![#(#with_names),*],
            inputs: ::std::vec![#(#inputs),*],
            validated: #validated,
            deprecation: #deprecation_info,
            request_types: ::std::vec![#(#request_types),*],
            response_type: #response_type,
        }
    };
    Ok((reg, info))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_paths() {
        assert_eq!(join_path("/api/users", "/{id}"), "/api/users/{id}");
        assert_eq!(join_path("/api/users/", ""), "/api/users");
        assert_eq!(join_path("/", "/"), "/");
        assert_eq!(join_path("", "health"), "/health");
    }

    #[test]
    fn finds_placeholders() {
        assert_eq!(placeholders("/a/{id}/b/{*rest}"), vec!["id", "rest"]);
    }
}
