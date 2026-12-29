//! `#[tools]` on an impl block; `#[tool]`, `#[resource("uri")]` and
//! `#[prompt]` on its methods: MCP tools, resources and prompts with the same
//! deny-by-default access rules as endpoints.

use proc_macro2::TokenStream;
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{FnArg, ImplItem, ItemImpl, LitStr, Meta, ReturnType, Token, Type};

use crate::controller::{ACCESS, AccessRule, doc_text};
use crate::util::{first_generic, last_ident, private, take_attrs};

#[derive(Default)]
struct ToolOptions {
    name: Option<LitStr>,
    read_only: bool,
    destructive: bool,
    outbound: bool,
}

fn parse_tool(attr: &syn::Attribute) -> syn::Result<ToolOptions> {
    let mut opts = ToolOptions::default();
    let Meta::List(list) = &attr.meta else {
        return Ok(opts);
    };
    list.parse_args_with(|input: syn::parse::ParseStream| {
        while !input.is_empty() {
            let key: syn::Ident = input.parse()?;
            match key.to_string().as_str() {
                "read_only" => opts.read_only = true,
                "destructive" => opts.destructive = true,
                "outbound" => opts.outbound = true,
                "name" => {
                    input.parse::<Token![=]>()?;
                    opts.name = Some(input.parse()?);
                }
                _ => {
                    return Err(syn::Error::new(
                        key.span(),
                        "unknown #[tool] option; supported: name = \"…\", read_only, destructive, \
                         outbound",
                    ));
                }
            }
            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }
        Ok(())
    })?;
    if opts.read_only && opts.destructive {
        return Err(syn::Error::new(
            attr.span(),
            "a tool cannot be both read_only and destructive",
        ));
    }
    Ok(opts)
}

struct ResourceOptions {
    uri: LitStr,
    name: Option<LitStr>,
    mime: Option<LitStr>,
}

fn parse_resource(attr: &syn::Attribute) -> syn::Result<ResourceOptions> {
    let Meta::List(list) = &attr.meta else {
        return Err(syn::Error::new(
            attr.span(),
            "#[resource] needs a URI: #[resource(\"docs://handbook\")] or a template \
             #[resource(\"catalog://products/{id}\")]",
        ));
    };
    list.parse_args_with(|input: syn::parse::ParseStream| {
        let uri: LitStr = input.parse()?;
        let mut opts = ResourceOptions {
            uri,
            name: None,
            mime: None,
        };
        while !input.is_empty() {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            let key: syn::Ident = input.parse()?;
            input.parse::<Token![=]>()?;
            match key.to_string().as_str() {
                "name" => opts.name = Some(input.parse()?),
                "mime" => opts.mime = Some(input.parse()?),
                _ => {
                    return Err(syn::Error::new(
                        key.span(),
                        "unknown #[resource] option; supported: name = \"…\", mime = \"…\"",
                    ));
                }
            }
        }
        Ok(opts)
    })
}

/// The `{var}` names of a URI template, or an error message.
fn template_vars(uri: &str) -> Result<Vec<String>, String> {
    let Some((scheme, rest)) = uri.split_once("://") else {
        return Err("resource URIs look like `scheme://path`".into());
    };
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        || rest.is_empty()
    {
        return Err("resource URIs look like `scheme://path`".into());
    }
    let mut vars = Vec::new();
    let mut chars = uri.char_indices().peekable();
    let mut last_was_var = false;
    while let Some((i, c)) = chars.next() {
        match c {
            '{' => {
                if last_was_var {
                    return Err("two template variables need a literal between them".into());
                }
                let end = uri[i..]
                    .find('}')
                    .ok_or("unclosed `{` in the URI template")?;
                let name = &uri[i + 1..i + end];
                if name.is_empty()
                    || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    || name.starts_with(|c: char| c.is_ascii_digit())
                {
                    return Err(format!(
                        "`{{{name}}}`: template variables are simple names (RFC 6570 level 1)"
                    ));
                }
                if vars.iter().any(|v| v == name) {
                    return Err(format!("template variable `{name}` appears twice"));
                }
                vars.push(name.to_string());
                while chars.peek().is_some_and(|(j, _)| *j <= i + end) {
                    chars.next();
                }
                last_was_var = true;
            }
            '}' => return Err("unmatched `}` in the URI template".into()),
            _ => last_was_var = false,
        }
    }
    Ok(vars)
}

fn parse_name_only(attr: &syn::Attribute, what: &str) -> syn::Result<Option<LitStr>> {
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

enum Kind {
    Tool(ToolOptions),
    Resource(ResourceOptions),
    Prompt(Option<LitStr>),
}

impl Kind {
    fn label(&self) -> &'static str {
        match self {
            Kind::Tool(_) => "tool",
            Kind::Resource(_) => "resource",
            Kind::Prompt(_) => "prompt",
        }
    }
}

fn valid_tool_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

enum Param {
    Args(Box<Type>),
    Principal,
    OptPrincipal,
    Progress,
    Ask,
}

fn classify(ty: &Type) -> Param {
    match last_ident(ty).as_deref() {
        Some("Principal") => Param::Principal,
        Some("Progress") => Param::Progress,
        Some("Ask") => Param::Ask,
        Some("Option")
            if first_generic(ty).and_then(last_ident).as_deref() == Some("Principal") =>
        {
            Param::OptPrincipal
        }
        _ => Param::Args(Box::new(ty.clone())),
    }
}

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            attr.span(),
            "#[tools] takes no arguments; mark the methods with #[tool]",
        ));
    }
    let mut imp: ItemImpl = syn::parse2(item)?;
    let self_ty = imp.self_ty.clone();
    let type_name = last_ident(&self_ty).unwrap_or_else(|| "Tools".into());
    let p = private();
    let mut registrations = Vec::new();
    let mut needs_security = false;

    for item in &mut imp.items {
        let ImplItem::Fn(method) = item else { continue };
        let kind_attrs = take_attrs(&mut method.attrs, &["tool", "resource", "prompt"]);
        let access_attrs = take_attrs(&mut method.attrs, &ACCESS);
        let Some(kind_attr) = kind_attrs.first() else {
            if let Some(a) = access_attrs.first() {
                return Err(syn::Error::new(
                    a.span(),
                    "access attributes in a #[tools] block belong to #[tool], #[resource] or #[prompt] methods",
                ));
            }
            continue;
        };
        if let Some(second) = kind_attrs.get(1) {
            return Err(syn::Error::new(
                second.span(),
                "a method is either a #[tool], a #[resource] or a #[prompt]",
            ));
        }
        let kind = if kind_attr.path().is_ident("tool") {
            Kind::Tool(parse_tool(kind_attr)?)
        } else if kind_attr.path().is_ident("resource") {
            Kind::Resource(parse_resource(kind_attr)?)
        } else {
            Kind::Prompt(parse_name_only(kind_attr, "prompt")?)
        };
        let label = kind.label();
        let sig = &method.sig;
        let ident = &sig.ident;
        let explicit_name = match &kind {
            Kind::Tool(o) => o.name.as_ref(),
            Kind::Resource(o) => o.name.as_ref(),
            Kind::Prompt(n) => n.as_ref(),
        };
        let name = explicit_name
            .map(LitStr::value)
            .unwrap_or_else(|| ident.to_string());
        if !valid_tool_name(&name) {
            return Err(syn::Error::new(
                explicit_name.map_or(ident.span(), LitStr::span),
                format!("{label} names have 1–64 characters: letters, digits, `_`, `-`, `.`"),
            ));
        }
        let access = match AccessRule::parse(&access_attrs)? {
            Some((rule, _)) => rule,
            None => {
                return Err(syn::Error::new(
                    ident.span(),
                    format!(
                        "{label} `{name}` declares no access rule. Phurax is deny-by-default, for \
                         agents too: add #[permit_all], #[authenticated], #[roles_allowed(\"role\")] \
                         or #[permissions_allowed(\"resource:action\")]"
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
        if matches!(sig.output, ReturnType::Default) {
            return Err(syn::Error::new(
                ident.span(),
                match kind {
                    Kind::Prompt(_) => {
                        "prompt methods return `Result<String>` or `Result<Vec<PromptMessage>>`"
                    }
                    _ => "tool and resource methods return `Result<T>` with `T: Serialize`",
                },
            ));
        }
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
        let uri_vars = match &kind {
            Kind::Resource(o) => {
                template_vars(&o.uri.value()).map_err(|m| syn::Error::new(o.uri.span(), m))?
            }
            _ => Vec::new(),
        };
        let mut bound_vars = Vec::new();
        let mut args_ty: Option<Type> = None;
        let mut call_args = Vec::new();
        let mut asks = false;
        for input in inputs {
            let FnArg::Typed(pt) = input else { continue };
            match classify(&pt.ty) {
                Param::Principal => call_args.push(quote! {
                    __principal.clone().ok_or_else(|| ::phurax::Error::unauthorized("authentication required"))?
                }),
                Param::OptPrincipal => call_args.push(quote!(__principal.clone())),
                Param::Progress => {
                    if !matches!(kind, Kind::Tool(_)) {
                        return Err(syn::Error::new(
                            pt.ty.span(),
                            "only tools report progress",
                        ));
                    }
                    call_args.push(quote!(__progress.clone()));
                }
                Param::Ask => {
                    if !matches!(kind, Kind::Tool(_)) {
                        return Err(syn::Error::new(
                            pt.ty.span(),
                            "only tools ask the client (`Ask`): resources and prompts answer \
                             right away",
                        ));
                    }
                    asks = true;
                    call_args.push(quote!(__progress.ask()));
                }
                Param::Args(ty) => {
                    if let Kind::Resource(o) = &kind {
                        let syn::Pat::Ident(pi) = &*pt.pat else {
                            return Err(syn::Error::new(
                                pt.pat.span(),
                                "resource parameters are named after URI template variables",
                            ));
                        };
                        let var = pi.ident.to_string();
                        if !uri_vars.contains(&var) {
                            return Err(syn::Error::new(
                                pi.ident.span(),
                                format!(
                                    "`{var}` is not a variable of the URI template \"{}\"",
                                    o.uri.value()
                                ),
                            ));
                        }
                        call_args.push(quote!(::phurax::ai::uri_param::<#ty>(&__raw, #var)?));
                        bound_vars.push(var);
                        continue;
                    }
                    if args_ty.is_some() {
                        return Err(syn::Error::new(
                            pt.ty.span(),
                            format!("a {label} takes one arguments struct (plus optionally `Principal`)"),
                        ));
                    }
                    call_args.push(quote!(__args));
                    args_ty = Some(*ty);
                }
            }
        }
        if let Kind::Resource(o) = &kind
            && let Some(missing) = uri_vars.iter().find(|v| !bound_vars.contains(v))
        {
            return Err(syn::Error::new(
                o.uri.span(),
                format!(
                    "URI template variable `{missing}` has no parameter `{missing}: T` (T: FromStr)"
                ),
            ));
        }
        let (decode, schema) = match &args_ty {
            Some(ty) => (
                quote! {
                    let __args: #ty = ::phurax::ai::decode_args(__raw)?;
                    // Types with #[derive(Validate)] are checked before the call.
                    {
                        #[allow(unused_imports)]
                        use ::phurax::core::validate::{ViaNothing as _, ViaValidate as _};
                        (&&::phurax::core::validate::Probe(&__args)).__phurax_validate()?;
                    }
                },
                quote!(::phurax::ai::schema_for::<#ty>()),
            ),
            None if matches!(kind, Kind::Resource(_)) => {
                (quote!(), quote!(::phurax::ai::empty_schema()))
            }
            None => (quote!(let _ = __raw;), quote!(::phurax::ai::empty_schema())),
        };
        let encode = match kind {
            Kind::Prompt(_) => quote!(::phurax::ai::prompt_output(__out)),
            _ => quote!(::phurax::ai::encode_output(&__out)),
        };
        let description = match doc_text(&method.attrs) {
            Some(d) => quote!(::core::option::Option::Some(#d)),
            None => quote!(::core::option::Option::None),
        };
        let access_tokens = access.tokens();
        let build_fn = format_ident!("__phurax_{}_build_{}", label, ident);
        let schema_fn = format_ident!("__phurax_{}_schema_{}", label, ident);
        let handler = format!("{type_name}::{ident}");
        let span = ident.span();
        let build = quote_spanned! {span=>
            #[allow(non_snake_case)]
            fn #build_fn(
                __c: &::std::sync::Arc<::phurax::core::Container>,
            ) -> ::phurax::core::BoxFuture<'_, ::phurax::Result<::phurax::ai::ToolFn>> {
                ::std::boxed::Box::pin(async move {
                    let __this = __c.get::<#self_ty>().await?;
                    ::std::result::Result::Ok(::phurax::ai::ToolFn::new(
                        move |__principal: ::core::option::Option<::phurax::Principal>,
                              __progress: ::phurax::ai::Progress,
                              __raw: ::phurax::ai::__private::Value| {
                            let __this = ::std::sync::Arc::clone(&__this);
                            async move {
                                let _ = &__progress;
                                #decode
                                let __out = __this.#ident(#(#call_args),*).await?;
                                #encode
                            }
                        },
                    ))
                })
            }
        };
        let registration = match &kind {
            Kind::Tool(opts) => {
                let read_only = opts.read_only;
                let destructive = opts.destructive;
                let outbound = opts.outbound;
                quote_spanned! {span=>
                    #[allow(non_snake_case)]
                    fn #schema_fn() -> ::phurax::ai::__private::Value {
                        #schema
                    }
                    #build
                    #p::inventory::submit! {
                        ::phurax::ai::ToolRegistration {
                            name: #name,
                            description: #description,
                            access: #access_tokens,
                            read_only: #read_only,
                            destructive: #destructive,
                            outbound: #outbound,
                            input_schema: #schema_fn,
                            handler: #handler,
                            asks: #asks,
                            build: #build_fn,
                        }
                    }
                }
            }
            Kind::Resource(opts) => {
                let uri = &opts.uri;
                let mime = match &opts.mime {
                    Some(m) => m.value(),
                    None => {
                        let text = match &sig.output {
                            ReturnType::Type(_, ty) => first_generic(ty)
                                .and_then(last_ident)
                                .is_some_and(|i| i == "String"),
                            ReturnType::Default => false,
                        };
                        if text {
                            "text/plain"
                        } else {
                            "application/json"
                        }
                        .to_string()
                    }
                };
                quote_spanned! {span=>
                    #build
                    #p::inventory::submit! {
                        ::phurax::ai::ResourceRegistration {
                            uri: #uri,
                            name: #name,
                            description: #description,
                            mime_type: #mime,
                            access: #access_tokens,
                            handler: #handler,
                            build: #build_fn,
                        }
                    }
                }
            }
            Kind::Prompt(_) => quote_spanned! {span=>
                #[allow(non_snake_case)]
                fn #schema_fn() -> ::phurax::ai::__private::Value {
                    #schema
                }
                #build
                #p::inventory::submit! {
                    ::phurax::ai::PromptRegistration {
                        name: #name,
                        description: #description,
                        access: #access_tokens,
                        arguments_schema: #schema_fn,
                        handler: #handler,
                        build: #build_fn,
                    }
                }
            },
        };
        registrations.push(registration);
    }

    if registrations.is_empty() {
        return Err(syn::Error::new(
            imp.self_ty.span(),
            "#[tools] impl block without #[tool], #[resource] or #[prompt] methods",
        ));
    }
    let security_gate = if needs_security {
        quote!(::phurax::__security_required!();)
    } else {
        quote!()
    };

    Ok(quote! {
        #imp
        ::phurax::__ai_required!();
        #security_gate
        const _: () = {
            #(#registrations)*
        };
    })
}

#[cfg(test)]
mod tests {
    use super::template_vars;

    #[test]
    fn only_tools_ask_the_client() {
        let item = quote::quote! {
            impl Help {
                /// Greets.
                #[prompt]
                #[permit_all]
                async fn greet(&self, ask: Ask) -> Result<String> { Ok(String::new()) }
            }
        };
        let err = super::expand(Default::default(), item).unwrap_err();
        assert!(
            err.to_string().starts_with("only tools ask the client"),
            "{err}"
        );
        let tool = quote::quote! {
            impl Help {
                /// Books.
                #[tool]
                #[permit_all]
                async fn book(&self, ask: Ask) -> Result<String> { Ok(String::new()) }
            }
        };
        let out = super::expand(Default::default(), tool).unwrap().to_string();
        assert!(out.contains("asks : true"), "{out}");
    }

    #[test]
    fn templates() {
        assert_eq!(
            template_vars("docs://handbook").unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            template_vars("catalog://{shop}/products/{id}").unwrap(),
            ["shop", "id"]
        );
        assert!(template_vars("no-scheme/{id}").is_err());
        assert!(template_vars("x://{a}{b}").is_err());
        assert!(template_vars("x://{a}/{a}").is_err());
        assert!(template_vars("x://{a b}").is_err());
        assert!(template_vars("x://{a").is_err());
        assert!(template_vars("x://a}").is_err());
    }
}
