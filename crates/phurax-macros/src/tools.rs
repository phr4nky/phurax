//! `#[tools]` on an impl block, `#[tool]` on its methods: MCP tools with the
//! same deny-by-default access rules as endpoints.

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
                "name" => {
                    input.parse::<Token![=]>()?;
                    opts.name = Some(input.parse()?);
                }
                _ => {
                    return Err(syn::Error::new(
                        key.span(),
                        "unknown #[tool] option; supported: name = \"…\", read_only, destructive",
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
}

fn classify(ty: &Type) -> Param {
    match last_ident(ty).as_deref() {
        Some("Principal") => Param::Principal,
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
        let tool_attrs = take_attrs(&mut method.attrs, &["tool"]);
        let access_attrs = take_attrs(&mut method.attrs, &ACCESS);
        let Some(tool_attr) = tool_attrs.first() else {
            if let Some(a) = access_attrs.first() {
                return Err(syn::Error::new(
                    a.span(),
                    "access attributes in a #[tools] block belong to #[tool] methods",
                ));
            }
            continue;
        };
        let opts = parse_tool(tool_attr)?;
        let sig = &method.sig;
        let ident = &sig.ident;
        let name = opts
            .name
            .as_ref()
            .map(LitStr::value)
            .unwrap_or_else(|| ident.to_string());
        if !valid_tool_name(&name) {
            return Err(syn::Error::new(
                opts.name.as_ref().map_or(ident.span(), LitStr::span),
                "tool names have 1–64 characters: letters, digits, `_`, `-`, `.`",
            ));
        }
        let access = match AccessRule::parse(&access_attrs)? {
            Some((rule, _)) => rule,
            None => {
                return Err(syn::Error::new(
                    ident.span(),
                    format!(
                        "tool `{name}` declares no access rule. Phurax is deny-by-default, for \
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
                "tool methods must be `async fn`",
            ));
        }
        if matches!(sig.output, ReturnType::Default) {
            return Err(syn::Error::new(
                ident.span(),
                "tool methods return `Result<T>` with `T: Serialize`",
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
                    "tool methods take `&self`: async fn search(&self, args: Search) -> Result<T>",
                ));
            }
        }
        let mut args_ty: Option<Type> = None;
        let mut call_args = Vec::new();
        for input in inputs {
            let FnArg::Typed(pt) = input else { continue };
            match classify(&pt.ty) {
                Param::Principal => call_args.push(quote! {
                    __principal.clone().ok_or_else(|| ::phurax::Error::unauthorized("authentication required"))?
                }),
                Param::OptPrincipal => call_args.push(quote!(__principal.clone())),
                Param::Args(ty) => {
                    if args_ty.is_some() {
                        return Err(syn::Error::new(
                            pt.ty.span(),
                            "a tool takes one arguments struct (plus optionally `Principal`)",
                        ));
                    }
                    call_args.push(quote!(__args));
                    args_ty = Some(*ty);
                }
            }
        }
        let (decode, schema) = match &args_ty {
            Some(ty) => (
                quote!(let __args: #ty = ::phurax::ai::decode_args(__raw)?;),
                quote!(::phurax::ai::schema_for::<#ty>()),
            ),
            None => (quote!(let _ = __raw;), quote!(::phurax::ai::empty_schema())),
        };
        let description = match doc_text(&method.attrs) {
            Some(d) => quote!(::core::option::Option::Some(#d)),
            None => quote!(::core::option::Option::None),
        };
        let access_tokens = access.tokens();
        let read_only = opts.read_only;
        let destructive = opts.destructive;
        let build_fn = format_ident!("__phurax_tool_build_{}", ident);
        let schema_fn = format_ident!("__phurax_tool_schema_{}", ident);
        let handler = format!("{type_name}::{ident}");
        let span = ident.span();
        registrations.push(quote_spanned! {span=>
            #[allow(non_snake_case)]
            fn #schema_fn() -> ::phurax::ai::__private::Value {
                #schema
            }
            #[allow(non_snake_case)]
            fn #build_fn(
                __c: &::std::sync::Arc<::phurax::core::Container>,
            ) -> ::phurax::core::BoxFuture<'_, ::phurax::Result<::phurax::ai::ToolFn>> {
                ::std::boxed::Box::pin(async move {
                    let __this = __c.get::<#self_ty>().await?;
                    ::std::result::Result::Ok(::phurax::ai::ToolFn::new(
                        move |__principal: ::core::option::Option<::phurax::Principal>,
                              __raw: ::phurax::ai::__private::Value| {
                            let __this = ::std::sync::Arc::clone(&__this);
                            async move {
                                #decode
                                let __out = __this.#ident(#(#call_args),*).await?;
                                ::phurax::ai::encode_output(&__out)
                            }
                        },
                    ))
                })
            }
            #p::inventory::submit! {
                ::phurax::ai::ToolRegistration {
                    name: #name,
                    description: #description,
                    access: #access_tokens,
                    read_only: #read_only,
                    destructive: #destructive,
                    input_schema: #schema_fn,
                    handler: #handler,
                    build: #build_fn,
                }
            }
        });
    }

    if registrations.is_empty() {
        return Err(syn::Error::new(
            imp.self_ty.span(),
            "#[tools] impl block without #[tool] methods",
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
