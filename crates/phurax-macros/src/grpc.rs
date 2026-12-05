//! `#[grpc("package.Service")]`: methods marked `#[rpc]` become gRPC methods
//! (unary, or streaming with `Streaming<…>` / `ResponseStream<…>`), and `#[grpc_message]`: a struct becomes a protobuf message.
//!
//! Rules (all checked at compile time):
//! - every RPC declares its access rule (deny by default),
//! - an RPC takes `&self` and one request message (or `Streaming<Message>`) and
//!   returns `Result<Message>` (or `Result<ResponseStream<Message>>`),
//! - every field of a message has its field number: `#[tag(1)]`.

use std::collections::BTreeSet;

use proc_macro2::{Span, TokenStream};
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{Fields, FnArg, ImplItem, ItemImpl, ItemStruct, LitInt, LitStr, Meta, ReturnType, Type};

use crate::controller::{ACCESS, AccessRule, doc_text, parse_rate_limit};
use crate::util::{first_generic, last_ident, private, take_attrs};

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn pascal(snake: &str) -> String {
    snake
        .split('_')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut c = p.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect()
}

fn opt_str(s: &Option<String>) -> TokenStream {
    match s {
        Some(s) => quote!(::core::option::Option::Some(#s)),
        None => quote!(::core::option::Option::None),
    }
}

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let usage = "#[grpc] needs the full service name: #[grpc(\"shop.v1.Orders\")]";
    if attr.is_empty() {
        return Err(syn::Error::new(Span::call_site(), usage));
    }
    let service: LitStr = syn::parse2(attr).map_err(|e| syn::Error::new(e.span(), usage))?;
    let service_name = service.value();
    if service_name.is_empty() || !service_name.split('.').all(is_ident) {
        return Err(syn::Error::new(
            service.span(),
            "a gRPC service name is `package.Service`, e.g. \"shop.v1.Orders\" (letters, digits and `_`, separated by dots)",
        ));
    }
    let mut imp: ItemImpl = syn::parse2(item)?;
    if imp.trait_.is_some() {
        return Err(syn::Error::new(
            imp.span(),
            "#[grpc] goes on an inherent impl block, not a trait impl",
        ));
    }
    if !imp.generics.params.is_empty() {
        return Err(syn::Error::new(
            imp.generics.span(),
            "#[grpc] does not support generic impl blocks",
        ));
    }
    let class_access = AccessRule::parse(&take_attrs(&mut imp.attrs, &ACCESS))?.map(|(r, _)| r);
    let class_audited = !take_attrs(&mut imp.attrs, &["audited"]).is_empty();
    let class_rate_limit = parse_rate_limit(&take_attrs(&mut imp.attrs, &["rate_limit"]))?;

    let p = private();
    let self_ty = imp.self_ty.clone();
    let type_name = last_ident(&self_ty).unwrap_or_else(|| "Service".into());
    let mut regs = Vec::new();
    let mut route_infos = Vec::new();
    let mut rpc_infos = Vec::new();
    let mut names = BTreeSet::new();

    for item in imp.items.iter_mut() {
        let ImplItem::Fn(method) = item else { continue };
        let rpc_attrs = take_attrs(&mut method.attrs, &["rpc"]);
        let access_attrs = take_attrs(&mut method.attrs, &ACCESS);
        let audited_attrs = take_attrs(&mut method.attrs, &["audited"]);
        let rate_attrs = take_attrs(&mut method.attrs, &["rate_limit"]);
        let Some(rpc_attr) = rpc_attrs.first() else {
            if let Some(a) = access_attrs
                .first()
                .or(audited_attrs.first())
                .or(rate_attrs.first())
            {
                return Err(syn::Error::new(
                    a.span(),
                    "access, audit and rate-limit attributes need #[rpc] on the same method",
                ));
            }
            continue;
        };
        if rpc_attrs.len() > 1 {
            return Err(syn::Error::new(
                rpc_attrs[1].span(),
                "only one #[rpc] per method",
            ));
        }
        let ident = method.sig.ident.clone();
        let span = ident.span();
        let rpc_name = match &rpc_attr.meta {
            Meta::Path(_) => pascal(&ident.to_string()),
            Meta::List(l) => {
                let name: LitStr = syn::parse2(l.tokens.clone()).map_err(|e| {
                    syn::Error::new(e.span(), "use #[rpc] or #[rpc(\"MethodName\")]")
                })?;
                name.value()
            }
            Meta::NameValue(nv) => {
                return Err(syn::Error::new(
                    nv.span(),
                    "use #[rpc] or #[rpc(\"MethodName\")]",
                ));
            }
        };
        if !is_ident(&rpc_name) {
            return Err(syn::Error::new(
                rpc_attr.span(),
                format!(
                    "`{rpc_name}` is not a gRPC method name (letters, digits and `_`): use #[rpc(\"MethodName\")]"
                ),
            ));
        }
        if !names.insert(rpc_name.clone()) {
            return Err(syn::Error::new(
                span,
                format!("the service already has an RPC named `{rpc_name}`"),
            ));
        }
        let access = match AccessRule::parse(&access_attrs)? {
            Some((r, _)) => r,
            None => match &class_access {
                Some(r) => r.clone(),
                None => {
                    return Err(syn::Error::new(
                        span,
                        format!(
                            "RPC `{ident}` declares no access rule. Phurax is deny-by-default: add \
                             #[permit_all], #[authenticated], #[roles_allowed(\"role\")] or #[permissions_allowed(\"resource:action\")] to the method \
                             (or after #[grpc] on the impl block)"
                        ),
                    ));
                }
            },
        };
        if method.sig.asyncness.is_none() {
            return Err(syn::Error::new(
                method.sig.fn_token.span,
                "RPC methods must be `async`",
            ));
        }
        let shape = "an RPC method is `async fn name(&self, request: Message) -> Result<Message>` \
                     (further parameters such as `Principal` or `Tenant` may follow the request; \
                     `Streaming<Message>` and `Result<ResponseStream<Message>>` make it a streaming method)";
        let mut inputs = method.sig.inputs.iter();
        match inputs.next() {
            Some(FnArg::Receiver(rcv))
                if matches!(rcv.kind, syn::ReceiverKind::Reference(_, _, None))
                    && rcv.mutability.is_none() => {}
            Some(other) => return Err(syn::Error::new(other.span(), "RPC methods take `&self`")),
            None => return Err(syn::Error::new(span, shape)),
        }
        let mut typed = Vec::new();
        for arg in inputs {
            if let FnArg::Typed(pt) = arg {
                typed.push((*pt.ty).clone());
            }
        }
        let Some(request_ty) = typed.first().cloned() else {
            return Err(syn::Error::new(span, shape));
        };
        let response_ty = match &method.sig.output {
            ReturnType::Type(_, ty) if last_ident(ty).as_deref() == Some("Result") => {
                first_generic(ty).cloned()
            }
            _ => None,
        };
        let Some(response_ty) = response_ty else {
            return Err(syn::Error::new(method.sig.output.span(), shape));
        };
        // `Streaming<Message>` and `ResponseStream<Message>` make the call a
        // streaming one.
        let unwrap = |ty: &Type, wrapper: &str| {
            (last_ident(ty).as_deref() == Some(wrapper))
                .then(|| first_generic(ty).cloned())
                .flatten()
        };
        let request_stream = unwrap(&request_ty, "Streaming");
        let response_stream = unwrap(&response_ty, "ResponseStream");
        let (client_streaming, server_streaming) =
            (request_stream.is_some(), response_stream.is_some());
        let request_msg = request_stream.unwrap_or_else(|| request_ty.clone());
        let response_msg = response_stream.unwrap_or_else(|| response_ty.clone());
        let validate = if client_streaming {
            // Each message of the stream, before the method sees it.
            quote! {
                let __message = __message.__validated(|__m: &#request_msg| {
                    #[allow(unused_imports)]
                    use ::phurax::core::validate::{ViaNothing as _, ViaValidate as _};
                    (&&::phurax::core::validate::Probe(__m)).__phurax_validate()
                });
            }
        } else {
            quote! {
                {
                    #[allow(unused_imports)]
                    use ::phurax::core::validate::{ViaNothing as _, ViaValidate as _};
                    (&&::phurax::core::validate::Probe(&__message)).__phurax_validate()
                }
                .map_err(::phurax::grpc::Status::from)?;
            }
        };
        let extras: Vec<(syn::Ident, Type)> = typed
            .iter()
            .enumerate()
            .skip(1)
            .map(|(i, ty)| (format_ident!("__arg{}", i), ty.clone()))
            .collect();
        let extra_lets = extras.iter().map(
            |(id, ty)| quote!(let #id = ::phurax::grpc::__extract::<#ty>(&mut __parts).await?;),
        );
        let extra_args = extras.iter().map(|(id, _)| id);

        let path = format!("/{service_name}/{rpc_name}");
        let action = format!("{type_name}::{ident}");
        let access_tokens = access.tokens();
        let audited = class_audited || !audited_attrs.is_empty();
        let rate_limit = parse_rate_limit(&rate_attrs)?.or(class_rate_limit);
        let security_gate = if matches!(access, AccessRule::Public) {
            quote!()
        } else {
            quote_spanned!(span=> ::phurax::__security_required!();)
        };
        // Outside the access guard, so refused calls count too.
        let rate_layer = match rate_limit {
            Some((max, period)) => quote! {
                .route_layer(#p::axum::middleware::from_fn(
                    |__req: #p::axum::extract::Request, __next: #p::axum::middleware::Next| {
                        ::phurax::rate_limit::__endpoint(
                            #action,
                            ::phurax::web::EndpointLimit { max: #max, period_secs: #period },
                            __req,
                            __next,
                        )
                    }
                ))
            },
            None => quote!(),
        };
        let rate_info = match rate_limit {
            Some((max, period)) => quote! {
                ::core::option::Option::Some(::phurax::web::EndpointLimit { max: #max, period_secs: #period })
            },
            None => quote!(::core::option::Option::None),
        };
        let doc = doc_text(&method.attrs);
        let summary = opt_str(
            &doc.as_ref()
                .and_then(|d| d.lines().next().map(str::to_string)),
        );
        let doc_tokens = opt_str(&doc);

        regs.push(quote_spanned! {span=>
            {
                let __this = ::std::sync::Arc::clone(&this);
                static __RPC: ::phurax::grpc::Rpc = ::phurax::grpc::Rpc {
                    service: #service_name,
                    method: #rpc_name,
                    path: #path,
                    handler: #action,
                    access: #access_tokens,
                };
                router = router.route(#path, #p::axum::routing::post(
                    move |__req: #p::axum::extract::Request| {
                        let __this = ::std::sync::Arc::clone(&__this);
                        async move {
                            #security_gate
                            ::phurax::grpc::__call(
                                &__RPC,
                                __req,
                                #[allow(unused_mut, unused_variables)]
                                move |mut __parts: #p::axum::http::request::Parts, __message: #request_ty| async move {
                                    #validate
                                    #(#extra_lets)*
                                    #[allow(clippy::useless_conversion)]
                                    let __reply: #response_ty = __this
                                        .#ident(__message #(, #extra_args)*)
                                        .await
                                        .map_err(|__err| {
                                            ::phurax::grpc::Status::from(::phurax::Error::from(__err))
                                        })?;
                                    ::std::result::Result::<#response_ty, ::phurax::grpc::Status>::Ok(__reply)
                                },
                            )
                            .await
                        }
                    }
                ).route_layer(#p::axum::middleware::from_fn(
                    |__req: #p::axum::extract::Request, __next: #p::axum::middleware::Next| {
                        ::phurax::grpc::__guard(&__RPC, #audited, __req, __next)
                    }
                ))#rate_layer.route_layer(#p::axum::middleware::from_fn(::phurax::grpc::__gate)));
            }
        });
        route_infos.push(quote! {
            ::phurax::web::RouteInfo {
                method: "GRPC",
                path: #path,
                handler: #action,
                tag: #type_name,
                access: #access_tokens,
                audited: #audited,
                summary: #summary,
                description: ::core::option::Option::None,
                path_params: ::std::vec::Vec::new(),
                query: ::core::option::Option::None,
                body: ::core::option::Option::None,
                response: ::core::option::Option::None,
                status: 200,
                rate_limit: #rate_info,
                middleware: ::std::vec::Vec::new(),
            }
        });
        rpc_infos.push(quote! {
            ::phurax::grpc::RpcInfo {
                name: #rpc_name,
                handler: #action,
                doc: #doc_tokens,
                access: #access_tokens,
                request: <#request_msg as ::phurax::grpc::ProtoMessage>::proto_schema,
                response: <#response_msg as ::phurax::grpc::ProtoMessage>::proto_schema,
                client_streaming: #client_streaming,
                server_streaming: #server_streaming,
            }
        });
    }
    if regs.is_empty() {
        return Err(syn::Error::new(
            service.span(),
            "this #[grpc] service has no methods: mark them with #[rpc]",
        ));
    }

    Ok(quote! {
        #imp

        ::phurax::__grpc_item! { "#[grpc]";

        impl #self_ty {
            #[doc(hidden)]
            pub fn __phurax_grpc_router(this: ::std::sync::Arc<Self>) -> #p::axum::Router {
                let mut router = #p::axum::Router::new();
                #(#regs)*
                router
            }

            #[doc(hidden)]
            pub fn __phurax_grpc_routes() -> ::std::vec::Vec<::phurax::web::RouteInfo> {
                ::std::vec![#(#route_infos),*]
            }

            #[doc(hidden)]
            pub fn __phurax_grpc_rpcs() -> ::std::vec::Vec<::phurax::grpc::RpcInfo> {
                ::std::vec![#(#rpc_infos),*]
            }
        }

        #p::inventory::submit! {
            ::phurax::web::ControllerRegistration {
                name: #type_name,
                build: |c| ::std::boxed::Box::pin(async move {
                    let this = c.get::<#self_ty>().await?;
                    ::std::result::Result::Ok(<#self_ty>::__phurax_grpc_router(this))
                }),
                routes: <#self_ty>::__phurax_grpc_routes,
            }
        }

        #p::inventory::submit! {
            ::phurax::grpc::GrpcService {
                name: #service_name,
                rpcs: <#self_ty>::__phurax_grpc_rpcs,
            }
        }

        }
    })
}

/// The protobuf scalar of a Rust type.
fn scalar(ty: &Type) -> Option<&'static str> {
    let Type::Path(p) = ty else { return None };
    let seg = p.path.segments.last()?;
    if !seg.arguments.is_none() {
        return None;
    }
    Some(match seg.ident.to_string().as_str() {
        "String" => "string",
        "bool" => "bool",
        "i32" => "int32",
        "i64" => "int64",
        "u32" => "uint32",
        "u64" => "uint64",
        "f32" => "float",
        "f64" => "double",
        _ => return None,
    })
}

fn is_bytes(ty: &Type) -> bool {
    last_ident(ty).as_deref() == Some("Vec")
        && first_generic(ty).is_some_and(|t| last_ident(t).as_deref() == Some("u8"))
}

/// (prost type attribute, schema kind) of an element type.
fn element(ty: &Type) -> syn::Result<(TokenStream, TokenStream)> {
    if is_bytes(ty) {
        return Ok((
            quote!(bytes = "vec"),
            quote!(::phurax::grpc::FieldKind::Scalar("bytes")),
        ));
    }
    if let Some(s) = scalar(ty) {
        let id = format_ident!("{}", s);
        return Ok((quote!(#id), quote!(::phurax::grpc::FieldKind::Scalar(#s))));
    }
    let supported = "fields of a #[grpc_message] can be String, bool, i32, i64, u32, u64, f32, f64, Vec<u8>, \
                     another #[grpc_message], or Option<…> / Vec<…> of these";
    match last_ident(ty).as_deref() {
        Some("i8" | "i16" | "u8" | "u16" | "isize" | "usize" | "i128" | "u128") => {
            Err(syn::Error::new(
                ty.span(),
                format!("protobuf has no such integer: use i32, i64, u32 or u64 ({supported})"),
            ))
        }
        Some("Option" | "Vec" | "Box" | "HashMap" | "BTreeMap") | None => {
            Err(syn::Error::new(ty.span(), supported))
        }
        Some(_) => Ok((
            quote!(message),
            quote!(::phurax::grpc::FieldKind::Message(
                <#ty as ::phurax::grpc::ProtoMessage>::proto_schema
            )),
        )),
    }
}

pub fn expand_message(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            attr.span(),
            "#[grpc_message] takes no arguments",
        ));
    }
    let mut st: ItemStruct = syn::parse2(item).map_err(|e| {
        syn::Error::new(
            e.span(),
            "#[grpc_message] goes on a struct with named fields",
        )
    })?;
    if !st.generics.params.is_empty() {
        return Err(syn::Error::new(
            st.generics.span(),
            "#[grpc_message] does not support generic structs",
        ));
    }
    for attr in &st.attrs {
        if !attr.path().is_ident("derive") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("Debug") || meta.path.is_ident("Default") {
                return Err(meta.error(
                    "#[grpc_message] already implements `Debug` and `Default`: remove them from #[derive]",
                ));
            }
            Ok(())
        })?;
    }
    let name = st.ident.clone();
    let name_str = name.to_string();
    let doc = opt_str(&doc_text(&st.attrs));
    let mut schema_fields = Vec::new();
    let mut tags = BTreeSet::new();
    match &mut st.fields {
        Fields::Named(named) => {
            for field in named.named.iter_mut() {
                let ident = field.ident.clone().expect("named field");
                let tag_attrs = take_attrs(&mut field.attrs, &["tag"]);
                let Some(tag_attr) = tag_attrs.first() else {
                    return Err(syn::Error::new(
                        ident.span(),
                        format!(
                            "field `{ident}` has no field number: add #[tag(N)]. Field numbers are the wire \
                             contract of a message; never change or reuse them"
                        ),
                    ));
                };
                let lit: LitInt = tag_attr
                    .parse_args()
                    .map_err(|e| syn::Error::new(e.span(), "use #[tag(N)] with a field number"))?;
                let tag: u32 = lit.base10_parse()?;
                if tag == 0 || tag > 536_870_911 || (19_000..=19_999).contains(&tag) {
                    return Err(syn::Error::new(
                        lit.span(),
                        "field numbers are 1 to 536870911, without 19000 to 19999 (reserved by protobuf)",
                    ));
                }
                if !tags.insert(tag) {
                    return Err(syn::Error::new(
                        lit.span(),
                        format!("field number {tag} is used twice"),
                    ));
                }
                let ty = field.ty.clone();
                let (inner, label, label_schema) = match last_ident(&ty).as_deref() {
                    Some("Option") => (
                        first_generic(&ty).cloned(),
                        quote!(optional),
                        quote!(Optional),
                    ),
                    Some("Vec") if !is_bytes(&ty) => (
                        first_generic(&ty).cloned(),
                        quote!(repeated),
                        quote!(Repeated),
                    ),
                    _ => (Some(ty.clone()), quote!(), quote!(Single)),
                };
                let inner =
                    inner.ok_or_else(|| syn::Error::new(ty.span(), "missing type argument"))?;
                let (kind, schema_kind) = element(&inner)?;
                let tag_str = tag.to_string();
                let is_message = kind.to_string() == "message";
                let prost_attr = if label.is_empty() {
                    if is_message {
                        quote!(#[prost(message, required, tag = #tag_str)])
                    } else {
                        quote!(#[prost(#kind, tag = #tag_str)])
                    }
                } else {
                    quote!(#[prost(#kind, #label, tag = #tag_str)])
                };
                field.attrs.push(syn::parse_quote!(#prost_attr));
                let field_name = ident.to_string();
                let field_name = field_name
                    .strip_prefix("r#")
                    .unwrap_or(&field_name)
                    .to_string();
                let field_doc = opt_str(&doc_text(&field.attrs));
                schema_fields.push(quote! {
                    ::phurax::grpc::FieldSchema {
                        name: #field_name,
                        tag: #tag,
                        kind: #schema_kind,
                        label: ::phurax::grpc::Label::#label_schema,
                        doc: #field_doc,
                    }
                });
            }
        }
        other => {
            return Err(syn::Error::new(
                if other.is_empty() {
                    name.span()
                } else {
                    other.span()
                },
                format!(
                    "#[grpc_message] goes on a struct with named fields; an empty message is `struct {name} {{}}`"
                ),
            ));
        }
    }
    let p = private();
    let prost_path = "::phurax::__private::prost";
    Ok(quote! {
        ::phurax::__grpc_item! { "#[grpc_message]";

        #[derive(#p::prost::Message)]
        #[prost(prost_path = #prost_path)]
        #st

        impl ::phurax::grpc::ProtoMessage for #name {
            fn proto_schema() -> ::phurax::grpc::MessageSchema {
                ::phurax::grpc::MessageSchema {
                    name: #name_str,
                    doc: #doc,
                    fields: ::std::vec![#(#schema_fields),*],
                }
            }
        }

        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_names() {
        assert_eq!(pascal("get_order"), "GetOrder");
        assert_eq!(pascal("list"), "List");
        assert_eq!(pascal("_x__y"), "XY");
        assert!(is_ident("GetOrder") && is_ident("v1") && !is_ident("1v") && !is_ident("a-b"));
    }
}
