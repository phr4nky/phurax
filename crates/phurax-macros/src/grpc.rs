//! `#[grpc("package.Service")]`: methods marked `#[rpc]` become gRPC methods
//! (unary, or streaming with `Streaming<…>` / `ResponseStream<…>`), and `#[grpc_message]`: a struct becomes a protobuf message.
//!
//! Rules (all checked at compile time):
//! - every RPC declares its access rule (deny by default),
//! - an RPC takes `&self` and one request message (or `Streaming<Message>`) and
//!   returns `Result<Message>` (or `Result<ResponseStream<Message>>`),
//! - every field of a message has its field number: `#[tag(1)]`,
//! - every variant of a `#[grpc_enum]` has its number, and one is `= 0`.

use std::collections::BTreeSet;

use proc_macro2::{Span, TokenStream};
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{Fields, FnArg, ImplItem, ItemImpl, ItemStruct, LitInt, LitStr, Meta, ReturnType, Type};

use crate::controller::{ACCESS, AccessRule, doc_text, parse_rate_limit};
use crate::util::{first_generic, last_ident, private, take_attrs, written};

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
    let service = parse_service_name(attr)?;
    let service_name = service.value();
    let mut imp: ItemImpl = syn::parse2(item)?;
    check_impl(&imp)?;
    let defaults = ServiceDefaults::take(&mut imp.attrs)?;
    let self_ty = imp.self_ty.clone();
    let type_name = last_ident(&self_ty).unwrap_or_else(|| "Service".into());

    let mut rpcs = Vec::new();
    let mut names = BTreeSet::new();
    for item in imp.items.iter_mut() {
        let ImplItem::Fn(method) = item else { continue };
        if let Some(rpc) = RpcMethod::parse(method, &defaults, &mut names)? {
            rpcs.push(rpc);
        }
    }
    if rpcs.is_empty() {
        return Err(syn::Error::new(
            service.span(),
            "this #[grpc] service has no methods: mark them with #[rpc]",
        ));
    }

    let p = private();
    let regs = rpcs
        .iter()
        .map(|r| r.registration(&service_name, &type_name));
    let route_infos = rpcs.iter().map(|r| r.route_info(&service_name, &type_name));
    let rpc_infos = rpcs.iter().map(|r| r.rpc_info(&type_name));
    Ok(quote! {
        #imp

        ::phurax::__grpc_item! { "#[grpc]";

        impl #self_ty {
            #[doc(hidden)]
            #[allow(unused_variables)]
            pub fn __phurax_grpc_router(
                this: ::std::sync::Arc<Self>,
                __global: &[::std::sync::Arc<dyn ::phurax::middleware::Middleware>],
            ) -> #p::axum::Router {
                #[allow(unused_mut)]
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
                    let __global = ::phurax::middleware::__global(c).await?;
                    ::std::result::Result::Ok(<#self_ty>::__phurax_grpc_router(this, &__global))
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

/// `#[grpc("shop.v1.Orders")]`: the full service name.
fn parse_service_name(attr: TokenStream) -> syn::Result<LitStr> {
    let usage = "#[grpc] needs the full service name: #[grpc(\"shop.v1.Orders\")]";
    if attr.is_empty() {
        return Err(syn::Error::new(Span::call_site(), usage));
    }
    let service: LitStr = syn::parse2(attr).map_err(|e| syn::Error::new(e.span(), usage))?;
    let name = service.value();
    if name.is_empty() || !name.split('.').all(is_ident) {
        return Err(syn::Error::new(
            service.span(),
            "a gRPC service name is `package.Service`, e.g. \"shop.v1.Orders\" (letters, digits and `_`, separated by dots)",
        ));
    }
    Ok(service)
}

fn check_impl(imp: &ItemImpl) -> syn::Result<()> {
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
    Ok(())
}

/// Attributes on the impl block that apply to every RPC without its own.
struct ServiceDefaults {
    access: Option<AccessRule>,
    audited: bool,
    rate_limit: Option<(u64, u64)>,
}

impl ServiceDefaults {
    fn take(attrs: &mut Vec<syn::Attribute>) -> syn::Result<Self> {
        Ok(Self {
            access: AccessRule::parse(&take_attrs(attrs, &ACCESS))?.map(|(r, _)| r),
            audited: !take_attrs(attrs, &["audited"]).is_empty(),
            rate_limit: parse_rate_limit(&take_attrs(attrs, &["rate_limit"]))?,
        })
    }
}

/// The parameters and return type of an RPC method.
struct Signature {
    /// The request parameter as written: `Message` or `Streaming<Message>`.
    request_ty: Type,
    /// The `T` of `Result<T>`: `Message` or `ResponseStream<Message>`.
    response_ty: Type,
    /// Further parameters (`Principal`, `Tenant`, …), extracted from the request.
    extras: Vec<Type>,
}

impl Signature {
    const SHAPE: &str = "an RPC method is `async fn name(&self, request: Message) -> Result<Message>` \
                         (further parameters such as `Principal` or `Tenant` may follow the request; \
                         `Streaming<Message>` and `Result<ResponseStream<Message>>` make it a streaming method)";

    fn parse(method: &syn::ImplItemFn, span: Span) -> syn::Result<Self> {
        if method.sig.asyncness.is_none() {
            return Err(syn::Error::new(
                method.sig.fn_token.span,
                "RPC methods must be `async`",
            ));
        }
        let mut inputs = method.sig.inputs.iter();
        match inputs.next() {
            Some(FnArg::Receiver(rcv))
                if matches!(rcv.kind, syn::ReceiverKind::Reference(_, _, None))
                    && rcv.mutability.is_none() => {}
            Some(other) => return Err(syn::Error::new(other.span(), "RPC methods take `&self`")),
            None => return Err(syn::Error::new(span, Self::SHAPE)),
        }
        let mut typed = inputs.filter_map(|arg| match arg {
            FnArg::Typed(pt) => Some((*pt.ty).clone()),
            FnArg::Receiver(_) => None,
        });
        let request_ty = typed
            .next()
            .ok_or_else(|| syn::Error::new(span, Self::SHAPE))?;
        let extras = typed.collect();
        let response_ty = match &method.sig.output {
            ReturnType::Type(_, ty) if last_ident(ty).as_deref() == Some("Result") => {
                first_generic(ty).cloned()
            }
            _ => None,
        }
        .ok_or_else(|| syn::Error::new(method.sig.output.span(), Self::SHAPE))?;
        Ok(Self {
            request_ty,
            response_ty,
            extras,
        })
    }
}

/// `T` of `Wrapper<T>`, if `ty` is that wrapper.
fn unwrap_generic(ty: &Type, wrapper: &str) -> Option<Type> {
    (last_ident(ty).as_deref() == Some(wrapper))
        .then(|| first_generic(ty).cloned())
        .flatten()
}

/// One `#[rpc]` method, checked.
struct RpcMethod {
    ident: syn::Ident,
    span: Span,
    /// `GetOrder`.
    name: String,
    access: AccessRule,
    audited: bool,
    rate_limit: Option<(u64, u64)>,
    signature: Signature,
    /// The message types, without `Streaming` / `ResponseStream`.
    request_msg: Type,
    response_msg: Type,
    client_streaming: bool,
    server_streaming: bool,
    doc: Option<String>,
}

impl RpcMethod {
    /// `None` for a method without `#[rpc]`.
    fn parse(
        method: &mut syn::ImplItemFn,
        defaults: &ServiceDefaults,
        names: &mut BTreeSet<String>,
    ) -> syn::Result<Option<Self>> {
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
            return Ok(None);
        };
        if rpc_attrs.len() > 1 {
            return Err(syn::Error::new(
                rpc_attrs[1].span(),
                "only one #[rpc] per method",
            ));
        }
        let ident = method.sig.ident.clone();
        let span = ident.span();
        let name = rpc_name(rpc_attr, &ident)?;
        if !names.insert(name.clone()) {
            return Err(syn::Error::new(
                span,
                format!("the service already has an RPC named `{name}`"),
            ));
        }
        let access = match AccessRule::parse(&access_attrs)? {
            Some((rule, _)) => rule,
            None => defaults.access.clone().ok_or_else(|| {
                syn::Error::new(
                    span,
                    format!(
                        "RPC `{ident}` declares no access rule. Phurax is deny-by-default: add \
                         #[permit_all], #[authenticated], #[roles_allowed(\"role\")] or #[permissions_allowed(\"resource:action\")] to the method \
                         (or after #[grpc] on the impl block)"
                    ),
                )
            })?,
        };
        let signature = Signature::parse(method, span)?;
        let request_stream = unwrap_generic(&signature.request_ty, "Streaming");
        let response_stream = unwrap_generic(&signature.response_ty, "ResponseStream");
        Ok(Some(Self {
            client_streaming: request_stream.is_some(),
            server_streaming: response_stream.is_some(),
            request_msg: request_stream.unwrap_or_else(|| signature.request_ty.clone()),
            response_msg: response_stream.unwrap_or_else(|| signature.response_ty.clone()),
            audited: defaults.audited || !audited_attrs.is_empty(),
            rate_limit: parse_rate_limit(&rate_attrs)?.or(defaults.rate_limit),
            doc: doc_text(&method.attrs),
            ident,
            span,
            name,
            access,
            signature,
        }))
    }

    fn path(&self, service: &str) -> String {
        format!("/{service}/{}", self.name)
    }

    /// `Orders::get_order`: the handler in logs, metrics and the Dev UI.
    fn action(&self, type_name: &str) -> String {
        format!("{type_name}::{}", self.ident)
    }

    /// The route, behind the gRPC gate, the rate limit and the access guard.
    fn registration(&self, service: &str, type_name: &str) -> TokenStream {
        let p = private();
        let span = self.span;
        let (ident, rpc_name) = (&self.ident, &self.name);
        let (path, action) = (self.path(service), self.action(type_name));
        let access = self.access.tokens();
        let audited = self.audited;
        let request_ty = &self.signature.request_ty;
        let response_ty = &self.signature.response_ty;
        let validate = self.validation();
        let extra_ids: Vec<_> = (1..=self.signature.extras.len())
            .map(|i| format_ident!("__arg{}", i))
            .collect();
        let extra_tys = &self.signature.extras;
        let security_gate = if matches!(self.access, AccessRule::Public) {
            quote!()
        } else {
            quote_spanned!(span=> ::phurax::__security_required!();)
        };
        // Outside the access guard, so refused calls count too.
        let rate_layer = match self.rate_limit {
            Some((max, period)) => quote! {
                .route_layer(#p::axum::middleware::from_fn(
                    |__req: #p::axum::extract::Request, __next: #p::axum::middleware::Next| {
                        ::phurax::rate_limit::__endpoint(
                            #action,
                            ::phurax::web::EndpointLimit { max: #max, period_secs: #period },
                            #access,
                            __req,
                            __next,
                        )
                    }
                ))
            },
            None => quote!(),
        };
        quote_spanned! {span=>
            {
                let __this = ::std::sync::Arc::clone(&this);
                static __RPC: ::phurax::grpc::Rpc = ::phurax::grpc::Rpc {
                    service: #service,
                    method: #rpc_name,
                    path: #path,
                    handler: #action,
                    access: #access,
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
                                    #(let #extra_ids = ::phurax::grpc::__extract::<#extra_tys>(&mut __parts).await?;)*
                                    #[allow(clippy::useless_conversion)]
                                    let __reply: #response_ty = __this
                                        .#ident(__message #(, #extra_ids)*)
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
                )
                // Global middleware, as on #[controller] endpoints: inside
                // the access guard, so it only sees calls the rule allowed.
                .route_layer({
                    let __chain: ::std::sync::Arc<[::std::sync::Arc<dyn ::phurax::middleware::Middleware>]> =
                        __global.iter().cloned().collect();
                    #p::axum::middleware::from_fn(
                        move |__req: #p::axum::extract::Request, __next: #p::axum::middleware::Next| {
                            ::phurax::middleware::__run(::std::sync::Arc::clone(&__chain), __req, __next)
                        }
                    )
                })
                .route_layer(#p::axum::middleware::from_fn(
                    |__req: #p::axum::extract::Request, __next: #p::axum::middleware::Next| {
                        ::phurax::grpc::__guard(&__RPC, #audited, __req, __next)
                    }
                ))#rate_layer.route_layer(#p::axum::middleware::from_fn(::phurax::grpc::__gate)));
            }
        }
    }

    /// `#[derive(Validate)]` rules: of the request, or of each message of a
    /// client stream before the method sees it.
    fn validation(&self) -> TokenStream {
        let request_msg = &self.request_msg;
        if self.client_streaming {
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
        }
    }

    /// The route as the Dev UI and `cargo-phurax routes` list it.
    fn route_info(&self, service: &str, type_name: &str) -> TokenStream {
        let (path, action) = (self.path(service), self.action(type_name));
        let access = self.access.tokens();
        let audited = self.audited;
        let summary = opt_str(
            &self
                .doc
                .as_ref()
                .and_then(|d| d.lines().next().map(str::to_string)),
        );
        let rate_limit = match self.rate_limit {
            Some((max, period)) => quote! {
                ::core::option::Option::Some(::phurax::web::EndpointLimit { max: #max, period_secs: #period })
            },
            None => quote!(::core::option::Option::None),
        };
        let request_type = written(&self.request_msg);
        let response_type = written(&self.response_msg);
        quote! {
            ::phurax::web::RouteInfo {
                method: "GRPC",
                path: #path,
                handler: #action,
                tag: #type_name,
                access: #access,
                audited: #audited,
                summary: #summary,
                description: ::core::option::Option::None,
                path_params: ::std::vec::Vec::new(),
                query: ::core::option::Option::None,
                paginated: false,
                body: ::core::option::Option::None,
                response: ::core::option::Option::None,
                status: 200,
                ai_disclosure: false,
                rate_limit: #rate_limit,
                idempotency: ::core::option::Option::None,
                if_match: false,
                middleware: ::std::vec::Vec::new(),
                inputs: ::std::vec::Vec::new(),
                validated: false,
                deprecation: ::core::option::Option::None,
                request_types: ::std::vec![#request_type],
                response_type: ::core::option::Option::Some(#response_type),
            }
        }
    }

    /// The method as `.proto` files and server reflection describe it.
    fn rpc_info(&self, type_name: &str) -> TokenStream {
        let rpc_name = &self.name;
        let action = self.action(type_name);
        let doc = opt_str(&self.doc);
        let access = self.access.tokens();
        let (request_msg, response_msg) = (&self.request_msg, &self.response_msg);
        let (client_streaming, server_streaming) = (self.client_streaming, self.server_streaming);
        quote! {
            ::phurax::grpc::RpcInfo {
                name: #rpc_name,
                handler: #action,
                doc: #doc,
                access: #access,
                request: <#request_msg as ::phurax::grpc::ProtoMessage>::proto_schema,
                response: <#response_msg as ::phurax::grpc::ProtoMessage>::proto_schema,
                client_streaming: #client_streaming,
                server_streaming: #server_streaming,
            }
        }
    }
}

/// `#[rpc]` (the method name in PascalCase) or `#[rpc("Name")]`.
fn rpc_name(attr: &syn::Attribute, ident: &syn::Ident) -> syn::Result<String> {
    let usage = "use #[rpc] or #[rpc(\"MethodName\")]";
    let name = match &attr.meta {
        Meta::Path(_) => pascal(&ident.to_string()),
        Meta::List(l) => syn::parse2::<LitStr>(l.tokens.clone())
            .map_err(|e| syn::Error::new(e.span(), usage))?
            .value(),
        Meta::NameValue(nv) => return Err(syn::Error::new(nv.span(), usage)),
    };
    if !is_ident(&name) {
        return Err(syn::Error::new(
            attr.span(),
            format!(
                "`{name}` is not a gRPC method name (letters, digits and `_`): use #[rpc(\"MethodName\")]"
            ),
        ));
    }
    Ok(name)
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

const SUPPORTED: &str = "fields of a #[grpc_message] can be String, bool, i32, i64, u32, u64, f32, f64, Vec<u8>, \
     another #[grpc_message], a #[grpc_enum], Option<…> / Vec<…> of these, or HashMap<K, V> / BTreeMap<K, V> \
     with String, bool or integer keys";

/// Checks an element type (what a field, `Option`, `Vec` or map value
/// holds). Messages and enums are checked by the compiler, through the
/// `Value` trait.
fn element(ty: &Type) -> syn::Result<()> {
    if is_bytes(ty) || scalar(ty).is_some() {
        return Ok(());
    }
    match last_ident(ty).as_deref() {
        Some("i8" | "i16" | "u8" | "u16" | "isize" | "usize" | "i128" | "u128") => {
            Err(syn::Error::new(
                ty.span(),
                format!("protobuf has no such integer: use i32, i64, u32 or u64 ({SUPPORTED})"),
            ))
        }
        Some("Option" | "Vec" | "Box" | "HashMap" | "BTreeMap") | None => {
            Err(syn::Error::new(ty.span(), SUPPORTED))
        }
        Some(_) => Ok(()),
    }
}

/// The two type arguments of `HashMap<K, V>` / `BTreeMap<K, V>`.
fn map_args(ty: &Type) -> Option<(Type, Type)> {
    let Type::Path(p) = ty else { return None };
    let syn::PathArguments::AngleBracketed(args) = &p.path.segments.last()?.arguments else {
        return None;
    };
    let mut types = args.args.iter().filter_map(|a| match a {
        syn::GenericArgument::Type(t) => Some(t.clone()),
        _ => None,
    });
    let (k, v) = (types.next()?, types.next()?);
    types.next().is_none().then_some((k, v))
}

/// How a field holds its element type.
enum Shape {
    Single(Type),
    Optional(Type),
    Repeated(Type),
    /// The map's merge function, its key scalar and the value type.
    Map(&'static str, &'static str, Type),
}

impl Shape {
    fn of(ty: &Type) -> syn::Result<Self> {
        let missing = || syn::Error::new(ty.span(), "missing type argument");
        Ok(match last_ident(ty).as_deref() {
            Some("Option") => Shape::Optional(first_generic(ty).cloned().ok_or_else(missing)?),
            Some("Vec") if !is_bytes(ty) => {
                Shape::Repeated(first_generic(ty).cloned().ok_or_else(missing)?)
            }
            Some(m @ ("HashMap" | "BTreeMap")) => {
                let (k, v) = map_args(ty).ok_or_else(|| {
                    syn::Error::new(ty.span(), format!("use {m}<K, V> ({SUPPORTED})"))
                })?;
                let key = scalar(&k)
                    .filter(|s| !matches!(*s, "float" | "double"))
                    .ok_or_else(|| {
                        syn::Error::new(
                            k.span(),
                            "map keys are String, bool, i32, i64, u32 or u64 (protobuf allows no other keys)",
                        )
                    })?;
                let merge = if m == "HashMap" {
                    "hash_map_merge"
                } else {
                    "btree_map_merge"
                };
                Shape::Map(merge, key, v)
            }
            _ => Shape::Single(ty.clone()),
        })
    }

    /// The element type: what the field, `Option`, `Vec` or map value holds.
    fn element(&self) -> &Type {
        match self {
            Shape::Single(t) | Shape::Optional(t) | Shape::Repeated(t) | Shape::Map(_, _, t) => t,
        }
    }

    /// The `::phurax::grpc::Label` of the schema.
    fn label(&self) -> TokenStream {
        match self {
            Shape::Single(_) => quote!(Single),
            Shape::Optional(_) => quote!(Optional),
            Shape::Repeated(_) => quote!(Repeated),
            Shape::Map(_, key, _) => quote!(Map(#key)),
        }
    }

    /// Encoding, encoded length and merging of field `ident` with `tag`, as
    /// `prost::Message` needs them.
    fn wire(&self, ident: &syn::Ident, tag: u32) -> (TokenStream, TokenStream, TokenStream) {
        let w = quote!(::phurax::grpc::__wire);
        let value = quote!(#w::Value);
        let span = self.element().span();
        match self {
            Shape::Single(_) => (
                quote_spanned!(span=> if !#value::is_default(&self.#ident) { #value::encode(&self.#ident, #tag, buf); }),
                quote_spanned!(span=> if #value::is_default(&self.#ident) { 0 } else { #value::encoded_len(&self.#ident, #tag) }),
                quote_spanned!(span=> #value::merge(&mut self.#ident, wire_type, buf, ctx)),
            ),
            Shape::Optional(_) => (
                quote_spanned!(span=> if let ::core::option::Option::Some(__v) = &self.#ident { #value::encode(__v, #tag, buf); }),
                quote_spanned!(span=> self.#ident.as_ref().map_or(0, |__v| #value::encoded_len(__v, #tag))),
                quote_spanned!(span=> #value::merge(
                    self.#ident.get_or_insert_with(::core::default::Default::default),
                    wire_type, buf, ctx,
                )),
            ),
            Shape::Repeated(t) => (
                quote_spanned!(span=> <#t as #value>::encode_repeated(&self.#ident, #tag, buf);),
                quote_spanned!(span=> <#t as #value>::encoded_len_repeated(&self.#ident, #tag)),
                quote_spanned!(span=> <#t as #value>::merge_repeated(&mut self.#ident, wire_type, buf, ctx)),
            ),
            Shape::Map(merge_fn, _, _) => {
                let merge_fn = format_ident!("{}", merge_fn);
                (
                    quote_spanned!(span=> #w::map_encode(self.#ident.iter(), #tag, buf);),
                    quote_spanned!(span=> #w::map_encoded_len(self.#ident.iter(), #tag)),
                    quote_spanned!(span=> #w::#merge_fn(&mut self.#ident, wire_type, buf, ctx)),
                )
            }
        }
    }
}

/// `#[tag(N)]` of a field: present, in protobuf's range and not used twice.
fn field_tag(field: &mut syn::Field, tags: &mut BTreeSet<u32>) -> syn::Result<u32> {
    let ident = field.ident.clone().expect("named field");
    tag_of(&mut field.attrs, &ident, tags)
}

/// `#[tag(N)]` among `attrs` (removed from them), for field or variant `ident`.
fn tag_of(
    attrs: &mut Vec<syn::Attribute>,
    ident: &syn::Ident,
    tags: &mut BTreeSet<u32>,
) -> syn::Result<u32> {
    let tag_attrs = take_attrs(attrs, &["tag"]);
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
    Ok(tag)
}

/// The generated code of one message field.
struct FieldCode {
    encode: TokenStream,
    len: TokenStream,
    merge_arm: TokenStream,
    debug: TokenStream,
    default: TokenStream,
    /// A statement that adds the field's schema to `__fields`.
    schema: TokenStream,
    /// The `#[grpc_oneof]` type of a `#[oneof]` field.
    oneof: Option<Type>,
}

impl FieldCode {
    /// `#[oneof] payment: Option<Payment>`.
    fn oneof(field: &mut syn::Field, message: &str) -> syn::Result<Self> {
        let ident = field.ident.clone().expect("named field");
        if field.attrs.iter().any(|a| a.path().is_ident("tag")) {
            return Err(syn::Error::new(
                ident.span(),
                format!(
                    "the #[oneof] field `{ident}` takes no #[tag]: the variants of its \
                     #[grpc_oneof] enum have the field numbers"
                ),
            ));
        }
        let Shape::Optional(ty) = Shape::of(&field.ty)? else {
            return Err(syn::Error::new(
                field.ty.span(),
                "a #[oneof] field is `Option<YourOneof>` (None when no variant is set)",
            ));
        };
        let name = ident.to_string();
        let name = name.strip_prefix("r#").unwrap_or(&name).to_string();
        let o = quote_spanned!(ty.span()=> <#ty as ::phurax::grpc::__wire::Oneof>);
        Ok(Self {
            encode: quote! { if let ::core::option::Option::Some(__v) = &self.#ident { #o::encode(__v, buf); } },
            len: quote! { self.#ident.as_ref().map_or(0, #o::encoded_len) },
            merge_arm: quote! {
                __tag if #o::TAGS.contains(&__tag) => #o::merge(&mut self.#ident, __tag, wire_type, buf, ctx)
                    .map_err(|mut __e| {
                        __e.push(#message, #name);
                        __e
                    }),
            },
            debug: quote!(.field(#name, &self.#ident)),
            default: quote!(#ident: ::core::option::Option::None),
            schema: quote! { __fields.extend(#o::fields(#name)); },
            oneof: Some(ty),
        })
    }

    fn new(field: &mut syn::Field, message: &str, tags: &mut BTreeSet<u32>) -> syn::Result<Self> {
        if !take_attrs(&mut field.attrs, &["oneof"]).is_empty() {
            return Self::oneof(field, message);
        }
        let ident = field.ident.clone().expect("named field");
        let tag = field_tag(field, tags)?;
        let shape = Shape::of(&field.ty)?;
        let element_ty = shape.element();
        element(element_ty)?;
        let name = ident.to_string();
        let name = name.strip_prefix("r#").unwrap_or(&name).to_string();
        let (encode, len, merge) = shape.wire(&ident, tag);
        let label = shape.label();
        let doc = opt_str(&doc_text(&field.attrs));
        Ok(Self {
            encode,
            len,
            merge_arm: quote! {
                #tag => (#merge).map_err(|mut __e| {
                    __e.push(#message, #name);
                    __e
                }),
            },
            debug: quote!(.field(#name, &self.#ident)),
            default: quote!(#ident: ::core::default::Default::default()),
            schema: quote! {
                __fields.push(::phurax::grpc::FieldSchema {
                    name: #name,
                    tag: #tag,
                    kind: <#element_ty as ::phurax::grpc::__wire::Value>::kind(),
                    label: ::phurax::grpc::Label::#label,
                    doc: #doc,
                    oneof: ::core::option::Option::None,
                });
            },
            oneof: None,
        })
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
    reject_derives(&st.attrs, "#[grpc_message]")?;
    let name = st.ident.clone();
    let name_str = name.to_string();
    let doc = opt_str(&doc_text(&st.attrs));
    let Fields::Named(named) = &mut st.fields else {
        let span = if st.fields.is_empty() {
            name.span()
        } else {
            st.fields.span()
        };
        return Err(syn::Error::new(
            span,
            format!(
                "#[grpc_message] goes on a struct with named fields; an empty message is `struct {name} {{}}`"
            ),
        ));
    };
    let mut tags = BTreeSet::new();
    let fields = named
        .named
        .iter_mut()
        .map(|f| FieldCode::new(f, &name_str, &mut tags))
        .collect::<syn::Result<Vec<_>>>()?;
    let encodes = fields.iter().map(|f| &f.encode);
    let lens = fields.iter().map(|f| &f.len);
    let arms = fields.iter().map(|f| &f.merge_arm);
    let debug = fields.iter().map(|f| &f.debug);
    let defaults = fields.iter().map(|f| &f.default);
    let schema_fields = fields.iter().map(|f| &f.schema);
    let w = quote!(::phurax::grpc::__wire);
    let prost = quote!(::phurax::__private::prost);
    // Field numbers of the oneofs must not collide with the message's own
    // or with each other: checked when the program is compiled.
    let own: Vec<u32> = tags.iter().copied().collect();
    let oneofs: Vec<&Type> = fields.iter().filter_map(|f| f.oneof.as_ref()).collect();
    let mut checks = Vec::new();
    for (i, a) in oneofs.iter().enumerate() {
        let msg = format!("a #[grpc_oneof] in `{name_str}` reuses a field number of the message");
        checks.push(quote_spanned! {a.span()=>
            const _: () = ::core::assert!(
                #w::disjoint(&[#(#own),*], <#a as #w::Oneof>::TAGS),
                #msg
            );
        });
        for b in &oneofs[i + 1..] {
            let msg = format!("two #[grpc_oneof] fields of `{name_str}` share a field number");
            checks.push(quote_spanned! {b.span()=>
                const _: () = ::core::assert!(
                    #w::disjoint(<#a as #w::Oneof>::TAGS, <#b as #w::Oneof>::TAGS),
                    #msg
                );
            });
        }
    }
    Ok(quote! {
        ::phurax::__grpc_item! { "#[grpc_message]";

        #st

        #(#checks)*

        impl ::core::default::Default for #name {
            fn default() -> Self {
                Self { #(#defaults),* }
            }
        }

        impl ::core::fmt::Debug for #name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.debug_struct(#name_str)#(#debug)*.finish()
            }
        }

        impl #prost::Message for #name {
            #[allow(unused_variables)]
            fn encode_raw(&self, buf: &mut impl #prost::bytes::BufMut) {
                #(#encodes)*
            }

            #[allow(unused_variables)]
            fn merge_field(
                &mut self,
                tag: u32,
                wire_type: #prost::encoding::WireType,
                buf: &mut impl #prost::bytes::Buf,
                ctx: #prost::encoding::DecodeContext,
            ) -> ::core::result::Result<(), #prost::DecodeError> {
                match tag {
                    #(#arms)*
                    _ => #prost::encoding::skip_field(wire_type, tag, buf, ctx),
                }
            }

            fn encoded_len(&self) -> usize {
                0 #(+ #lens)*
            }

            fn clear(&mut self) {
                *self = ::core::default::Default::default();
            }
        }

        impl #w::Value for #name {
            fn kind() -> ::phurax::grpc::FieldKind {
                #w::message_kind::<Self>()
            }
            fn is_default(&self) -> bool {
                false
            }
            fn skip_in_map(&self) -> bool {
                #prost::Message::encoded_len(self) == 0
            }
            fn encode(&self, tag: u32, buf: &mut impl #prost::bytes::BufMut) {
                #w::message_encode(self, tag, buf)
            }
            fn encoded_len(&self, tag: u32) -> usize {
                #w::message_encoded_len(self, tag)
            }
            fn merge(
                &mut self,
                wire_type: #prost::encoding::WireType,
                buf: &mut impl #prost::bytes::Buf,
                ctx: #prost::encoding::DecodeContext,
            ) -> ::core::result::Result<(), #prost::DecodeError> {
                #w::message_merge(self, wire_type, buf, ctx)
            }
            fn encode_repeated(values: &[Self], tag: u32, buf: &mut impl #prost::bytes::BufMut) {
                #w::message_encode_repeated(values, tag, buf)
            }
            fn encoded_len_repeated(values: &[Self], tag: u32) -> usize {
                #w::message_encoded_len_repeated(values, tag)
            }
            fn merge_repeated(
                values: &mut ::std::vec::Vec<Self>,
                wire_type: #prost::encoding::WireType,
                buf: &mut impl #prost::bytes::Buf,
                ctx: #prost::encoding::DecodeContext,
            ) -> ::core::result::Result<(), #prost::DecodeError> {
                #w::message_merge_repeated(values, wire_type, buf, ctx)
            }
        }

        impl ::phurax::grpc::ProtoMessage for #name {
            fn proto_schema() -> ::phurax::grpc::MessageSchema {
                ::phurax::grpc::MessageSchema {
                    name: #name_str,
                    doc: #doc,
                    fields: {
                        let mut __fields = ::std::vec::Vec::new();
                        #(#schema_fields)*
                        __fields
                    },
                }
            }
        }

        }
    })
}

/// `Debug` and `Default` come from the macro.
fn reject_derives(attrs: &[syn::Attribute], what: &str) -> syn::Result<()> {
    for attr in attrs {
        if !attr.path().is_ident("derive") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("Debug") || meta.path.is_ident("Default") {
                return Err(meta.error(format!(
                    "{what} already implements `Debug` and `Default`: remove them from #[derive]"
                )));
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// `OrderState` → `ORDER_STATE`.
fn screaming(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() && i > 0 {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
            if prev.is_lowercase() || prev.is_ascii_digit() || (prev.is_uppercase() && next_lower) {
                out.push('_');
            }
        }
        out.extend(c.to_uppercase());
    }
    out
}

pub fn expand_enum(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            attr.span(),
            "#[grpc_enum] takes no arguments",
        ));
    }
    let en: syn::ItemEnum = syn::parse2(item).map_err(|e| {
        syn::Error::new(
            e.span(),
            "#[grpc_enum] goes on an enum whose variants have numbers: `Pending = 0, Shipped = 1`",
        )
    })?;
    if !en.generics.params.is_empty() {
        return Err(syn::Error::new(
            en.generics.span(),
            "#[grpc_enum] does not support generic enums",
        ));
    }
    reject_derives(&en.attrs, "#[grpc_enum]")?;
    let name = en.ident.clone();
    let name_str = name.to_string();
    let prefix = screaming(&name_str);
    let doc = opt_str(&doc_text(&en.attrs));
    let mut numbers = BTreeSet::new();
    let variants = en
        .variants
        .iter()
        .map(|v| EnumVariant::parse(v, &prefix, &mut numbers))
        .collect::<syn::Result<Vec<_>>>()?;
    let Some(zero) = variants
        .iter()
        .find(|v| v.number == 0)
        .map(|v| v.ident.clone())
    else {
        return Err(syn::Error::new(
            name.span(),
            "a #[grpc_enum] needs a variant numbered 0, the value when the field is not set \
             (protobuf requires it): e.g. `Unspecified = 0`. Unknown numbers from newer clients \
             decode as it too",
        ));
    };
    let to_number = variants.iter().map(EnumVariant::number_arm);
    let from_number = variants.iter().map(EnumVariant::variant_arm);
    let debug = variants.iter().map(EnumVariant::name_arm);
    // The schema lists the value numbered 0 first: protobuf requires it.
    let mut ordered: Vec<&EnumVariant> = variants.iter().collect();
    ordered.sort_by_key(|v| v.number != 0);
    let values = ordered.into_iter().map(EnumVariant::schema);
    let w = quote!(::phurax::grpc::__wire);
    let prost = quote!(::phurax::__private::prost);
    Ok(quote! {
        ::phurax::__grpc_item! { "#[grpc_enum]";

        #en

        impl ::core::default::Default for #name {
            fn default() -> Self {
                Self::#zero
            }
        }

        impl ::core::fmt::Debug for #name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.write_str(match self { #(#debug)* })
            }
        }

        impl ::phurax::grpc::ProtoEnum for #name {
            fn number(&self) -> i32 {
                match self { #(#to_number)* }
            }
            fn from_number(number: i32) -> ::core::option::Option<Self> {
                match number {
                    #(#from_number)*
                    _ => ::core::option::Option::None,
                }
            }
            fn enum_schema() -> ::phurax::grpc::EnumSchema {
                ::phurax::grpc::EnumSchema {
                    name: #name_str,
                    doc: #doc,
                    values: ::std::vec![#(#values),*],
                }
            }
        }

        impl #w::Value for #name {
            fn kind() -> ::phurax::grpc::FieldKind {
                #w::enum_kind::<Self>()
            }
            fn is_default(&self) -> bool {
                ::phurax::grpc::ProtoEnum::number(self) == 0
            }
            fn encode(&self, tag: u32, buf: &mut impl #prost::bytes::BufMut) {
                #w::enum_encode(self, tag, buf)
            }
            fn encoded_len(&self, tag: u32) -> usize {
                #w::enum_encoded_len(self, tag)
            }
            fn merge(
                &mut self,
                wire_type: #prost::encoding::WireType,
                buf: &mut impl #prost::bytes::Buf,
                ctx: #prost::encoding::DecodeContext,
            ) -> ::core::result::Result<(), #prost::DecodeError> {
                #w::enum_merge(self, wire_type, buf, ctx)
            }
            fn encode_repeated(values: &[Self], tag: u32, buf: &mut impl #prost::bytes::BufMut) {
                #w::enum_encode_repeated(values, tag, buf)
            }
            fn encoded_len_repeated(values: &[Self], tag: u32) -> usize {
                #w::enum_encoded_len_repeated(values, tag)
            }
            fn merge_repeated(
                values: &mut ::std::vec::Vec<Self>,
                wire_type: #prost::encoding::WireType,
                buf: &mut impl #prost::bytes::Buf,
                ctx: #prost::encoding::DecodeContext,
            ) -> ::core::result::Result<(), #prost::DecodeError> {
                #w::enum_merge_repeated(values, wire_type, buf, ctx)
            }
        }

        }
    })
}

/// One variant of a `#[grpc_enum]`, checked.
struct EnumVariant {
    ident: syn::Ident,
    number: i32,
    /// `ORDER_STATE_SHIPPED`.
    proto_name: String,
    doc: Option<String>,
}

impl EnumVariant {
    /// A unit variant with its own integer literal; `numbers` collects them.
    fn parse(v: &syn::Variant, prefix: &str, numbers: &mut BTreeSet<i32>) -> syn::Result<Self> {
        let ident = &v.ident;
        if !matches!(v.fields, Fields::Unit) {
            return Err(syn::Error::new(
                v.fields.span(),
                "variants of a #[grpc_enum] carry no data: use a #[grpc_message] for data",
            ));
        }
        let Some((_, expr)) = &v.discriminant else {
            return Err(syn::Error::new(
                ident.span(),
                format!(
                    "variant `{ident}` has no number: write `{ident} = N`. Numbers are the wire contract \
                     of an enum; never change or reuse them"
                ),
            ));
        };
        let number = enum_number(expr).ok_or_else(|| {
            syn::Error::new(
                expr.span(),
                "the number of a #[grpc_enum] variant is an integer literal from -2147483648 to 2147483647",
            )
        })?;
        if !numbers.insert(number) {
            return Err(syn::Error::new(
                expr.span(),
                format!("number {number} is used twice"),
            ));
        }
        Ok(Self {
            ident: ident.clone(),
            number,
            proto_name: format!("{prefix}_{}", screaming(&ident.to_string())),
            doc: doc_text(&v.attrs),
        })
    }

    /// `Self::Shipped => 2,` for `ProtoEnum::number`.
    fn number_arm(&self) -> TokenStream {
        let (ident, number) = (&self.ident, self.number);
        quote!(Self::#ident => #number,)
    }

    /// `2 => Some(Self::Shipped),` for `ProtoEnum::from_number`.
    fn variant_arm(&self) -> TokenStream {
        let (ident, number) = (&self.ident, self.number);
        quote!(#number => ::core::option::Option::Some(Self::#ident),)
    }

    /// `Self::Shipped => "Shipped",` for `Debug`.
    fn name_arm(&self) -> TokenStream {
        let ident = &self.ident;
        let name = ident.to_string();
        quote!(Self::#ident => #name,)
    }

    fn schema(&self) -> TokenStream {
        let (name, number) = (&self.proto_name, self.number);
        let doc = opt_str(&self.doc);
        quote! {
            ::phurax::grpc::EnumValue { name: #name, number: #number, doc: #doc }
        }
    }
}

/// `3` or `-3` as an `i32`.
fn enum_number(expr: &syn::Expr) -> Option<i32> {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Int(i),
            ..
        }) => i.base10_parse::<i32>().ok(),
        syn::Expr::Unary(syn::ExprUnary {
            op: syn::UnOp::Neg(_),
            expr,
            ..
        }) => match &**expr {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Int(i),
                ..
            }) => i
                .base10_parse::<i64>()
                .ok()
                .and_then(|n| i32::try_from(-n).ok()),
            _ => None,
        },
        _ => None,
    }
}

/// `#[grpc_oneof]`: an enum whose variants each hold one field value.
pub fn expand_oneof(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            attr.span(),
            "#[grpc_oneof] takes no arguments",
        ));
    }
    let mut en: syn::ItemEnum = syn::parse2(item).map_err(|e| {
        syn::Error::new(
            e.span(),
            "#[grpc_oneof] goes on an enum whose variants hold one value: `#[tag(3)] Card(Card)`",
        )
    })?;
    if !en.generics.params.is_empty() {
        return Err(syn::Error::new(
            en.generics.span(),
            "#[grpc_oneof] does not support generic enums",
        ));
    }
    reject_derives(&en.attrs, "#[grpc_oneof]")?;
    if en.variants.is_empty() {
        return Err(syn::Error::new(
            en.ident.span(),
            "a #[grpc_oneof] needs at least one variant",
        ));
    }
    let name = en.ident.clone();
    let name_str = name.to_string();
    let mut tags = BTreeSet::new();
    let mut numbers = Vec::new();
    let mut encode = Vec::new();
    let mut len = Vec::new();
    let mut merge = Vec::new();
    let mut debug = Vec::new();
    let mut schema = Vec::new();
    let w = quote!(::phurax::grpc::__wire);
    let prost = quote!(::phurax::__private::prost);
    for v in en.variants.iter_mut() {
        let ident = v.ident.clone();
        let syn::Fields::Unnamed(fields) = &v.fields else {
            return Err(syn::Error::new(
                v.span(),
                format!("variant `{ident}` holds one value: `{ident}(Type)`"),
            ));
        };
        if fields.unnamed.len() != 1 {
            return Err(syn::Error::new(
                v.fields.span(),
                format!("variant `{ident}` holds exactly one value"),
            ));
        }
        let ty = fields.unnamed[0].ty.clone();
        let tag = tag_of(&mut v.attrs, &ident, &mut tags)?;
        match Shape::of(&ty)? {
            Shape::Single(_) => {}
            _ => {
                return Err(syn::Error::new(
                    ty.span(),
                    "a oneof variant holds one value: no Option, Vec (except Vec<u8>) or map \
                     (protobuf allows none in a oneof)",
                ));
            }
        }
        element(&ty)?;
        let field = screaming(&ident.to_string()).to_lowercase();
        let doc = opt_str(&doc_text(&v.attrs));
        numbers.push(tag);
        let value = quote_spanned!(ty.span()=> <#ty as #w::Value>);
        encode.push(quote! { Self::#ident(__v) => #value::encode(__v, #tag, buf), });
        len.push(quote! { Self::#ident(__v) => #value::encoded_len(__v, #tag), });
        merge.push(quote! {
            #tag => match field {
                ::core::option::Option::Some(Self::#ident(__v)) => #value::merge(__v, wire_type, buf, ctx),
                _ => {
                    let mut __v: #ty = ::core::default::Default::default();
                    #value::merge(&mut __v, wire_type, buf, ctx)?;
                    *field = ::core::option::Option::Some(Self::#ident(__v));
                    ::core::result::Result::Ok(())
                }
            },
        });
        debug.push(quote! { Self::#ident(__v) => f.debug_tuple(::core::stringify!(#ident)).field(__v).finish(), });
        schema.push(quote! {
            ::phurax::grpc::FieldSchema {
                name: #field,
                tag: #tag,
                kind: #value::kind(),
                label: ::phurax::grpc::Label::Single,
                doc: #doc,
                oneof: ::core::option::Option::Some(group),
            }
        });
    }
    let _ = name_str;
    Ok(quote! {
        ::phurax::__grpc_item! { "#[grpc_oneof]";

        #en

        impl ::core::fmt::Debug for #name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                match self { #(#debug)* }
            }
        }

        impl #w::Oneof for #name {
            const TAGS: &'static [u32] = &[#(#numbers),*];

            fn encode(&self, buf: &mut impl #prost::bytes::BufMut) {
                match self { #(#encode)* }
            }

            fn encoded_len(&self) -> usize {
                match self { #(#len)* }
            }

            fn merge(
                field: &mut ::core::option::Option<Self>,
                tag: u32,
                wire_type: #prost::encoding::WireType,
                buf: &mut impl #prost::bytes::Buf,
                ctx: #prost::encoding::DecodeContext,
            ) -> ::core::result::Result<(), #prost::DecodeError> {
                match tag {
                    #(#merge)*
                    _ => #prost::encoding::skip_field(wire_type, tag, buf, ctx),
                }
            }

            fn fields(group: &'static str) -> ::std::vec::Vec<::phurax::grpc::FieldSchema> {
                ::std::vec![#(#schema),*]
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

    #[test]
    fn enum_value_names() {
        assert_eq!(screaming("OrderState"), "ORDER_STATE");
        assert_eq!(screaming("HTTPServer"), "HTTP_SERVER");
        assert_eq!(screaming("V2Api"), "V2_API");
        assert_eq!(screaming("Shipped"), "SHIPPED");
        let n = |s: &str| enum_number(&syn::parse_str(s).unwrap());
        assert_eq!(
            (n("0"), n("-3"), n("2147483647"), n("-2147483648")),
            (Some(0), Some(-3), Some(i32::MAX), Some(i32::MIN))
        );
        assert_eq!((n("2147483648"), n("1 + 1"), n("X")), (None, None, None));
    }
}
