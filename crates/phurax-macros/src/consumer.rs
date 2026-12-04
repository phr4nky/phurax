//! `#[consumer]` on an impl block, `#[incoming("topic")]` on its methods.

use proc_macro2::TokenStream;
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{FnArg, ImplItem, ItemImpl, LitStr, Meta, ReturnType, Token, Type};

use crate::util::{last_ident, private, take_attrs};

/// Same rule as `phurax_messaging::valid_topic`, checked at compile time.
fn valid_topic(topic: &str) -> bool {
    !topic.is_empty()
        && topic.len() <= 249
        && !topic.starts_with('.')
        && !topic.ends_with('.')
        && !topic.contains("..")
        && topic
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

struct Incoming {
    topic: LitStr,
    group: Option<LitStr>,
}

fn parse_incoming(attr: &syn::Attribute) -> syn::Result<Incoming> {
    let Meta::List(list) = &attr.meta else {
        return Err(syn::Error::new(
            attr.span(),
            "#[incoming] needs a topic: #[incoming(\"orders.placed\")]",
        ));
    };
    let mut topic = None;
    let mut group = None;
    list.parse_args_with(|input: syn::parse::ParseStream| {
        topic = Some(input.parse::<LitStr>()?);
        while input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            let key: syn::Ident = input.parse()?;
            input.parse::<Token![=]>()?;
            let value: LitStr = input.parse()?;
            if key == "group" {
                group = Some(value);
            } else {
                return Err(syn::Error::new(
                    key.span(),
                    "unknown #[incoming] option; supported: group = \"name\"",
                ));
            }
        }
        Ok(())
    })?;
    let topic = topic.expect("parsed above");
    if !valid_topic(&topic.value()) {
        return Err(syn::Error::new(
            topic.span(),
            "invalid topic: use letters, digits, `.`, `_` and `-` (no wildcards, no empty segments)",
        ));
    }
    if let Some(g) = &group
        && (g.value().is_empty()
            || !g
                .value()
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)))
    {
        return Err(syn::Error::new(
            g.span(),
            "invalid group: use letters, digits, `.`, `_` and `-`",
        ));
    }
    Ok(Incoming { topic, group })
}

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            attr.span(),
            "#[consumer] takes no arguments; put topics on the methods: #[incoming(\"topic\")]",
        ));
    }
    let mut imp: ItemImpl = syn::parse2(item)?;
    let self_ty = imp.self_ty.clone();
    let type_name = last_ident(&self_ty).unwrap_or_else(|| "Consumer".into());
    let p = private();
    let mut registrations = Vec::new();

    for item in &mut imp.items {
        let ImplItem::Fn(method) = item else { continue };
        let attrs = take_attrs(&mut method.attrs, &["incoming"]);
        let Some(attr) = attrs.first() else { continue };
        if attrs.len() > 1 {
            return Err(syn::Error::new(
                attrs[1].span(),
                "one #[incoming] per method; write one method per topic",
            ));
        }
        let incoming = parse_incoming(attr)?;
        let sig = &method.sig;
        let name = &sig.ident;
        if sig.asyncness.is_none() {
            return Err(syn::Error::new(
                sig.fn_token.span(),
                "consumer methods must be `async fn`",
            ));
        }
        let mut inputs = sig.inputs.iter();
        match inputs.next() {
            Some(FnArg::Receiver(r))
                if matches!(r.kind, syn::ReceiverKind::Reference(_, _, None))
                    && r.mutability.is_none() => {}
            _ => {
                return Err(syn::Error::new(
                    sig.ident.span(),
                    "consumer methods take `&self` and the message: async fn on_order(&self, order: Order) -> Result<()>",
                ));
            }
        }
        let payload_ty: Type = match (inputs.next(), inputs.next()) {
            (Some(FnArg::Typed(pt)), None) => (*pt.ty).clone(),
            _ => {
                return Err(syn::Error::new(
                    sig.inputs.span(),
                    "consumer methods take exactly one message parameter after `&self`",
                ));
            }
        };
        if matches!(sig.output, ReturnType::Default) {
            return Err(syn::Error::new(
                sig.ident.span(),
                "consumer methods return `Result<()>`, so a failure can go to the dead-letter topic",
            ));
        }
        let topic = &incoming.topic;
        let group = match &incoming.group {
            Some(g) => quote!(::core::option::Option::Some(#g)),
            None => quote!(::core::option::Option::None),
        };
        let build_fn = format_ident!("__phurax_consumer_{}", name);
        let handler_name = format!("{type_name}::{name}");
        let span = method.sig.ident.span();
        registrations.push(quote_spanned! {span=>
            #[allow(non_snake_case)]
            fn #build_fn(
                __c: &::std::sync::Arc<::phurax::core::Container>,
            ) -> ::phurax::core::BoxFuture<'_, ::phurax::Result<::phurax::messaging::Handler>> {
                ::std::boxed::Box::pin(async move {
                    let __this = __c.get::<#self_ty>().await?;
                    ::std::result::Result::Ok(::phurax::messaging::Handler::json(
                        move |__msg: #payload_ty| {
                            let __this = ::std::sync::Arc::clone(&__this);
                            async move { __this.#name(__msg).await }
                        },
                    ))
                })
            }
            #p::inventory::submit! {
                ::phurax::messaging::ConsumerRegistration {
                    topic: #topic,
                    group: #group,
                    handler: #handler_name,
                    build: #build_fn,
                }
            }
        });
    }

    if registrations.is_empty() {
        return Err(syn::Error::new(
            imp.self_ty.span(),
            "#[consumer] impl block without #[incoming(\"topic\")] methods",
        ));
    }

    Ok(quote! {
        #imp
        ::phurax::__messaging_required!();
        const _: () = {
            #(#registrations)*
        };
    })
}
