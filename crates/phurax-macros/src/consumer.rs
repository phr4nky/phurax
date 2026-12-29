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
    idempotent: bool,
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
    let mut idempotent = false;
    list.parse_args_with(|input: syn::parse::ParseStream| {
        topic = Some(input.parse::<LitStr>()?);
        while input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            let key: syn::Ident = input.parse()?;
            if key == "idempotent" && !input.peek(Token![=]) {
                idempotent = true;
                continue;
            }
            if key != "group" {
                return Err(syn::Error::new(
                    key.span(),
                    "unknown #[incoming] option; supported: group = \"name\", idempotent",
                ));
            }
            input.parse::<Token![=]>()?;
            group = Some(input.parse::<LitStr>()?);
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
    Ok(Incoming {
        topic,
        group,
        idempotent,
    })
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
        let (payload_ty, wants_id): (Type, bool) = match (
            inputs.next(),
            inputs.next(),
            inputs.next(),
        ) {
            (Some(FnArg::Typed(pt)), None, None) => ((*pt.ty).clone(), false),
            (Some(FnArg::Typed(pt)), Some(FnArg::Typed(id)), None)
                if last_ident(&id.ty).as_deref() == Some("MessageId") =>
            {
                ((*pt.ty).clone(), true)
            }
            _ => {
                return Err(syn::Error::new(
                    sig.inputs.span(),
                    "consumer methods take the message after `&self`, optionally followed by its `MessageId`: async fn on_order(&self, order: Order, id: MessageId)",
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
        let call = if wants_id {
            quote!(__this.#name(__msg, ::core::clone::Clone::clone(&__id)))
        } else {
            quote!(__this.#name(__msg))
        };
        // `#[derive(Validate)]` rules of the message type, as for REST
        // bodies: a message that breaks them goes to the dead-letter topic
        // and never reaches the method (nor the idempotency record).
        let validate = quote! {
            {
                #[allow(unused_imports)]
                use ::phurax::core::validate::{ViaNothing as _, ViaValidate as _};
                (&&::phurax::core::validate::Probe(&__msg)).__phurax_validate()?;
            }
        };
        // Dedupe records are kept per module, type, method and topic:
        // same-named consumers elsewhere do not share them.
        let record_suffix = format!("::{handler_name}@{}", topic.value());
        let record_name = quote!(::core::concat!(::core::module_path!(), #record_suffix));
        let handler = if incoming.idempotent {
            // Expands to the handler only where `phurax::idempotency` exists;
            // elsewhere to one error that says what is missing.
            quote! {
                ::phurax::__idempotency_required! {
                    let __processed = __c.get::<::phurax::idempotency::Processed>().await?;
                    ::std::result::Result::Ok(::phurax::messaging::Handler::json_with_id(
                        move |__msg: #payload_ty, __id: ::phurax::messaging::MessageId| {
                            let __this = ::std::sync::Arc::clone(&__this);
                            let __processed = ::std::sync::Arc::clone(&__processed);
                            async move {
                                #validate
                                __processed.run(#record_name, &__id, #call).await
                            }
                        },
                    ))
                }
            }
        } else {
            quote! {
                ::std::result::Result::Ok(::phurax::messaging::Handler::json_with_id(
                    move |__msg: #payload_ty, __id: ::phurax::messaging::MessageId| {
                        let __this = ::std::sync::Arc::clone(&__this);
                        async move {
                            #validate
                            #call.await
                        }
                    },
                ))
            }
        };
        let span = method.sig.ident.span();
        registrations.push(quote_spanned! {span=>
            #[allow(non_snake_case)]
            fn #build_fn(
                __c: &::std::sync::Arc<::phurax::core::Container>,
            ) -> ::phurax::core::BoxFuture<'_, ::phurax::Result<::phurax::messaging::Handler>> {
                ::std::boxed::Box::pin(async move {
                    let __this = __c.get::<#self_ty>().await?;
                    #handler
                })
            }
            #p::inventory::submit! {
                ::phurax::messaging::ConsumerRegistration {
                    topic: #topic,
                    group: #group,
                    handler: #handler_name,
                    payload: ::core::stringify!(#payload_ty),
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

#[cfg(test)]
mod tests {
    /// Dedupe records of `#[incoming(…, idempotent)]` are kept per module,
    /// type, method and topic: same-named consumers in other modules or on
    /// other topics do not share them.
    #[test]
    fn idempotency_records_name_the_module_and_the_topic() {
        let consumer = quote::quote! {
            impl Handler {
                #[incoming("orders.a", idempotent)]
                async fn on_event(&self, e: Event) -> Result<()> { Ok(()) }
            }
        };
        let out = super::expand(Default::default(), consumer)
            .unwrap()
            .to_string()
            .replace(' ', "");
        let run = out
            .split("__processed.run(")
            .nth(1)
            .expect("an idempotent handler")
            .split(",&__id")
            .next()
            .unwrap()
            .to_string();
        assert!(run.contains("module_path!()"), "{run}");
        assert!(run.contains("\"::Handler::on_event@orders.a\""), "{run}");
        // Logs and the Dev UI keep the short name.
        assert!(out.contains("handler:\"Handler::on_event\""), "{out}");
    }
}
