//! `#[tasks]` on an impl block; `#[task]` on its methods: durable
//! background tasks, recorded in a transaction and run afterwards.

use proc_macro2::TokenStream;
use quote::{format_ident, quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{FnArg, ImplItem, ItemImpl, LitStr, Meta, ReturnType, Token};

use crate::util::{last_ident, private, take_attrs};

fn parse_name(attr: &syn::Attribute) -> syn::Result<Option<LitStr>> {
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
                    "unknown #[task] option; supported: name = \"…\"",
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

/// 1 to 64 ASCII letters, digits, `_`, `-` or `.`: the name is stored with
/// every recorded task.
fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            attr.span(),
            "#[tasks] takes no arguments; mark the methods with #[task]",
        ));
    }
    let mut imp: ItemImpl = syn::parse2(item)?;
    let self_ty = imp.self_ty.clone();
    let type_name = last_ident(&self_ty).unwrap_or_else(|| "Tasks".into());
    let p = private();
    let mut registrations = Vec::new();

    for item in &mut imp.items {
        let ImplItem::Fn(method) = item else { continue };
        let attrs = take_attrs(&mut method.attrs, &["task"]);
        let Some(attr) = attrs.first() else { continue };
        let explicit = parse_name(attr)?;
        let sig = &method.sig;
        let ident = &sig.ident;
        let name = explicit
            .as_ref()
            .map(LitStr::value)
            .unwrap_or_else(|| ident.to_string().trim_start_matches("r#").to_string());
        if !valid_name(&name) {
            return Err(syn::Error::new(
                explicit.as_ref().map_or(ident.span(), LitStr::span),
                "task names have 1–64 characters: letters, digits, `_`, `-`, `.`",
            ));
        }
        if sig.asyncness.is_none() {
            return Err(syn::Error::new(
                sig.fn_token.span(),
                "#[task] methods must be `async fn`",
            ));
        }
        if matches!(sig.output, ReturnType::Default) {
            return Err(syn::Error::new(
                ident.span(),
                "#[task] methods return `Result<()>`: an error runs the task again later",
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
                    "#[task] methods take `&self`",
                ));
            }
        }
        let arg_ty = match (inputs.next(), inputs.next()) {
            (Some(FnArg::Typed(pt)), None) => pt.ty.clone(),
            _ => {
                return Err(syn::Error::new(
                    sig.inputs.span(),
                    "a #[task] takes one argument, a struct of this crate with \
                     #[derive(Serialize, Deserialize)]: it names the task and is stored until \
                     the task runs (no secrets or tokens in it)",
                ));
            }
        };
        let build_fn = format_ident!("__phurax_task_build_{}", ident);
        let handler = format!("{type_name}::{ident}");
        let span = ident.span();
        registrations.push(quote_spanned! {span=>
            impl ::phurax::tasks::Task for #arg_ty {
                const NAME: &'static str = #name;
            }
            #[allow(non_snake_case)]
            fn #build_fn(
                __c: &::std::sync::Arc<::phurax::core::Container>,
            ) -> ::phurax::core::BoxFuture<'_, ::phurax::Result<::phurax::tasks::TaskFn>> {
                ::std::boxed::Box::pin(async move {
                    let __this = __c.get::<#self_ty>().await?;
                    ::std::result::Result::Ok(::phurax::tasks::TaskFn::new(
                        move |__payload: ::std::vec::Vec<u8>| {
                            let __this = ::std::sync::Arc::clone(&__this);
                            async move {
                                let __task: #arg_ty =
                                    ::phurax::tasks::__private::decode(#name, &__payload)?;
                                __this.#ident(__task).await
                            }
                        },
                    ))
                })
            }
            #p::inventory::submit! {
                ::phurax::tasks::TaskRegistration {
                    name: #name,
                    handler: #handler,
                    build: #build_fn,
                }
            }
        });
    }
    if registrations.is_empty() {
        return Err(syn::Error::new(
            imp.self_ty.span(),
            "#[tasks] impl block without #[task] methods",
        ));
    }
    Ok(quote! {
        #imp
        ::phurax::__tasks_required!();
        const _: () = {
            #(#registrations)*
        };
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_argument_and_a_result() {
        let two = quote::quote! {
            impl Billing {
                #[task]
                async fn send(&self, a: A, b: B) -> Result<()> { Ok(()) }
            }
        };
        let err = super::expand(Default::default(), two).unwrap_err();
        assert!(err.to_string().contains("one argument"), "{err}");
        let ok = quote::quote! {
            impl Billing {
                #[task(name = "invoice.send")]
                async fn send(&self, job: SendInvoice) -> Result<()> { Ok(()) }
            }
        };
        let out = super::expand(Default::default(), ok).unwrap().to_string();
        assert!(out.contains("\"invoice.send\""), "{out}");
        assert!(out.contains("Task for SendInvoice"), "{out}");
        assert!(!super::valid_name("a b") && super::valid_name("a.b-c_d"));
    }
}
