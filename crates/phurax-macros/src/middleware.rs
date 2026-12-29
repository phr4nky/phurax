//! `#[middleware]` on `impl Middleware for Type`.

use proc_macro2::TokenStream;
use quote::quote;
use syn::spanned::Spanned;
use syn::{FnArg, ImplItem, ItemImpl, LitInt, Pat};

use crate::util::{last_ident, private};

struct Options {
    global: bool,
    order: i32,
}

fn parse_options(attr: TokenStream) -> syn::Result<Options> {
    let mut opts = Options {
        global: false,
        order: 0,
    };
    let usage = "use #[middleware], #[middleware(global)] or #[middleware(global, order = 10)]";
    let parser = syn::meta::parser(|meta| {
        if meta.path.is_ident("global") {
            opts.global = true;
            Ok(())
        } else if meta.path.is_ident("order") {
            let lit: LitInt = meta.value()?.parse()?;
            opts.order = lit.base10_parse()?;
            Ok(())
        } else {
            Err(meta.error(usage))
        }
    });
    syn::parse::Parser::parse2(parser, attr)?;
    if !opts.global && opts.order != 0 {
        return Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "`order` sorts global middleware: add `global`, or remove `order` and choose the \
             order with #[with(A, B)]",
        ));
    }
    Ok(opts)
}

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let opts = parse_options(attr)?;
    let mut imp: ItemImpl = syn::parse2(item)?;
    let usage = "#[middleware] goes on `impl Middleware for YourService { async fn handle(&self, \
                 req: Request, next: Next) -> Result<Response> { … } }`";
    match &imp.trait_ {
        Some((path, _))
            if path
                .segments
                .last()
                .is_some_and(|s| s.ident == "Middleware") => {}
        _ => return Err(syn::Error::new(imp.self_ty.span(), usage)),
    }
    if !imp.generics.params.is_empty() {
        return Err(syn::Error::new(
            imp.generics.span(),
            "#[middleware] does not support generic types",
        ));
    }
    let mut found = false;
    for item in imp.items.iter_mut() {
        let ImplItem::Fn(f) = item else {
            return Err(syn::Error::new(item.span(), usage));
        };
        if f.sig.ident != "handle" {
            return Err(syn::Error::new(f.sig.ident.span(), usage));
        }
        if f.sig.asyncness.is_none() {
            return Err(syn::Error::new(
                f.sig.fn_token.span,
                "`handle` must be `async fn handle(&self, req: Request, next: Next) -> Result<Response>`",
            ));
        }
        let mut names = Vec::new();
        for (i, arg) in f.sig.inputs.iter().enumerate() {
            match (i, arg) {
                (0, FnArg::Receiver(r))
                    if matches!(r.kind, syn::ReceiverKind::Reference(_, _, None)) => {}
                (1 | 2, FnArg::Typed(t)) => match &*t.pat {
                    Pat::Ident(p) => names.push((p.ident.clone(), p.mutability, (*t.ty).clone())),
                    Pat::Wild(_) => names.push((
                        syn::Ident::new(&format!("__unused{i}"), t.pat.span()),
                        None,
                        (*t.ty).clone(),
                    )),
                    other => {
                        return Err(syn::Error::new(
                            other.span(),
                            "use a plain name for the parameters of `handle`",
                        ));
                    }
                },
                _ => {
                    return Err(syn::Error::new(
                        arg.span(),
                        "`handle` takes `&self, req: Request, next: Next`",
                    ));
                }
            }
        }
        if names.len() != 2 {
            return Err(syn::Error::new(
                f.sig.inputs.span(),
                "`handle` takes `&self, req: Request, next: Next`",
            ));
        }
        let body = &f.block;
        let output = match &f.sig.output {
            syn::ReturnType::Type(_, ty) => quote!(#ty),
            syn::ReturnType::Default => {
                return Err(syn::Error::new(
                    f.sig.ident.span(),
                    "`handle` returns `Result<Response>`",
                ));
            }
        };
        let (req, req_mut, req_ty) = &names[0];
        let (next, next_mut, next_ty) = &names[1];
        let attrs = &f.attrs;
        let new: syn::ImplItemFn = syn::parse_quote_spanned! {f.span()=>
            #(#attrs)*
            fn handle<'__phurax>(
                &'__phurax self,
                #req: #req_ty,
                #next: #next_ty,
            ) -> ::phurax::core::BoxFuture<'__phurax, #output> {
                ::std::boxed::Box::pin(async move {
                    #[allow(unused_mut)]
                    let #req_mut #req = #req;
                    #[allow(unused_mut)]
                    let #next_mut #next = #next;
                    let __result: #output = #body;
                    __result
                })
            }
        };
        *f = new;
        found = true;
    }
    if !found {
        return Err(syn::Error::new(imp.self_ty.span(), usage));
    }

    let self_ty = &imp.self_ty;
    let name = last_ident(self_ty).unwrap_or_else(|| "Middleware".into());
    let order = opts.order;
    let p = private();
    let register = if opts.global {
        quote! {
            #p::inventory::submit! {
                ::phurax::middleware::MiddlewareRegistration {
                    name: #name,
                    order: #order,
                    build: |c| ::std::boxed::Box::pin(async move {
                        let m: ::std::sync::Arc<dyn ::phurax::middleware::Middleware> =
                            c.get::<#self_ty>().await?;
                        ::std::result::Result::Ok(m)
                    }),
                }
            }
        }
    } else {
        quote!()
    };
    Ok(quote! {
        #imp
        #register
    })
}
