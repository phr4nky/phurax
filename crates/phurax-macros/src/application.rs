use proc_macro2::TokenStream;
use quote::quote;
use syn::{ItemFn, spanned::Spanned};

pub fn expand(attr: TokenStream, item: TokenStream, is_test: bool) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            attr.span(),
            "this attribute takes no arguments",
        ));
    }
    let mut f: ItemFn = syn::parse2(item)?;
    if f.sig.asyncness.take().is_none() {
        return Err(syn::Error::new(
            f.sig.fn_token.span,
            "the function must be `async`",
        ));
    }
    let body = &f.block;
    let attrs = &f.attrs;
    let vis = &f.vis;
    let sig = &f.sig;
    let p = crate::util::private();
    let test_attr = if is_test {
        quote!(#[::core::prelude::v1::test])
    } else {
        quote!()
    };
    let runtime = if is_test {
        quote!(#p::tokio::runtime::Builder::new_current_thread())
    } else {
        quote!(#p::tokio::runtime::Builder::new_multi_thread())
    };
    Ok(quote! {
        #test_attr
        #(#attrs)*
        #vis #sig {
            #runtime
                .enable_all()
                .build()
                .expect("failed to start the Tokio runtime")
                .block_on(async move #body)
        }
    })
}
