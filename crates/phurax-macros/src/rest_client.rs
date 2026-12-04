//! `#[rest_client("name")]` on a unit struct: an injectable handle to the
//! client configured under `[rest_clients.<name>]`.

use proc_macro2::TokenStream;
use quote::quote;
use syn::spanned::Spanned;
use syn::{Fields, ItemStruct, LitStr};

use crate::util::private;

pub fn expand(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let name: LitStr = syn::parse2(attr).map_err(|e| {
        syn::Error::new(
            e.span(),
            "#[rest_client] needs the client's name: #[rest_client(\"payments\")] reads [rest_clients.payments]",
        )
    })?;
    let n = name.value();
    if n.is_empty()
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(syn::Error::new(
            name.span(),
            "client names use letters, digits, `_` and `-` (they are config keys)",
        ));
    }
    let s: ItemStruct = syn::parse2(item)?;
    if !matches!(s.fields, Fields::Unit) || !s.generics.params.is_empty() {
        return Err(syn::Error::new(
            s.span(),
            "#[rest_client] goes on a unit struct: `pub struct PaymentsApi;`",
        ));
    }
    let ItemStruct {
        attrs, vis, ident, ..
    } = &s;
    let p = private();
    Ok(quote! {
        #(#attrs)*
        #[derive(Clone)]
        #vis struct #ident(::phurax::rest::RestClient);

        impl ::core::ops::Deref for #ident {
            type Target = ::phurax::rest::RestClient;
            fn deref(&self) -> &::phurax::rest::RestClient {
                &self.0
            }
        }

        impl ::phurax::core::Component for #ident {
            fn build(
                c: &::phurax::core::Container,
            ) -> ::phurax::core::BoxFuture<'_, ::phurax::Result<Self>> {
                ::std::boxed::Box::pin(async move {
                    let clients = c.get::<::phurax::rest::RestClients>().await?;
                    ::std::result::Result::Ok(Self(clients.client(#name)?))
                })
            }
        }

        #p::inventory::submit! {
            ::phurax::core::ComponentRegistration {
                type_name: ::core::concat!(::core::module_path!(), "::", ::core::stringify!(#ident)),
                init: |c| ::std::boxed::Box::pin(async move {
                    c.get::<#ident>().await.map(|_| ())
                }),
            }
        }
    })
}
