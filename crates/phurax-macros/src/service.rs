use proc_macro2::TokenStream;
use quote::{quote, quote_spanned};
use syn::spanned::Spanned;
use syn::{Fields, ItemStruct, LitStr, Meta, Type};

use crate::util::{first_generic, last_ident, private, take_attrs};

/// Registers the component for eager startup initialisation.
fn registration(ident: &syn::Ident, generics: &syn::Generics) -> TokenStream {
    if !generics.params.is_empty() {
        return quote!();
    }
    let p = private();
    quote! {
        #p::inventory::submit! {
            ::phurax::core::ComponentRegistration {
                type_name: ::core::concat!(::core::module_path!(), "::", ::core::stringify!(#ident)),
                init: |c| ::std::boxed::Box::pin(async move {
                    c.get::<#ident>().await.map(|_| ())
                }),
            }
        }
    }
}

pub fn expand_service(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    if !attr.is_empty() {
        return Err(syn::Error::new(
            attr.span(),
            "#[service] takes no arguments",
        ));
    }
    let mut s: ItemStruct = syn::parse2(item)?;
    let mut inits = Vec::new();
    let is_tuple = matches!(s.fields, Fields::Unnamed(_));
    for (i, field) in s.fields.iter_mut().enumerate() {
        let inject = take_attrs(&mut field.attrs, &["inject"]);
        let config = take_attrs(&mut field.attrs, &["config"]);
        let span = field.span();
        let value = if let Some(a) = inject.first() {
            if !config.is_empty() {
                return Err(syn::Error::new(
                    a.span(),
                    "a field is either #[inject] or #[config], not both",
                ));
            }
            // `T` becomes `Arc<T>`; an explicit `Arc<T>` stays as it is.
            let inner = if last_ident(&field.ty).as_deref() == Some("Arc") {
                first_generic(&field.ty)
                    .cloned()
                    .unwrap_or_else(|| field.ty.clone())
            } else {
                let ty = field.ty.clone();
                field.ty = syn::parse_quote_spanned!(span=> ::std::sync::Arc<#ty>);
                ty
            };
            quote_spanned!(span=> c.get::<#inner>().await?)
        } else if let Some(a) = config.first() {
            let key: LitStr = match &a.meta {
                Meta::List(l) => syn::parse2(l.tokens.clone())?,
                _ => return Err(syn::Error::new(a.span(), "use #[config(\"key\")]")),
            };
            let ty = &field.ty;
            if last_ident(ty).as_deref() == Some("Option") {
                quote_spanned!(span=> c.config().get_opt(#key)?)
            } else {
                quote_spanned!(span=> c.config().get::<#ty>(#key)?)
            }
        } else {
            let ty: &Type = &field.ty;
            quote_spanned!(span=> <#ty as ::core::default::Default>::default())
        };
        match &field.ident {
            Some(id) => inits.push(quote!(#id: #value)),
            None => {
                let idx = syn::Index::from(i);
                inits.push(quote!(#idx: #value))
            }
        }
    }
    let ident = &s.ident;
    let (impl_g, ty_g, where_g) = s.generics.split_for_impl();
    let ctor = match &s.fields {
        Fields::Unit => quote!(#ident),
        _ if is_tuple => quote!(#ident { #(#inits),* }),
        _ => quote!(#ident { #(#inits),* }),
    };
    let reg = registration(ident, &s.generics);
    Ok(quote! {
        #s
        impl #impl_g ::phurax::core::Component for #ident #ty_g #where_g {
            fn build(c: &::phurax::core::Container)
                -> ::phurax::core::BoxFuture<'_, ::phurax::Result<Self>>
            {
                ::std::boxed::Box::pin(async move {
                    ::std::result::Result::Ok(#ctor)
                })
            }
        }
        #reg
    })
}

pub fn expand_config(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let prefix: LitStr = if attr.is_empty() {
        LitStr::new("", proc_macro2::Span::call_site())
    } else if let Ok(l) = syn::parse2::<LitStr>(attr.clone()) {
        l
    } else {
        let nv: syn::MetaNameValue = syn::parse2(attr)?;
        if !nv.path.is_ident("prefix") {
            return Err(syn::Error::new(
                nv.path.span(),
                "use #[config(\"prefix\")] or #[config(prefix = \"…\")]",
            ));
        }
        match nv.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) => s,
            other => return Err(syn::Error::new(other.span(), "expected a string")),
        }
    };
    let s: ItemStruct = syn::parse2(item)?;
    let ident = &s.ident;
    let p = private();
    let serde_path = LitStr::new("::phurax::__private::serde", proc_macro2::Span::call_site());
    let reg = registration(ident, &s.generics);
    Ok(quote! {
        #[derive(#p::serde::Deserialize)]
        #[serde(crate = #serde_path)]
        #s
        impl ::phurax::core::Component for #ident {
            fn build(c: &::phurax::core::Container)
                -> ::phurax::core::BoxFuture<'_, ::phurax::Result<Self>>
            {
                ::std::boxed::Box::pin(async move { c.config().get_section::<Self>(#prefix) })
            }
        }
        #reg
    })
}
