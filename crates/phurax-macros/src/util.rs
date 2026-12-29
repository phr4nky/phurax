use proc_macro2::TokenStream;
use quote::quote;
use syn::{Attribute, GenericArgument, PathArguments, Type};

/// Removes and returns all attributes whose path is one of `names`.
pub fn take_attrs(attrs: &mut Vec<Attribute>, names: &[&str]) -> Vec<Attribute> {
    let mut taken = Vec::new();
    attrs.retain(|a| {
        if names.iter().any(|n| a.path().is_ident(n)) {
            taken.push(a.clone());
            false
        } else {
            true
        }
    });
    taken
}

/// The last path segment of a type, e.g. `Json` for `phurax_http::Json<T>`.
pub fn last_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(r) => last_ident(&r.elem),
        Type::Paren(p) => last_ident(&p.elem),
        Type::Group(g) => last_ident(&g.elem),
        _ => None,
    }
}

/// The first generic type argument of the last path segment: `T` in `Json<T>`.
pub fn first_generic(ty: &Type) -> Option<&Type> {
    let Type::Path(p) = ty else { return None };
    let seg = p.path.segments.last()?;
    let PathArguments::AngleBracketed(args) = &seg.arguments else {
        return None;
    };
    args.args.iter().find_map(|a| match a {
        GenericArgument::Type(t) => Some(t),
        _ => None,
    })
}

/// A type as written, without spaces: `Vec<UserView>`.
pub fn written(ty: &Type) -> String {
    quote!(#ty).to_string().replace(' ', "")
}

pub fn is_unit(ty: &Type) -> bool {
    matches!(ty, Type::Tuple(t) if t.elems.is_empty())
}

/// `::phurax::__private`
pub fn private() -> TokenStream {
    quote!(::phurax::__private)
}
