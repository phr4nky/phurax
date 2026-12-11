//! `#[derive(Classified)]`: fields with personal, sensitive or secret data,
//! marked `#[data(…)]`. Generates the `Classified` metadata, a `Debug` that
//! prints `[personal]` (…) instead of their values, and the registration for
//! OpenAPI and the data map.

use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::spanned::Spanned;
use syn::{Data, DeriveInput, Fields, LitStr};

use crate::util::{private, written};
use crate::validate::rename;

const USAGE: &str = "use #[data(personal)], #[data(sensitive)] or #[data(secret)], with optional \
                     `subject`, `encrypted`, `purpose = \"…\"` and `retention = \"30d\"`";

/// A positive number with `d`, `w`, `m` or `y` (same rule as
/// `phurax::data::valid_retention`).
fn valid_retention(s: &str) -> bool {
    let Some(unit) = s.chars().last() else {
        return false;
    };
    let digits = &s[..s.len() - unit.len_utf8()];
    matches!(unit, 'd' | 'w' | 'm' | 'y')
        && !digits.is_empty()
        && digits.len() <= 5
        && digits.chars().all(|c| c.is_ascii_digit())
        && digits.parse::<u32>().is_ok_and(|n| n > 0)
}

fn retention(lit: LitStr) -> syn::Result<String> {
    let v = lit.value();
    if !valid_retention(&v) {
        return Err(syn::Error::new(
            lit.span(),
            format!(
                "retention `{v}` is not a period: a number with d (days), w (weeks), m (months) \
                 or y (years), e.g. retention = \"30d\" or retention = \"7y\""
            ),
        ));
    }
    Ok(v)
}

fn purpose(lit: LitStr) -> syn::Result<String> {
    let v = lit.value();
    if v.trim().is_empty() {
        return Err(syn::Error::new(
            lit.span(),
            "purpose is empty: say why the application keeps it, e.g. purpose = \"billing\"",
        ));
    }
    Ok(v)
}

#[derive(Default)]
struct FieldData {
    class: Option<(&'static str, Span)>,
    subject: bool,
    encrypted: bool,
    purpose: Option<String>,
    retention: Option<String>,
}

fn parse_field(attrs: &[syn::Attribute]) -> syn::Result<Option<FieldData>> {
    let mut found = false;
    let mut d = FieldData::default();
    for attr in attrs.iter().filter(|a| a.path().is_ident("data")) {
        found = true;
        attr.parse_nested_meta(|meta| {
            let key = meta
                .path
                .get_ident()
                .map(|i| i.to_string())
                .unwrap_or_default();
            let class = match key.as_str() {
                "personal" => Some("Personal"),
                "sensitive" => Some("Sensitive"),
                "secret" => Some("Secret"),
                _ => None,
            };
            if let Some(class) = class {
                if d.class.is_some() {
                    return Err(meta.error(
                        "a field has one class: personal, sensitive or secret (sensitive \
                         includes personal)",
                    ));
                }
                d.class = Some((class, meta.path.span()));
                return Ok(());
            }
            match key.as_str() {
                "subject" => d.subject = true,
                "encrypted" => d.encrypted = true,
                "purpose" => d.purpose = Some(purpose(meta.value()?.parse()?)?),
                "retention" => d.retention = Some(retention(meta.value()?.parse()?)?),
                _ => {
                    return Err(
                        meta.error(format!("unknown data class or option `{key}`: {USAGE}"))
                    );
                }
            }
            Ok(())
        })?;
    }
    if !found {
        return Ok(None);
    }
    if d.class.is_none() {
        if d.subject {
            // The identifier of a person is personal data.
            d.class = Some(("Personal", Span::call_site()));
        } else {
            let attr = attrs.iter().find(|a| a.path().is_ident("data"));
            return Err(syn::Error::new(
                attr.map_or(Span::call_site(), |a| a.span()),
                format!("#[data] needs a class: {USAGE}"),
            ));
        }
    }
    Ok(Some(d))
}

/// The JSON (output) name serde uses from `#[serde(rename = "…")]`,
/// `#[serde(rename(serialize = "…"))]` (and the same for `rename_all`):
/// the name a response and the OpenAPI schema carry. `rename(deserialize =
/// "…")` alone does not change it. A form that does not parse is an error,
/// so the metadata never silently names another field.
fn serde_name(attrs: &[syn::Attribute], key: &str) -> syn::Result<Option<String>> {
    let mut found = None;
    for attr in attrs.iter().filter(|a| a.path().is_ident("serde")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident(key) {
                if meta.input.peek(syn::Token![=]) {
                    found = Some(meta.value()?.parse::<LitStr>()?.value());
                } else if meta.input.peek(syn::token::Paren) {
                    meta.parse_nested_meta(|inner| {
                        let value = inner.value()?.parse::<LitStr>()?.value();
                        if inner.path.is_ident("serialize") {
                            found = Some(value);
                        } else if !inner.path.is_ident("deserialize") {
                            return Err(inner.error("expected `serialize` or `deserialize`"));
                        }
                        Ok(())
                    })?;
                }
            } else if meta.input.peek(syn::Token![=]) {
                let _ = meta.value()?.parse::<syn::Expr>()?;
            } else if meta.input.peek(syn::token::Paren) {
                let content;
                syn::parenthesized!(content in meta.input);
                let _: TokenStream = content.parse()?;
            }
            Ok(())
        })?;
    }
    Ok(found)
}

/// Whether serde never writes the field: `#[serde(skip)]` or
/// `#[serde(skip_serializing)]` (not `skip_serializing_if`, which may write
/// it).
fn never_serialized(attrs: &[syn::Attribute]) -> bool {
    let mut skip = false;
    for attr in attrs.iter().filter(|a| a.path().is_ident("serde")) {
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("skip") || meta.path.is_ident("skip_serializing") {
                skip = true;
            } else if meta.input.peek(syn::Token![=]) {
                let _ = meta.value()?.parse::<syn::Expr>()?;
            } else if meta.input.peek(syn::token::Paren) {
                let content;
                syn::parenthesized!(content in meta.input);
                let _: TokenStream = content.parse()?;
            }
            Ok(())
        });
    }
    skip
}

fn opt(s: &Option<String>) -> TokenStream {
    match s {
        Some(s) => quote!(::core::option::Option::Some(#s)),
        None => quote!(::core::option::Option::None),
    }
}

pub fn expand(item: TokenStream) -> syn::Result<TokenStream> {
    let input: DeriveInput = syn::parse2(item)?;
    let ident = &input.ident;
    let name = ident.to_string();
    let name = name.strip_prefix("r#").unwrap_or(&name).to_string();
    let Data::Struct(data) = &input.data else {
        return Err(syn::Error::new(
            ident.span(),
            "#[derive(Classified)] works on structs with named fields",
        ));
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(syn::Error::new(
            ident.span(),
            "#[derive(Classified)] works on structs with named fields",
        ));
    };

    // Struct-level defaults: `#[data(purpose = "…", retention = "…")]`.
    let (mut default_purpose, mut default_retention) = (None, None);
    for attr in input.attrs.iter().filter(|a| a.path().is_ident("data")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("purpose") {
                default_purpose = Some(purpose(meta.value()?.parse()?)?);
            } else if meta.path.is_ident("retention") {
                default_retention = Some(retention(meta.value()?.parse()?)?);
            } else {
                return Err(meta.error(
                    "on the struct, #[data] takes purpose = \"…\" and retention = \"…\" (the \
                     defaults of its fields); put the class on each field: #[data(personal)]",
                ));
            }
            Ok(())
        })?;
    }

    let rename_all = serde_name(&input.attrs, "rename_all")?;
    let mut entries = Vec::new();
    let mut debug_fields = Vec::new();
    let mut bounds = Vec::new();
    // The types of the unclassified fields, as written: classified types
    // nested in them are returned with this one (data map).
    let mut field_types: Vec<String> = Vec::new();
    for field in &fields.named {
        let fident = field.ident.as_ref().expect("named field");
        let raw = fident.to_string();
        let raw = raw.strip_prefix("r#").unwrap_or(&raw).to_string();
        match parse_field(&field.attrs)? {
            Some(d) => {
                let json =
                    serde_name(&field.attrs, "rename")?.unwrap_or_else(|| match &rename_all {
                        Some(rule) => rename(&raw, rule),
                        None => raw.clone(),
                    });
                let (class, _) = d.class.expect("class set");
                let class = syn::Ident::new(class, Span::call_site());
                let purpose = opt(&d.purpose.or_else(|| default_purpose.clone()));
                let retention = opt(&d.retention.or_else(|| default_retention.clone()));
                let (subject, encrypted) = (d.subject, d.encrypted);
                entries.push(quote! {
                    ::phurax::data::DataField {
                        field: #raw,
                        json: #json,
                        class: ::phurax::data::DataClass::#class,
                        purpose: #purpose,
                        retention: #retention,
                        subject: #subject,
                        encrypted: #encrypted,
                    }
                });
                debug_fields.push(quote! {
                    .field(#raw, &::phurax::data::Redacted(::phurax::data::DataClass::#class))
                });
            }
            None => {
                let ty = &field.ty;
                if !never_serialized(&field.attrs) {
                    field_types.push(written(ty));
                }
                bounds.push(quote!(#ty: ::core::fmt::Debug));
                debug_fields.push(quote!(.field(#raw, &self.#fident)));
            }
        }
    }
    if entries.is_empty() {
        return Err(syn::Error::new(
            ident.span(),
            format!(
                "#[derive(Classified)] without classified fields: mark the fields that hold \
                 personal, sensitive or secret data; {USAGE}"
            ),
        ));
    }

    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let generic = !input.generics.params.is_empty();
    // Generic structs: every unclassified field needs `Debug`.
    let debug_where = if generic {
        let existing = where_clause.into_iter().flat_map(|w| w.predicates.iter());
        quote!(where #(#existing,)* #(#bounds,)*)
    } else {
        quote!(#where_clause)
    };
    // A generic type is listed once, under its name without parameters.
    let p = private();
    Ok(quote! {
        impl #impl_generics ::phurax::data::Classified for #ident #ty_generics #where_clause {
            const DATA_FIELDS: &'static [::phurax::data::DataField] = &[#(#entries),*];
        }

        impl #impl_generics ::core::fmt::Debug for #ident #ty_generics #debug_where {
            fn fmt(&self, __f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                __f.debug_struct(#name)
                    #(#debug_fields)*
                    .finish()
            }
        }

        #p::inventory::submit! {
            ::phurax::data::ClassifiedType {
                name: #name,
                module: ::core::module_path!(),
                fields: &[#(#entries),*],
            }
        }

        #p::inventory::submit! {
            ::phurax::data::ClassifiedNesting {
                name: #name,
                module: ::core::module_path!(),
                field_types: &[#(#field_types),*],
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::serde_name;

    fn attrs(item: &str) -> Vec<syn::Attribute> {
        let s: syn::ItemStruct = syn::parse_str(&format!("{item} struct S;")).unwrap();
        s.attrs
    }

    #[test]
    fn serde_names_in_every_form() {
        let name = |a: &str, key: &str| serde_name(&attrs(a), key).unwrap();
        assert_eq!(
            name(r#"#[serde(rename = "x")]"#, "rename").as_deref(),
            Some("x")
        );
        assert_eq!(
            name(
                r#"#[serde(rename(serialize = "out", deserialize = "in"))]"#,
                "rename"
            )
            .as_deref(),
            Some("out")
        );
        assert_eq!(
            name(r#"#[serde(default, rename(serialize = "out"))]"#, "rename").as_deref(),
            Some("out")
        );
        assert_eq!(
            name(r#"#[serde(rename(deserialize = "in"))]"#, "rename"),
            None
        );
        assert_eq!(
            name(
                r#"#[serde(rename_all(serialize = "camelCase"))]"#,
                "rename_all"
            )
            .as_deref(),
            Some("camelCase")
        );
        assert_eq!(
            name(
                r#"#[serde(skip_serializing_if = "Option::is_none", with(x), rename = "y")]"#,
                "rename"
            )
            .as_deref(),
            Some("y")
        );
        assert!(serde_name(&attrs(r#"#[serde(rename(other = "z"))]"#), "rename").is_err());
    }

    #[test]
    fn fields_serde_never_writes() {
        let skip = |a: &str| super::never_serialized(&attrs(a));
        assert!(skip("#[serde(skip)]"));
        assert!(skip(r#"#[serde(default, skip_serializing)]"#));
        assert!(skip(r#"#[serde(rename = "x")] #[serde(skip)]"#));
        assert!(!skip(
            r#"#[serde(skip_serializing_if = "Option::is_none")]"#
        ));
        assert!(!skip(r#"#[serde(skip_deserializing)]"#));
        assert!(!skip(r#"#[serde(with(x), rename = "skip")]"#));
        assert!(!skip(""));
    }

    #[test]
    fn retention() {
        assert!(super::valid_retention("7y"));
        assert!(!super::valid_retention("7h"));
        assert!(!super::valid_retention("0d"));
    }
}
