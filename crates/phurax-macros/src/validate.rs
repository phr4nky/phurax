//! `#[derive(Validate)]`: field rules in `#[validate(...)]`, the syntax
//! `schemars` also reads for the OpenAPI schema.

use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::spanned::Spanned;
use syn::{Data, DeriveInput, Expr, Fields, LitStr, Type};

use crate::util::{first_generic, last_ident};

const RULES: &str = "length(min, max, equal), range(min, max), email, url, \
                     pattern = \"regex\", not_blank, required, nested, custom = \"path::to::fn\"";

#[derive(Default)]
struct Rules {
    length: Option<(Option<Expr>, Option<Expr>, Option<Expr>)>,
    range: Option<(Option<Expr>, Option<Expr>)>,
    email: bool,
    url: bool,
    pattern: Option<LitStr>,
    not_blank: bool,
    required: bool,
    nested: bool,
    custom: Vec<syn::Path>,
}

fn parse_rules(attrs: &[syn::Attribute]) -> syn::Result<Rules> {
    let mut r = Rules::default();
    for attr in attrs.iter().filter(|a| a.path().is_ident("validate")) {
        attr.parse_nested_meta(|meta| {
            let key = meta
                .path
                .get_ident()
                .map(|i| i.to_string())
                .unwrap_or_default();
            match key.as_str() {
                "length" => {
                    let (mut min, mut max, mut equal) = (None, None, None);
                    meta.parse_nested_meta(|inner| {
                        let v: Expr = inner.value()?.parse()?;
                        if inner.path.is_ident("min") {
                            min = Some(v);
                        } else if inner.path.is_ident("max") {
                            max = Some(v);
                        } else if inner.path.is_ident("equal") {
                            equal = Some(v);
                        } else {
                            return Err(inner.error("length takes min, max or equal"));
                        }
                        Ok(())
                    })?;
                    if equal.is_some() && (min.is_some() || max.is_some()) {
                        return Err(meta.error("length: `equal` excludes `min` and `max`"));
                    }
                    if min.is_none() && max.is_none() && equal.is_none() {
                        return Err(meta.error("length needs min, max or equal"));
                    }
                    r.length = Some((min, max, equal));
                }
                "range" => {
                    let (mut min, mut max) = (None, None);
                    meta.parse_nested_meta(|inner| {
                        let v: Expr = inner.value()?.parse()?;
                        if inner.path.is_ident("min") {
                            min = Some(v);
                        } else if inner.path.is_ident("max") {
                            max = Some(v);
                        } else {
                            return Err(inner.error("range takes min and/or max"));
                        }
                        Ok(())
                    })?;
                    if min.is_none() && max.is_none() {
                        return Err(meta.error("range needs min and/or max"));
                    }
                    r.range = Some((min, max));
                }
                "email" => r.email = true,
                "url" => r.url = true,
                "not_blank" => r.not_blank = true,
                "required" => r.required = true,
                "nested" => r.nested = true,
                "pattern" => {
                    let lit: LitStr = meta.value()?.parse()?;
                    if let Err(e) = regex_syntax::Parser::new().parse(&lit.value()) {
                        return Err(syn::Error::new(lit.span(), format!("invalid pattern: {e}")));
                    }
                    r.pattern = Some(lit);
                }
                "custom" => {
                    let lit: LitStr = meta.value()?.parse()?;
                    r.custom.push(lit.parse()?);
                }
                _ => {
                    return Err(meta.error(format!("unknown validation rule; supported: {RULES}")));
                }
            }
            Ok(())
        })?;
    }
    Ok(r)
}

/// The value of `#[serde(rename = "…")]` / `#[serde(rename_all = "…")]`.
pub(crate) fn serde_str(attrs: &[syn::Attribute], key: &str) -> Option<String> {
    let mut found = None;
    for attr in attrs.iter().filter(|a| a.path().is_ident("serde")) {
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident(key) {
                if let Ok(v) = meta.value().and_then(|v| v.parse::<LitStr>()) {
                    found = Some(v.value());
                }
            } else if meta.input.peek(syn::Token![=]) {
                let _ = meta.value()?.parse::<Expr>()?;
            } else if meta.input.peek(syn::token::Paren) {
                let _ = meta.parse_nested_meta(|_| Ok(()));
            }
            Ok(())
        });
    }
    found
}

fn words(name: &str) -> Vec<String> {
    name.split('_')
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

pub(crate) fn rename(name: &str, rule: &str) -> String {
    let w = words(name);
    let cap = |s: &String| {
        let mut c = s.chars();
        c.next()
            .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
            .unwrap_or_default()
    };
    match rule {
        "lowercase" => name.to_lowercase(),
        "UPPERCASE" => name.to_uppercase(),
        "PascalCase" => w.iter().map(cap).collect(),
        "camelCase" => w
            .iter()
            .enumerate()
            .map(|(i, s)| if i == 0 { s.clone() } else { cap(s) })
            .collect(),
        "snake_case" => w.join("_"),
        "SCREAMING_SNAKE_CASE" => w.join("_").to_uppercase(),
        "kebab-case" => w.join("-"),
        "SCREAMING-KEBAB-CASE" => w.join("-").to_uppercase(),
        _ => name.to_string(),
    }
}

fn is(ty: &Type, name: &str) -> bool {
    last_ident(ty).as_deref() == Some(name)
}

pub fn expand(item: TokenStream) -> syn::Result<TokenStream> {
    let input: DeriveInput = syn::parse2(item)?;
    let ident = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();
    let Data::Struct(data) = &input.data else {
        return Err(syn::Error::new(
            ident.span(),
            "#[derive(Validate)] supports structs with named fields",
        ));
    };
    let Fields::Named(fields) = &data.fields else {
        return Err(syn::Error::new(
            ident.span(),
            "#[derive(Validate)] supports structs with named fields",
        ));
    };
    let rename_all = serde_str(&input.attrs, "rename_all");
    let v = quote!(::phurax::core::validate);
    let mut checks = Vec::new();
    for field in &fields.named {
        let rules = parse_rules(&field.attrs)?;
        let fident = field.ident.as_ref().expect("named field");
        let raw = fident.to_string();
        let raw = raw.strip_prefix("r#").unwrap_or(&raw).to_string();
        let json_name = serde_str(&field.attrs, "rename").unwrap_or_else(|| match &rename_all {
            Some(rule) => rename(&raw, rule),
            None => raw.clone(),
        });
        let optional = is(&field.ty, "Option");
        let inner_ty = if optional {
            first_generic(&field.ty)
                .cloned()
                .unwrap_or(field.ty.clone())
        } else {
            field.ty.clone()
        };
        if rules.required && !optional {
            return Err(syn::Error::new(
                field.ty.span(),
                "`required` is for Option fields (other fields are required by deserialization)",
            ));
        }
        let mut body = Vec::new();
        if let Some((min, max, equal)) = &rules.length {
            let opt = |e: &Option<Expr>| match e {
                Some(e) => quote!(::core::option::Option::Some((#e) as usize)),
                None => quote!(::core::option::Option::None),
            };
            let (min, max, equal) = (opt(min), opt(max), opt(equal));
            body.push(quote! {
                if let ::core::option::Option::Some(__m) = #v::check_length(__v, #min, #max, #equal) {
                    #v::push(__errors, __prefix, #json_name, "length", __m);
                }
            });
        }
        if let Some((min, max)) = &rules.range {
            // `partial_cmp` is `None` for NaN, so NaN fails both bounds
            // instead of slipping past `<` / `>` (which are false for NaN).
            if let Some(min) = min {
                body.push(quote! {
                    if !::core::matches!(
                        ::core::cmp::PartialOrd::partial_cmp(__v, &(#min)),
                        ::core::option::Option::Some(::core::cmp::Ordering::Greater | ::core::cmp::Ordering::Equal)
                    ) {
                        #v::push(__errors, __prefix, #json_name, "range", ::std::format!("must be at least {}", #min));
                    }
                });
            }
            if let Some(max) = max {
                body.push(quote! {
                    if !::core::matches!(
                        ::core::cmp::PartialOrd::partial_cmp(__v, &(#max)),
                        ::core::option::Option::Some(::core::cmp::Ordering::Less | ::core::cmp::Ordering::Equal)
                    ) {
                        #v::push(__errors, __prefix, #json_name, "range", ::std::format!("must be at most {}", #max));
                    }
                });
            }
        }
        if rules.not_blank {
            body.push(quote! {
                if #v::is_blank(__v) {
                    #v::push(__errors, __prefix, #json_name, "not_blank", ::std::string::String::from("must not be blank"));
                }
            });
        }
        if rules.email {
            body.push(quote! {
                if !#v::is_email(__v) {
                    #v::push(__errors, __prefix, #json_name, "email", ::std::string::String::from("must be a valid email address"));
                }
            });
        }
        if rules.url {
            body.push(quote! {
                if !#v::is_url(__v) {
                    #v::push(__errors, __prefix, #json_name, "url", ::std::string::String::from("must be an http or https URL"));
                }
            });
        }
        if let Some(pattern) = &rules.pattern {
            let re = format_ident!("__PHURAX_RE_{}", raw.to_uppercase());
            let message = format!("must match the pattern {}", pattern.value());
            body.push(quote! {
                static #re: ::std::sync::LazyLock<#v::Regex> = ::std::sync::LazyLock::new(|| {
                    #v::Regex::new(#pattern).expect("pattern checked at compile time")
                });
                if !#v::matches(&#re, __v) {
                    #v::push(__errors, __prefix, #json_name, "pattern", ::std::string::String::from(#message));
                }
            });
        }
        for f in &rules.custom {
            body.push(quote! {
                if let ::std::result::Result::Err(__m) = #f(__v) {
                    #v::push(__errors, __prefix, #json_name, "custom", ::std::string::ToString::to_string(&__m));
                }
            });
        }
        if rules.nested {
            if is(&inner_ty, "Vec") || is(&inner_ty, "VecDeque") {
                body.push(quote! {
                    for (__i, __item) in __v.iter().enumerate() {
                        #v::Validate::validate_into(
                            __item,
                            &::std::format!("{}{}[{}].", __prefix, #json_name, __i),
                            __errors,
                        );
                    }
                });
            } else {
                body.push(quote! {
                    #v::Validate::validate_into(
                        __v,
                        &::std::format!("{}{}.", __prefix, #json_name),
                        __errors,
                    );
                });
            }
        }
        if body.is_empty() && !rules.required {
            continue;
        }
        let check = if optional {
            let missing = if rules.required {
                quote! {
                    else {
                        #v::push(__errors, __prefix, #json_name, "required", ::std::string::String::from("is required"));
                    }
                }
            } else {
                quote!()
            };
            quote! {
                if let ::core::option::Option::Some(__v) = &self.#fident {
                    #(#body)*
                } #missing
            }
        } else {
            quote! {
                {
                    let __v = &self.#fident;
                    #(#body)*
                }
            }
        };
        checks.push(check);
    }
    Ok(quote! {
        impl #impl_generics #v::Validate for #ident #ty_generics #where_clause {
            #[allow(unused_variables, clippy::nonminimal_bool, unused_comparisons)]
            fn validate_into(
                &self,
                __prefix: &str,
                __errors: &mut ::std::vec::Vec<#v::FieldError>,
            ) {
                #(#checks)*
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::rename;

    #[test]
    fn renames() {
        assert_eq!(rename("display_name", "camelCase"), "displayName");
        assert_eq!(rename("display_name", "PascalCase"), "DisplayName");
        assert_eq!(rename("display_name", "kebab-case"), "display-name");
        assert_eq!(
            rename("display_name", "SCREAMING_SNAKE_CASE"),
            "DISPLAY_NAME"
        );
    }
}
