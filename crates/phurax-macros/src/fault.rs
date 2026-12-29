//! `#[retry]`, `#[timeout]`, `#[circuit_breaker]` on async functions and
//! methods. Whichever is expanded first takes the others along, so the order
//! is always: circuit breaker → retry → timeout (per attempt).

use proc_macro2::TokenStream;
use quote::quote;
use syn::spanned::Spanned;
use syn::{Expr, FnArg, ItemFn, Lit, LitStr, Meta, Pat, ReturnType};

use crate::util::{last_ident, take_attrs};

/// `500ms`, `2s`, `5m`, `1h`, `1h30m` → milliseconds.
pub(crate) fn parse_ms(s: &str) -> Option<u64> {
    let mut rest = s;
    let mut total = 0u64;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit())?;
        if digits == 0 {
            return None;
        }
        let n: u64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit_len = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let factor = match &rest[..unit_len] {
            "ms" => 1,
            "s" => 1000,
            "m" => 60_000,
            "h" => 3_600_000,
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(factor)?)?;
        rest = &rest[unit_len..];
    }
    Some(total)
}

fn duration(lit: &LitStr) -> syn::Result<u64> {
    match parse_ms(&lit.value()) {
        Some(ms) if ms > 0 => Ok(ms),
        _ => Err(syn::Error::new(
            lit.span(),
            "not a duration (examples: 500ms, 2s, 5m, 1h30m)",
        )),
    }
}

struct Retry {
    max: u32,
    delay_ms: u64,
    max_delay_ms: u64,
    backoff: f64,
    jitter: bool,
}

fn int(e: &Expr) -> syn::Result<u64> {
    if let Expr::Lit(l) = e
        && let Lit::Int(i) = &l.lit
    {
        return i.base10_parse();
    }
    Err(syn::Error::new(e.span(), "expected an integer"))
}

fn parse_retry(attr: &syn::Attribute) -> syn::Result<Retry> {
    let mut r = Retry {
        max: 3,
        delay_ms: 100,
        max_delay_ms: 10_000,
        backoff: 2.0,
        jitter: true,
    };
    if matches!(attr.meta, Meta::Path(_)) {
        return Ok(r);
    }
    attr.parse_nested_meta(|meta| {
        let key = meta.path.get_ident().map(|i| i.to_string()).unwrap_or_default();
        match key.as_str() {
            "max" => {
                let v = int(&meta.value()?.parse()?)?;
                if !(1..=10).contains(&v) {
                    return Err(meta.error("max retries: 1 to 10"));
                }
                r.max = v as u32;
            }
            "delay" => r.delay_ms = duration(&meta.value()?.parse()?)?,
            "max_delay" => r.max_delay_ms = duration(&meta.value()?.parse()?)?,
            "backoff" => {
                let e: Expr = meta.value()?.parse()?;
                let v = match &e {
                    Expr::Lit(l) => match &l.lit {
                        Lit::Float(f) => f.base10_parse::<f64>()?,
                        Lit::Int(i) => i.base10_parse::<f64>()?,
                        _ => return Err(syn::Error::new(e.span(), "expected a number")),
                    },
                    _ => return Err(syn::Error::new(e.span(), "expected a number")),
                };
                if !(1.0..=10.0).contains(&v) {
                    return Err(meta.error("backoff: 1.0 (constant) to 10.0"));
                }
                r.backoff = v;
            }
            "jitter" => {
                let e: Expr = meta.value()?.parse()?;
                r.jitter = matches!(&e, Expr::Lit(l) if matches!(&l.lit, Lit::Bool(b) if b.value));
            }
            _ => {
                return Err(meta.error(
                    "unknown #[retry] option; supported: max = 3, delay = \"100ms\", backoff = 2.0, max_delay = \"10s\", jitter = true",
                ));
            }
        }
        Ok(())
    })?;
    Ok(r)
}

fn parse_timeout(attr: &syn::Attribute) -> syn::Result<u64> {
    let Meta::List(list) = &attr.meta else {
        return Err(syn::Error::new(
            attr.span(),
            "#[timeout] needs a limit: #[timeout(\"2s\")]",
        ));
    };
    duration(&list.parse_args()?)
}

fn parse_breaker(attr: &syn::Attribute) -> syn::Result<(u64, u64)> {
    let (mut failures, mut open_ms) = (5u64, 30_000u64);
    if matches!(attr.meta, Meta::Path(_)) {
        return Ok((failures, open_ms));
    }
    attr.parse_nested_meta(|meta| {
        if meta.path.is_ident("failures") {
            failures = int(&meta.value()?.parse()?)?;
            if failures == 0 {
                return Err(meta.error("failures must be at least 1"));
            }
        } else if meta.path.is_ident("open_for") {
            open_ms = duration(&meta.value()?.parse()?)?;
        } else {
            return Err(meta.error(
                "unknown #[circuit_breaker] option; supported: failures = 5, open_for = \"30s\"",
            ));
        }
        Ok(())
    })?;
    Ok((failures, open_ms))
}

pub fn expand(kind: &str, attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let mut f: ItemFn = syn::parse2(item)?;
    // Re-create the attribute that triggered this expansion, then collect
    // the other fault-tolerance attributes of the function.
    let path: syn::Path = syn::parse_str(kind)?;
    let this: syn::Attribute = if attr.is_empty() {
        syn::parse_quote!(#[#path])
    } else {
        syn::parse_quote!(#[#path(#attr)])
    };
    let mut attrs = take_attrs(&mut f.attrs, &["retry", "timeout", "circuit_breaker"]);
    attrs.push(this);
    let pick = |name: &str| -> syn::Result<Option<&syn::Attribute>> {
        let mut it = attrs.iter().filter(|a| a.path().is_ident(name));
        let first = it.next();
        if let Some(dup) = it.next() {
            return Err(syn::Error::new(dup.span(), format!("#[{name}] twice")));
        }
        Ok(first)
    };
    let retry = pick("retry")?.map(parse_retry).transpose()?;
    let timeout = pick("timeout")?.map(parse_timeout).transpose()?;
    let breaker = pick("circuit_breaker")?.map(parse_breaker).transpose()?;

    let sig = &f.sig;
    if sig.asyncness.is_none() {
        return Err(syn::Error::new(
            sig.fn_token.span(),
            format!("#[{kind}] needs an `async fn`"),
        ));
    }
    let ret = match &sig.output {
        ReturnType::Type(_, ty) if last_ident(ty).as_deref() == Some("Result") => ty.clone(),
        _ => {
            return Err(syn::Error::new(
                sig.ident.span(),
                format!(
                    "#[{kind}] needs a function returning `Result<T>`: failures are what it reacts to"
                ),
            ));
        }
    };
    let mut clones = Vec::new();
    let mut method = false;
    for input in &sig.inputs {
        match input {
            FnArg::Receiver(r) => {
                method = true;
                if !matches!(r.kind, syn::ReceiverKind::Reference(_, _, None))
                    || r.mutability.is_some()
                {
                    return Err(syn::Error::new(
                        r.span(),
                        format!("#[{kind}] works with `&self` methods"),
                    ));
                }
            }
            FnArg::Typed(pt) => match &*pt.pat {
                Pat::Ident(pi) if pi.by_ref.is_none() && pi.subpat.is_none() => {
                    let id = &pi.ident;
                    if retry.is_some() {
                        // Every attempt gets its own copy (arguments must be Clone; references are).
                        clones.push(quote!(let #id = ::core::clone::Clone::clone(&#id);));
                    }
                }
                _ => {
                    return Err(syn::Error::new(
                        pt.pat.span(),
                        format!("#[{kind}]: use a plain parameter name here"),
                    ));
                }
            },
        }
    }
    let name = sig.ident.to_string();
    let block = &f.block;
    let mut attempt = quote!(::phurax::fault::__typed::<#ret, _>(async move #block));
    if let Some(ms) = timeout {
        attempt = quote!(::phurax::fault::timeout(::std::time::Duration::from_millis(#ms), #name, #attempt));
    }
    let mut call = if let Some(r) = retry {
        let Retry {
            max,
            delay_ms,
            max_delay_ms,
            backoff,
            jitter,
        } = r;
        quote! {
            ::phurax::fault::retry(
                ::phurax::fault::RetryPolicy {
                    max_retries: #max,
                    delay: ::std::time::Duration::from_millis(#delay_ms),
                    backoff: #backoff,
                    max_delay: ::std::time::Duration::from_millis(#max_delay_ms),
                    jitter: #jitter,
                },
                #name,
                || { #(#clones)* #attempt },
            )
            .await
        }
    } else {
        quote!(#attempt.await)
    };
    if let Some((failures, open_ms)) = breaker {
        let failures = failures as u32;
        // The static is one for every instantiation of a generic impl,
        // which this attribute cannot see: the breaker of a method is
        // picked per `Self` type at run time (F-014).
        let owned_by = if method {
            quote!(.__owned_by(::core::any::type_name::<Self>()))
        } else {
            quote!()
        };
        call = quote! {{
            static __PHURAX_BREAKER: ::phurax::fault::CircuitBreaker =
                ::phurax::fault::CircuitBreaker::new(#failures, #open_ms);
            __PHURAX_BREAKER #owned_by .call(#name, async { #call }).await
        }};
    }
    f.block = syn::parse_quote!({ #call });
    Ok(quote!(#f))
}

#[cfg(test)]
mod tests {
    use super::parse_ms;

    #[test]
    fn durations() {
        assert_eq!(parse_ms("2s"), Some(2000));
        assert_eq!(parse_ms("1m30s"), Some(90_000));
        assert_eq!(parse_ms("250ms"), Some(250));
        assert_eq!(parse_ms("2"), None);
        assert_eq!(parse_ms("2 s"), None);
    }
}
