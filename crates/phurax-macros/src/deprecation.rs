//! `#[api_deprecated(since = "…", sunset = "…", link = "…")]` on endpoints
//! and controllers: parsed and checked at compile time.

use proc_macro2::TokenStream;
use quote::quote;
use syn::LitStr;
use syn::spanned::Spanned;

const USAGE: &str = "use #[api_deprecated(since = \"2026-12-01\")], optionally with \
                     sunset = \"2027-06-30\" and link = \"https://example.com/migrate\"";

/// A checked `#[api_deprecated(…)]`.
#[derive(Clone)]
pub(crate) struct ApiDeprecation {
    since: String,
    sunset: Option<String>,
    link: Option<String>,
}

impl ApiDeprecation {
    /// `::phurax::web::Deprecation { … }`.
    pub(crate) fn tokens(&self) -> TokenStream {
        let since = &self.since;
        let opt = |v: &Option<String>| match v {
            Some(s) => quote!(::core::option::Option::Some(#s)),
            None => quote!(::core::option::Option::None),
        };
        let sunset = opt(&self.sunset);
        let link = opt(&self.link);
        quote! {
            ::phurax::web::Deprecation { since: #since, sunset: #sunset, link: #link }
        }
    }
}

/// Parses at most one `#[api_deprecated(…)]`.
pub(crate) fn parse(attrs: &[syn::Attribute]) -> syn::Result<Option<ApiDeprecation>> {
    if attrs.len() > 1 {
        return Err(syn::Error::new(
            attrs[1].span(),
            "only one #[api_deprecated] per endpoint (or controller)",
        ));
    }
    let Some(attr) = attrs.first() else {
        return Ok(None);
    };
    if !matches!(attr.meta, syn::Meta::List(_)) {
        return Err(syn::Error::new(attr.path().span(), USAGE));
    }
    let mut since: Option<LitStr> = None;
    let mut sunset: Option<LitStr> = None;
    let mut link: Option<LitStr> = None;
    attr.parse_nested_meta(|meta| {
        let slot = match meta.path.get_ident().map(|i| i.to_string()).as_deref() {
            Some("since") => &mut since,
            Some("sunset") => &mut sunset,
            Some("link") => &mut link,
            _ => return Err(meta.error(USAGE)),
        };
        let value: LitStr = meta.value()?.parse()?;
        if slot.replace(value).is_some() {
            return Err(meta.error("each of since, sunset and link at most once"));
        }
        Ok(())
    })?;
    let Some(since) = since else {
        return Err(syn::Error::new(
            attr.path().span(),
            "#[api_deprecated] needs since = \"YYYY-MM-DD\": the day the endpoint is (or will be) deprecated",
        ));
    };
    let since_day = day(&since, "since")?;
    if let Some(s) = &sunset {
        let sunset_day = day(s, "sunset")?;
        if sunset_day <= since_day {
            return Err(syn::Error::new(
                s.span(),
                format!(
                    "sunset = \"{}\" must be after since = \"{}\": an endpoint is deprecated first and removed later",
                    s.value(),
                    since.value()
                ),
            ));
        }
    }
    if let Some(l) = &link {
        check_link(l)?;
    }
    Ok(Some(ApiDeprecation {
        since: since.value(),
        sunset: sunset.map(|s| s.value()),
        link: link.map(|l| l.value()),
    }))
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` literal.
fn day(lit: &LitStr, key: &str) -> syn::Result<i64> {
    days_of(&lit.value()).ok_or_else(|| {
        syn::Error::new(
            lit.span(),
            format!(
                "{key} = \"{}\" is not a date: write the day as YYYY-MM-DD (UTC), e.g. {key} = \"2027-06-30\"",
                lit.value()
            ),
        )
    })
}

/// `YYYY-MM-DD` (years 1970 to 9999, real days only) → days since 1970-01-01.
/// The same rules as `phurax::web::deprecation::parse_date`.
fn days_of(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b
            .iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let len = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if year < 1970 || day == 0 || day > len {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// An `https://` URL or a path starting with `/` (not `//`), with nothing
/// that would break the `Link` header.
fn check_link(lit: &LitStr) -> syn::Result<()> {
    let v = lit.value();
    let scheme_ok = v
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        && v.len() > 8;
    let path_ok = v.starts_with('/') && !v.starts_with("//");
    let clean = v
        .chars()
        .all(|c| c.is_ascii_graphic() && !matches!(c, '<' | '>' | '"' | '\\' | '`'));
    if (scheme_ok || path_ok) && clean {
        return Ok(());
    }
    Err(syn::Error::new(
        lit.span(),
        format!(
            "link = \"{}\" must be an https:// URL or a path starting with `/` \
             (e.g. \"https://api.example.com/migrate/v2\" or \"/docs/migrate-v2\"), \
             without spaces, quotes, `<` or `>`",
            v.escape_default()
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days() {
        assert_eq!(days_of("1970-01-01"), Some(0));
        assert_eq!(days_of("2026-12-01"), Some(1_796_083_200 / 86_400));
        assert!(days_of("2028-02-29").is_some());
        for bad in ["2027-02-29", "2026-13-01", "2026-12-1", "1969-12-31", "x"] {
            assert_eq!(days_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn links() {
        let ok = |s: &str| check_link(&LitStr::new(s, proc_macro2::Span::call_site())).is_ok();
        assert!(ok("https://api.example.com/migrate/v2"));
        assert!(ok("/docs/migrate-v2"));
        for bad in [
            "http://api.example.com",
            "//evil.example.com",
            "https://",
            "javascript:alert(1)",
            "docs/migrate",
            "https://a.example/x>; rel=\"evil\"",
            "https://a.example/a b",
            "/docs\r\nSet-Cookie: x=1",
            "",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }
}
