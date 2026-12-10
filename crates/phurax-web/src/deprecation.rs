//! Deprecation and sunset of endpoints (`#[api_deprecated(…)]`): the dates
//! and the header values of RFC 9745 (`Deprecation`) and RFC 8594 (`Sunset`).

/// The `#[api_deprecated(since = "…", sunset = "…", link = "…")]` of an
/// endpoint. Dates are `YYYY-MM-DD` and mean the start of that day in UTC;
/// `#[controller]` checks them at compile time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deprecation {
    /// The day the endpoint is (or will be) deprecated.
    pub since: &'static str,
    /// The day the endpoint goes away, if decided.
    pub sunset: Option<&'static str>,
    /// Migration notes: an `https://` URL or a path starting with `/`.
    pub link: Option<&'static str>,
}

impl Deprecation {
    /// `since` in Unix seconds (start of the day, UTC).
    pub fn since_unix(&self) -> i64 {
        parse_date(self.since).map(|d| d.unix()).unwrap_or_default()
    }

    /// `sunset` in Unix seconds (start of the day, UTC).
    pub fn sunset_unix(&self) -> Option<i64> {
        self.sunset.and_then(parse_date).map(|d| d.unix())
    }

    /// Whether the sunset date has come at `now` (Unix seconds).
    pub fn is_past_sunset(&self, now: i64) -> bool {
        self.sunset_unix().is_some_and(|s| now >= s)
    }

    /// The `Deprecation` header value: `@<unix seconds>` (an RFC 9651 date).
    pub fn deprecation_header(&self) -> String {
        format!("@{}", self.since_unix())
    }

    /// The `Sunset` header value as an IMF-fixdate (RFC 9110), e.g.
    /// `Wed, 30 Jun 2027 00:00:00 GMT`.
    pub fn sunset_header(&self) -> Option<String> {
        self.sunset.and_then(parse_date).map(|d| d.imf_fixdate())
    }

    /// The `Link` header value pointing at the migration notes:
    /// `<url>; rel="deprecation"`.
    pub fn link_header(&self) -> Option<String> {
        self.link.map(|l| format!("<{l}>; rel=\"deprecation\""))
    }
}

/// A calendar day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Date {
    year: i64,
    month: u32,
    day: u32,
}

/// Parses `YYYY-MM-DD` (years 1970 to 9999); `None` for anything else,
/// including days that do not exist such as `2027-02-29`.
pub fn parse_date(s: &str) -> Option<Date> {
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
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    if year < 1970 || !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    Some(Date { year, month, day })
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

impl Date {
    /// Days since 1970-01-01.
    fn days(&self) -> i64 {
        // Howard Hinnant's days_from_civil.
        let y = if self.month <= 2 {
            self.year - 1
        } else {
            self.year
        };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let m = i64::from(self.month);
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// Unix seconds at the start of the day (UTC).
    pub fn unix(&self) -> i64 {
        self.days() * 86_400
    }

    /// `Wed, 30 Jun 2027 00:00:00 GMT`.
    pub fn imf_fixdate(&self) -> String {
        const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        format!(
            "{}, {:02} {} {:04} 00:00:00 GMT",
            DAYS[self.days().rem_euclid(7) as usize],
            self.day,
            MONTHS[(self.month - 1) as usize],
            self.year
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_real_days() {
        assert!(parse_date("2026-12-01").is_some());
        assert!(parse_date("2028-02-29").is_some());
        assert!(parse_date("2000-02-29").is_some());
        for bad in [
            "2027-02-29",
            "1900-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-04-31",
            "2026-1-01",
            "26-12-01",
            "2026/12/01",
            "2026-12-01T00:00:00Z",
            "1969-12-31",
            "+026-12-01",
            "",
        ] {
            assert!(parse_date(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn unix_seconds_and_imf_fixdate() {
        let d = parse_date("1970-01-01").unwrap();
        assert_eq!(d.unix(), 0);
        assert_eq!(d.imf_fixdate(), "Thu, 01 Jan 1970 00:00:00 GMT");
        let d = parse_date("2026-12-01").unwrap();
        assert_eq!(d.unix(), 1_796_083_200);
        assert_eq!(d.imf_fixdate(), "Tue, 01 Dec 2026 00:00:00 GMT");
        let d = parse_date("2027-06-30").unwrap();
        assert_eq!(d.unix(), 1_814_313_600);
        assert_eq!(d.imf_fixdate(), "Wed, 30 Jun 2027 00:00:00 GMT");
        let d = parse_date("2000-02-29").unwrap();
        assert_eq!(d.unix(), 951_782_400);
        assert_eq!(d.imf_fixdate(), "Tue, 29 Feb 2000 00:00:00 GMT");
    }

    #[test]
    fn header_values() {
        let dep = Deprecation {
            since: "2026-12-01",
            sunset: Some("2027-06-30"),
            link: Some("https://api.example.com/migrate/v2"),
        };
        assert_eq!(dep.deprecation_header(), "@1796083200");
        assert_eq!(
            dep.sunset_header().as_deref(),
            Some("Wed, 30 Jun 2027 00:00:00 GMT")
        );
        assert_eq!(
            dep.link_header().as_deref(),
            Some("<https://api.example.com/migrate/v2>; rel=\"deprecation\"")
        );
        assert!(!dep.is_past_sunset(1_814_313_599));
        assert!(dep.is_past_sunset(1_814_313_600));
        let open = Deprecation {
            since: "2026-12-01",
            sunset: None,
            link: None,
        };
        assert_eq!(open.sunset_header(), None);
        assert_eq!(open.link_header(), None);
        assert!(!open.is_past_sunset(i64::MAX));
    }
}
