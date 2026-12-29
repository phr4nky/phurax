//! Cron expressions (UTC) and durations.
//!
//! Five fields (`minute hour day-of-month month day-of-week`) or six with
//! seconds first. Each field: `*`, `?`, numbers, ranges `a-b`, steps `*/n`
//! and `a-b/n`, lists `a,b`; months `JAN`–`DEC` and weekdays `SUN`–`SAT`
//! (`0` and `7` are Sunday). If both day fields are restricted, a day
//! matching either fires (classic cron).

use std::time::Duration;

/// A parsed cron expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cron {
    seconds: u64,
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    days_restricted: bool,
    weekdays_restricted: bool,
}

const MONTHS: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];
const WEEKDAYS: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

fn value(s: &str, min: u32, max: u32, names: &[&str], names_from: u32) -> Result<u32, String> {
    if let Some(i) = names.iter().position(|n| n.eq_ignore_ascii_case(s)) {
        return Ok(i as u32 + names_from);
    }
    let v: u32 = s.parse().map_err(|_| format!("`{s}` is not a number"))?;
    if v < min || v > max {
        return Err(format!("`{v}` is outside {min}–{max}"));
    }
    Ok(v)
}

fn field(
    spec: &str,
    min: u32,
    max: u32,
    names: &[&str],
    names_from: u32,
) -> Result<(u64, bool), String> {
    let mut bits = 0u64;
    let mut restricted = true;
    for part in spec.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step: u32 = s.parse().map_err(|_| format!("bad step `{s}`"))?;
                if step == 0 {
                    return Err("step 0".into());
                }
                (r, step)
            }
            None => (part, 1),
        };
        let (lo, hi) = if range == "*" || range == "?" {
            if step == 1 && spec.split(',').count() == 1 {
                restricted = false;
            }
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            let (a, b) = (
                value(a, min, max, names, names_from)?,
                value(b, min, max, names, names_from)?,
            );
            if a > b {
                return Err(format!("range `{range}` runs backwards"));
            }
            (a, b)
        } else {
            let a = value(range, min, max, names, names_from)?;
            (a, if part.contains('/') { max } else { a })
        };
        let mut v = lo;
        while v <= hi {
            bits |= 1 << v;
            v += step;
        }
    }
    Ok((bits, restricted))
}

impl Cron {
    /// Parses a cron expression.
    pub fn parse(expr: &str) -> Result<Self, String> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        let (sec, rest) = match parts.len() {
            5 => ("0", &parts[..]),
            6 => (parts[0], &parts[1..]),
            n => {
                return Err(format!(
                    "a cron expression has 5 fields (min hour day month weekday) or 6 (with seconds first), not {n}"
                ));
            }
        };
        let ctx = |name: &str, r: Result<(u64, bool), String>| {
            r.map_err(|e| format!("cron `{expr}`, {name}: {e}"))
        };
        let (seconds, _) = ctx("seconds", field(sec, 0, 59, &[], 0))?;
        let (minutes, _) = ctx("minutes", field(rest[0], 0, 59, &[], 0))?;
        let (hours, _) = ctx("hours", field(rest[1], 0, 23, &[], 0))?;
        let (days, days_restricted) = ctx("day of month", field(rest[2], 1, 31, &[], 0))?;
        let (months, _) = ctx("month", field(rest[3], 1, 12, &MONTHS, 1))?;
        let (mut weekdays, weekdays_restricted) =
            ctx("day of week", field(rest[4], 0, 7, &WEEKDAYS, 0))?;
        if weekdays & (1 << 7) != 0 {
            weekdays |= 1;
        }
        Ok(Self {
            seconds,
            minutes,
            hours,
            days,
            months,
            weekdays,
            days_restricted,
            weekdays_restricted,
        })
    }

    fn day_matches(&self, day: u32, weekday: u32) -> bool {
        let d = self.days & (1 << day) != 0;
        let w = self.weekdays & (1 << weekday) != 0;
        match (self.days_restricted, self.weekdays_restricted) {
            (true, true) => d || w,
            (true, false) => d,
            (false, true) => w,
            (false, false) => true,
        }
    }

    /// The first time strictly after `after` (Unix seconds, UTC) that
    /// matches, within five years.
    pub fn next_after(&self, after: u64) -> Option<u64> {
        let limit = after + 5 * 366 * 86_400;
        let mut t = after + 1;
        while t <= limit {
            let days = t / 86_400;
            let sod = t % 86_400;
            let (y, m, d) = civil_from_days(days as i64);
            if self.months & (1 << m) == 0 {
                let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
                t = days_from_civil(ny, nm, 1) as u64 * 86_400;
                continue;
            }
            let weekday = ((days + 4) % 7) as u32;
            if !self.day_matches(d, weekday) {
                t = (days + 1) * 86_400;
                continue;
            }
            let h = sod / 3600;
            if self.hours & (1 << h) == 0 {
                t = days * 86_400 + (h + 1) * 3600;
                continue;
            }
            let mi = (sod % 3600) / 60;
            if self.minutes & (1 << mi) == 0 {
                t = days * 86_400 + h * 3600 + (mi + 1) * 60;
                continue;
            }
            let s = sod % 60;
            if let Some(sec) = (s..60).find(|x| self.seconds & (1 << x) != 0) {
                return Some(days * 86_400 + h * 3600 + mi * 60 + sec);
            }
            t = days * 86_400 + h * 3600 + (mi + 1) * 60;
        }
        None
    }
}

/// Days since 1970-01-01 → (year, month, day). Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parses `500ms`, `30s`, `5m`, `2h`, `1d` and combinations like `1h30m`.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let err = || format!("`{s}` is not a duration (examples: 500ms, 30s, 5m, 1h30m, 1d)");
    let mut total = Duration::ZERO;
    let mut rest = s.trim();
    if rest.is_empty() {
        return Err(err());
    }
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit()).ok_or_else(err)?;
        if digits == 0 {
            return Err(err());
        }
        let n: u64 = rest[..digits].parse().map_err(|_| err())?;
        rest = &rest[digits..];
        let unit_len = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit = &rest[..unit_len];
        rest = &rest[unit_len..];
        let d = match unit {
            "ms" => Duration::from_millis(n),
            "s" => Duration::from_secs(n),
            "m" => Duration::from_secs(n * 60),
            "h" => Duration::from_secs(n * 3600),
            "d" => Duration::from_secs(n * 86_400),
            _ => return Err(err()),
        };
        total = total.checked_add(d).ok_or_else(err)?;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-12-04T03:30:00Z (a Friday).
    const NOW: u64 = 1_796_355_000;

    fn at(y: i64, m: u32, d: u32, h: u64, mi: u64, s: u64) -> u64 {
        days_from_civil(y, m, d) as u64 * 86_400 + h * 3600 + mi * 60 + s
    }

    #[test]
    fn calendar_roundtrip() {
        assert_eq!(at(2026, 12, 4, 3, 30, 0), NOW);
        for days in [0, 59, 60, 365, 11_016, 20_000, 30_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn next_runs() {
        let every_5 = Cron::parse("*/5 * * * *").unwrap();
        assert_eq!(every_5.next_after(NOW), Some(at(2026, 12, 4, 3, 35, 0)));
        let nightly = Cron::parse("0 3 * * *").unwrap();
        assert_eq!(nightly.next_after(NOW), Some(at(2026, 12, 5, 3, 0, 0)));
        let monday = Cron::parse("30 9 * * MON").unwrap();
        assert_eq!(monday.next_after(NOW), Some(at(2026, 12, 7, 9, 30, 0)));
        let new_year = Cron::parse("0 0 1 JAN *").unwrap();
        assert_eq!(new_year.next_after(NOW), Some(at(2027, 1, 1, 0, 0, 0)));
        let seconds = Cron::parse("*/15 * * * * *").unwrap();
        assert_eq!(seconds.next_after(NOW), Some(NOW + 15));
        let leap = Cron::parse("0 12 29 2 *").unwrap();
        assert_eq!(leap.next_after(NOW), Some(at(2028, 2, 29, 12, 0, 0)));
        let sunday7 = Cron::parse("0 0 * * 7").unwrap();
        assert_eq!(sunday7.next_after(NOW), Some(at(2026, 12, 6, 0, 0, 0)));
        // Day of month OR weekday when both are restricted.
        let either = Cron::parse("0 0 15 * FRI").unwrap();
        assert_eq!(either.next_after(NOW), Some(at(2026, 12, 11, 0, 0, 0)));
        let never = Cron::parse("0 0 31 2 *").unwrap();
        assert_eq!(never.next_after(NOW), None);
    }

    #[test]
    fn bad_expressions() {
        for bad in [
            "",
            "* * * *",
            "61 * * * *",
            "* * * * * * *",
            "5-1 * * * *",
            "*/0 * * * *",
            "x * * * *",
        ] {
            assert!(Cron::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("1h30m"), Ok(Duration::from_secs(5400)));
        assert_eq!(parse_duration("250ms"), Ok(Duration::from_millis(250)));
        assert_eq!(parse_duration("2d"), Ok(Duration::from_secs(172_800)));
        for bad in ["", "s", "10", "10x", "1.5h", "-1s"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }
}
