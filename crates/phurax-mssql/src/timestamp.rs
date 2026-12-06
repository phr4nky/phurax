//! `Timestamp` on SQL Server: written as `DATETIMEOFFSET` (offset 0) with
//! 100-nanosecond precision; read from `DATETIMEOFFSET`, `DATETIME2`,
//! `DATETIME` and `SMALLDATETIME`.

use std::borrow::Cow;

use tiberius::time::{Date, DateTime2, DateTimeOffset, Time};
use tiberius::{ColumnData, FromSql, FromSqlOwned, ToSql};

phurax_core::__timestamp_type!("100-nanosecond");

const NANOS_PER_DAY: i128 = 86_400 * 1_000_000_000;
/// Days from 0001-01-01 (the base of `DATE`, `DATETIME2`,
/// `DATETIMEOFFSET`) to 1970-01-01.
const DAYS_0001_TO_1970: i64 = 719_162;
/// Days from 1900-01-01 (the base of `DATETIME`, `SMALLDATETIME`) to
/// 1970-01-01.
const DAYS_1900_TO_1970: i64 = 25_567;
/// Days from 0001-01-01 to 9999-12-31, the last day SQL Server stores.
const MAX_DAYS: i64 = 3_652_058;

/// The `DATETIMEOFFSET` (offset 0) of a timestamp: days since 0001-01-01 and
/// 100 ns since midnight, both UTC. `None` before the year 1.
fn to_datetimeoffset(t: jiff::Timestamp) -> Option<DateTimeOffset> {
    let nanos = t.as_nanosecond();
    let days = i64::try_from(nanos.div_euclid(NANOS_PER_DAY)).ok()? + DAYS_0001_TO_1970;
    if !(0..=MAX_DAYS).contains(&days) {
        return None;
    }
    let increments = u64::try_from(nanos.rem_euclid(NANOS_PER_DAY) / 100).ok()?;
    let date = Date::new(u32::try_from(days).ok()?);
    Some(DateTimeOffset::new(
        DateTime2::new(date, Time::new(increments, 7)),
        0,
    ))
}

fn conversion(message: String) -> tiberius::error::Error {
    tiberius::error::Error::Conversion(message.into())
}

/// The timestamp of a day count since 1970-01-01 and nanoseconds since
/// midnight, UTC.
fn from_days_nanos(days_since_1970: i64, nanos: i128) -> tiberius::Result<jiff::Timestamp> {
    if !(0..NANOS_PER_DAY).contains(&nanos) {
        return Err(conversion(format!("time of day out of range: {nanos} ns")));
    }
    let total = i128::from(days_since_1970) * NANOS_PER_DAY + nanos;
    jiff::Timestamp::from_nanosecond(total)
        .map_err(|e| conversion(format!("not a valid timestamp: {e}")))
}

/// Nanoseconds since midnight of a `TIME` part (`increments` of 10^-scale s).
fn time_nanos(time: Time) -> tiberius::Result<i128> {
    let scale = u32::from(time.scale());
    if scale > 9 {
        return Err(conversion(format!("time scale {scale} is not supported")));
    }
    Ok(i128::from(time.increments()) * 10i128.pow(9 - scale))
}

fn from_datetime2(dt: DateTime2) -> tiberius::Result<jiff::Timestamp> {
    from_days_nanos(
        i64::from(dt.date().days()) - DAYS_0001_TO_1970,
        time_nanos(dt.time())?,
    )
}

/// The instant a column value stands for; `None` for `NULL`.
fn read(data: &ColumnData<'static>) -> tiberius::Result<Option<jiff::Timestamp>> {
    Ok(match data {
        // The date and time of a DATETIMEOFFSET are UTC; the offset only says
        // how the value was written.
        ColumnData::DateTimeOffset(v) => v.map(|v| from_datetime2(v.datetime2())).transpose()?,
        ColumnData::DateTime2(v) => v.map(from_datetime2).transpose()?,
        // 1/300 s since midnight.
        ColumnData::DateTime(v) => v
            .map(|v| {
                from_days_nanos(
                    i64::from(v.days()) - DAYS_1900_TO_1970,
                    i128::from(v.seconds_fragments()) * 1_000_000_000 / 300,
                )
            })
            .transpose()?,
        // Minutes since midnight.
        ColumnData::SmallDateTime(v) => v
            .map(|v| {
                from_days_nanos(
                    i64::from(v.days()) - DAYS_1900_TO_1970,
                    i128::from(v.seconds_fragments()) * 60 * 1_000_000_000,
                )
            })
            .transpose()?,
        other => {
            return Err(conversion(format!(
                "cannot read {other:?} as a Timestamp; use DATETIMEOFFSET or DATETIME2"
            )));
        }
    })
}

impl ToSql for Timestamp {
    fn to_sql(&self) -> ColumnData<'_> {
        match to_datetimeoffset(self.0) {
            Some(v) => ColumnData::DateTimeOffset(Some(v)),
            // Before the year 1: SQL Server refuses the text with a
            // conversion error (a `ToSql` value cannot fail here).
            None => ColumnData::String(Some(Cow::Owned(self.0.to_string()))),
        }
    }
}

impl<'a> FromSql<'a> for Timestamp {
    fn from_sql(value: &'a ColumnData<'static>) -> tiberius::Result<Option<Self>> {
        Ok(read(value)?.map(Self))
    }
}

impl FromSqlOwned for Timestamp {
    fn from_sql_owned(value: ColumnData<'static>) -> tiberius::Result<Option<Self>> {
        Ok(read(&value)?.map(Self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tiberius::time::{DateTime, SmallDateTime};

    fn ts(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn back(t: Timestamp) -> Timestamp {
        <Timestamp as FromSqlOwned>::from_sql_owned(owned(t.to_sql()))
            .unwrap()
            .unwrap()
    }

    fn owned(data: ColumnData<'_>) -> ColumnData<'static> {
        crate::owned(data)
    }

    #[test]
    fn writes_datetimeoffset_in_utc() {
        // 10:11:12.3456789 UTC, written with an offset of +01:00.
        let t = ts("2026-12-05T11:11:12.3456789+01:00");
        let ColumnData::DateTimeOffset(Some(v)) = t.to_sql() else {
            panic!("not a DATETIMEOFFSET")
        };
        assert_eq!(v.offset(), 0);
        assert_eq!(v.datetime2().time().scale(), 7);
        assert_eq!(
            v.datetime2().time().increments(),
            ((10 * 3600 + 11 * 60 + 12) * 10_000_000) + 3_456_789
        );
        // 2026-12-05 is day 20792 since 1970-01-01.
        assert_eq!(
            i64::from(v.datetime2().date().days()),
            DAYS_0001_TO_1970 + 20_792
        );
    }

    #[test]
    fn round_trips_with_100_nanosecond_precision() {
        for text in [
            "2026-12-05T11:11:12.3456789+01:00",
            "2027-01-31T23:59:59.9999999-08:30",
            "1969-12-31T23:59:59.0000001Z",
            "0001-01-01T00:00:00Z",
            "9999-12-30T21:59:59.9999999Z", // near the last jiff::Timestamp
        ] {
            let t = ts(text);
            assert_eq!(back(t), t, "{text}");
        }
        // Below 100 ns is cut off.
        assert_eq!(
            back(ts("2026-12-05T10:11:12.123456789Z")),
            ts("2026-12-05T10:11:12.1234567Z")
        );
        assert_eq!(
            back(ts("1969-12-31T23:59:59.999999999Z")),
            ts("1969-12-31T23:59:59.9999999Z")
        );
    }

    #[test]
    fn reads_any_offset_as_the_same_instant() {
        let utc = ts("2026-12-05T10:11:12.3456789Z");
        let ColumnData::DateTimeOffset(Some(v)) = utc.to_sql() else {
            panic!("not a DATETIMEOFFSET")
        };
        // As SQL Server sends `2026-12-05 11:11:12.3456789 +01:00`.
        let plus_one = ColumnData::DateTimeOffset(Some(DateTimeOffset::new(v.datetime2(), 60)));
        assert_eq!(
            <Timestamp as FromSqlOwned>::from_sql_owned(plus_one)
                .unwrap()
                .unwrap(),
            utc
        );
    }

    #[test]
    fn reads_datetime2_datetime_and_smalldatetime_as_utc() {
        let dt2 = ColumnData::DateTime2(Some(DateTime2::new(
            Date::new(u32::try_from(DAYS_0001_TO_1970 + 20_792).unwrap()),
            Time::new(36_672_345, 3),
        )));
        assert_eq!(
            Timestamp::from_sql_owned(dt2).unwrap().unwrap(),
            ts("2026-12-05T10:11:12.345Z")
        );
        // DATETIME: 1/300 s; 1.5 s = 450 fragments.
        let days = i32::try_from(DAYS_1900_TO_1970 + 20_792).unwrap();
        let dt = ColumnData::DateTime(Some(DateTime::new(days, (10 * 3600) * 300 + 450)));
        assert_eq!(
            Timestamp::from_sql_owned(dt).unwrap().unwrap(),
            ts("2026-12-05T10:00:01.5Z")
        );
        // Before 1900: negative days.
        let old = ColumnData::DateTime(Some(DateTime::new(-1, 0)));
        assert_eq!(
            Timestamp::from_sql_owned(old).unwrap().unwrap(),
            ts("1899-12-31T00:00:00Z")
        );
        let small = ColumnData::SmallDateTime(Some(SmallDateTime::new(
            u16::try_from(DAYS_1900_TO_1970 + 20_792).unwrap(),
            10 * 60 + 11,
        )));
        assert_eq!(
            Timestamp::from_sql_owned(small).unwrap().unwrap(),
            ts("2026-12-05T10:11:00Z")
        );
    }

    #[test]
    fn reads_null_and_refuses_other_types() {
        assert_eq!(
            Timestamp::from_sql_owned(ColumnData::DateTimeOffset(None)).unwrap(),
            None
        );
        assert_eq!(
            Timestamp::from_sql_owned(ColumnData::DateTime2(None)).unwrap(),
            None
        );
        assert!(Timestamp::from_sql_owned(ColumnData::I64(Some(1))).is_err());
        assert!(Timestamp::from_sql_owned(ColumnData::String(Some("2026-12-05".into()))).is_err());
        // A time of day past midnight from a broken server.
        let bad = ColumnData::DateTime2(Some(DateTime2::new(
            Date::new(0),
            Time::new(86_400 * 10_000_000, 7),
        )));
        assert!(Timestamp::from_sql_owned(bad).is_err());
    }

    #[test]
    fn a_timestamp_before_year_1_is_sent_as_text() {
        let t = ts("-000005-01-01T00:00:00Z");
        assert!(matches!(t.to_sql(), ColumnData::String(Some(_))));
    }
}
