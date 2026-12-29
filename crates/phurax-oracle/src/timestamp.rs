//! [`Timestamp`](crate::Timestamp) in the driver: bound as `TIMESTAMP WITH
//! TIME ZONE` in UTC; read from `TIMESTAMP WITH TIME ZONE` with its offset,
//! and from `TIMESTAMP WITH LOCAL TIME ZONE`, `TIMESTAMP` and `DATE` as UTC.
//! Phurax sets every session's time zone to UTC (see `crate::acquire`), so
//! `LOCAL TIME ZONE` values arrive as UTC wall time; the offset the driver
//! reports for them is the client machine's and is ignored.

use oracle::sql_type::{FromSql, OracleType, ToSql, ToSqlNull};
use oracle::{Connection, ErrorKind, SqlValue};
use phurax_core::db::__jiff;

use crate::Timestamp;

fn out_of_range(message: String) -> oracle::Error {
    oracle::Error::new(ErrorKind::OutOfRange, message)
}

/// The driver's timestamp: the UTC date and time, offset `+00:00`.
pub(crate) fn to_oracle(t: __jiff::Timestamp) -> oracle::Result<oracle::sql_type::Timestamp> {
    let (year, month, day, hour, minute, second, nanosecond) = phurax_core::db::utc_parts(t);
    let nanosecond = u32::try_from(nanosecond)
        .map_err(|_| out_of_range(format!("negative fraction of a second in {t}")))?;
    let as_u32 = |v: i8| u32::try_from(v).map_err(|_| out_of_range(format!("not a date: {t}")));
    oracle::sql_type::Timestamp::new(
        i32::from(year),
        as_u32(month)?,
        as_u32(day)?,
        as_u32(hour)?,
        as_u32(minute)?,
        as_u32(second)?,
        nanosecond,
    )?
    .and_tz_offset(0)
}

/// The point in time of a driver timestamp. Without a time zone (`TIMESTAMP`,
/// `DATE`) the value is taken as UTC.
pub(crate) fn from_oracle(ts: &oracle::sql_type::Timestamp) -> oracle::Result<__jiff::Timestamp> {
    let part = |v: u32| i8::try_from(v).map_err(|_| out_of_range(format!("not a timestamp: {ts}")));
    let year =
        i16::try_from(ts.year()).map_err(|_| out_of_range(format!("year out of range: {ts}")))?;
    let nanosecond = i32::try_from(ts.nanosecond())
        .map_err(|_| out_of_range(format!("fraction out of range: {ts}")))?;
    let civil = __jiff::civil::DateTime::new(
        year,
        part(ts.month())?,
        part(ts.day())?,
        part(ts.hour())?,
        part(ts.minute())?,
        part(ts.second())?,
        nanosecond,
    )
    .map_err(|e| out_of_range(format!("not a timestamp: {ts}: {e}")))?;
    let offset = if ts.with_tz() { ts.tz_offset() } else { 0 };
    __jiff::tz::Offset::from_seconds(offset)
        .and_then(|o| o.to_timestamp(civil))
        .map_err(|e| out_of_range(format!("not a timestamp: {ts}: {e}")))
}

impl ToSql for Timestamp {
    fn oratype(&self, _conn: &Connection) -> oracle::Result<OracleType> {
        Ok(OracleType::TimestampTZ(9))
    }

    fn to_sql(&self, val: &mut SqlValue) -> oracle::Result<()> {
        val.set(&to_oracle(self.0)?)
    }
}

impl ToSqlNull for Timestamp {
    fn oratype_for_null(_conn: &Connection) -> oracle::Result<OracleType> {
        Ok(OracleType::TimestampTZ(9))
    }
}

impl FromSql for Timestamp {
    fn from_sql(val: &SqlValue) -> oracle::Result<Self> {
        let mut ts = oracle::sql_type::Timestamp::from_sql(val)?;
        if matches!(val.oracle_type()?, OracleType::TimestampLTZ(_)) {
            // Wall time of the session, which is UTC.
            ts = ts.and_tz_offset(0)?;
        }
        from_oracle(&ts).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jiff(s: &str) -> __jiff::Timestamp {
        s.parse().unwrap()
    }

    #[test]
    fn written_in_utc_with_zero_offset() {
        let ts = to_oracle(jiff("2027-01-31T23:59:59.999+01:00")).unwrap();
        assert_eq!(
            (ts.year(), ts.month(), ts.day()),
            (2027, 1, 31),
            "the UTC date"
        );
        assert_eq!((ts.hour(), ts.minute(), ts.second()), (22, 59, 59));
        assert_eq!(ts.nanosecond(), 999_000_000);
        assert!(ts.with_tz());
        assert_eq!(ts.tz_offset(), 0);
    }

    #[test]
    fn round_trip_keeps_nanoseconds() {
        for s in [
            "2026-12-05T10:11:12.345Z",
            "1970-01-01T00:00:00Z",
            "1969-12-31T23:59:59.000000001Z",
            "9999-12-30T00:00:00.999999999Z",
        ] {
            let t = jiff(s);
            assert_eq!(from_oracle(&to_oracle(t).unwrap()).unwrap(), t, "{s}");
        }
    }

    #[test]
    fn reads_any_offset() {
        let base = oracle::sql_type::Timestamp::new(2026, 12, 5, 15, 41, 12, 345_000_000).unwrap();
        let india = base.and_tz_hm_offset(5, 30).unwrap();
        assert_eq!(
            from_oracle(&india).unwrap(),
            jiff("2026-12-05T10:11:12.345Z")
        );
        let west = oracle::sql_type::Timestamp::new(2026, 12, 4, 23, 11, 12, 0)
            .unwrap()
            .and_tz_hm_offset(-11, 0)
            .unwrap();
        assert_eq!(from_oracle(&west).unwrap(), jiff("2026-12-05T10:11:12Z"));
        // Newfoundland: negative hours and minutes.
        let nl = oracle::sql_type::Timestamp::new(2026, 12, 5, 6, 41, 12, 0)
            .unwrap()
            .and_tz_hm_offset(-3, -30)
            .unwrap();
        assert_eq!(from_oracle(&nl).unwrap(), jiff("2026-12-05T10:11:12Z"));
    }

    #[test]
    fn without_time_zone_is_utc() {
        // TIMESTAMP and DATE come without a time zone.
        let plain = oracle::sql_type::Timestamp::new(2026, 12, 5, 10, 11, 12, 500_000).unwrap();
        assert!(!plain.with_tz());
        assert_eq!(
            from_oracle(&plain).unwrap(),
            jiff("2026-12-05T10:11:12.0005Z")
        );
    }

    #[test]
    fn parsed_driver_text_round_trips() {
        // What the driver yields for a timestamp read as text.
        let ts: oracle::sql_type::Timestamp = "2026-12-05 12:11:12.345 +02:00".parse().unwrap();
        assert_eq!(from_oracle(&ts).unwrap(), jiff("2026-12-05T10:11:12.345Z"));
    }

    #[test]
    fn years_oracle_cannot_store_are_refused() {
        let e = to_oracle(jiff("-005000-01-01T00:00:00Z")).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::OutOfRange);
    }

    #[test]
    fn invalid_dates_are_refused() {
        // `Timestamp::new` checks ranges only: 31 February passes there.
        let feb = oracle::sql_type::Timestamp::new(2026, 2, 31, 0, 0, 0, 0).unwrap();
        assert_eq!(from_oracle(&feb).unwrap_err().kind(), ErrorKind::OutOfRange);
    }

    #[test]
    fn binds_and_options() {
        fn bindable<T: ToSql + Clone + Send + Sync + 'static>() {}
        bindable::<Timestamp>();
        bindable::<Option<Timestamp>>();
        fn readable<T: FromSql>() {}
        readable::<Timestamp>();
        readable::<Option<Timestamp>>();
        let t = Timestamp::now();
        let _ = crate::IntoParam::into_param(t);
        let (by_ref, some) = (&t, &Some(t));
        let _ = crate::IntoParam::into_param(by_ref);
        let _ = crate::IntoParam::into_param(Some(t));
        let _ = crate::IntoParam::into_param(some);
        let mut b = crate::Binder::default();
        b.bind("at", &t).unwrap();
        b.bind("later", &None::<Timestamp>).unwrap();
    }
}
