//! Paths: from a request's path to a route, and its parameters to types.

use std::sync::Arc;

use percent_encoding::percent_decode_str;
use serde::de::value::{MapDeserializer, SeqDeserializer, StrDeserializer};
use serde::de::{self, Deserializer, IntoDeserializer, Visitor};

/// One level per path segment.
#[derive(Clone, Default)]
pub(crate) struct Tree {
    /// Literal segments, sorted.
    literals: Vec<(Box<str>, Tree)>,
    /// `{name}`.
    param: Option<Box<Tree>>,
    /// `{*rest}`: ends the path.
    rest: Option<End>,
    /// The route that ends here.
    end: Option<End>,
}

#[derive(Clone)]
struct End {
    route: usize,
    /// They belong to the route: `/{id}` and `/{user}/orders` share a level.
    names: Arc<[Arc<str>]>,
}

/// The parameters of a request's path, decoded; `None` for one that is not
/// UTF-8. Refused when the handler asks for them, so after its middleware.
#[derive(Clone)]
pub(crate) struct UrlParams(pub(crate) Vec<(Arc<str>, Option<String>)>);

impl Tree {
    /// Adds `route` for the path; the index of the one that has it already.
    pub(crate) fn insert(&mut self, path: &str, route: usize) -> Result<usize, &'static str> {
        let segments = path.strip_prefix('/').ok_or("a path starts with `/`")?;
        let mut names: Vec<Arc<str>> = Vec::new();
        let mut node = self;
        let mut rest = false;
        for segment in segments.split('/') {
            if rest {
                return Err("`{*name}` must be the last segment");
            }
            let inner = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}'));
            let Some(inner) = inner else {
                if segment.contains(['{', '}']) || segment.starts_with([':', '*']) {
                    return Err("a parameter is a whole segment, `{name}` or `{*name}`");
                }
                let at = match node.literals.binary_search_by(|(l, _)| (**l).cmp(segment)) {
                    Ok(at) => at,
                    Err(at) => {
                        node.literals.insert(at, (segment.into(), Tree::default()));
                        at
                    }
                };
                node = &mut node.literals[at].1;
                continue;
            };
            let name = inner.strip_prefix('*').unwrap_or(inner);
            rest = name.len() < inner.len();
            if name.is_empty() || name.contains(['{', '}', '*']) {
                return Err("a parameter needs a name, `{name}` or `{*name}`");
            }
            if names.iter().any(|n| **n == *name) {
                return Err("two parameters have the same name");
            }
            names.push(name.into());
            if !rest {
                node = node.param.get_or_insert_default();
            }
        }
        let end = if rest { &mut node.rest } else { &mut node.end };
        let names = names.into();
        Ok(end.get_or_insert(End { route, names }).route)
    }

    /// The route of a request's path, and its parameters if it has any. A
    /// literal goes before a parameter, a parameter before `{*rest}`.
    pub(crate) fn find(&self, path: &str) -> Option<(usize, Option<UrlParams>)> {
        let mut values = Vec::new();
        let end = self.walk(Some(path.strip_prefix('/')?), &mut values)?;
        let params = (!values.is_empty()).then(|| {
            let decode = |raw: &str| {
                let text = percent_decode_str(raw).decode_utf8().ok()?;
                Some(text.into_owned())
            };
            let pairs = end
                .names
                .iter()
                .cloned()
                .zip(values.into_iter().map(decode));
            UrlParams(pairs.collect())
        });
        Some((end.route, params))
    }

    /// `path` without its leading slash; `None` when it is used up. Visits
    /// every level at most once.
    fn walk<'p>(&self, path: Option<&'p str>, values: &mut Vec<&'p str>) -> Option<&End> {
        let Some(path) = path else {
            return self.end.as_ref();
        };
        let (segment, left) = match path.split_once('/') {
            Some((segment, left)) => (segment, Some(left)),
            None => (path, None),
        };
        if let Ok(at) = (self.literals).binary_search_by(|(l, _)| (**l).cmp(segment))
            && let Some(end) = self.literals[at].1.walk(left, values)
        {
            return Some(end);
        }
        if let Some(param) = &self.param
            && !segment.is_empty()
        {
            values.push(segment);
            if let Some(end) = param.walk(left, values) {
                return Some(end);
            }
            values.pop();
        }
        let rest = self.rest.as_ref().filter(|_| !path.is_empty())?;
        values.push(path);
        Some(rest)
    }
}

/// Why parameters do not fit the type. Never names the submitted value.
#[derive(Debug)]
pub(crate) enum ParamError {
    /// The client's: a value of the wrong kind.
    Value(String),
    /// The application's: the type does not fit the path.
    Type(String),
}

impl std::fmt::Display for ParamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Value(text) | Self::Type(text)) = self;
        f.write_str(text)
    }
}

impl std::error::Error for ParamError {}

impl de::Error for ParamError {
    // A type's own message, which may quote the value.
    fn custom<T: std::fmt::Display>(_: T) -> Self {
        Self::Value("invalid path parameter".into())
    }
    fn invalid_length(got: usize, expected: &dyn de::Expected) -> Self {
        Self::Type(format!(
            "the path has {got} parameters, the type {expected}"
        ))
    }
    fn missing_field(field: &'static str) -> Self {
        Self::Type(format!("the path has no parameter `{field}`"))
    }
}

type Pair = (Arc<str>, String);

/// All parameters of a path.
pub(crate) struct Params<'de>(pub(crate) &'de [Pair]);

impl<'de> Params<'de> {
    fn one(&self) -> Result<Param<'de>, ParamError> {
        match self.0 {
            [(name, value)] => Ok(Param { name, value }),
            _ => Err(ParamError::Type(format!(
                "the path has {} parameters, the type takes one: use a tuple or a struct",
                self.0.len()
            ))),
        }
    }

    fn each(&self) -> impl Iterator<Item = Param<'de>> + use<'de> {
        self.0.iter().map(|(name, value)| Param { name, value })
    }

    fn exactly(&self, len: usize) -> Result<(), ParamError> {
        if self.0.len() == len {
            return Ok(());
        }
        let got = self.0.len();
        Err(ParamError::Type(format!(
            "the path has {got} parameters, the type takes {len}"
        )))
    }
}

/// One parameter.
#[derive(Clone, Copy)]
struct Param<'de> {
    name: &'de str,
    value: &'de str,
}

impl<'de> IntoDeserializer<'de, ParamError> for Param<'de> {
    type Deserializer = Self;
    fn into_deserializer(self) -> Self {
        self
    }
}

impl Param<'_> {
    fn named(self, e: ParamError) -> ParamError {
        match e {
            ParamError::Value(_) => {
                ParamError::Value(format!("invalid path parameter `{}`", self.name))
            }
            e => e,
        }
    }
}

macro_rules! forwarded {
    () => {
        fn deserialize_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
            self.deserialize_str(v)
        }
        fn deserialize_identifier<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
            self.deserialize_str(v)
        }
        fn deserialize_string<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
            self.deserialize_str(v)
        }
        fn deserialize_byte_buf<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
            self.deserialize_bytes(v)
        }
        fn deserialize_unit_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            v: V,
        ) -> Result<V::Value, ParamError> {
            self.deserialize_unit(v)
        }
        fn deserialize_newtype_struct<V: Visitor<'de>>(
            self,
            _: &'static str,
            v: V,
        ) -> Result<V::Value, ParamError> {
            v.visit_newtype_struct(self)
        }
        fn deserialize_unit<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
            v.visit_unit()
        }
    };
}

macro_rules! single {
    ($($method:ident)*) => {$(
        fn $method<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
            self.one()?.$method(v)
        }
    )*};
}

impl<'de> Deserializer<'de> for Params<'de> {
    type Error = ParamError;
    forwarded!();
    single! {
        deserialize_bool deserialize_i8 deserialize_i16 deserialize_i32 deserialize_i64
        deserialize_i128 deserialize_u8 deserialize_u16 deserialize_u32 deserialize_u64
        deserialize_u128 deserialize_f32 deserialize_f64 deserialize_char deserialize_str
        deserialize_bytes deserialize_option
    }

    fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
        v.visit_seq(SeqDeserializer::new(self.each()))
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, ParamError> {
        self.exactly(len)?;
        self.deserialize_seq(v)
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        len: usize,
        v: V,
    ) -> Result<V::Value, ParamError> {
        self.deserialize_tuple(len, v)
    }
    fn deserialize_map<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
        v.visit_map(MapDeserializer::new(self.each().map(|p| (p.name, p))))
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, ParamError> {
        self.deserialize_map(v)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, ParamError> {
        self.one()?.deserialize_enum(name, variants, v)
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
        v.visit_unit()
    }
}

macro_rules! numbers {
    ($($method:ident $visit:ident $what:literal,)*) => {$(
        fn $method<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
            let value = self.value.parse().map_err(|_| {
                ParamError::Value(format!(
                    concat!("invalid path parameter `{}`: expected ", $what),
                    self.name
                ))
            })?;
            v.$visit(value).map_err(|e| self.named(e))
        }
    )*};
}

macro_rules! not_one {
    ($($method:ident($($arg:ident: $ty:ty),*))*) => {$(
        fn $method<V: Visitor<'de>>(self, $($arg: $ty,)* _: V) -> Result<V::Value, ParamError> {
            Err(ParamError::Type(format!(
                "the path parameter `{}` cannot be a {}",
                self.name,
                std::any::type_name::<V::Value>()
            )))
        }
    )*};
}

impl<'de> Deserializer<'de> for Param<'de> {
    type Error = ParamError;
    forwarded!();
    numbers! {
        deserialize_bool visit_bool "true or false",
        deserialize_i8 visit_i8 "i8",
        deserialize_i16 visit_i16 "i16",
        deserialize_i32 visit_i32 "i32",
        deserialize_i64 visit_i64 "i64",
        deserialize_i128 visit_i128 "i128",
        deserialize_u8 visit_u8 "u8",
        deserialize_u16 visit_u16 "u16",
        deserialize_u32 visit_u32 "u32",
        deserialize_u64 visit_u64 "u64",
        deserialize_u128 visit_u128 "u128",
        deserialize_f32 visit_f32 "f32",
        deserialize_f64 visit_f64 "f64",
        deserialize_char visit_char "one character",
    }
    not_one! {
        deserialize_seq()
        deserialize_tuple_struct(_name: &'static str, _len: usize)
        deserialize_map()
        deserialize_struct(_name: &'static str, _fields: &'static [&'static str])
    }

    fn deserialize_str<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
        v.visit_borrowed_str(self.value).map_err(|e| self.named(e))
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
        let bytes = self.value.as_bytes();
        v.visit_borrowed_bytes(bytes).map_err(|e| self.named(e))
    }
    fn deserialize_option<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
        v.visit_some(self)
    }
    /// A pair is the name and the value, as in `Vec<(String, String)>`.
    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, v: V) -> Result<V::Value, ParamError> {
        if len != 2 {
            return Err(ParamError::Type(format!(
                "the path parameter `{}` cannot be a tuple of {len}",
                self.name
            )));
        }
        let name = Param {
            name: self.name,
            value: self.name,
        };
        v.visit_seq(SeqDeserializer::new([name, self].into_iter()))
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> Result<V::Value, ParamError> {
        let variant: StrDeserializer<'_, ParamError> = self.value.into_deserializer();
        v.visit_enum(variant).map_err(|e| self.named(e))
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, v: V) -> Result<V::Value, ParamError> {
        v.visit_unit()
    }
}
