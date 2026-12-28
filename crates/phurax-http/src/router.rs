//! Paths to routes: a tree with one level per path segment.

use std::sync::Arc;

use http::Method;
use percent_encoding::percent_decode_str;
use phurax_core::Error;

use crate::Route;

/// One path segment's place in the tree.
#[derive(Default)]
struct Node {
    /// Literal segments, sorted.
    literals: Vec<(Box<str>, Node)>,
    /// `{name}`.
    param: Option<Box<Node>>,
    /// `{*rest}`: ends the path.
    rest: Vec<Entry>,
    /// Routes that end here.
    ends: Vec<Entry>,
}

struct Entry {
    method: Method,
    /// The names of the path's parameters, in order. They belong to the
    /// route: `/{id}` and `/{user}/orders` share a node.
    names: Vec<Arc<str>>,
    route: Route,
}

#[derive(Default)]
pub(crate) struct Router {
    root: Node,
}

pub(crate) enum Found<'a> {
    Route(&'a Route, Vec<(Arc<str>, String)>),
    /// The path exists for these methods (an `Allow` header).
    OtherMethods(String),
    /// A parameter does not decode to UTF-8.
    BadPath,
    Nothing,
}

impl Router {
    pub(crate) fn add(&mut self, method: Method, path: &str, route: Route) -> Result<(), Error> {
        let bad = |why: &str| Error::config(format!("route `{method} {path}`: {why}"));
        let segments = path
            .strip_prefix('/')
            .ok_or_else(|| bad("a path starts with `/`"))?;
        let mut names: Vec<Arc<str>> = Vec::new();
        let mut node = &mut self.root;
        let mut rest = false;
        for segment in segments.split('/') {
            if rest {
                return Err(bad("`{*…}` must be the last segment"));
            }
            let inner = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}'));
            let Some(inner) = inner else {
                if segment.contains(['{', '}']) {
                    return Err(bad("a parameter is a whole segment, `/{name}`"));
                }
                let at = match node.literals.binary_search_by(|(l, _)| (**l).cmp(segment)) {
                    Ok(at) => at,
                    Err(at) => {
                        node.literals.insert(at, (segment.into(), Node::default()));
                        at
                    }
                };
                node = &mut node.literals[at].1;
                continue;
            };
            let name = inner.strip_prefix('*').unwrap_or(inner);
            rest = name.len() < inner.len();
            if name.is_empty() || name.contains(['{', '}', '*']) {
                return Err(bad("a parameter needs a name, `{name}` or `{*name}`"));
            }
            if names.iter().any(|n| **n == *name) {
                return Err(bad("two parameters have the same name"));
            }
            names.push(name.into());
            if !rest {
                node = node.param.get_or_insert_default();
            }
        }
        let entries = if rest { &mut node.rest } else { &mut node.ends };
        if entries.iter().any(|e| e.method == method) {
            return Err(bad("another route has the same method and path"));
        }
        entries.push(Entry {
            method,
            names,
            route,
        });
        Ok(())
    }

    /// The route for a raw request path. A literal segment goes before a
    /// parameter, a parameter before `{*rest}`; a branch that has the path
    /// but not the method leaves the others their chance.
    pub(crate) fn find(&self, method: &Method, path: &str) -> Found<'_> {
        let Some(path) = path.strip_prefix('/') else {
            return Found::Nothing;
        };
        let mut search = Search {
            method,
            values: Vec::new(),
            allow: Vec::new(),
        };
        if let Some(entry) = search.walk(&self.root, Some(path)) {
            let mut params = Vec::with_capacity(entry.names.len());
            for (name, raw) in entry.names.iter().zip(search.values) {
                let Ok(value) = percent_decode_str(raw).decode_utf8() else {
                    return Found::BadPath;
                };
                params.push((name.clone(), value.into_owned()));
            }
            return Found::Route(&entry.route, params);
        }
        if search.allow.is_empty() {
            return Found::Nothing;
        }
        let mut allow: Vec<&str> = search.allow.iter().map(|m| m.as_str()).collect();
        if allow.contains(&"GET") {
            allow.push("HEAD");
        }
        allow.sort_unstable();
        allow.dedup();
        Found::OtherMethods(allow.join(", "))
    }
}

struct Search<'r, 'p> {
    method: &'p Method,
    /// Raw values of the parameters on the way.
    values: Vec<&'p str>,
    allow: Vec<&'r Method>,
}

impl<'r, 'p> Search<'r, 'p> {
    /// `path` without its leading slash; `None` when it is used up. Every
    /// node is visited at most once.
    fn walk(&mut self, node: &'r Node, path: Option<&'p str>) -> Option<&'r Entry> {
        let Some(path) = path else {
            return self.pick(&node.ends);
        };
        let (segment, left) = match path.split_once('/') {
            Some((segment, left)) => (segment, Some(left)),
            None => (path, None),
        };
        if let Ok(at) = node.literals.binary_search_by(|(l, _)| (**l).cmp(segment))
            && let Some(found) = self.walk(&node.literals[at].1, left)
        {
            return Some(found);
        }
        if let Some(param) = &node.param
            && !segment.is_empty()
        {
            self.values.push(segment);
            if let Some(found) = self.walk(param, left) {
                return Some(found);
            }
            self.values.pop();
        }
        if !node.rest.is_empty() && !path.is_empty() {
            self.values.push(path);
            if let Some(found) = self.pick(&node.rest) {
                return Some(found);
            }
            self.values.pop();
        }
        None
    }

    /// The entry for the method; `GET` answers `HEAD` too.
    fn pick(&mut self, entries: &'r [Entry]) -> Option<&'r Entry> {
        let by = |m: &Method| entries.iter().find(|e| e.method == *m);
        let found = by(self.method).or_else(|| {
            (self.method == Method::HEAD)
                .then(|| by(&Method::GET))
                .flatten()
        });
        if found.is_none() {
            self.allow.extend(entries.iter().map(|e| &e.method));
        }
        found
    }
}
