//! `#[validate(nested)]` on a list field stops walking the list once
//! `MAX_FIELD_ERRORS` errors are collected, like a list body does: a large
//! list of invalid items costs at most that many errors, not one per item.

use std::cell::Cell;
use std::collections::VecDeque;

use phurax::core::validate::{FieldError, MAX_FIELD_ERRORS, Validate as _};
use phurax::prelude::*;

thread_local! {
    static CALLS: Cell<usize> = const { Cell::new(0) };
}

/// An item that is always invalid and counts how often it is validated.
struct Counted;

impl phurax::core::validate::Validate for Counted {
    fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
        CALLS.with(|c| c.set(c.get() + 1));
        phurax::core::validate::push(errors, prefix, "x", "custom", "invalid".into());
    }
}

#[derive(Validate)]
struct Lists {
    #[validate(nested)]
    items: Vec<Counted>,
    #[validate(nested)]
    queue: VecDeque<Counted>,
    #[validate(nested)]
    maybe: Option<Vec<Counted>>,
}

fn walk(lists: &Lists) -> (usize, Vec<FieldError>) {
    CALLS.with(|c| c.set(0));
    let mut errors = Vec::new();
    lists.validate_into("", &mut errors);
    (CALLS.with(Cell::get), errors)
}

#[test]
fn nested_lists_stop_at_the_error_cap() {
    let many = 10_000;
    let lists = Lists {
        items: (0..many).map(|_| Counted).collect(),
        queue: (0..many).map(|_| Counted).collect(),
        maybe: Some((0..many).map(|_| Counted).collect()),
    };
    let (calls, errors) = walk(&lists);
    // The walk stops: not 3 × 10 000 items looked at, nor that many errors.
    assert_eq!(calls, MAX_FIELD_ERRORS, "items validated");
    assert_eq!(errors.len(), MAX_FIELD_ERRORS);
    assert_eq!(errors[0].field, "items[0].x");
    assert_eq!(errors[99].field, "items[99].x");
    // validate() reports the capped list.
    let err = lists.validate().unwrap_err();
    let phurax::Error::Validation(list) = err else {
        panic!("{err}");
    };
    assert_eq!(list.len(), MAX_FIELD_ERRORS);
}

#[test]
fn short_nested_lists_are_walked_whole_with_their_paths() {
    let lists = Lists {
        items: vec![Counted, Counted],
        queue: VecDeque::from([Counted]),
        maybe: Some(vec![Counted]),
    };
    let (calls, errors) = walk(&lists);
    assert_eq!(calls, 4);
    let fields: Vec<_> = errors.iter().map(|e| e.field.as_str()).collect();
    assert_eq!(
        fields,
        ["items[0].x", "items[1].x", "queue[0].x", "maybe[0].x"]
    );
}
