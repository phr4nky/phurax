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

/// An item with several failing fields: the list stops between items, so
/// without a cap in `push` the last item looked at could add its errors
/// past the limit.
#[derive(Validate)]
struct Wide {
    #[validate(required)]
    a: Option<String>,
    #[validate(required)]
    b: Option<String>,
    #[validate(required)]
    c: Option<String>,
}

#[derive(Validate)]
struct Order {
    #[validate(length(max = 5), nested)]
    items: Vec<Wide>,
    #[validate(length(max = 5), nested)]
    queue: VecDeque<Wide>,
}

fn wide() -> Wide {
    Wide {
        a: None,
        b: None,
        c: None,
    }
}

/// Errors never pass the cap, also when one item or one custom
/// validator reports many.
#[test]
fn field_errors_never_pass_the_cap() {
    #[derive(Validate)]
    struct Lists {
        #[validate(nested)]
        items: Vec<Wide>,
    }
    let lists = Lists {
        items: (0..10_000).map(|_| wide()).collect(),
    };
    let mut errors = Vec::new();
    lists.validate_into("", &mut errors);
    assert_eq!(errors.len(), MAX_FIELD_ERRORS);

    struct Noisy;
    impl phurax::core::validate::Validate for Noisy {
        fn validate_into(&self, prefix: &str, errors: &mut Vec<FieldError>) {
            for i in 0..10_000 {
                phurax::core::validate::push(
                    errors,
                    prefix,
                    &format!("f{i}"),
                    "custom",
                    "x".into(),
                );
            }
        }
    }
    let mut errors = Vec::new();
    Noisy.validate_into("", &mut errors);
    assert_eq!(errors.len(), MAX_FIELD_ERRORS);
    assert!(errors.capacity() < 4 * MAX_FIELD_ERRORS);
}

/// A huge list over its `length` limit with invalid items: the length
/// error first, then the items up to the cap, never more.
#[test]
fn a_list_over_its_length_limit_stays_within_the_cap() {
    let order = Order {
        items: (0..100_000).map(|_| wide()).collect(),
        queue: (0..100_000).map(|_| wide()).collect(),
    };
    let mut errors = Vec::new();
    order.validate_into("", &mut errors);
    assert_eq!(errors.len(), MAX_FIELD_ERRORS);
    assert_eq!(
        (errors[0].field.as_str(), errors[0].code),
        ("items", "length")
    );
    assert_eq!(errors[1].field, "items[0].a");
    // The second list is not reached: the cap is full.
    assert!(!errors.iter().any(|e| e.field.starts_with("queue")));

    // Within the limit the items are checked with their paths.
    let order = Order {
        items: vec![Wide {
            a: Some("x".into()),
            b: Some("y".into()),
            c: None,
        }],
        queue: VecDeque::new(),
    };
    let err = order.validate().unwrap_err();
    let phurax::Error::Validation(list) = err else {
        panic!("{err}");
    };
    let fields: Vec<_> = list.iter().map(|e| e.field.as_str()).collect();
    assert_eq!(fields, ["items[0].c"]);
    // And a valid order passes.
    let ok = Order {
        items: vec![Wide {
            a: Some("x".into()),
            b: Some("y".into()),
            c: Some("z".into()),
        }],
        queue: VecDeque::new(),
    };
    assert!(ok.validate().is_ok());
}
