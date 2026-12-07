//! Splitting documents into passages that are embedded one by one.

/// Splits `text` into passages of at most `max` characters, at paragraph,
/// then sentence, then word boundaries. Each passage after the first starts
/// with up to `overlap` characters of the one before, so a statement cut in
/// two is still found.
pub fn chunks(text: &str, max: usize, overlap: usize) -> Vec<String> {
    let max = max.max(100);
    let overlap = overlap.min(max / 2);
    // Pieces no longer than `max`: paragraphs, else sentences, else words.
    let mut pieces: Vec<String> = Vec::new();
    for para in text.split("\n\n").map(str::trim).filter(|p| !p.is_empty()) {
        if para.chars().count() <= max {
            pieces.push(para.to_string());
            continue;
        }
        let mut sentence = String::new();
        for word in para.split_whitespace() {
            let next = sentence.chars().count() + word.chars().count() + 1;
            if next > max && !sentence.is_empty() {
                pieces.push(std::mem::take(&mut sentence));
            }
            if !sentence.is_empty() {
                sentence.push(' ');
            }
            // A single word longer than `max` is cut.
            sentence.push_str(&word.chars().take(max).collect::<String>());
            if word.ends_with(['.', '!', '?']) && sentence.chars().count() > max / 2 {
                pieces.push(std::mem::take(&mut sentence));
            }
        }
        if !sentence.is_empty() {
            pieces.push(sentence);
        }
    }
    // Pieces joined up to `max`, with overlap.
    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    for piece in pieces {
        let len = current.chars().count() + piece.chars().count() + 2;
        if !current.is_empty() && len > max {
            let tail = tail(&current, overlap);
            out.push(std::mem::take(&mut current));
            if !tail.is_empty() && tail.chars().count() + piece.chars().count() < max {
                current = tail;
            }
        }
        if !current.is_empty() {
            current.push_str("\n\n");
        }
        current.push_str(&piece);
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}

/// The last whole words of `text`, at most `n` characters.
fn tail(text: &str, n: usize) -> String {
    if n == 0 {
        return String::new();
    }
    let mut words: Vec<&str> = Vec::new();
    let mut len = 0;
    for w in text.split_whitespace().rev() {
        len += w.chars().count() + 1;
        if len > n {
            break;
        }
        words.push(w);
    }
    words.reverse();
    words.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_text_is_one_chunk() {
        assert_eq!(chunks("One.\n\nTwo.", 1000, 100), vec!["One.\n\nTwo."]);
        assert!(chunks("  \n\n ", 1000, 100).is_empty());
    }

    #[test]
    fn long_text_is_split_with_overlap_and_bounded() {
        let para = "The refund takes five business days. ".repeat(20);
        let text = format!("{para}\n\n{para}\n\nShipping is free above 50 euros.");
        let out = chunks(&text, 300, 60);
        assert!(out.len() > 3, "{out:?}");
        for c in &out {
            assert!(c.chars().count() <= 300, "{} chars: {c}", c.chars().count());
        }
        // Each chunk after the first starts with the end of the one before.
        let first_end: String = out[0].split_whitespace().last().unwrap().into();
        assert!(out[1].contains(&first_end));
        assert!(out.last().unwrap().contains("Shipping is free"));
        // A word longer than the limit is cut, not looped on.
        let long = chunks(&"x".repeat(1000), 200, 0);
        assert!(long.iter().all(|c| c.chars().count() <= 200));
    }
}
