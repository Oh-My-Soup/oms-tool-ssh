//! Matches a host name against an OpenSSH host pattern.

/// Match `text` against `pattern`, where `*` stands for any text and `?` for one character. ASCII
/// letters match in both cases.
pub(crate) fn host_glob_matches(pattern: &str, text: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return pattern.eq_ignore_ascii_case(text);
    }
    let pattern_chars: Vec<char> = pattern.chars().map(|ch| ch.to_ascii_lowercase()).collect();
    let text_chars: Vec<char> = text.chars().map(|ch| ch.to_ascii_lowercase()).collect();

    let mut pattern_idx = 0usize;
    let mut text_idx = 0usize;
    let mut last_star: Option<usize> = None;
    let mut retry_from = 0usize;

    while let Some(actual) = text_chars.get(text_idx) {
        let expected = pattern_chars.get(pattern_idx);
        if expected == Some(&'?') || expected == Some(actual) {
            pattern_idx += 1;
            text_idx += 1;
        } else if expected == Some(&'*') {
            last_star = Some(pattern_idx);
            pattern_idx += 1;
            retry_from = text_idx;
        } else if let Some(star_idx) = last_star {
            pattern_idx = star_idx + 1;
            retry_from += 1;
            text_idx = retry_from;
        } else {
            return false;
        }
    }

    while pattern_chars.get(pattern_idx) == Some(&'*') {
        pattern_idx += 1;
    }
    pattern_idx == pattern_chars.len()
}

#[cfg(test)]
mod tests {
    use super::host_glob_matches;

    #[test]
    fn wildcards_match_whole_host_names() {
        for (pattern, text, expected) in [
            ("example.com", "example.com", true),
            ("example.com", "example.com.evil", false),
            ("Example.COM", "eXample.com", true),
            ("*.Example.com", "A.example.COM", true),
            ("*.example.com", "example.com", false),
            ("*", "", true),
            ("?", "", false),
            ("host?", "host1", true),
            ("host?", "host12", false),
            ("*a*b", "xayab", true),
            ("*a*b", "xaya", false),
            ("[*]:22", "[example.com]:22", true),
            ("[*]:22", "[example.com]:2222", false),
        ] {
            assert_eq!(
                host_glob_matches(pattern, text),
                expected,
                "pattern `{pattern}` on `{text}`"
            );
        }
    }
}
