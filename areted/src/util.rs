use std::cmp::Ordering;

/// Whether `name` can name a Linux network interface: non-empty, under
/// IFNAMSIZ (16 including the NUL), and a conservative charset. The
/// kernel allows more, but nothing a switch config should contain.
pub(crate) fn valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

/// Compare two strings by a leading-text + trailing-number key so interface
/// names sort the way a human reads them (`swp2` before `swp10`, not after).
///
/// The key splits at the first ASCII digit: everything before it is compared
/// lexically, everything after it is parsed as a single `u32`. This handles
/// `prefix+number` names (`swp1`, `eth10`); names with a second number group
/// (`swp1s0`) fall back to the parse of the first group only.
pub(crate) fn nat_cmp(a: &str, b: &str) -> Ordering {
    fn nat_key(s: &str) -> (&str, u32) {
        let i = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
        (&s[..i], s[i..].parse().unwrap_or(0))
    }
    nat_key(a).cmp(&nat_key(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    #[test]
    fn numeric_suffix_orders_by_value_not_lexically() {
        assert_eq!(nat_cmp("swp2", "swp10"), Ordering::Less);
        assert_eq!(nat_cmp("swp10", "swp2"), Ordering::Greater);
    }

    #[test]
    fn equal_names_compare_equal() {
        assert_eq!(nat_cmp("swp1", "swp1"), Ordering::Equal);
    }

    #[test]
    fn prefix_compared_before_number() {
        assert_eq!(nat_cmp("eth0", "swp0"), Ordering::Less);
        assert_eq!(nat_cmp("swp0", "eth99"), Ordering::Greater);
    }

    #[test]
    fn no_digits_falls_back_to_lexical() {
        assert_eq!(nat_cmp("lo", "eth"), Ordering::Greater);
        assert_eq!(nat_cmp("eth", "eth"), Ordering::Equal);
    }

    #[test]
    fn sorts_a_mixed_list() {
        let mut names = vec!["swp10", "swp1", "eth0", "swp2", "eth10"];
        names.sort_unstable_by(|a, b| nat_cmp(a, b));
        assert_eq!(names, vec!["eth0", "eth10", "swp1", "swp2", "swp10"]);
    }
}
