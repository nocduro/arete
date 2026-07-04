use netlink_arena::types::BridgeVlanEntry;

pub mod bridge;
pub mod debug;
pub mod index;
pub mod interfaces;
pub mod login;
pub mod routes;
pub mod stats;

const DEFAULT_REDIRECT: &str = "/";

/// Parse a comma-separated string of VLAN IDs and ranges into a sorted, deduplicated `Vec<u16>`.
/// Supports individual IDs (`1,5,100`) and inclusive ranges (`1-10,20-30`).
/// An empty string produces an empty vec.
/// Valid VLAN range: 1–4094. 0 is reserved, 4095 is reserved (802.1Q).
pub(crate) const VLAN_MIN: u16 = 1;
pub(crate) const VLAN_MAX: u16 = 4094;

fn validate_vid(vid: u16) -> Result<(), String> {
    if !(VLAN_MIN..=VLAN_MAX).contains(&vid) {
        return Err(format!(
            "VLAN ID {vid} out of range ({VLAN_MIN}-{VLAN_MAX})"
        ));
    }
    Ok(())
}

/// Create the VLAN list for editing in the web ui. Input slice must be sorted
/// without duplicates.
/// Collapse large port ranges 1,2,3,4 to 1-4, and add commas between items.
pub(crate) fn format_vlan_list(vlans: &[BridgeVlanEntry]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for chunk in vlans.chunk_by(|a, b| b.vid.saturating_sub(1) == a.vid) {
        if !out.is_empty() {
            out.push(',');
        }
        let first = chunk.first().unwrap().vid;
        let last = chunk.last().unwrap().vid;
        if first == last {
            write!(out, "{first}").unwrap();
        } else {
            write!(out, "{first}-{last}").unwrap();
        }
    }
    out
}

pub(crate) fn parse_vlan_list(s: &str) -> Result<Vec<u16>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }

    let mut result = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            let start: u16 = start
                .trim()
                .parse()
                .map_err(|_| format!("invalid range start: {start:?}"))?;
            let end: u16 = end
                .trim()
                .parse()
                .map_err(|_| format!("invalid range end: {end:?}"))?;
            if start > end {
                return Err(format!("invalid range: {start}-{end}"));
            }
            validate_vid(start)?;
            validate_vid(end)?;
            result.extend(start..=end);
        } else {
            let vid: u16 = part
                .parse()
                .map_err(|_| format!("invalid VLAN ID: {part:?}"))?;
            validate_vid(vid)?;
            result.push(vid);
        }
    }

    result.sort_unstable();
    result.dedup();
    Ok(result)
}

pub fn safe_redirect(next: Option<&str>) -> &str {
    match next {
        Some(path) if path.starts_with('/') && !path.starts_with("//") && !path.contains("://") => {
            path
        }
        _ => DEFAULT_REDIRECT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlan_list_empty() {
        assert_eq!(parse_vlan_list("").unwrap(), Vec::<u16>::new());
        assert_eq!(parse_vlan_list("  ").unwrap(), Vec::<u16>::new());
    }

    #[test]
    fn vlan_list_single() {
        assert_eq!(parse_vlan_list("1").unwrap(), vec![1u16]);
        assert_eq!(parse_vlan_list("4094").unwrap(), vec![4094u16]);
    }

    #[test]
    fn vlan_list_comma_separated() {
        assert_eq!(parse_vlan_list("1,5,100").unwrap(), vec![1u16, 5, 100]);
    }

    #[test]
    fn vlan_list_range() {
        assert_eq!(parse_vlan_list("1-5").unwrap(), vec![1u16, 2, 3, 4, 5]);
    }

    #[test]
    fn vlan_list_mixed() {
        assert_eq!(
            parse_vlan_list("1,10-12,100").unwrap(),
            vec![1u16, 10, 11, 12, 100]
        );
    }

    #[test]
    fn vlan_list_deduplicates() {
        assert_eq!(parse_vlan_list("1,1,2,1-3").unwrap(), vec![1u16, 2, 3]);
    }

    #[test]
    fn vlan_list_sorts() {
        assert_eq!(parse_vlan_list("100,1,50").unwrap(), vec![1u16, 50, 100]);
    }

    #[test]
    fn vlan_list_whitespace() {
        assert_eq!(
            parse_vlan_list(" 1 , 2 , 3-5 ").unwrap(),
            vec![1u16, 2, 3, 4, 5]
        );
    }

    #[test]
    fn vlan_list_single_element_range() {
        assert_eq!(parse_vlan_list("5-5").unwrap(), vec![5u16]);
    }

    #[test]
    fn vlan_list_invalid_id() {
        assert!(parse_vlan_list("abc").is_err());
    }

    #[test]
    fn vlan_list_invalid_range() {
        assert!(parse_vlan_list("10-5").is_err());
    }

    #[test]
    fn vlan_list_invalid_range_bound() {
        assert!(parse_vlan_list("1-abc").is_err());
        assert!(parse_vlan_list("abc-5").is_err());
    }

    #[test]
    fn vlan_list_trailing_comma() {
        assert_eq!(parse_vlan_list("1,2,3,").unwrap(), vec![1u16, 2, 3]);
    }

    #[test]
    fn vlan_list_leading_comma() {
        assert_eq!(parse_vlan_list(",1,2,3").unwrap(), vec![1u16, 2, 3]);
    }

    #[test]
    fn vlan_list_duplicate_commas() {
        assert_eq!(parse_vlan_list("1,,2,,,3").unwrap(), vec![1u16, 2, 3]);
    }

    #[test]
    fn vlan_list_rejects_zero() {
        assert!(parse_vlan_list("0").is_err());
        assert!(parse_vlan_list("0,1,2").is_err());
    }

    #[test]
    fn vlan_list_rejects_4095() {
        assert!(parse_vlan_list("4095").is_err());
    }

    #[test]
    fn vlan_list_rejects_above_max() {
        assert!(parse_vlan_list("5000").is_err());
    }

    #[test]
    fn vlan_list_accepts_boundaries() {
        assert_eq!(parse_vlan_list("1").unwrap(), vec![1u16]);
        assert_eq!(parse_vlan_list("4094").unwrap(), vec![4094u16]);
        assert_eq!(parse_vlan_list("1-4094").unwrap().len(), 4094);
    }

    #[test]
    fn vlan_list_rejects_range_starting_at_zero() {
        assert!(parse_vlan_list("0-10").is_err());
    }

    #[test]
    fn vlan_list_rejects_range_ending_above_max() {
        assert!(parse_vlan_list("4090-4095").is_err());
    }

    #[test]
    fn create_vlan_list_one() {
        let vlans = &[BridgeVlanEntry {
            vid: 1000,
            flags: 0,
        }];
        let list = format_vlan_list(vlans);
        assert_eq!(list, "1000")
    }

    #[test]
    fn create_vlan_list_empty() {
        let vlans = &[];
        let list = format_vlan_list(vlans);
        assert_eq!(list, "")
    }

    #[test]
    fn create_vlan_list_two() {
        let vlans = &[
            BridgeVlanEntry { vid: 1, flags: 0 },
            BridgeVlanEntry { vid: 2, flags: 0 },
        ];
        let list = format_vlan_list(vlans);
        assert_eq!(list, "1-2")
    }

    #[test]
    fn create_vlan_list_three() {
        let vlans = &[
            BridgeVlanEntry { vid: 1, flags: 0 },
            BridgeVlanEntry { vid: 2, flags: 0 },
            BridgeVlanEntry { vid: 3, flags: 0 },
        ];
        let list = format_vlan_list(vlans);
        assert_eq!(list, "1-3")
    }

    #[test]
    fn create_vlan_list_mixed() {
        let vlans = &[
            BridgeVlanEntry { vid: 1, flags: 0 },
            BridgeVlanEntry { vid: 2, flags: 0 },
            BridgeVlanEntry { vid: 3, flags: 0 },
            BridgeVlanEntry { vid: 4, flags: 0 },
            BridgeVlanEntry { vid: 5, flags: 0 },
            BridgeVlanEntry { vid: 7, flags: 0 },
            BridgeVlanEntry { vid: 8, flags: 0 },
            BridgeVlanEntry { vid: 9, flags: 0 },
            BridgeVlanEntry { vid: 12, flags: 0 },
            BridgeVlanEntry { vid: 500, flags: 0 },
        ];
        let list = format_vlan_list(vlans);
        assert_eq!(list, "1-5,7-9,12,500")
    }

    #[test]
    fn create_vlan_list_mixed_end_range() {
        let vlans = &[
            BridgeVlanEntry { vid: 1, flags: 0 },
            BridgeVlanEntry { vid: 2, flags: 0 },
            BridgeVlanEntry { vid: 3, flags: 0 },
            BridgeVlanEntry { vid: 4, flags: 0 },
            BridgeVlanEntry { vid: 5, flags: 0 },
            BridgeVlanEntry { vid: 7, flags: 0 },
            BridgeVlanEntry { vid: 8, flags: 0 },
            BridgeVlanEntry { vid: 9, flags: 0 },
            BridgeVlanEntry { vid: 12, flags: 0 },
            BridgeVlanEntry { vid: 500, flags: 0 },
            BridgeVlanEntry { vid: 501, flags: 0 },
            BridgeVlanEntry { vid: 502, flags: 0 },
        ];
        let list = format_vlan_list(vlans);
        assert_eq!(list, "1-5,7-9,12,500-502")
    }

    #[test]
    fn create_vlan_list_no_ranges() {
        let vlans = &[
            BridgeVlanEntry { vid: 1, flags: 0 },
            BridgeVlanEntry { vid: 3, flags: 0 },
            BridgeVlanEntry { vid: 5, flags: 0 },
            BridgeVlanEntry { vid: 7, flags: 0 },
            BridgeVlanEntry { vid: 500, flags: 0 },
        ];
        let list = format_vlan_list(vlans);
        assert_eq!(list, "1,3,5,7,500")
    }
}
