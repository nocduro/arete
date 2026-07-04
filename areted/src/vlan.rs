//! VLAN ID list handling.
//!
//! `VlanList` is a sorted, deduplicated set of VLAN IDs that parses from and
//! displays as the compact `1-5,7,100-200` form used by the web UI, log
//! output, and the persisted dataplane config.

use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

/// Valid VLAN range: 1–4094. 0 is reserved, 4095 is reserved (802.1Q).
pub const VLAN_MIN: u16 = 1;
pub const VLAN_MAX: u16 = 4094;

fn validate_vid(vid: u16) -> Result<(), String> {
    if !(VLAN_MIN..=VLAN_MAX).contains(&vid) {
        return Err(format!(
            "VLAN ID {vid} out of range ({VLAN_MIN}-{VLAN_MAX})"
        ));
    }
    Ok(())
}

/// A sorted, deduplicated list of VLAN IDs.
///
/// Displays (and serializes) in the compact range form (`1-5,7,100-200`).
/// Deserializes from either that form or a plain JSON array of IDs — the
/// array form is what dataplane.json files stored before this type existed.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct VlanList(Vec<u16>);

impl VlanList {
    /// Insert `vid`, keeping the list sorted and deduplicated.
    pub fn insert(&mut self, vid: u16) {
        if let Err(pos) = self.0.binary_search(&vid) {
            self.0.insert(pos, vid);
        }
    }
}

impl From<Vec<u16>> for VlanList {
    fn from(mut vids: Vec<u16>) -> Self {
        vids.sort_unstable();
        vids.dedup();
        Self(vids)
    }
}

impl FromIterator<u16> for VlanList {
    fn from_iter<I: IntoIterator<Item = u16>>(iter: I) -> Self {
        Self::from(iter.into_iter().collect::<Vec<u16>>())
    }
}

impl Deref for VlanList {
    type Target = [u16];

    fn deref(&self) -> &[u16] {
        &self.0
    }
}

impl fmt::Display for VlanList {
    /// Compact form: consecutive runs collapse to ranges, `1,2,3,4 → 1-4`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for chunk in self.0.chunk_by(|&a, &b| b.saturating_sub(1) == a) {
            if !first {
                f.write_str(",")?;
            }
            first = false;
            let (start, end) = (chunk[0], chunk[chunk.len() - 1]);
            if start == end {
                write!(f, "{start}")?;
            } else {
                write!(f, "{start}-{end}")?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for VlanList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for VlanList {
    type Err = String;

    /// Parse a comma-separated string of VLAN IDs and ranges. Supports
    /// individual IDs (`1,5,100`) and inclusive ranges (`1-10,20-30`).
    /// An empty string produces an empty list.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.is_empty() {
            return Ok(Self::default());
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
                    return Err(format!(
                        "invalid range {start}-{end}: start is greater than end"
                    ));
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

        Ok(Self::from(result))
    }
}

impl serde::Serialize for VlanList {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for VlanList {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct VlanListVisitor;

        impl<'de> serde::de::Visitor<'de> for VlanListVisitor {
            type Value = VlanList;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a VLAN list string like \"1-5,100\" or an array of VLAN IDs")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<VlanList, E> {
                s.parse().map_err(E::custom)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<VlanList, A::Error> {
                let mut vids = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(vid) = seq.next_element::<u16>()? {
                    validate_vid(vid).map_err(serde::de::Error::custom)?;
                    vids.push(vid);
                }
                Ok(VlanList::from(vids))
            }
        }

        deserializer.deserialize_any(VlanListVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<VlanList, String> {
        s.parse()
    }

    fn vids(list: &VlanList) -> &[u16] {
        list
    }

    // -- parsing --

    #[test]
    fn parse_empty() {
        assert_eq!(vids(&parse("").unwrap()), &[] as &[u16]);
        assert_eq!(vids(&parse("  ").unwrap()), &[] as &[u16]);
    }

    #[test]
    fn parse_single() {
        assert_eq!(vids(&parse("1").unwrap()), &[1]);
        assert_eq!(vids(&parse("4094").unwrap()), &[4094]);
    }

    #[test]
    fn parse_comma_separated() {
        assert_eq!(vids(&parse("1,5,100").unwrap()), &[1, 5, 100]);
    }

    #[test]
    fn parse_range() {
        assert_eq!(vids(&parse("1-5").unwrap()), &[1, 2, 3, 4, 5]);
    }

    #[test]
    fn parse_mixed() {
        assert_eq!(vids(&parse("1,10-12,100").unwrap()), &[1, 10, 11, 12, 100]);
    }

    #[test]
    fn parse_deduplicates() {
        assert_eq!(vids(&parse("1,1,2,1-3").unwrap()), &[1, 2, 3]);
    }

    #[test]
    fn parse_deduplicates_overlapping_ranges() {
        let list = parse("1-10,2,3,2-11").unwrap();
        assert_eq!(vids(&list), (1..=11).collect::<Vec<u16>>().as_slice());
        assert_eq!(list.to_string(), "1-11");
    }

    #[test]
    fn parse_sorts() {
        assert_eq!(vids(&parse("100,1,50").unwrap()), &[1, 50, 100]);
    }

    #[test]
    fn parse_whitespace() {
        assert_eq!(vids(&parse(" 1 , 2 , 3-5 ").unwrap()), &[1, 2, 3, 4, 5]);
    }

    #[test]
    fn parse_single_element_range() {
        assert_eq!(vids(&parse("5-5").unwrap()), &[5]);
    }

    #[test]
    fn parse_invalid_id() {
        assert!(parse("abc").is_err());
    }

    #[test]
    fn parse_invalid_range() {
        // The message surfaces verbatim in the web UI's field error.
        assert_eq!(
            parse("10-5").unwrap_err(),
            "invalid range 10-5: start is greater than end"
        );
    }

    #[test]
    fn parse_invalid_range_bound() {
        assert!(parse("1-abc").is_err());
        assert!(parse("abc-5").is_err());
    }

    #[test]
    fn parse_trailing_comma() {
        assert_eq!(vids(&parse("1,2,3,").unwrap()), &[1, 2, 3]);
    }

    #[test]
    fn parse_leading_comma() {
        assert_eq!(vids(&parse(",1,2,3").unwrap()), &[1, 2, 3]);
    }

    #[test]
    fn parse_duplicate_commas() {
        assert_eq!(vids(&parse("1,,2,,,3").unwrap()), &[1, 2, 3]);
    }

    #[test]
    fn parse_rejects_zero() {
        assert!(parse("0").is_err());
        assert!(parse("0,1,2").is_err());
    }

    #[test]
    fn parse_rejects_4095() {
        assert!(parse("4095").is_err());
    }

    #[test]
    fn parse_rejects_above_max() {
        assert!(parse("5000").is_err());
    }

    #[test]
    fn parse_accepts_boundaries() {
        assert_eq!(vids(&parse("1").unwrap()), &[1]);
        assert_eq!(vids(&parse("4094").unwrap()), &[4094]);
        assert_eq!(parse("1-4094").unwrap().len(), 4094);
    }

    #[test]
    fn parse_rejects_range_starting_at_zero() {
        assert!(parse("0-10").is_err());
    }

    #[test]
    fn parse_rejects_range_ending_above_max() {
        assert!(parse("4090-4095").is_err());
    }

    // -- display --

    #[test]
    fn display_one() {
        assert_eq!(VlanList::from(vec![1000]).to_string(), "1000");
    }

    #[test]
    fn display_empty() {
        assert_eq!(VlanList::default().to_string(), "");
    }

    #[test]
    fn display_two() {
        assert_eq!(VlanList::from(vec![1, 2]).to_string(), "1-2");
    }

    #[test]
    fn display_three() {
        assert_eq!(VlanList::from(vec![1, 2, 3]).to_string(), "1-3");
    }

    #[test]
    fn display_mixed() {
        let list = VlanList::from(vec![1, 2, 3, 4, 5, 7, 8, 9, 12, 500]);
        assert_eq!(list.to_string(), "1-5,7-9,12,500");
    }

    #[test]
    fn display_mixed_end_range() {
        let list = VlanList::from(vec![1, 2, 3, 4, 5, 7, 8, 9, 12, 500, 501, 502]);
        assert_eq!(list.to_string(), "1-5,7-9,12,500-502");
    }

    #[test]
    fn display_no_ranges() {
        let list = VlanList::from(vec![1, 3, 5, 7, 500]);
        assert_eq!(list.to_string(), "1,3,5,7,500");
    }

    #[test]
    fn debug_matches_display() {
        let list = VlanList::from(vec![1, 2, 3, 10]);
        assert_eq!(format!("{list:?}"), "1-3,10");
    }

    // -- construction --

    #[test]
    fn from_vec_sorts_and_dedups() {
        let list = VlanList::from(vec![30, 10, 20, 10]);
        assert_eq!(vids(&list), &[10, 20, 30]);
    }

    #[test]
    fn insert_keeps_order() {
        let mut list = VlanList::from(vec![10, 30]);
        list.insert(20);
        assert_eq!(vids(&list), &[10, 20, 30]);
        list.insert(5);
        list.insert(40);
        assert_eq!(vids(&list), &[5, 10, 20, 30, 40]);
    }

    #[test]
    fn insert_ignores_duplicate() {
        let mut list = VlanList::from(vec![10, 20]);
        list.insert(10);
        assert_eq!(vids(&list), &[10, 20]);
    }

    // -- serde --

    #[test]
    fn serialize_compact_string() {
        let list = VlanList::from(vec![1, 2, 3, 4, 5, 100]);
        let json = serde_json::to_string(&list).unwrap();
        assert_eq!(json, "\"1-5,100\"");
    }

    #[test]
    fn serialize_empty() {
        let json = serde_json::to_string(&VlanList::default()).unwrap();
        assert_eq!(json, "\"\"");
    }

    #[test]
    fn deserialize_from_string() {
        let list: VlanList = serde_json::from_str("\"1-5,100\"").unwrap();
        assert_eq!(vids(&list), &[1, 2, 3, 4, 5, 100]);
    }

    #[test]
    fn deserialize_from_empty_string() {
        let list: VlanList = serde_json::from_str("\"\"").unwrap();
        assert!(list.is_empty());
    }

    #[test]
    fn deserialize_from_number_array() {
        // The legacy dataplane.json format: a plain array of IDs.
        let list: VlanList = serde_json::from_str("[1, 2, 3, 4, 5, 100]").unwrap();
        assert_eq!(vids(&list), &[1, 2, 3, 4, 5, 100]);
    }

    #[test]
    fn deserialize_array_normalizes() {
        let list: VlanList = serde_json::from_str("[30, 10, 20, 10]").unwrap();
        assert_eq!(vids(&list), &[10, 20, 30]);
    }

    #[test]
    fn deserialize_empty_array() {
        let list: VlanList = serde_json::from_str("[]").unwrap();
        assert!(list.is_empty());
    }

    #[test]
    fn deserialize_rejects_invalid_string() {
        assert!(serde_json::from_str::<VlanList>("\"abc\"").is_err());
        assert!(serde_json::from_str::<VlanList>("\"10-5\"").is_err());
    }

    #[test]
    fn deserialize_rejects_out_of_range_in_array() {
        assert!(serde_json::from_str::<VlanList>("[0, 1, 2]").is_err());
        assert!(serde_json::from_str::<VlanList>("[1, 4095]").is_err());
    }

    #[test]
    fn round_trip_string_form() {
        let original = VlanList::from(vec![1, 5, 6, 7, 4094]);
        let json = serde_json::to_string(&original).unwrap();
        let restored: VlanList = serde_json::from_str(&json).unwrap();
        assert_eq!(restored, original);
    }
}
