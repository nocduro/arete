//! The two OS slots, and which one is running.

use std::fmt;

/// One of the two OS partitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    /// Return the slot that is not this one.
    pub fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }

    /// Return the slot's filesystem label: `ARETE-A` or `ARETE-B`.
    pub fn label(self) -> &'static str {
        match self {
            Slot::A => "ARETE-A",
            Slot::B => "ARETE-B",
        }
    }

    /// Return the slot's name in grubenv and on the kernel command line:
    /// `a` or `b`.
    pub fn name(self) -> &'static str {
        match self {
            Slot::A => "a",
            Slot::B => "b",
        }
    }

    /// Parse a slot name: `a` or `b`.
    pub fn from_name(name: &str) -> Option<Slot> {
        match name {
            "a" => Some(Slot::A),
            "b" => Some(Slot::B),
            _ => None,
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// How this boot came about, from the kernel command line that
/// /boot/slot.cfg writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Booted {
    pub slot: Slot,
    /// True on an upgrade's trial boot (`arete.trial=1`).
    pub trial: bool,
}

/// Read the booted slot from a kernel command line. Returns `None`
/// without a valid `arete.slot=`.
pub fn booted(cmdline: &str) -> Option<Booted> {
    let value = |key: &str| {
        cmdline
            .split_whitespace()
            .find_map(|arg| arg.strip_prefix(key)?.strip_prefix('='))
    };
    Some(Booted {
        slot: Slot::from_name(value("arete.slot")?)?,
        trial: value("arete.trial") == Some("1"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_booted_slot_from_the_command_line() {
        let line = "BOOT_IMAGE=/boot/vmlinuz-arete root=LABEL=ARETE-B rootfstype=ext4 \
                    overlaytmpfs=yes arete.slot=b arete.trial=1 console=ttyS0,115200n8 quiet";
        assert_eq!(
            booted(line),
            Some(Booted {
                slot: Slot::B,
                trial: true
            })
        );
        assert_eq!(
            booted("arete.slot=a arete.trial=0"),
            Some(Booted {
                slot: Slot::A,
                trial: false
            })
        );
    }

    #[test]
    fn no_or_bad_slot_is_none() {
        assert_eq!(booted("root=LABEL=ARETE-ROOT quiet"), None);
        assert_eq!(booted("arete.slot=c"), None);
        assert_eq!(booted("arete.slotx=a"), None);
    }

    #[test]
    fn other_slot_and_labels() {
        assert_eq!(Slot::A.other(), Slot::B);
        assert_eq!(Slot::B.other().label(), "ARETE-A");
        assert_eq!(Slot::from_name(Slot::B.name()), Some(Slot::B));
    }
}
