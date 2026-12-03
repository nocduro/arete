//! The two OS slots, and which one is running.

use std::fmt;

use super::grubenv::GrubEnv;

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

/// Where the switch is in an upgrade, derived from how it booted and
/// what grubenv holds. Nothing stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Running the active slot; nothing pending.
    Steady { active: Slot },
    /// Running the active slot; the next boot tries `target` once.
    Armed { active: Slot, target: Slot },
    /// Running a slot that is not active: a trial, GRUB's fallback past
    /// a broken active slot, or a slot picked by hand. The next reboot
    /// returns to `active`.
    Unconfirmed { active: Slot, booted: Slot },
}

/// Return the state for a boot and its grubenv. Reads values the way
/// onie/grub.cfg does: anything but `b` in slot_active is slot A, and a
/// slot_try that is not the other slot's name is unset.
pub fn derive(booted: Booted, env: &GrubEnv) -> State {
    let active = if env.get("slot_active") == Some("b") {
        Slot::B
    } else {
        Slot::A
    };
    if booted.slot != active {
        return State::Unconfirmed {
            active,
            booted: booted.slot,
        };
    }
    match env.get("slot_try").and_then(Slot::from_name) {
        Some(target) if target != active => State::Armed { active, target },
        _ => State::Steady { active },
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            State::Steady { active } => write!(f, "steady on {active}"),
            State::Armed { active, target } => {
                write!(
                    f,
                    "armed: running {active}, the next boot tries {target} once"
                )
            }
            State::Unconfirmed { active, booted } => write!(
                f,
                "unconfirmed: running {booted}, but {active} is active; \
                 the next reboot returns to {active} unless --confirm keeps {booted}"
            ),
        }
    }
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

    fn env(vars: &[(&str, &str)]) -> GrubEnv {
        let mut env = GrubEnv::default();
        for (k, v) in vars {
            env.set(k, v).unwrap();
        }
        env
    }

    /// Every combination of booted slot, trial flag, slot_active and
    /// slot_try, against the rules written out again.
    #[test]
    fn derive_covers_every_combination() {
        for slot in [Slot::A, Slot::B] {
            for trial in [false, true] {
                for active in [None, Some("a"), Some("b"), Some("zzz")] {
                    for try_ in [None, Some("a"), Some("b"), Some(""), Some("zzz")] {
                        let mut vars = Vec::new();
                        vars.extend(active.map(|v| ("slot_active", v)));
                        vars.extend(try_.map(|v| ("slot_try", v)));
                        let active = if active == Some("b") {
                            Slot::B
                        } else {
                            Slot::A
                        };
                        let expected = if slot != active {
                            State::Unconfirmed {
                                active,
                                booted: slot,
                            }
                        } else if try_.and_then(Slot::from_name) == Some(active.other()) {
                            State::Armed {
                                active,
                                target: active.other(),
                            }
                        } else {
                            State::Steady { active }
                        };
                        assert_eq!(
                            derive(Booted { slot, trial }, &env(&vars)),
                            expected,
                            "booted {slot} trial {trial} vars {vars:?}"
                        );
                    }
                }
            }
        }
    }
}
