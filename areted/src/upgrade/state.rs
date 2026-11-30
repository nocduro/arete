//! Where the switch is in an upgrade, derived from how it booted and
//! what grubenv holds. Nothing stores the state itself.

use std::fmt;

use super::grubenv::GrubEnv;
use super::slot::{Booted, Slot};

/// One of the states in the module doc's state table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Running the active slot; nothing pending.
    Steady { active: Slot },
    /// Running the active slot; the next boot tries `target` once.
    Armed { active: Slot, target: Slot },
    /// A trial boot of `trying`, which is not `active`; the next reboot
    /// returns to `active` unless the trial is confirmed.
    Trial { active: Slot, trying: Slot },
    /// Running a slot that is not active and not on trial: GRUB fell
    /// back past a broken active slot, or the slot was picked by hand.
    OffActive { active: Slot, booted: Slot },
    /// The next boot goes to a one-time menu entry (arete-reinstall:
    /// ONIE).
    ReinstallPending,
}

/// Return the state for a boot and its grubenv. Reads values the way
/// onie/grub.cfg does: anything but `b` in slot_active is slot A, and a
/// slot_try that is not the other slot's name is unset. A trial boot of
/// the active slot (after a confirm) is not a Trial.
pub fn derive(booted: Booted, env: &GrubEnv) -> State {
    let active = if env.get("slot_active") == Some("b") {
        Slot::B
    } else {
        Slot::A
    };
    if env.get("next_entry").is_some_and(|e| !e.is_empty()) {
        return State::ReinstallPending;
    }
    if booted.trial && booted.slot != active {
        return State::Trial {
            active,
            trying: booted.slot,
        };
    }
    if booted.slot != active {
        return State::OffActive {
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
            State::Trial { active, trying } => write!(
                f,
                "trial of {trying}: unconfirmed, the next reboot returns to {active}"
            ),
            State::OffActive { active, booted } => write!(
                f,
                "off the active slot: running {booted}, but {active} is active \
                 (GRUB fell back, or {booted} was picked by hand)"
            ),
            State::ReinstallPending => write!(f, "reinstall pending: the next boot goes to ONIE"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(vars: &[(&str, &str)]) -> GrubEnv {
        let mut env = GrubEnv::default();
        for (k, v) in vars {
            env.set(k, v).unwrap();
        }
        env
    }

    fn boot(slot: Slot, trial: bool) -> Booted {
        Booted { slot, trial }
    }

    /// Every combination of booted slot, trial flag, slot_active,
    /// slot_try and next_entry, against the rules written out again.
    #[test]
    fn derive_covers_every_combination() {
        let slots = [Slot::A, Slot::B];
        let actives = [None, Some("a"), Some("b"), Some("zzz")];
        let tries = [None, Some("a"), Some("b"), Some(""), Some("zzz")];
        let nexts = [None, Some(""), Some("ONIE")];
        for booted in slots {
            for trial in [false, true] {
                for active in actives {
                    for try_ in tries {
                        for next in nexts {
                            let mut vars = Vec::new();
                            if let Some(v) = active {
                                vars.push(("slot_active", v));
                            }
                            if let Some(v) = try_ {
                                vars.push(("slot_try", v));
                            }
                            if let Some(v) = next {
                                vars.push(("next_entry", v));
                            }
                            let active_slot = if active == Some("b") {
                                Slot::B
                            } else {
                                Slot::A
                            };
                            let expected = if next == Some("ONIE") {
                                State::ReinstallPending
                            } else if trial && booted != active_slot {
                                State::Trial {
                                    active: active_slot,
                                    trying: booted,
                                }
                            } else if booted != active_slot {
                                State::OffActive {
                                    active: active_slot,
                                    booted,
                                }
                            } else if try_.and_then(Slot::from_name) == Some(active_slot.other()) {
                                State::Armed {
                                    active: active_slot,
                                    target: active_slot.other(),
                                }
                            } else {
                                State::Steady {
                                    active: active_slot,
                                }
                            };
                            assert_eq!(
                                derive(boot(booted, trial), &env(&vars)),
                                expected,
                                "booted {booted} trial {trial} vars {vars:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_usual_path() {
        let installed = env(&[("slot_active", "a")]);
        assert_eq!(
            derive(boot(Slot::A, false), &installed),
            State::Steady { active: Slot::A }
        );
        let armed = env(&[("slot_active", "a"), ("slot_try", "b")]);
        assert_eq!(
            derive(boot(Slot::A, false), &armed),
            State::Armed {
                active: Slot::A,
                target: Slot::B
            }
        );
        // GRUB clears slot_try before the trial boot.
        let trying = env(&[("slot_active", "a"), ("slot_try", "")]);
        assert_eq!(
            derive(boot(Slot::B, true), &trying),
            State::Trial {
                active: Slot::A,
                trying: Slot::B
            }
        );
        // Confirmed: arete.trial=1 stays on the command line until the
        // next reboot.
        let confirmed = env(&[("slot_active", "b"), ("slot_try", "")]);
        assert_eq!(
            derive(boot(Slot::B, true), &confirmed),
            State::Steady { active: Slot::B }
        );
        assert_eq!(
            derive(boot(Slot::B, false), &confirmed),
            State::Steady { active: Slot::B }
        );
    }
}
