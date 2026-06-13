#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum OperState {
    Unknown,
    NotPresent,
    Down,
    LowerLayerDown,
    Testing,
    Dormant,
    Up,
}

impl std::fmt::Display for OperState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OperState::Unknown => f.write_str("Unknown"),
            OperState::NotPresent => f.write_str("NotPresent"),
            OperState::Down => f.write_str("Down"),
            OperState::LowerLayerDown => f.write_str("LowerLayerDown"),
            OperState::Testing => f.write_str("Testing"),
            OperState::Dormant => f.write_str("Dormant"),
            OperState::Up => f.write_str("Up"),
        }
    }
}

impl From<u8> for OperState {
    fn from(v: u8) -> Self {
        match v {
            0 => Self::Unknown,
            1 => Self::NotPresent,
            2 => Self::Down,
            3 => Self::LowerLayerDown,
            4 => Self::Testing,
            5 => Self::Dormant,
            6 => Self::Up,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum Duplex {
    Half,
    Full,
    Unknown,
}

impl From<u8> for Duplex {
    fn from(v: u8) -> Self {
        match v {
            0x00 => Self::Half,
            0x01 => Self::Full,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct BridgeData {
    pub vlan_filtering: bool,
    pub vlan_protocol: u16,
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct VlanData {
    pub id: u16,
    pub protocol: u16,
}

/// Subset of the kernel's `rtnl_link_stats64`. Field order matches the kernel
/// struct so offsets line up with the wire format.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct LinkStats {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub multicast: u64,
    pub collisions: u64,
    // --- Not yet parsed; add when needed ---
    // pub rx_length_errors: u64,
    // pub rx_over_errors: u64,
    // pub rx_crc_errors: u64,
    // pub rx_frame_errors: u64,
    // pub rx_fifo_errors: u64,
    // pub rx_missed_errors: u64,
    // pub tx_aborted_errors: u64,
    // pub tx_carrier_errors: u64,
    // pub tx_fifo_errors: u64,
    // pub tx_heartbeat_errors: u64,
    // pub tx_window_errors: u64,
    // pub rx_compressed: u64,
    // pub tx_compressed: u64,
    // pub rx_nohandler: u64,
    // pub rx_otherhost_dropped: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum LinkData {
    Bridge(BridgeData),
    Vlan(VlanData),
}

// --- Bridge VLAN types ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct BridgeVlanEntry {
    pub vid: u16,
    pub flags: u16,
}

impl BridgeVlanEntry {
    pub const PVID: u16 = 1 << 1;
    pub const UNTAGGED: u16 = 1 << 2;

    /// Access-port VLAN: untagged on both ingress (PVID) and egress (UNTAGGED).
    pub fn access(vid: u16) -> Self {
        Self {
            vid,
            flags: Self::PVID | Self::UNTAGGED,
        }
    }

    /// Trunk native VLAN: carried untagged, same flags as an access VLAN.
    pub fn trunk_untagged(vid: u16) -> Self {
        Self {
            vid,
            flags: Self::PVID | Self::UNTAGGED,
        }
    }

    /// Trunk tagged VLAN: carried with 802.1Q tag, no PVID/UNTAGGED flags.
    pub fn trunk_tagged(vid: u16) -> Self {
        Self { vid, flags: 0 }
    }

    pub fn is_pvid(self) -> bool {
        self.flags & Self::PVID != 0
    }

    pub fn is_untagged(self) -> bool {
        self.flags & Self::UNTAGGED != 0
    }
}

/// Wrapper for displaying a MAC address as "aa:bb:cc:dd:ee:ff".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mac(pub [u8; 6]);

impl std::fmt::Display for Mac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// Format a MAC address as "aa:bb:cc:dd:ee:ff".
pub fn format_mac(mac: &[u8; 6]) -> Mac {
    Mac(*mac)
}
