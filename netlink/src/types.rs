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

    pub fn is_pvid(self) -> bool {
        self.flags & Self::PVID != 0
    }

    pub fn is_untagged(self) -> bool {
        self.flags & Self::UNTAGGED != 0
    }
}

/// Format a MAC address as "aa:bb:cc:dd:ee:ff".
pub fn format_mac(mac: &[u8; 6]) -> [u8; 17] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 17];
    for (i, &byte) in mac.iter().enumerate() {
        let offset = i * 3;
        buf[offset] = HEX[(byte >> 4) as usize];
        buf[offset + 1] = HEX[(byte & 0x0f) as usize];
        if i < 5 {
            buf[offset + 2] = b':';
        }
    }
    buf
}
