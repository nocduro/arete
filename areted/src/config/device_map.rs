use crate::config::platforms_gen::{PLATFORMS, PlatformDef};

/// Which physical switch this daemon is running on. Detected once at
/// startup; `Unknown` covers dev machines and models we haven't mapped.
#[derive(Clone, Copy)]
pub enum SwitchModel {
    Known(&'static PlatformDef),
    Unknown,
}

impl SwitchModel {
    /// Detect the model from SMBIOS/DMI: the Mellanox firmware writes the
    /// model SKU into the product name (e.g. "MSN2410"). product_sku
    /// is a fallback for units whose product_name carries other text.
    ///
    /// Gated on sys_vendor: the token match is a substring search, and a
    /// false positive would let [`ensure_platform_sensors`] instantiate
    /// i2c devices at fixed addresses on hardware we know nothing about.
    ///
    /// [`ensure_platform_sensors`]: crate::hwmon::ensure_platform_sensors
    pub fn detect() -> Self {
        let vendor = std::fs::read_to_string("/sys/devices/virtual/dmi/id/sys_vendor")
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase();
        if !vendor.contains("MELLANOX") && !vendor.contains("NVIDIA") {
            tracing::info!("dmi vendor {vendor:?} is not Mellanox/NVIDIA; treating as unknown");
            return Self::Unknown;
        }
        for file in ["product_name", "product_sku"] {
            let Ok(raw) = std::fs::read_to_string(format!("/sys/devices/virtual/dmi/id/{file}"))
            else {
                continue;
            };
            let raw = raw.trim();
            if let Self::Known(def) = Self::from_dmi(raw) {
                tracing::info!("detected {} (dmi {file}: {raw})", def.name);
                return Self::Known(def);
            }
            tracing::debug!("dmi {file} {raw:?} matched no known model");
        }
        tracing::info!("switch model not detected");
        Self::Unknown
    }

    /// Longest token wins so e.g. "MSN2700-A1" isn't claimed by SN2700.
    pub fn from_dmi(s: &str) -> Self {
        let s = s.to_ascii_uppercase();
        PLATFORMS
            .iter()
            .filter(|p| s.contains(p.token))
            .max_by_key(|p| p.token.len())
            .map(Self::Known)
            .unwrap_or(Self::Unknown)
    }

    pub fn def(self) -> Option<&'static PlatformDef> {
        match self {
            Self::Known(def) => Some(def),
            Self::Unknown => None,
        }
    }
}
