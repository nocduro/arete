#!/usr/bin/env python3
"""Generate areted/src/config/platforms_gen.rs from SONiC's per-platform
device configs in kb/sonic-buildimage-mellanox (Apache-2.0, NVIDIA/SONiC).
Download the sonic-build-image files from:
    https://github.com/sonic-net/sonic-buildimage

Extracted per platform:
- chassis inventory (fan drawers, rotors per drawer, PSU slots, port count)
  from platform.json
- PSU PMBus chip -> slot/side mapping from psu_sensors.json ("default"
  revision only)
- i2c sensor topology (ambient temps, voltage-rail monitors) from
  sensors.conf: driver, bus, address, labelled channels, compute scaling

Run from the repo root:  python3 tools/gen_platforms.py

Generated with Fable 5
"""

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from layouts import LAYOUTS

KB = Path("kb/sonic-buildimage-mellanox")
OUT = Path("areted/src/config/platforms_gen.rs")

# Drivers whose data we read through other paths (or don't want).
SKIP_DRIVERS = {"coretemp", "jc42", "acpitz", "acpitz-virtual"}

# SN5000-and-up are AI/datacenter fabric boxes that will never run this
# OS, the SN4800 is a linecard chassis, and the SN4280 is an AI/DPU
# appliance; keep them out of the table entirely.
EXCLUDE_PLATFORM = re.compile(r"M?SN(4280|4800|[5-9])")

CAGE_RUST = {
    "rj45": "Rj45",
    "sfp": "Sfp",
    "qsfp": "Qsfp",
    "qsfp56": "Qsfp56",
    "qsfpdd": "QsfpDd",
    "osfp": "Osfp",
}
ORDER_RUST = {"vpair": "ColMajor", "row": "RowMajor"}


def cage_of_mbps(mbps):
    if mbps <= 1_000:
        return "rj45"
    if mbps <= 25_000:
        return "sfp"
    if mbps <= 100_000:
        return "qsfp"
    if mbps <= 200_000:
        return "qsfp56"
    if mbps <= 400_000:
        return "qsfpdd"
    return "osfp"


def infer_cages(interfaces):
    """platform.json interfaces -> {port_number: cage_type} via the max
    (unbroken) speed in each port's breakout mode, e.g. "1x100G[50G,40G]"
    -> qsfp. SN2201's RJ45s use plain megabits: "1x1000[100,10]"."""
    cages = {}
    for v in interfaces.values():
        try:
            idx = int(str(v.get("index", "")).split(",")[0])
        except ValueError:
            continue
        modes = v.get("breakout_modes") or {}
        mode = next(iter(modes), None) or v.get("default_brkout_mode")
        m = re.match(r"(\d+)x(\d+)(G?)", mode or "")
        if not m:
            continue
        n, speed, giga = int(m.group(1)), int(m.group(2)), m.group(3)
        cages[idx] = cage_of_mbps(n * speed * (1000 if giga else 1))
    return cages


def generic_front(interfaces):
    """Fallback faceplate: runs of same-cage-type ports as uniform
    two-row blocks."""
    cages = infer_cages(interfaces)
    blocks = []
    for idx in sorted(cages):
        if blocks and blocks[-1]["type"] == cages[idx]:
            blocks[-1]["count"] += 1
        else:
            blocks.append(
                {"type": cages[idx], "first": idx, "count": 1, "rows": 2, "order": "vpair"}
            )
    return blocks


def default_rear(psu_slots, mgmt_face):
    mgmt = ["mgmt"] if mgmt_face == "rear" else []
    if psu_slots == 2:
        return ["psu1", "fans"] + mgmt + ["psu2"]
    return ["fans"] + mgmt + [f"psu{i}" for i in range(1, psu_slots + 1)]


def validate_layout(name, layout, ports, psu_slots, origin="layouts.py"):
    def fail(msg):
        sys.exit(f"{origin} {name}: {msg}")

    if layout["width"] not in ("full", "half"):
        fail(f"bad width {layout['width']!r}")
    seen_ports = set()
    for b in layout["front"]:
        if b["type"] not in CAGE_RUST:
            fail(f"bad cage type {b['type']!r}")
        if b.get("order", "vpair") not in ORDER_RUST:
            fail(f"bad order {b.get('order')!r}")
        if b["count"] < 1 or b["rows"] < 1 or b["first"] < 1:
            fail(f"bad block {b}")
        group = b.get("group", 0)
        if group and group % b["rows"] != 0:
            fail(f"group {group} not divisible by rows {b['rows']}")
        if b.get("row_offset", 0) + b["rows"] > 4:
            fail(f"row_offset {b.get('row_offset')} + rows {b['rows']} exceeds 4")
        nums = set(range(b["first"], b["first"] + b["count"]))
        if nums & seen_ports:
            fail(f"block {b} overlaps another block")
        seen_ports |= nums
    if ports and len(seen_ports) != ports:
        fail(f"blocks cover {len(seen_ports)} ports, platform has {ports}")
    mgmt = layout.get("mgmt", {})
    face = mgmt.get("face", "rear")
    if face not in ("front", "rear"):
        fail(f"bad mgmt face {face!r}")
    if mgmt.get("count", 1) < 1:
        fail("mgmt count < 1")
    rear = layout.get("rear", default_rear(psu_slots, face))
    psus_in_rear = sorted(int(i[3:]) for i in rear if i.startswith("psu"))
    if psu_slots and psus_in_rear != list(range(1, psu_slots + 1)):
        fail(f"rear psus {psus_in_rear} != slots 1..{psu_slots}")
    if "mgmt" in rear and face != "rear":
        fail("mgmt in rear list but mgmt.face is front")
    for item in rear:
        if item != "fans" and item != "mgmt" and not item.startswith("psu"):
            fail(f"bad rear item {item!r}")


def parse_chip_pattern(pat):
    """'pmbus-i2c-*-41' -> (driver, bus_or_None, addr). Bus may be numeric."""
    m = re.match(r"^(.+)-i2c-([0-9*]+)-([0-9a-fA-F]+)$", pat)
    if not m:
        return None
    driver, bus, addr = m.groups()
    return driver, (int(bus) if bus != "*" else None), int(addr, 16)


def parse_sensors_conf(path):
    """Yield chips: {driver, bus, addr, labels: {chan: text}, scales: {chan: f}}."""
    chips = []
    cur_bus = None
    chip = None
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        toks = re.findall(r'"[^"]*"|\S+', line)
        toks = [t.strip('"') for t in toks]
        if toks[0] == "bus" and len(toks) >= 2:
            m = re.match(r"i2c-(\d+)", toks[1])
            cur_bus = int(m.group(1)) if m else None
        elif toks[0] == "chip":
            chip = None
            for pat in toks[1:]:
                parsed = parse_chip_pattern(pat)
                if parsed:
                    driver, bus, addr = parsed
                    chip = {
                        "driver": driver,
                        "bus": bus if bus is not None else cur_bus,
                        "addr": addr,
                        "labels": {},
                        "scales": {},
                    }
                    chips.append(chip)
                    break
        elif toks[0] == "label" and chip is not None and len(toks) >= 3:
            chip["labels"][toks[1]] = toks[2]
        elif toks[0] == "compute" and chip is not None and len(toks) >= 3:
            # e.g. `compute in3 (1.5)*@, @/(1.5)` -> scale 1.5
            expr = " ".join(toks[2:]).split(",")[0]
            m = re.search(r"\(?([\d.]+)\)?\s*\*\s*@", expr) or re.search(
                r"@\s*\*\s*\(?([\d.]+)\)?", expr
            )
            if m:
                chip["scales"][toks[1]] = float(m.group(1))
    return chips


def load_psu_map():
    """Merge every psu_sensors.json: platform name -> [(bus, addr, slot, side)]."""
    merged = {}
    for f in sorted(KB.glob("*/psu_sensors.json")):
        data = json.loads(f.read_text())
        for name, revs in data.get("platform", {}).items():
            default = revs.get("default")
            if not default or name in merged:
                continue
            bus_field = default.get("bus") or [""]
            if isinstance(bus_field, str):
                bus_field = [bus_field]
            m = re.match(r"i2c-(\d+)", bus_field[0]) if bus_field else None
            bus = int(m.group(1)) if m else None
            slots = []
            for pat, val in default.get("chip", {}).items():
                parsed = parse_chip_pattern(pat)
                if parsed and bus is not None:
                    driver, chip_bus, addr = parsed
                    side = {"L": "Left", "R": "Right"}.get(
                        val[1] if len(val) > 1 else "", "Unknown"
                    )
                    slots.append((chip_bus or bus, addr, int(val[0]), side))
            merged[name] = sorted(slots, key=lambda s: s[2])
    return merged


def classify(chip, psu_addrs):
    if chip["driver"].startswith("mlxsw") or chip["driver"] in SKIP_DRIVERS:
        return None
    if (chip["bus"], chip["addr"]) in psu_addrs:
        return None  # PSU internals: instantiated by hotplug, mapped separately
    labels = chip["labels"]
    if any("Ambient" in v for v in labels.values()):
        return "Ambient"
    railish = any(k.startswith(("in", "power", "curr")) for k in labels) or any(
        "Rail" in v for v in labels.values()
    )
    if railish:
        return "Rail"
    return None


def esc(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


def main():
    if not KB.is_dir():
        sys.exit(f"{KB} not found; run from the repo root")
    psu_map = load_psu_map()

    platforms = {}
    for d in sorted(KB.iterdir()):
        if not d.is_dir() or d.name.endswith("_simx-r0"):
            continue
        pj = d / "platform.json"
        if not pj.is_file():
            continue
        pj_data = json.loads(pj.read_text())
        chassis = pj_data.get("chassis", {})
        name = chassis.get("name")
        if not name or name in platforms or EXCLUDE_PLATFORM.match(name):
            continue

        drawers = chassis.get("fan_drawers", [])
        interfaces = pj_data.get("interfaces", {})
        psus = psu_map.get(name, [])
        psu_addrs = {(b, a) for (b, a, _, _) in psus}

        sensors = []
        sc = d / "sensors.conf"
        if sc.is_file():
            for chip in parse_sensors_conf(sc):
                if chip["bus"] is None:
                    continue
                kind = classify(chip, psu_addrs)
                if kind is None:
                    continue
                # The daemon writes `driver` verbatim into new_device and
                # joins channels into sysfs paths, so pin both to their
                # expected shapes rather than trusting the vendored tree.
                if not re.fullmatch(r"[a-z0-9_]+", chip["driver"]):
                    sys.exit(f"{name}: suspicious sensor driver {chip['driver']!r}")
                # Rail chips: voltage channels only (VR temps unused so far).
                # Labels are trimmed to display form here so the daemon
                # never munges SONiC's phrasing at render time.
                want = ("temp",) if kind == "Ambient" else ("in",)
                chans = []
                for c, txt in chip["labels"].items():
                    if not c.startswith(want):
                        continue
                    if not re.fullmatch(r"[a-z]+[0-9]+", c):
                        sys.exit(f"{name}: suspicious sensor channel {c!r}")
                    if kind == "Ambient":
                        txt = txt.removeprefix("Ambient ").removesuffix(" Temp")
                    else:
                        txt = txt.replace(" Rail", "")
                    chans.append((c, txt, chip["scales"].get(c, 1.0)))
                if chans:
                    sensors.append((chip["driver"], chip["bus"], chip["addr"], kind, chans))

        ports = max(len(chassis.get("sfps", [])), len(interfaces))
        psu_slots = len(chassis.get("psus", []))
        fans_per_drawer = len(drawers[0].get("fans", [])) if drawers else 0
        # The daemon trusts these unconditionally (no runtime defaults),
        # so fail generation rather than emit a zero.
        if not (ports and drawers and fans_per_drawer and psu_slots):
            sys.exit(
                f"{name}: bad inventory ports={ports} drawers={len(drawers)}"
                f" fans_per_drawer={fans_per_drawer} psu_slots={psu_slots}"
            )
        for _, _, slot, _ in psus:
            if not 1 <= slot <= psu_slots:
                sys.exit(f"{name}: psu slot {slot} outside 1..{psu_slots}")
        authored = LAYOUTS.get(name)
        layout = authored or {
            "width": "full",
            "front": generic_front(interfaces),
            "mgmt": {"count": 1, "face": "rear"},
        }
        # Generic layouts take `first` straight from platform.json's index
        # field, so they need the same sanity checks as authored ones (the
        # daemon trusts e.g. first >= 1 and rows >= 1 unconditionally).
        validate_layout(
            name, layout, ports, psu_slots, origin="layouts.py" if authored else "generic layout"
        )
        mgmt = layout.get("mgmt", {"count": 1, "face": "rear"})
        face = mgmt.get("face", "rear")
        rear = layout.get("rear", default_rear(psu_slots, face))

        platforms[name] = {
            "token": name[1:] if name.startswith("MSN") else name,
            "ports": ports,
            "fan_drawers": len(drawers),
            "fans_per_drawer": fans_per_drawer,
            "psu_slots": psu_slots,
            "psus": psus,
            "sensors": sensors,
            "layout": {
                "width": layout["width"],
                "front": layout["front"],
                "mgmt_count": mgmt.get("count", 1),
                "mgmt_face": face,
                "rear": rear,
                "authored": authored is not None,
            },
        }

    # A layout keyed to no platform is a typo (e.g. "MSN2201" for the
    # NVIDIA-era "SN2201") — fail loudly instead of silently going generic.
    unused = set(LAYOUTS) - set(platforms)
    if unused:
        sys.exit(f"layouts.py entries match no platform: {', '.join(sorted(unused))}")

    out = []
    out.append(
        "// GENERATED by tools/gen_platforms.py from kb/sonic-buildimage-mellanox\n"
        "// (SONiC per-platform device configs, (c) NVIDIA CORPORATION & AFFILIATES,\n"
        "// Apache-2.0). Do not edit by hand; re-run the generator instead.\n"
        "\n"
        "// Data fields describe the hardware whether or not areted reads them yet.\n"
        "#![allow(dead_code)]\n"
        "\n"
        "/// One switch platform SONiC knows about.\n"
        "pub struct PlatformDef {\n"
        "    pub name: &'static str,\n"
        "    /// Substring matched against DMI product_name/product_sku.\n"
        "    pub token: &'static str,\n"
        "    /// Front-panel cage count (drives mlxsw module-temp reads).\n"
        "    pub ports: u16,\n"
        "    pub fan_drawers: u8,\n"
        "    pub fans_per_drawer: u8,\n"
        "    pub psu_slots: u8,\n"
        "    /// PSU PMBus devices: instantiated by the hotplug driver when a\n"
        "    /// powered PSU is present; we only map address -> slot/side.\n"
        "    pub psus: &'static [PsuDef],\n"
        "    /// Extra i2c sensor chips areted instantiates and reads.\n"
        "    pub sensors: &'static [SensorDef],\n"
        "    /// Faceplate topology for the system visualization.\n"
        "    pub layout: PanelLayout,\n"
        "}\n"
        "\n"
        "pub struct PsuDef {\n"
        "    pub bus: u8,\n"
        "    pub addr: u16,\n"
        "    /// 1-based slot number.\n"
        "    pub slot: u8,\n"
        "    pub side: PsuSide,\n"
        "}\n"
        "\n"
        "/// PSU slot position viewed from the rear.\n"
        "#[derive(Clone, Copy, PartialEq, Eq)]\n"
        "pub enum PsuSide {\n"
        "    Left,\n"
        "    Right,\n"
        "    /// SONiC doesn't record a side for this platform.\n"
        "    Unknown,\n"
        "}\n"
        "\n"
        "#[derive(Clone, Copy, PartialEq, Eq)]\n"
        "pub enum SensorKind {\n"
        "    /// Board ambient temperature (lm75-class).\n"
        "    Ambient,\n"
        "    /// Voltage regulator / power-rail monitor (PMBus-class).\n"
        "    Rail,\n"
        "}\n"
        "\n"
        "pub struct SensorDef {\n"
        "    /// i2c device-id written to new_device (also the driver name).\n"
        "    pub driver: &'static str,\n"
        "    pub bus: u8,\n"
        "    pub addr: u16,\n"
        "    pub kind: SensorKind,\n"
        "    /// hwmon channel (e.g. \"in2\"), display label, compute scale.\n"
        "    pub channels: &'static [(&'static str, &'static str, f32)],\n"
        "}\n"
        "\n"
        "#[derive(Clone, Copy, PartialEq, Eq)]\n"
        "pub enum CageType {\n"
        "    Rj45,\n"
        "    Sfp,\n"
        "    Qsfp,\n"
        "    Qsfp56,\n"
        "    QsfpDd,\n"
        "    Osfp,\n"
        "}\n"
        "\n"
        "#[derive(Clone, Copy, PartialEq, Eq)]\n"
        "pub enum CageOrder {\n"
        "    /// Column-major: odd port over even port (Mellanox convention).\n"
        "    ColMajor,\n"
        "    RowMajor,\n"
        "}\n"
        "\n"
        "#[derive(Clone, Copy, PartialEq, Eq)]\n"
        "pub enum PanelWidth {\n"
        "    Full,\n"
        "    Half,\n"
        "}\n"
        "\n"
        "#[derive(Clone, Copy, PartialEq, Eq)]\n"
        "pub enum MgmtFace {\n"
        "    Front,\n"
        "    Rear,\n"
        "}\n"
        "\n"
        "#[derive(Clone, Copy, PartialEq, Eq)]\n"
        "pub enum RearItem {\n"
        "    /// PSU by 1-based slot.\n"
        "    Psu(u8),\n"
        "    Fans,\n"
        "    Mgmt,\n"
        "}\n"
        "\n"
        "/// One block of port cages on the faceplate, left to right.\n"
        "pub struct CageBlock {\n"
        "    pub cage: CageType,\n"
        "    pub first: u16,\n"
        "    pub count: u16,\n"
        "    pub rows: u8,\n"
        "    pub order: CageOrder,\n"
        "    /// Cages per visual cluster; 0 = uniform spacing.\n"
        "    pub group: u16,\n"
        "    /// Rows this block is shifted down within the panel's row grid\n"
        "    /// (e.g. 1 aligns a 2-row block to the bottom of 3 rows).\n"
        "    pub row_offset: u8,\n"
        "}\n"
        "\n"
        "/// Faceplate topology; the renderer computes all geometry from this.\n"
        "pub struct PanelLayout {\n"
        "    pub width: PanelWidth,\n"
        "    pub front: &'static [CageBlock],\n"
        "    pub mgmt_count: u8,\n"
        "    pub mgmt_face: MgmtFace,\n"
        "    pub rear: &'static [RearItem],\n"
        "    /// Hand-authored in tools/layouts.py (vs inferred generic).\n"
        "    pub authored: bool,\n"
        "}\n"
    )
    out.append("pub static PLATFORMS: &[PlatformDef] = &[")
    for name in sorted(platforms):
        p = platforms[name]
        out.append("    PlatformDef {")
        out.append(f'        name: "{esc(name)}",')
        out.append(f'        token: "{esc(p["token"])}",')
        out.append(f'        ports: {p["ports"]},')
        out.append(f'        fan_drawers: {p["fan_drawers"]},')
        out.append(f'        fans_per_drawer: {p["fans_per_drawer"]},')
        out.append(f'        psu_slots: {p["psu_slots"]},')
        if p["psus"]:
            out.append("        psus: &[")
            for bus, addr, slot, side in p["psus"]:
                out.append(
                    f"            PsuDef {{ bus: {bus}, addr: 0x{addr:02x}, "
                    f"slot: {slot}, side: PsuSide::{side} }},"
                )
            out.append("        ],")
        else:
            out.append("        psus: &[],")
        if p["sensors"]:
            out.append("        sensors: &[")
            for driver, bus, addr, kind, chans in p["sensors"]:
                out.append("            SensorDef {")
                out.append(f'                driver: "{esc(driver)}",')
                out.append(f"                bus: {bus},")
                out.append(f"                addr: 0x{addr:02x},")
                out.append(f"                kind: SensorKind::{kind},")
                out.append("                channels: &[")
                for c, txt, scale in sorted(chans):
                    out.append(f'                    ("{esc(c)}", "{esc(txt)}", {scale}),')
                out.append("                ],")
                out.append("            },")
            out.append("        ],")
        else:
            out.append("        sensors: &[],")
        lay = p["layout"]
        out.append("        layout: PanelLayout {")
        out.append(f'            width: PanelWidth::{lay["width"].capitalize()},')
        out.append("            front: &[")
        for b in lay["front"]:
            out.append(
                "                CageBlock { "
                f'cage: CageType::{CAGE_RUST[b["type"]]}, '
                f'first: {b["first"]}, count: {b["count"]}, rows: {b["rows"]}, '
                f'order: CageOrder::{ORDER_RUST[b.get("order", "vpair")]}, '
                f'group: {b.get("group", 0)}, '
                f'row_offset: {b.get("row_offset", 0)} }},'
            )
        out.append("            ],")
        out.append(f'            mgmt_count: {lay["mgmt_count"]},')
        out.append(f'            mgmt_face: MgmtFace::{lay["mgmt_face"].capitalize()},')
        rear_items = ", ".join(
            "RearItem::Fans"
            if i == "fans"
            else "RearItem::Mgmt"
            if i == "mgmt"
            else f"RearItem::Psu({int(i[3:])})"
            for i in lay["rear"]
        )
        out.append(f"            rear: &[{rear_items}],")
        out.append(f'            authored: {"true" if lay["authored"] else "false"},')
        out.append("        },")
        out.append("    },")
    out.append("];")
    out.append("")

    OUT.write_text("\n".join(out))
    n_sensors = sum(len(p["sensors"]) for p in platforms.values())
    print(f"{len(platforms)} platforms, {n_sensors} sensor chips -> {OUT}")
    for name in sorted(platforms):
        p = platforms[name]
        lay = p["layout"]
        blocks = "+".join(f"{b['count']}{b['type']}" for b in lay["front"]) or "none"
        print(
            f"  {name:12} ports={p['ports']:3} drawers={p['fan_drawers']}x{p['fans_per_drawer']}"
            f" psus={p['psu_slots']} psu_map={len(p['psus'])} sensors={len(p['sensors'])}"
            f" layout={'authored' if lay['authored'] else 'generic'}[{blocks}]"
        )


if __name__ == "__main__":
    main()
