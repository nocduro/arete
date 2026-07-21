"""Hand-authored faceplate layouts, merged into PlatformDef by
gen_platforms.py. Topology only — the renderer computes all geometry.

Schema per platform, keyed by the exact chassis name from platform.json —
Mellanox-era boxes are "MSN*", NVIDIA-era ones plain "SN*" (e.g. SN2201);
gen_platforms.py rejects keys that match no platform:
  width: "full" | "half"        chassis width class
  front: [block, ...]           port cage blocks, left to right
    type:  "rj45" | "sfp" | "qsfp" | "qsfp56" | "qsfpdd" | "osfp"
    first: first front-panel port number in the block
    count: cages in the block
    rows:  vertical rows the block is arranged in
    order: "vpair" (column-major: odd over even) | "row" (row-major)
    group: cages per visual cluster (optional; omit for uniform spacing)
    row_offset: rows to shift the block down within the panel's row grid
                (optional; e.g. 1 aligns a 2-row block to the bottom of a
                3-row panel, 2 stacks a second 2-row bank below the first);
                row_offset + rows <= 4. A 4-row panel renders as a 2U
                chassis (double height).
  mgmt: {count, face: "front" | "rear"}
  rear: ["psu1", "fans", "mgmt", "psu2"]   left-to-right FRU items
        (optional; defaults to psu1/fans[/mgmt]/psu2)

Validated against the SONiC-derived facts: block counts must sum to the
platform's port count, every PSU slot must appear in rear exactly once,
and "mgmt" may appear in rear only when mgmt.face is "rear".

Platforms without an entry get a generic inferred layout (cage types from
breakout modes, two uniform rows) flagged `authored: false`.

Generated with Fable 5
"""

LAYOUTS = {
    "MSN2410": {
        "width": "full",
        "front": [
            {"type": "sfp", "first": 1, "count": 48, "rows": 2, "order": "vpair"},
            {"type": "qsfp", "first": 49, "count": 8, "rows": 2, "order": "vpair"},
        ],
        "mgmt": {"count": 2, "face": "rear"},
        "rear": ["psu1", "fans", "mgmt", "psu2"],
    },
    "MSN2700": {
        "width": "full",
        "front": [
            {"type": "qsfp", "first": 1, "count": 32, "rows": 2, "order": "vpair", "group": 8},
        ],
        "mgmt": {"count": 2, "face": "rear"},
        "rear": ["psu1", "fans", "mgmt", "psu2"],
    },
    "MSN2740": {
        "width": "full",
        "front": [
            {"type": "qsfp", "first": 1, "count": 32, "rows": 2, "order": "vpair", "group": 2},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
    "SN2201": {
        "width": "full",
        "front": [
            {"type": "rj45", "first": 1, "count": 48, "rows": 2, "order": "vpair", "group": 16},
            {"type": "qsfp", "first": 49, "count": 4, "rows": 2, "order": "vpair", "group": 4},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["fans", "psu1", "psu2"],
    },
    "MSN2010": {
        "width": "half",
        "front": [
            {"type": "sfp", "first": 1, "count": 18, "rows": 3, "order": "vpair", "group": 6},
            {"type": "qsfp", "first": 19, "count": 4, "rows": 2, "order": "vpair", "row_offset": 1},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
    "MSN2100": {
        "width": "half",
        "front": [
            {"type": "qsfp", "first": 1, "count": 16, "rows": 2, "order": "vpair"},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
    "MSN3420": {
        "width": "full",
        "front": [
            {"type": "sfp", "first": 1, "count": 48, "rows": 3, "order": "vpair", "group": 12},
            {"type": "qsfp", "first": 49, "count": 12, "rows": 2, "order": "vpair", "group": 4, "row_offset": 1},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
    "MSN3700": {
        "width": "full",
        "front": [
            {"type": "qsfp56", "first": 1, "count": 10, "rows": 2, "order": "vpair", "group": 10},
            {"type": "qsfp56", "first": 11, "count": 4, "rows": 2, "order": "vpair", "group": 4},
            {"type": "qsfp56", "first": 15, "count": 4, "rows": 2, "order": "vpair", "group": 4},
            {"type": "qsfp56", "first": 19, "count": 4, "rows": 2, "order": "vpair", "group": 4},
            {"type": "qsfp56", "first": 23, "count": 10, "rows": 2, "order": "vpair", "group": 10},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
    "MSN3700C": {
        "width": "full",
        "front": [
            {"type": "qsfp", "first": 1, "count": 10, "rows": 2, "order": "vpair", "group": 10},
            {"type": "qsfp", "first": 11, "count": 4, "rows": 2, "order": "vpair", "group": 4},
            {"type": "qsfp", "first": 15, "count": 4, "rows": 2, "order": "vpair", "group": 4},
            {"type": "qsfp", "first": 19, "count": 4, "rows": 2, "order": "vpair", "group": 4},
            {"type": "qsfp", "first": 23, "count": 10, "rows": 2, "order": "vpair", "group": 10},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
    "MSN3800": {
        "width": "full",
        "front": [
            {"type": "qsfp", "first": 1, "count": 32, "rows": 2, "order": "vpair", "group": 2},
            {"type": "qsfp", "first": 33, "count": 32, "rows": 2, "order": "vpair", "group": 2, "row_offset": 2},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
    "MSN4700": {
        "width": "full",
        "front": [
            {"type": "qsfpdd", "first": 1, "count": 32, "rows": 2, "order": "vpair", "group": 4},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
    "MSN4410": {
        "width": "full",
        "front": [
            {"type": "qsfp", "first": 1, "count": 24, "rows": 2, "order": "vpair", "group": 4},
            {"type": "qsfpdd", "first": 25, "count": 8, "rows": 2, "order": "vpair", "group": 4},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
    "MSN4600": {
        "width": "full",
        "front": [
            {"type": "qsfp56", "first": 1, "count": 32, "rows": 2, "order": "vpair", "group": 2},
            {"type": "qsfp56", "first": 33, "count": 32, "rows": 2, "order": "vpair", "group": 2, "row_offset": 2},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
    "MSN4600C": {
        "width": "full",
        "front": [
            {"type": "qsfp", "first": 1, "count": 32, "rows": 2, "order": "vpair", "group": 2},
            {"type": "qsfp", "first": 33, "count": 32, "rows": 2, "order": "vpair", "group": 2, "row_offset": 2},
        ],
        "mgmt": {"count": 1, "face": "front"},
        "rear": ["psu1", "fans", "psu2"],
    },
}

# The A1 respin shares the MSN2700 faceplate.
LAYOUTS["MSN2700-A1"] = LAYOUTS["MSN2700"]
