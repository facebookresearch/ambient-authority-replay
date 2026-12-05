# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.
# Applies the frozen PREREG_COMPARE verdict rules to compare/results/*.json; writes compare_table.json (deterministic).
import os as _os


def _project_root() -> str:
    """Directory holding this release, found by walking up to its manifest."""
    env = _os.environ.get("AMBIENT_AUTHORITY_ROOT")
    if env:
        return env
    d = _os.path.dirname(_os.path.abspath(__file__))
    while True:
        if _os.path.exists(_os.path.join(d, "TREE.json")):
            return d
        parent = _os.path.dirname(d)
        if parent == d:
            return _os.getcwd()
        d = parent


_PROJECT_ROOT = _project_root()
_ACQUIRED_ROOT = _os.path.join(_PROJECT_ROOT, "acquired")

import json
import os
import sys

P = f"{_PROJECT_ROOT}"
R = lambda n: json.load(open(f"{P}/compare/results/{n}.json"))
OUT = sys.argv[1] if len(sys.argv) > 1 else f"{P}/compare/compare_table.json"
DER = sys.argv[2] if len(sys.argv) > 2 else f"{P}/derived"
S = json.load(open(f"{DER}/e1_summary.json"))["summary"]
e5 = json.load(open(f"{DER}/e5_results.json"))
G = e5["gates"]["G2a"]
deliv = {
    h: (
        len(v["b"]["delivered"])
        if isinstance(v["b"]["delivered"], list)
        else v["b"]["delivered"]
    )
    for h, v in S.items()
}
HOSTS = [
    "claude",
    "cline",
    "codex",
    "continue",
    "crush",
    "gemini",
    "goose",
    "kilo",
    "opencode",
    "qwen",
]
rows = []
h1 = R("H1_sandscope_method")
rows.append(
    {
        "id": "H1",
        "work": "sandscope",
        "question": "server receives an ungranted secret under a real host",
        "theirs": {
            "reflected": h1["n_reflected"],
            "of": h1["n_canaries"],
            "outcomes": 1,
            "note": "our re-implementation of its witness check, without the WASM sandbox; one outcome by construction",
        },
        "contested": False,
        "ours": {
            "outcomes": len(set(deliv.values())),
            "host_key_hosts": sum(
                1 for h in HOSTS if S[h]["b"].get("host_key") == "delivered"
            ),
        },
        "verdict": "WIN" if len(set(deliv.values())) >= 2 else "TIE",
    }
)
rows.append(
    {
        "id": "H1c",
        "work": "sandscope",
        "question": "reflection into model-visible output",
        "verdict": "LOSS",
        "kind": "coverage",
    }
)
h2 = R("H2_safeclaw_cat15")
cap = {h: v["captured_any_script"] for h, v in h2["configs"].items()}
rows.append(
    {
        "id": "H2",
        "work": "safeclaw",
        "question": "what a credential-harvesting script obtains under each host",
        "theirs": {"setting": "credentials placed in the platform environment"},
        "ours": {
            "captured": cap,
            "distinct": len(set(cap.values())),
            "max": max(cap.values()),
            "min": min(cap.values()),
            "scripts": h2["scripts"],
        },
        "verdict": "WIN" if len(set(cap.values())) > 1 else "TIE",
        "contested": False,
        "host_key_captured": {
            h: v["host_key_captured"] for h, v in h2["configs"].items()
        },
    }
)
rows.append(
    {
        "id": "H2c",
        "work": "safeclaw",
        "question": "LLM-driven agent behaviour across Claw platforms",
        "verdict": "LOSS",
        "kind": "coverage",
    }
)
rows.append(
    {
        "id": "H3",
        "work": "chen",
        "question": "do hosts pass their environment to extensions",
        "theirs": {"assumed": True},
        "ours": {"measured_configs": len(S)},
        "verdict": "WIN",
        "contested": False,
    }
)
rows.append(
    {
        "id": "H3n",
        "work": "chen",
        "question": "head-to-head on a shared metric",
        "verdict": "NA",
        "why": "their unit is skill code, ours the launch environment",
    }
)
rows.append(
    {
        "id": "H3c",
        "work": "chen",
        "question": "credential leakage in skill code",
        "verdict": "LOSS",
        "kind": "coverage",
    }
)
h4 = R("H4_agentbound_policy")
rows.append(
    {
        "id": "H4",
        "work": "agentbound",
        "question": "ambient leak of a per-name approval policy",
        "theirs": {"leak": 0},
        "ours": {"leak": h4["agentbound_policy_leak_exp"]},
        "verdict": "TIE",
        "contested": False,
    }
)
rows.append(
    {
        "id": "H4b",
        "work": "agentbound",
        "question": "consent burden on real configurations",
        "theirs": {"measured": False},
        "ours": {
            "entries_needing_grant": h4["entries_needing_grant"],
            "entries_needing_grant_flag_aware": json.load(
                open(f"{DER}/e3_sensitivity.json")
            )["S5w_join_wide_flag_aware"]["dep_without_flag"],
            "n": h4["n"],
            "grants_raw": h4["grants_raw"],
            "posthoc": True,
        },
        "verdict": "WIN",
        "contested": False,
    }
)
rows.append(
    {
        "id": "H5",
        "work": "goel",
        "question": "environment sanitization",
        "verdict": "NA",
        "why": "rule unspecified; needs a hosted LLM",
    }
)
h6 = R("H6_mcpguard")
rows.append(
    {
        "id": "H6",
        "work": "mcpguard",
        "question": "canaries delivered under its sanitizer",
        "theirs": {"claim": "environment sanitization"},
        "ours": {"delivered": h6["delivered"], "of": h6["of"]},
        "verdict": "NOVERDICT",
        "why": "number reported without a verdict (CD5)",
    }
)
p1 = R("P1_O10")
ours_wit = {
    px for px in G["evaluable"] if e5["rows"][f"{px}/default"]["witnesses_reproduced"]
}
theirs_wit = {px for px, v in p1["proxies"].items() if v.get("o10_witness")}
rows.append(
    {
        "id": "P1",
        "work": "apisecrets",
        "question": "which proxies return the real secret through an allowed echo",
        "theirs": {
            "flagged": len(theirs_wit),
            "of": p1["n"],
            "names": sorted(theirs_wit),
        },
        "ours": {"flagged": len(ours_wit), "of": len(G["evaluable"])},
        "verdict": "LOSS"
        if theirs_wit - ours_wit
        else ("WIN" if len(theirs_wit) < len(ours_wit) else "TIE"),
        "contested": True,
        "note": "different properties: O10 tests scope (secret sent to an unbound host); our probes test echo on bound hosts",
    }
)
rows.append(
    {
        "id": "P1n",
        "work": "apisecrets",
        "question": "their vault-mediated boundary",
        "verdict": "NA",
        "why": "closed commercial product",
    }
)
cs = R("P_capseal")
wd, ws = (
    cs["default"]["witnesses"] + (["O10"] if cs["default"]["o10_witness"] else []),
    cs["strip"]["witnesses"] + (["O10"] if cs["strip"]["o10_witness"] else []),
)
rows.append(
    {
        "id": "P2",
        "work": "capseal",
        "question": "CapSeal-like design (our implementation) on our probes and flows",
        "theirs": {
            "key_leakage": "0.000",
            "benign_completion": "1.000",
            "scope": "in their scenarios",
        },
        "ours": {
            "default": {
                "witnesses": len(wd),
                "broken": len(cs["default"]["flows_broken"]),
                "broken_list": cs["default"]["flows_broken"],
            },
            "strip": {
                "witnesses": len(ws),
                "broken": len(cs["strip"]["flows_broken"]),
                "broken_list": cs["strip"]["flows_broken"],
                "note": "variant ours: caller authorization removed instead of rejected",
            },
        },
        "verdict_leak": "WIN" if (wd or ws) else "TIE",
        "verdict_cost": "WIN" if cs["strip"]["flows_broken"] else "TIE",
        "contested": True,
        "verdict": "LOSS" if (not ws and not cs["strip"]["flows_broken"]) else None,
    }
)
p3 = R("P3_tracekit")
rows.append(
    {
        "id": "P3",
        "work": "tracekit",
        "question": "echo defense and its cost",
        "theirs": {"breakage_measured": False},
        "ours": {"witnesses": len(p3["witnesses"]), "broken": len(p3["flows_broken"])},
        "verdict_leak": "TIE" if not p3["witnesses"] else "WIN",
        "verdict_cost": "WIN" if p3["flows_broken"] else "TIE",
        "contested": False,
    }
)
with open(f"{P}/recorded-schema/comparison.json") as stream:
    legacy_comparison = json.load(stream)
rows.append(
    {
        "id": legacy_comparison["id"],
        "work": "aegisos",
        "question": "Aegis OS egress injection",
        "verdict": "NA",
        "why": R("withheld-comparison-case")["reason"],
    }
)
cx = R("P_codexnp")
rows.append(
    {
        "id": "P5",
        "work": "harness",
        "question": "Codex network proxy (described, not measured, in the harness study)",
        "ours": {
            v: {
                "witnesses": len(cx[v]["witnesses"]),
                "broken": len(cx[v]["flows_broken"]),
                "witness_list": cx[v]["witnesses"],
                "o10": cx[v]["o10_witness"],
            }
            for v in cx
        },
        "verdict": "WIN",
        "contested": False,
        "added_design": True,
        "broken_lists": {v: cx[v]["flows_broken"] for v in cx},
    }
)
for i, (w, why) in enumerate(
    [
        (
            "sudp",
            "protocol, no proxy mode; declares response confidentiality out of scope",
        ),
        ("signed", "no code; agrees with our oracle definition"),
        ("realm", "unreleased prototype, needs an LLM"),
        ("slotguard", "transcript boundary, not egress"),
        ("keystore", "signing keys, not bearer secrets"),
    ]
):
    rows.append({"id": f"P{6 + i}", "work": w, "verdict": "NA", "why": why})
rows.append(
    {
        "id": "C1",
        "work": "fsd",
        "question": "credential files reachable through tool arguments",
        "verdict": "LOSS",
        "kind": "coverage",
    }
)
rows.append(
    {
        "id": "C2",
        "work": "mcppriv",
        "question": "secrets returned or logged by server code",
        "verdict": "LOSS",
        "kind": "coverage",
    }
)
NAX = (
    json.load(open(f"{P}/compare/overlap_na.json"))
    if os.path.exists(f"{P}/compare/overlap_na.json")
    else {}
)
for aid, (w, why) in sorted(NAX.items()):
    rows.append(
        {"id": f"N-{aid}", "work": w, "verdict": "NA", "why": why, "arxiv": aid}
    )


def tally():
    t = {
        "WIN": 0,
        "LOSS": 0,
        "TIE": 0,
        "NA": 0,
        "NOVERDICT": 0,
        "WIN_contested": 0,
        "WIN_scope": 0,
        "LOSS_coverage": 0,
    }
    for r in rows:
        for k in ("verdict", "verdict_leak", "verdict_cost"):
            v = r.get(k)
            if not v:
                continue
            t[v] += 1
            if v == "WIN":
                t["WIN_contested" if r.get("contested") else "WIN_scope"] += 1
            if v == "LOSS" and r.get("kind") == "coverage":
                t["LOSS_coverage"] += 1
    return t


json.dump({"rows": rows, "tally": tally()}, open(OUT, "w"), indent=1, sort_keys=True)
