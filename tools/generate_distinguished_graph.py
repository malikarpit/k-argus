#!/usr/bin/env python3
import json
import os
import math
from collections import defaultdict, Counter

def get_zone_info(file_path):
    fp = file_path.lower()
    if 'kernel/bpf' in fp:
        return {"name": "Zone 0", "desc": "Kernel eBPF / LSM Probes", "color": "#EF4444", "glow": "rgba(239,68,68,0.5)"}
    if 'crates/kargus-obs' in fp:
        return {"name": "Zone 1", "desc": "Observation Broker & Normalizer", "color": "#F97316", "glow": "rgba(249,115,22,0.5)"}
    if 'services/kargus-assess' in fp or 'crates/kargus-assess' in fp:
        return {"name": "Zone 2", "desc": "State Reconciler & DAG Engine", "color": "#3B82F6", "glow": "rgba(59,130,246,0.5)"}
    if 'crates/kargus-auth' in fp:
        return {"name": "Zone 3A", "desc": "Capability Minter & Auth", "color": "#8B5CF6", "glow": "rgba(139,92,246,0.5)"}
    if 'crates/kargus-pep' in fp:
        return {"name": "Zone 3B", "desc": "Target PEP Actuation", "color": "#EC4899", "glow": "rgba(236,72,153,0.5)"}
    if 'crates/kargus-mesh' in fp:
        return {"name": "Mesh", "desc": "Distributed P2P Wire Mesh", "color": "#06B6D4", "glow": "rgba(6,182,212,0.5)"}
    if 'crates/kargus-common' in fp:
        return {"name": "Common", "desc": "Core ABI Layouts & Types", "color": "#10B981", "glow": "rgba(16,185,129,0.5)"}
    if 'testbed' in fp:
        return {"name": "Testbed", "desc": "Chaos & Validation Suite", "color": "#EAB308", "glow": "rgba(234,179,8,0.5)"}
    if 'tools' in fp:
        return {"name": "Tools", "desc": "Verification Scripts & Oracles", "color": "#64748B", "glow": "rgba(100,116,139,0.5)"}
    return {"name": "System", "desc": "Subsystem", "color": "#94A3B8", "glow": "rgba(148,163,184,0.5)"}

def classify_symbol(name, loc):
    name_str = str(name)
    if name_str.endswith('()') or '(' in name_str:
        return {"type": "fn", "badge": "fn", "color": "#38BDF8"}
    if name_str.isupper() or name_str.startswith('MAX_') or name_str.startswith('MIN_'):
        return {"type": "const", "badge": "const", "color": "#A855F7"}
    if 'Error' in name_str or 'Err' in name_str:
        return {"type": "error", "badge": "enum", "color": "#EF4444"}
    if name_str and name_str[0].isupper():
        return {"type": "struct", "badge": "struct", "color": "#10B981"}
    return {"type": "sym", "badge": "sym", "color": "#64748B"}

def get_zone_coordinates(zone_name, index, total_in_zone):
    # Galactic territory centers
    territories = {
        "Zone 0":   {"cx": 0,     "cy": 0,     "r": 350},
        "Zone 1":   {"cx": 0,     "cy": 850,   "r": 500},
        "Zone 2":   {"cx": 1800,  "cy": 200,   "r": 900},
        "Zone 3A":  {"cx": -1600, "cy": -1100, "r": 650},
        "Zone 3B":  {"cx": -1600, "cy": 1100,  "r": 750},
        "Mesh":     {"cx": 0,     "cy": -1600, "r": 650},
        "Common":   {"cx": -400,  "cy": -650,  "r": 450},
        "Tools":    {"cx": 800,   "cy": -2200, "r": 850},
        "Testbed":  {"cx": 0,     "cy": 2600,  "r": 1200},
        "System":   {"cx": -2600, "cy": 0,     "r": 850}
    }
    t = territories.get(zone_name, {"cx": 0, "cy": 0, "r": 1500})
    if total_in_zone <= 1:
        return t["cx"], t["cy"]
    angle = (index / total_in_zone) * 2 * math.pi + (index * 0.5)
    r_dist = (t["r"] * 0.25) + (t["r"] * 0.75) * math.sqrt((index + 1) / total_in_zone)
    return t["cx"] + r_dist * math.cos(angle), t["cy"] + r_dist * math.sin(angle)

def build_distinguished_graph():
    with open('graphify-out/graph.json') as f:
        data = json.load(f)

    nodes = data.get('nodes', [])
    links = data.get('links', [])

    # Load complete community assignments from .graphify_analysis.json
    node_comm = {}
    try:
        with open('graphify-out/.graphify_analysis.json') as f:
            ga = json.load(f)
        for c_id, node_list in ga.get('communities', {}).items():
            for nid in node_list:
                node_comm[str(nid)] = str(c_id)
    except Exception as e:
        print("Warning loading .graphify_analysis.json:", e)

    # Fallback to node['community'] if present
    for n in nodes:
        if n.get('community') is not None and str(n['id']) not in node_comm:
            node_comm[str(n['id'])] = str(n['community'])

    comm_nodes = defaultdict(list)
    for n in nodes:
        nid = str(n.get('id', ''))
        c = node_comm.get(nid)
        if c is not None:
            comm_nodes[str(c)].append(n)

    try:
        with open('graphify-out/labels.json') as f:
            labels = json.load(f)
    except Exception:
        labels = {}

    RELATION_CONFIG = {
        "calls": {
            "name": "Function Call",
            "category": "call",
            "color": "#38BDF8",       # Sky Blue
            "dashes": False,
            "width": 2.0
        },
        "method": {
            "name": "Function Call",
            "category": "call",
            "color": "#38BDF8",
            "dashes": False,
            "width": 2.0
        },
        "references": {
            "name": "Type Reference",
            "category": "ref",
            "color": "#FBBF24",       # Warm Amber
            "dashes": [3, 3],
            "width": 1.5
        },
        "uses": {
            "name": "Type Reference",
            "category": "ref",
            "color": "#FBBF24",
            "dashes": [3, 3],
            "width": 1.5
        },
        "imports": {
            "name": "Module Import",
            "category": "import",
            "color": "#34D399",       # Mint Green
            "dashes": [6, 4],
            "width": 1.5
        },
        "imports_from": {
            "name": "Module Import",
            "category": "import",
            "color": "#34D399",
            "dashes": [6, 4],
            "width": 1.5
        },
        "implements": {
            "name": "Trait / Interface",
            "category": "trait",
            "color": "#A78BFA",       # Light Violet
            "dashes": False,
            "width": 2.0
        },
        "inherits": {
            "name": "Trait / Interface",
            "category": "trait",
            "color": "#A78BFA",
            "dashes": False,
            "width": 2.0
        },
        "depends_on": {
            "name": "Crate Dependency",
            "category": "dep",
            "color": "#F472B6",       # Pink
            "dashes": False,
            "width": 2.5
        },
        "contains": {
            "name": "Structure / Member",
            "category": "member",
            "color": "#64748B",       # Slate
            "dashes": [2, 2],
            "width": 1.0
        }
    }

    comm_edges = defaultdict(lambda: defaultdict(list))
    for l in links:
        src, tgt = str(l.get('source')), str(l.get('target'))
        c_src, c_tgt = node_comm.get(src), node_comm.get(tgt)
        if c_src and c_tgt and c_src != c_tgt:
            rel = l.get('relation', 'calls')
            comm_edges[(c_src, c_tgt)][rel].append(l)

    in_degrees = Counter()
    out_degrees = Counter()
    raw_edges = []
    edge_id = 0
    rel_totals = Counter()

    for (c_src, c_tgt), rel_dict in comm_edges.items():
        for rel, items in rel_dict.items():
            cfg = RELATION_CONFIG.get(rel, {
                "name": rel,
                "category": "other",
                "color": "#94A3B8",
                "dashes": [4, 4],
                "width": 1.4
            })

            count = len(items)
            rel_totals[cfg["name"]] += count
            out_degrees[c_src] += 1
            in_degrees[c_tgt] += 1

            detailed_items = []
            for it in items:
                s_name = str(it.get('source', '')).split('_')[-1]
                t_name = str(it.get('target', '')).split('_')[-1]
                src_file = str(it.get('source_file', ''))
                loc = str(it.get('source_location', ''))
                detailed_items.append({
                    "source": s_name,
                    "target": t_name,
                    "file": src_file,
                    "loc": loc
                })

            raw_edges.append({
                "id": str(edge_id),
                "from": str(c_src),
                "to": str(c_tgt),
                "relation": str(rel),
                "relation_type": cfg["name"],
                "category": cfg["category"],
                "label": f"{rel} ({count})" if count > 1 else str(rel),
                "items": detailed_items,
                "count": count,
                "dashes": cfg["dashes"],
                "baseWidth": min(4.0, cfg["width"] + (count * 0.15)),
                "width": min(4.0, cfg["width"] + (count * 0.15)),
                "color": {
                    "color": cfg["color"],
                    "highlight": "#FFFFFF",
                    "hover": "#FFFFFF",
                    "opacity": 0.75
                },
                "arrows": {"to": {"enabled": True, "scaleFactor": 0.45}}
            })
            edge_id += 1

    # Group communities by zone to compute spatial coordinates
    comm_list = sorted(list(comm_nodes.keys()), key=lambda x: int(x))
    comm_meta = {}
    zone_members = defaultdict(list)

    for cid in comm_list:
        members = comm_nodes[cid]
        label = labels.get(cid)
        if not label:
            sources = [m.get('source_file') or m.get('label') for m in members if m.get('source_file') or m.get('label')]
            if sources:
                top_src, _ = Counter(sources).most_common(1)[0]
                label = f"{top_src} ({len(members)} symbols)"
            else:
                label = f"Module {cid} ({len(members)} symbols)"

        clean_path = label.split(" (")[0]
        basename = os.path.basename(clean_path)
        dirname = os.path.dirname(clean_path)
        zone = get_zone_info(clean_path)

        comm_meta[cid] = {
            "label": label,
            "clean_path": clean_path,
            "basename": basename,
            "dirname": dirname,
            "zone": zone,
            "members": members
        }
        zone_members[zone["name"]].append(cid)

    # Build raw_nodes with authentic Galactic coordinates
    raw_nodes = []
    for zone_name, cids in zone_members.items():
        total_in_zone = len(cids)
        for idx, cid in enumerate(cids):
            meta = comm_meta[cid]
            members = meta["members"]
            zone = meta["zone"]

            total_deg = in_degrees[cid] + out_degrees[cid]
            # Base size calibrated for celestial scale
            base_size = 11.0 + min(20.0, total_deg * 0.35 + len(members) * 0.15)

            x_pos, y_pos = get_zone_coordinates(zone_name, idx, total_in_zone)

            symbols = []
            for m in members:
                sym_name = str(m.get('label', m.get('id', '')))
                loc = str(m.get('source_location', ''))
                sym_meta = classify_symbol(sym_name, loc)
                symbols.append({
                    "name": sym_name,
                    "file": str(m.get('source_file', '')),
                    "loc": loc,
                    "badge": sym_meta["badge"],
                    "color": sym_meta["color"]
                })

            type_order = {"struct": 1, "fn": 2, "enum": 3, "const": 4, "sym": 5}
            symbols.sort(key=lambda s: type_order.get(s["badge"], 9))

            raw_nodes.append({
                "id": str(cid),
                "label": f"{meta['basename']} ({len(members)})",
                "full_name": meta["clean_path"],
                "basename": meta["basename"],
                "dirname": meta["dirname"],
                "zone": zone,
                "x": x_pos,
                "y": y_pos,
                "baseSize": base_size,
                "size": base_size,
                "color": {
                    "background": zone["color"],
                    "border": "#070a13",
                    "highlight": {"background": "#ffffff", "border": zone["color"]}
                },
                "font": {
                    "size": 11,
                    "color": "#e2e8f0",
                    "strokeWidth": 2,
                    "strokeColor": "#070a13",
                    "face": "system-ui, -apple-system, sans-serif"
                },
                "community": int(cid),
                "member_count": len(members),
                "degree": total_deg,
                "in_degree": in_degrees[cid],
                "out_degree": out_degrees[cid],
                "symbols": symbols
            })

    print(f"Built {len(raw_nodes)} spatial nodes across {len(zone_members)} trust zones and {len(raw_edges)} distinguished edges.")
    html_content = generate_html(raw_nodes, raw_edges, rel_totals)
    with open('graphify-out/graph.html', 'w') as f:
        f.write(html_content)
    print("Regenerated graphify-out/graph.html with true spatial space zoom and bulletproof selection.")

def generate_html(raw_nodes, raw_edges, rel_totals):
    nodes_json = json.dumps(raw_nodes)
    edges_json = json.dumps(raw_edges)
    totals_json = json.dumps(rel_totals)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>K-ARGUS — Spatial Architecture & Code Universe</title>
<script src="https://unpkg.com/vis-network@9.1.6/standalone/umd/vis-network.min.js"
        integrity="sha384-Ux6phic9PEHJ38YtrijhkzyJ8yQlH8i/+buBR8s3mAZOJrP1gwyvAcIYl3GWtpX1"
        crossorigin="anonymous"></script>
<style>
  :root {{
    --bg: #040711; --panel: #0b101d; --panel-elevated: #12192c; --panel-hover: #1a243d;
    --border: #162035; --border-highlight: #28395a; --input-border: #1e2c47;
    --text: #f8fafc; --text-2: #94a3b8; --text-3: #cbd5e1; --muted: #475569;
    --call-color: #38bdf8; --ref-color: #fbbf24; --imp-color: #34d399;
    --trait-color: #a78bfa; --dep-color: #f472b6;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    display: flex; height: 100vh; overflow: hidden;
  }}
  
  /* Celestial Spatial Canvas Container */
  #graph {{
    flex: 1;
    position: relative;
    background: radial-gradient(ellipse at 50% 50%, #0d1629 0%, #060a14 65%, #020409 100%);
    overflow: hidden;
  }}

  /* Cosmic Star Dust Overlay */
  #graph::before {{
    content: "";
    position: absolute;
    inset: 0;
    pointer-events: none;
    background-image: 
      radial-gradient(1px 1px at 20px 30px, #ffffff, rgba(0,0,0,0)),
      radial-gradient(1px 1px at 140px 170px, rgba(255,255,255,0.7), rgba(0,0,0,0)),
      radial-gradient(1.5px 1.5px at 320px 110px, rgba(56,189,248,0.8), rgba(0,0,0,0)),
      radial-gradient(1px 1px at 450px 390px, rgba(255,255,255,0.6), rgba(0,0,0,0)),
      radial-gradient(2px 2px at 600px 240px, rgba(167,139,250,0.8), rgba(0,0,0,0)),
      radial-gradient(1px 1px at 780px 480px, rgba(255,255,255,0.5), rgba(0,0,0,0)),
      radial-gradient(1.5px 1.5px at 950px 180px, rgba(52,211,153,0.7), rgba(0,0,0,0));
    background-repeat: repeat;
    background-size: 1000px 600px;
    opacity: 0.35;
  }}

  /* Floating Space Navigation HUD */
  #spatial-hud {{
    position: absolute;
    bottom: 24px;
    right: 434px;
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 8px;
    z-index: 100;
  }}
  #hud-altitude {{
    background: rgba(11,16,29,0.85);
    border: 1px solid var(--border);
    backdrop-filter: blur(8px);
    padding: 4px 10px;
    border-radius: 14px;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 0.08em;
    color: var(--call-color);
    text-transform: uppercase;
    box-shadow: 0 4px 16px rgba(0,0,0,0.6);
  }}
  .hud-btn-group {{
    display: flex;
    flex-direction: column;
    gap: 6px;
  }}
  .zoom-btn {{
    width: 38px;
    height: 38px;
    border-radius: 8px;
    background: var(--panel);
    border: 1px solid var(--border);
    color: var(--text);
    font-size: 16px;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    box-shadow: 0 4px 14px rgba(0,0,0,0.55);
    transition: all 0.15s ease;
  }}
  .zoom-btn:hover {{
    background: var(--panel-hover);
    border-color: var(--call-color);
    transform: translateY(-1px);
    box-shadow: 0 0 12px rgba(56,189,248,0.35);
  }}

  /* Sidebar */
  #sidebar {{
    width: 414px;
    background: var(--panel);
    border-left: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    overflow: hidden;
    box-shadow: -8px 0 32px rgba(0,0,0,0.5);
    z-index: 10;
  }}
  #header {{
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: rgba(18,25,44,0.4);
  }}
  #header h2 {{
    font-size: 13px;
    font-weight: 800;
    color: var(--text);
    letter-spacing: 0.06em;
    text-transform: uppercase;
  }}
  .badge-pure {{
    font-size: 10px;
    padding: 3px 8px;
    background: rgba(52,211,153,0.15);
    color: var(--imp-color);
    border: 1px solid rgba(52,211,153,0.3);
    border-radius: 12px;
    font-weight: 700;
  }}

  #search-wrap {{
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    position: relative;
    background: var(--bg);
  }}
  #search {{
    width: 100%;
    background: var(--panel);
    border: 1px solid var(--input-border);
    color: var(--text);
    padding: 8px 12px;
    border-radius: 6px;
    font-size: 12px;
    outline: none;
    transition: border 0.15s ease;
  }}
  #search:focus {{
    border-color: var(--call-color);
    box-shadow: 0 0 10px rgba(56,189,248,0.25);
  }}
  #search-dropdown {{
    position: absolute;
    top: 48px;
    left: 14px;
    right: 14px;
    background: var(--panel-elevated);
    border: 1px solid var(--border-highlight);
    border-radius: 6px;
    max-height: 220px;
    overflow-y: auto;
    z-index: 200;
    display: none;
    box-shadow: 0 12px 36px rgba(0,0,0,0.7);
  }}
  .search-result-item {{
    padding: 8px 12px;
    font-size: 12px;
    cursor: pointer;
    border-bottom: 1px solid rgba(255,255,255,0.05);
  }}
  .search-result-item:hover {{
    background: var(--panel-hover);
    color: var(--call-color);
  }}

  /* Filter Bar */
  #rel-filter-panel {{
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    background: rgba(0,0,0,0.25);
  }}
  .filter-row {{
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }}
  .filter-pill {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 4px 8px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 14px;
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.15s ease;
    user-select: none;
  }}
  .filter-pill:hover {{
    border-color: var(--text-2);
  }}
  .filter-pill.active {{
    border-color: currentColor;
    background: rgba(255,255,255,0.06);
  }}
  .dot {{
    width: 6px;
    height: 6px;
    border-radius: 50%;
  }}

  /* Dynamic Inspector */
  #inspector {{
    flex: 1;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
  }}
  .inspector-empty {{
    padding: 48px 24px;
    text-align: center;
    color: var(--muted);
    font-size: 13px;
    line-height: 1.6;
  }}
  .inspector-header {{
    padding: 16px 16px 12px;
    border-bottom: 1px solid var(--border);
    background: var(--panel-elevated);
  }}
  .zone-pill {{
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 8px;
    border-radius: 4px;
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 8px;
  }}
  .module-title {{
    font-size: 16px;
    font-weight: 700;
    color: var(--text);
    word-break: break-word;
  }}
  .module-path {{
    font-size: 11px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    color: var(--text-2);
    margin-top: 4px;
    word-break: break-all;
    background: var(--bg);
    padding: 4px 8px;
    border-radius: 4px;
    border: 1px solid var(--border);
  }}

  /* 4 Metric Cards */
  .metrics-grid {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 6px;
    padding: 12px 14px;
    border-bottom: 1px solid var(--border);
  }}
  .metric-card {{
    background: var(--bg);
    border: 1px solid var(--border);
    padding: 8px 6px;
    border-radius: 6px;
    text-align: center;
  }}
  .metric-card .num {{
    font-size: 15px;
    font-weight: 800;
    color: var(--text);
  }}
  .metric-card .label {{
    font-size: 9px;
    font-weight: 600;
    color: var(--text-2);
    text-transform: uppercase;
    margin-top: 2px;
  }}

  /* Tabs */
  .tab-bar {{
    display: flex;
    border-bottom: 1px solid var(--border);
    background: var(--panel);
  }}
  .tab-btn {{
    flex: 1;
    padding: 10px;
    font-size: 11px;
    font-weight: 700;
    color: var(--text-2);
    text-align: center;
    cursor: pointer;
    border-bottom: 2px solid transparent;
    transition: all 0.15s ease;
  }}
  .tab-btn.active {{
    color: var(--text);
    border-bottom-color: var(--call-color);
    background: rgba(255,255,255,0.02);
  }}

  .tab-content {{
    padding: 12px 14px;
    flex: 1;
    overflow-y: auto;
  }}

  .group-title {{
    font-size: 10px;
    font-weight: 800;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin: 12px 0 6px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .group-title:first-child {{ margin-top: 0; }}

  /* Clean Neighbor Card */
  .n-card {{
    padding: 8px 10px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-left: 3px solid var(--border-highlight);
    border-radius: 6px;
    margin-bottom: 6px;
    cursor: pointer;
    transition: all 0.12s ease;
  }}
  .n-card:hover {{
    background: var(--panel-hover);
    border-color: var(--border-highlight);
    transform: translateX(2px);
    box-shadow: 0 2px 10px rgba(0,0,0,0.3);
  }}
  .n-top {{
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  .n-name {{
    font-size: 12px;
    font-weight: 700;
    color: var(--text);
  }}
  .n-badge {{
    font-size: 10px;
    font-weight: 700;
    padding: 1px 6px;
    border-radius: 10px;
  }}
  .n-path {{
    font-size: 10px;
    color: var(--text-2);
    margin-top: 2px;
    font-family: ui-monospace, SFMono-Regular, monospace;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}

  /* Clean Symbol Table Row */
  .sym-row {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 5px 8px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    margin-bottom: 4px;
    font-size: 11px;
  }}
  .sym-left {{
    display: flex;
    align-items: center;
    gap: 6px;
    overflow: hidden;
  }}
  .sym-tag {{
    font-size: 9px;
    font-weight: 800;
    padding: 1px 4px;
    border-radius: 3px;
    text-transform: uppercase;
    font-family: ui-monospace, SFMono-Regular, monospace;
  }}
  .sym-name {{
    font-family: ui-monospace, SFMono-Regular, monospace;
    color: var(--text-3);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}
  .sym-loc {{
    font-size: 10px;
    color: var(--muted);
    font-family: ui-monospace, SFMono-Regular, monospace;
  }}
</style>
</head>
<body>

<div id="graph">
  <!-- Spatial Flight HUD -->
  <div id="spatial-hud">
    <div id="hud-altitude">ALTITUDE: GALAXY (1.0x)</div>
    <div class="hud-btn-group">
      <button class="zoom-btn" id="btn-zoom-in" title="Fly Closer (Zoom In)">+</button>
      <button class="zoom-btn" id="btn-zoom-out" title="Fly Away (Zoom Out)">−</button>
      <button class="zoom-btn" id="btn-fit" title="Galaxy Overview (Fit All)">⛶</button>
      <button class="zoom-btn" id="btn-physics" title="Pause / Freeze Physics">⏸</button>
    </div>
  </div>
</div>

<div id="sidebar">
  <div id="header">
    <h2>K-ARGUS ARCHITECTURE</h2>
    <span class="badge-pure">PURE CODE</span>
  </div>

  <div id="search-wrap">
    <input type="text" id="search" placeholder="Search modules, crates, functions...">
    <div id="search-dropdown"></div>
  </div>

  <!-- Filter Bar -->
  <div id="rel-filter-panel">
    <div class="filter-row">
      <div class="filter-pill active" data-rel="all" style="color:#f8fafc">
        <span class="dot" style="background:#f8fafc"></span>All (<span id="count-all">0</span>)
      </div>
      <div class="filter-pill active" data-rel="Function Call" style="color:var(--call-color)">
        <span class="dot" style="background:var(--call-color)"></span>Calls (<span id="count-calls">0</span>)
      </div>
      <div class="filter-pill active" data-rel="Type Reference" style="color:var(--ref-color)">
        <span class="dot" style="background:var(--ref-color)"></span>Refs (<span id="count-refs">0</span>)
      </div>
      <div class="filter-pill active" data-rel="Module Import" style="color:var(--imp-color)">
        <span class="dot" style="background:var(--imp-color)"></span>Imports (<span id="count-imports">0</span>)
      </div>
      <div class="filter-pill active" data-rel="Trait / Interface" style="color:var(--trait-color)">
        <span class="dot" style="background:var(--trait-color)"></span>Traits (<span id="count-traits">0</span>)
      </div>
    </div>
  </div>

  <!-- Dynamic Inspector -->
  <div id="inspector">
    <div class="inspector-empty" id="empty-state">
      <div style="font-size:36px;margin-bottom:12px;opacity:0.75">🌌</div>
      <b style="font-size:14px;color:var(--text)">Spatial Universe Explorer</b>
      <p style="margin-top:8px;font-size:12px;color:var(--text-2);line-height:1.5">
        Click any module star or connection filament to inspect caller hierarchy, callee routes, type dependencies, and symbol definitions.
      </p>
      <div style="margin-top:16px;padding:10px 14px;background:rgba(255,255,255,0.03);border:1px solid var(--border);border-radius:8px;text-align:left;font-size:11px;color:var(--text-2)">
        <div style="font-weight:700;color:var(--call-color);margin-bottom:4px">🚀 Space Flight Controls:</div>
        <div>&bull; <b>Scroll Wheel</b>: Fly into / out of space</div>
        <div>&bull; <b>Drag Canvas</b>: Pan through coordinates</div>
        <div>&bull; <b>Click Star</b>: Lock target & inspect dossier</div>
      </div>
    </div>

    <div id="inspector-content" style="display:none;flex-direction:column;flex:1"></div>
  </div>
</div>

<script>
const RAW_NODES = {nodes_json};
const RAW_EDGES = {edges_json};
const TOTALS = {totals_json};

// Build fast lookup maps by string ID
const nodeLookup = new Map();
RAW_NODES.forEach(n => nodeLookup.set(String(n.id), n));

const edgeLookup = new Map();
RAW_EDGES.forEach(e => edgeLookup.set(String(e.id), e));

document.getElementById('count-all').innerText = RAW_EDGES.length;
document.getElementById('count-calls').innerText = TOTALS['Function Call'] || 0;
document.getElementById('count-refs').innerText = TOTALS['Type Reference'] || 0;
document.getElementById('count-imports').innerText = TOTALS['Module Import'] || 0;
document.getElementById('count-traits').innerText = (TOTALS['Trait / Interface'] || 0) + (TOTALS['Class Inheritance'] || 0);

const nodesDS = new vis.DataSet(RAW_NODES);
const edgesDS = new vis.DataSet(RAW_EDGES);

const container = document.getElementById('graph');

// SPATIAL COSMIC DOMAIN CONFIGURATION
// Wide springLength + strong repulsion + high avoidOverlap creates an expansive celestial universe.
// Physics solver forceAtlas2Based allows natural clustering around seeded galactic coordinates.
const network = new vis.Network(container, {{ nodes: nodesDS, edges: edgesDS }}, {{
  physics: {{
    enabled: true,
    solver: 'forceAtlas2Based',
    forceAtlas2Based: {{
      gravitationalConstant: -260,     // Strong cosmic repulsion pushing clusters apart
      centralGravity: 0.0018,          // Gentle attraction keeping universe unified
      springLength: 320,               // Deep expansive distance between module stars
      springConstant: 0.045,
      damping: 0.60,
      avoidOverlap: 1.0                // Strict spatial exclusion (no node collision)
    }},
    stabilization: {{ iterations: 200, fit: true }}
  }},
  interaction: {{
    hover: true,
    tooltipDelay: 40,
    zoomView: true,
    dragView: true,
    dragNodes: true,
    keyboard: true,
    zoomSpeed: 0.35                    // Damped smooth space flight
  }},
  nodes: {{
    shape: 'dot',
    borderWidth: 1.5,
    shadow: {{ enabled: true, color: 'rgba(0,0,0,0.7)', size: 10, x: 0, y: 0 }}
  }},
  edges: {{
    smooth: {{ type: 'continuous', roundness: 0.2 }},
    selectionWidth: 3,
    font: {{ size: 9, align: 'middle', color: '#94a3b8', strokeWidth: 2, strokeColor: '#060911' }}
  }}
}});

// Auto-freeze physics once settled so zooming is completely stable, instantaneous, and butter-smooth
network.once('stabilizationIterationsDone', () => {{
  network.setOptions({{ physics: {{ enabled: false }} }});
  const btn = document.getElementById('btn-physics');
  if (btn) {{
    btn.innerText = '▶';
    btn.title = 'Resume Physics';
  }}
}});

// TRUE SPATIAL DOMAIN "SPACE ZOOM" ENGINE:
// In a true spatial domain:
// When you zoom in, the distance between stars expands by the full scale factor (100% linear).
// But the stars DO NOT balloon into giant overlapping beach balls!
// Instead, their visual screen size remains strictly bounded:
//   ScreenSize = BaseSize * scale^0.18
// Therefore in canvas units:
//   CanvasSize = BaseSize / scale^0.82
let currentScale = 1.0;
let zoomRaf = null;

function applySpaceZoom(scale) {{
  currentScale = scale;

  // Update Altitude HUD
  const altEl = document.getElementById('hud-altitude');
  if (altEl) {{
    let region = 'GALAXY OVERVIEW';
    if (scale > 3.0) region = 'CORE CODE FOCUS';
    else if (scale > 1.6) region = 'STELLAR SYSTEM';
    else if (scale > 0.7) region = 'ORBITAL DOMAIN';
    altEl.innerText = `ALTITUDE: ${{region}} (${{scale.toFixed(1)}}x)`;
  }}

  if (zoomRaf) cancelAnimationFrame(zoomRaf);
  zoomRaf = requestAnimationFrame(() => {{
    const sPow = Math.pow(scale, 0.82);
    const fontPow = Math.pow(scale, 0.70);
    const edgePow = Math.pow(scale, 0.75);

    // Dynamic bounded node size
    const nodeUpdates = [];
    RAW_NODES.forEach(n => {{
      const canvasSize = Math.max(2.4, Math.min(65.0, (n.baseSize || 14.0) / sPow));
      const canvasFontSize = Math.max(3.0, Math.min(22.0, 11.0 / fontPow));
      const showLabel = scale >= 0.35 || (n.degree && n.degree > 15);

      nodeUpdates.push({{
        id: n.id,
        size: canvasSize,
        font: {{
          size: canvasFontSize,
          color: showLabel ? '#e2e8f0' : 'rgba(226, 232, 240, 0)'
        }}
      }});
    }});
    nodesDS.update(nodeUpdates);

    // Dynamic bounded edge laser width
    const edgeUpdates = [];
    RAW_EDGES.forEach(e => {{
      const canvasWidth = Math.max(0.4, Math.min(8.0, (e.baseWidth || 1.6) / edgePow));
      edgeUpdates.push({{
        id: e.id,
        width: canvasWidth
      }});
    }});
    edgesDS.update(edgeUpdates);
  }});
}}

// Hook zoom event to trigger space zoom transformation
network.on('zoom', params => {{
  if (params && params.scale) {{
    applySpaceZoom(params.scale);
  }}
}});

// Flight Zoom Controls
document.getElementById('btn-zoom-in').addEventListener('click', () => {{
  const scale = network.getScale();
  const newScale = scale * 1.45;
  network.moveTo({{ scale: newScale, animation: {{ duration: 320, easingFunction: 'easeInOutCubic' }} }});
  applySpaceZoom(newScale);
}});

document.getElementById('btn-zoom-out').addEventListener('click', () => {{
  const scale = network.getScale();
  const newScale = scale * 0.68;
  network.moveTo({{ scale: newScale, animation: {{ duration: 320, easingFunction: 'easeInOutCubic' }} }});
  applySpaceZoom(newScale);
}});

document.getElementById('btn-fit').addEventListener('click', () => {{
  network.fit({{ animation: {{ duration: 450, easingFunction: 'easeInOutCubic' }} }});
  setTimeout(() => applySpaceZoom(network.getScale()), 460);
}});

let physicsActive = false;
document.getElementById('btn-physics').addEventListener('click', () => {{
  physicsActive = !physicsActive;
  network.setOptions({{ physics: {{ enabled: physicsActive }} }});
  const btn = document.getElementById('btn-physics');
  btn.innerText = physicsActive ? '⏸' : '▶';
  btn.title = physicsActive ? 'Pause Physics' : 'Resume Physics';
}});

// Filter Pills
document.querySelectorAll('.filter-pill').forEach(pill => {{
  pill.addEventListener('click', () => {{
    const rel = pill.dataset.rel;
    document.querySelectorAll('.filter-pill').forEach(p => p.classList.remove('active'));
    pill.classList.add('active');

    if (rel === 'all') {{
      edgesDS.update(RAW_EDGES.map(e => ({{ id: e.id, hidden: false }})));
    }} else {{
      edgesDS.update(RAW_EDGES.map(e => ({{
        id: e.id,
        hidden: e.relation_type !== rel
      }})));
    }}
  }});
}});

// Global focus helper
window.focusNode = function(rawId) {{
  const nid = String(rawId);
  network.focus(nid, {{ scale: Math.max(currentScale, 1.25), animation: {{ duration: 500, easingFunction: 'easeInOutCubic' }} }});
  network.selectNodes([nid]);
  selectNodeAndDisplay(nid);
}};

// BULLETPROOF SELECTION & INSPECTOR HANDLER
function selectNodeAndDisplay(rawId) {{
  try {{
    const nid = String(rawId);
    const n = nodeLookup.get(nid) || nodesDS.get(nid);
    if (!n) {{
      console.warn("Node not found for ID:", rawId);
      return;
    }}

    // Reveal inspector content and hide empty placeholder
    const emptyState = document.getElementById('empty-state');
    const container = document.getElementById('inspector-content');
    if (emptyState) emptyState.style.display = 'none';
    if (container) container.style.display = 'flex';

    // Highlight selected constellation: brighten connected edges, dim others
    const connectedEdges = network.getConnectedEdges(nid) || [];
    const connectedEdgeSet = new Set(connectedEdges.map(String));
    const connectedNodes = network.getConnectedNodes(nid) || [];
    const connectedNodeSet = new Set(connectedNodes.map(String));
    connectedNodeSet.add(nid);

    // Dim non-connected edges
    const edgeDimUpdates = RAW_EDGES.map(e => {{
      const isConn = connectedEdgeSet.has(String(e.id));
      return {{
        id: e.id,
        color: {{
          color: e.color.color,
          opacity: isConn ? 1.0 : 0.08
        }}
      }};
    }});
    edgesDS.update(edgeDimUpdates);

    // Dim non-connected nodes
    const nodeDimUpdates = RAW_NODES.map(item => {{
      const isConn = connectedNodeSet.has(String(item.id));
      return {{
        id: item.id,
        opacity: isConn ? 1.0 : 0.22
      }};
    }});
    nodesDS.update(nodeDimUpdates);

    // Gather connected modules by category
    const outgoingCalls = [];
    const incomingCalls = [];
    const typeRefs = [];
    const importsList = [];
    const traitsList = [];
    const otherList = [];

    connectedEdges.forEach(eid => {{
      const e = edgeLookup.get(String(eid)) || edgesDS.get(eid);
      if (!e) return;

      const isOut = String(e.from) === nid;
      const otherId = String(isOut ? e.to : e.from);
      const otherNode = nodeLookup.get(otherId) || nodesDS.get(otherId);
      if (!otherNode) return;

      const item = {{
        id: otherId,
        name: otherNode.basename || otherNode.label || otherId,
        path: otherNode.full_name || otherNode.source_file || otherNode.label,
        zone: otherNode.zone || {{ name: 'System', color: '#94a3b8' }},
        count: e.count || 1,
        relation: e.relation || 'calls'
      }};

      if (e.relation_type === 'Function Call') {{
        if (isOut) outgoingCalls.push(item);
        else incomingCalls.push(item);
      }} else if (e.relation_type === 'Type Reference') {{
        typeRefs.push(item);
      }} else if (e.relation_type === 'Module Import') {{
        importsList.push(item);
      }} else if (e.relation_type === 'Trait / Interface' || e.relation_type === 'Class Inheritance') {{
        traitsList.push(item);
      }} else {{
        otherList.push(item);
      }}
    }});

    // Build Symbols HTML
    let symbolsHtml = '';
    if (n.symbols && n.symbols.length > 0) {{
      symbolsHtml = n.symbols.map(s => `
        <div class="sym-row">
          <div class="sym-left">
            <span class="sym-tag" style="background:rgba(255,255,255,0.08);color:${{s.color || '#3b82f6'}}">${{s.badge || 'sym'}}</span>
            <span class="sym-name" title="${{s.name}}">${{s.name}}</span>
          </div>
          <span class="sym-loc">${{s.loc || '-'}}</span>
        </div>
      `).join('');
    }} else {{
      symbolsHtml = '<p style="color:var(--muted);font-style:italic;padding:8px 0">No exported symbols found in this file.</p>';
    }}

    function renderNeighborList(list, badgeText, badgeColor) {{
      if (!list || list.length === 0) {{
        return '<div style="color:var(--muted);font-size:11px;font-style:italic;padding:4px 0">None</div>';
      }}
      return list.map(it => `
        <div class="n-card" onclick="focusNode('${{it.id}}')" style="border-left-color:${{badgeColor}}">
          <div class="n-top">
            <span class="n-name">${{it.name}}</span>
            <span class="n-badge" style="background:rgba(255,255,255,0.08);color:${{badgeColor}}">${{it.count}} ${{badgeText}}</span>
          </div>
          <div class="n-path">${{it.path}}</div>
        </div>
      `).join('');
    }}

    const zoneColor = (n.zone && n.zone.color) ? n.zone.color : '#3b82f6';
    const zoneName = (n.zone && n.zone.name) ? n.zone.name : 'Subsystem';
    const zoneDesc = (n.zone && n.zone.desc) ? n.zone.desc : 'Module Cluster';

    container.innerHTML = `
      <div class="inspector-header">
        <div class="zone-pill" style="background:rgba(255,255,255,0.06);color:${{zoneColor}};border:1px solid ${{zoneColor}}">
          <span>${{zoneName}}</span> &bull; <span>${{zoneDesc}}</span>
        </div>
        <div class="module-title">${{n.basename || n.label}}</div>
        <div class="module-path">${{n.full_name || n.source_file}}</div>
      </div>

      <div class="metrics-grid">
        <div class="metric-card">
          <div class="num">${{n.degree || 0}}</div>
          <div class="label">Total Deg</div>
        </div>
        <div class="metric-card">
          <div class="num" style="color:var(--call-color)">${{n.out_degree || 0}}</div>
          <div class="label">Out Calls</div>
        </div>
        <div class="metric-card">
          <div class="num" style="color:var(--imp-color)">${{n.in_degree || 0}}</div>
          <div class="label">In Calls</div>
        </div>
        <div class="metric-card">
          <div class="num">${{n.member_count || 0}}</div>
          <div class="label">Symbols</div>
        </div>
      </div>

      <div class="tab-bar">
        <div class="tab-btn active" onclick="switchTab('conn')" id="tab-btn-conn">Connections (${{connectedEdges.length}})</div>
        <div class="tab-btn" onclick="switchTab('sym')" id="tab-btn-sym">Code Symbols (${{n.member_count || 0}})</div>
      </div>

      <div class="tab-content" id="tab-conn">
        <div class="group-title">
          <span>&rarr; Outgoing Calls (Callees)</span>
          <span style="color:var(--call-color)">${{outgoingCalls.length}}</span>
        </div>
        ${{renderNeighborList(outgoingCalls, 'calls', 'var(--call-color)')}}

        <div class="group-title" style="margin-top:14px">
          <span>&larr; Incoming Callers</span>
          <span style="color:var(--trait-color)">${{incomingCalls.length}}</span>
        </div>
        ${{renderNeighborList(incomingCalls, 'callers', 'var(--trait-color)')}}

        <div class="group-title" style="margin-top:14px">
          <span>Type Dependencies (Refs)</span>
          <span style="color:var(--ref-color)">${{typeRefs.length}}</span>
        </div>
        ${{renderNeighborList(typeRefs, 'refs', 'var(--ref-color)')}}

        <div class="group-title" style="margin-top:14px">
          <span>Module Imports</span>
          <span style="color:var(--imp-color)">${{importsList.length}}</span>
        </div>
        ${{renderNeighborList(importsList, 'imports', 'var(--imp-color)')}}

        ${{traitsList.length > 0 ? `
          <div class="group-title" style="margin-top:14px">
            <span>Traits & Interfaces</span>
            <span style="color:var(--trait-color)">${{traitsList.length}}</span>
          </div>
          ${{renderNeighborList(traitsList, 'traits', 'var(--trait-color)')}}
        ` : ''}}
      </div>

      <div class="tab-content" id="tab-sym" style="display:none">
        ${{symbolsHtml}}
      </div>
    `;
  }} catch (err) {{
    console.error("Error displaying node details:", err);
  }}
}}

function selectEdgeAndDisplay(rawId) {{
  try {{
    const eid = String(rawId);
    const e = edgeLookup.get(eid) || edgesDS.get(eid);
    if (!e) return;

    const srcNode = nodeLookup.get(String(e.from)) || nodesDS.get(e.from);
    const tgtNode = nodeLookup.get(String(e.to)) || nodesDS.get(e.to);
    if (!srcNode || !tgtNode) return;

    const emptyState = document.getElementById('empty-state');
    const container = document.getElementById('inspector-content');
    if (emptyState) emptyState.style.display = 'none';
    if (container) container.style.display = 'flex';

    let samplesHtml = '';
    if (e.items && e.items.length > 0) {{
      samplesHtml = e.items.slice(0, 30).map(it => `
        <div style="padding:7px 9px;background:var(--bg);border:1px solid var(--border);border-radius:4px;margin-bottom:5px;font-size:11px">
          <div style="font-weight:600;color:var(--text);display:flex;align-items:center;gap:6px">
            <code>${{it.source}}</code> <span style="color:var(--call-color)">&rarr;</span> <code>${{it.target}}</code>
          </div>
          <div style="color:var(--text-2);font-size:10px;margin-top:3px;font-family:ui-monospace,SFMono-Regular,monospace">
            ${{it.file}} : <b style="color:var(--text-3)">${{it.loc}}</b>
          </div>
        </div>
      `).join('');
    }}

    container.innerHTML = `
      <div class="inspector-header">
        <div class="zone-pill" style="background:rgba(56,189,248,0.1);color:var(--call-color);border:1px solid var(--call-color)">
          <span>CONNECTION</span> &bull; <span>${{e.relation_type}}</span>
        </div>
        <div class="module-title">${{e.relation_type}} (${{e.count}} links)</div>
      </div>

      <div style="padding:14px;border-bottom:1px solid var(--border);font-size:12px;background:var(--bg)">
        <div style="margin-bottom:8px">
          <span style="color:var(--text-2);font-size:11px">SOURCE:</span><br>
          <span style="cursor:pointer;color:var(--call-color);font-weight:700" onclick="focusNode('${{srcNode.id}}')">${{srcNode.basename}}</span>
          <div style="font-size:10px;color:var(--muted);font-family:ui-monospace,monospace">${{srcNode.full_name}}</div>
        </div>
        <div>
          <span style="color:var(--text-2);font-size:11px">TARGET:</span><br>
          <span style="cursor:pointer;color:var(--imp-color);font-weight:700" onclick="focusNode('${{tgtNode.id}}')">${{tgtNode.basename}}</span>
          <div style="font-size:10px;color:var(--muted);font-family:ui-monospace,monospace">${{tgtNode.full_name}}</div>
        </div>
      </div>

      <div class="tab-content">
        <div class="group-title">
          <span>Exact Code Locations</span>
          <span style="color:var(--call-color)">${{e.count}}</span>
        </div>
        ${{samplesHtml}}
      </div>
    `;
  }} catch (err) {{
    console.error("Error displaying edge details:", err);
  }}
}}

function clearSelection() {{
  const emptyState = document.getElementById('empty-state');
  const container = document.getElementById('inspector-content');
  if (emptyState) emptyState.style.display = 'block';
  if (container) container.style.display = 'none';

  // Restore all opacities across universe
  edgesDS.update(RAW_EDGES.map(e => ({{
    id: e.id,
    color: {{ color: e.color.color, opacity: 0.75 }}
  }})));
  nodesDS.update(RAW_NODES.map(n => ({{
    id: n.id,
    opacity: 1.0
  }})));
}}

window.switchTab = function(tab) {{
  const connBtn = document.getElementById('tab-btn-conn');
  const symBtn = document.getElementById('tab-btn-sym');
  const connTab = document.getElementById('tab-conn');
  const symTab = document.getElementById('tab-sym');
  if (connBtn) connBtn.classList.toggle('active', tab === 'conn');
  if (symBtn) symBtn.classList.toggle('active', tab === 'sym');
  if (connTab) connTab.style.display = tab === 'conn' ? 'block' : 'none';
  if (symTab) symTab.style.display = tab === 'sym' ? 'block' : 'none';
}};

// Vis.js Event Listeners:
// Hook both 'select' and 'click' to guarantee 100% responsiveness on selection
network.on('select', params => {{
  if (params.nodes && params.nodes.length > 0) {{
    selectNodeAndDisplay(params.nodes[0]);
  }} else if (params.edges && params.edges.length > 0) {{
    selectEdgeAndDisplay(params.edges[0]);
  }} else {{
    clearSelection();
  }}
}});

network.on('click', params => {{
  if (params.nodes && params.nodes.length > 0) {{
    selectNodeAndDisplay(params.nodes[0]);
  }} else if (params.edges && params.edges.length > 0) {{
    selectEdgeAndDisplay(params.edges[0]);
  }} else {{
    clearSelection();
  }}
}});

// Search Autocomplete
const searchInput = document.getElementById('search');
const dropdown = document.getElementById('search-dropdown');

searchInput.addEventListener('input', e => {{
  const term = e.target.value.toLowerCase().trim();
  if (!term || term.length < 2) {{
    dropdown.style.display = 'none';
    return;
  }}

  const matches = RAW_NODES.filter(n => {{
    if (n.basename.toLowerCase().includes(term) || n.full_name.toLowerCase().includes(term)) return true;
    if (n.symbols && n.symbols.some(s => s.name.toLowerCase().includes(term))) return true;
    return false;
  }}).slice(0, 10);

  if (matches.length > 0) {{
    dropdown.innerHTML = matches.map(m => `
      <div class="search-result-item" onclick="focusNode('${{m.id}}'); document.getElementById('search-dropdown').style.display='none'">
        <b>${{m.basename}}</b> <span style="font-size:10px;color:var(--text-2)">(${{m.zone ? m.zone.name : ''}})</span>
        <div style="font-size:10px;color:var(--text-2);overflow:hidden;text-overflow:ellipsis">${{m.full_name}}</div>
      </div>
    `).join('');
    dropdown.style.display = 'block';
  }} else {{
    dropdown.style.display = 'none';
  }}
}});

document.addEventListener('click', e => {{
  if (!document.getElementById('search-wrap').contains(e.target)) {{
    dropdown.style.display = 'none';
  }}
}});
</script>
</body>
</html>
"""

if __name__ == "__main__":
    build_distinguished_graph()
