"""The findings graph: how findings, evidence, artifacts and indicators connect.

`build(case)` returns plain nodes/edges; `write_html()` turns them into one self-contained page
(inline SVG + a small force layout, no internet needed) that you can drag, zoom, filter and click.
"""

from __future__ import annotations

import html
import json
from collections import defaultdict
from pathlib import Path

SEV_COLOUR = {"critical": "#FF3D57", "high": "#FF7A35", "medium": "#FFC24B", "low": "#D5D9E2", "info": "#8E94A3"}
KIND_COLOUR = {"evidence": "#FFC24B", "indicator": "#C084FC", "artifact": "#5EEAD4", "file": "#93C5FD",
               "event": "#A9AEBA", "module": "#6B7280"}


def build(case) -> dict:
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    seen_edges: set[tuple[str, str]] = set()

    def node(nid, label, kind, **kw):
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": label, "kind": kind, **kw}
        return nid

    def edge(a, b, label=""):
        if a != b and (a, b) not in seen_edges:
            seen_edges.add((a, b))
            edges.append({"source": a, "target": b, "label": label})

    evidence = {e.id: e for e in case.evidence()}
    for e in evidence.values():
        node(e.id, f"{e.id} {e.label}", "evidence", detail=f"{e.kind}, {e.size:,} bytes")
    path_to_ev = {e.path: e.id for e in evidence.values()}

    hits_by_ind: dict[str, set[str]] = defaultdict(set)
    hit_count: dict[str, int] = defaultdict(int)
    for r in case.db.execute("SELECT indicator, evidence_id FROM hits"):
        hits_by_ind[r["indicator"].lower()].add(r["evidence_id"])
        hit_count[r["indicator"].lower()] += 1
    for ind, evs in hits_by_ind.items():
        nid = node(f"ioc:{ind}", ind, "indicator", detail=f"{hit_count[ind]} hit(s) in {len(evs)} evidence item(s)")
        for ev in evs:
            if ev in evidence:
                edge(nid, ev, "found in")

    # events cited by findings: real timestamps on the graph, and the evidence they were read from
    cited = {int(r["ref"]) for r in case.db.execute("SELECT ref FROM finding_links WHERE kind = 'event'")
             if str(r["ref"]).isdigit()}
    events = {}
    if cited:
        marks = ",".join("?" * len(cited))
        for r in case.db.execute(f"SELECT * FROM events WHERE id IN ({marks})", tuple(cited)):
            events[r["id"]] = r
            nid = node(f"event:{r['id']}", f"{r['artifact']} {r['action']}", "event", ts=r["ts_utc"],
                       detail=f"{r['subject'] or ''} {r['detail'] or ''}".strip()[:400], event_id=r["id"])
            if r["evidence_id"] in evidence:
                edge(nid, r["evidence_id"], "recorded in")

    for f in case.findings():
        fid = node(f["id"], f"{f['id']} {f['title']}", "finding", severity=f["severity"],
                   confidence=f["confidence"], detail=(f.get("description") or "")[:400],
                   origin=f.get("origin", ""))
        linked = False
        for link in f["links"]:
            kind, ref, source = link["kind"], link["ref"], link.get("source") or ""
            if kind == "evidence" and ref in evidence:
                edge(fid, ref, source)
                linked = True
            elif kind == "file":
                ev = next((eid for p, eid in path_to_ev.items() if ref == p or ref.startswith(p)), None)
                if ev:
                    edge(fid, ev, "file")
                else:
                    edge(fid, node(f"file:{ref}", Path(ref).name, "file", detail=ref), source)
                linked = True
            elif kind == "event" and str(ref).isdigit() and int(ref) in events:
                edge(fid, f"event:{int(ref)}", source or "event")
                linked = True
            elif kind in ("artifact", "event"):
                label = source or ref
                edge(fid, node(f"{kind}:{label}", label, "artifact"), ref)
                linked = True
        title = f["title"].lower()
        for ind in hits_by_ind:
            if ind and ind in title:
                edge(fid, f"ioc:{ind}", "indicator")
                linked = True
        if not linked:
            origin = (f.get("origin") or "analyst").split(":")[0]
            edge(fid, node(f"module:{origin}", origin, "module", detail="analysis module"), "from")
    return {"nodes": list(nodes.values()), "edges": edges}


def tree_lines(g: dict) -> list[tuple[str, str]]:
    """(text, colour) lines: each evidence item with the findings attached to it, for terminals."""
    by_id = {n["id"]: n for n in g["nodes"]}
    attached: dict[str, list[str]] = defaultdict(list)
    event_ev = {e["source"]: e["target"] for e in g["edges"]
                if by_id.get(e["source"], {}).get("kind") == "event" and by_id.get(e["target"], {}).get("kind") == "evidence"}
    for e in g["edges"]:
        a, b = by_id.get(e["source"]), by_id.get(e["target"])
        if a and b and a["kind"] == "finding":
            if b["kind"] == "event":  # a cited event counts for the evidence it was read from
                if b["id"] not in event_ev:
                    continue
                b = by_id[event_ev[b["id"]]]
            if a["id"] not in attached[b["id"]]:
                attached[b["id"]].append(a["id"])
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    lines = []
    hubs = sorted((n for n in g["nodes"] if n["id"] in attached),
                  key=lambda n: (n["kind"] != "evidence", -len(attached[n["id"]])))
    for hub in hubs:
        lines.append((f"{'■' if hub['kind'] == 'evidence' else '◆'} {hub['label']}  ({len(attached[hub['id']])})",
                      KIND_COLOUR.get(hub["kind"], "#D5D9E2")))
        fs = sorted(set(attached[hub["id"]]), key=lambda f: order.get(by_id[f].get("severity"), 9))
        for i, f in enumerate(fs):
            n = by_id[f]
            branch = "└─" if i == len(fs) - 1 else "├─"
            lines.append((f"   {branch} ● {n['label']}", SEV_COLOUR.get(n.get("severity"), "#D5D9E2")))
    return lines


def write_html(g: dict, out: Path, title: str) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(g).replace("</", "<\\/")
    page = PAGE.replace("__TITLE__", html.escape(title)).replace("__DATA__", data) \
               .replace("__SEV__", json.dumps(SEV_COLOUR)).replace("__KIND__", json.dumps(KIND_COLOUR))
    out.write_text(page, encoding="utf-8")
    return out


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Findings graph · __TITLE__</title>
<style>
:root{--bg:#0F1013;--panel:#17191E;--edge:#343842;--ink:#F5F6F8;--dim:#A9AEBA;--crimson:#FF3D57;--gold:#FFC24B}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,Segoe UI,sans-serif;
display:grid;grid-template-columns:1fr 340px;height:100vh;overflow:hidden}
header{position:absolute;left:16px;top:12px;pointer-events:none}
h1{font-size:18px;margin:0}h1 b{color:var(--crimson)}header p{margin:2px 0 0;color:var(--dim)}
#bar{position:absolute;left:16px;top:64px;display:flex;gap:6px;flex-wrap:wrap}
#bar button{background:var(--panel);color:var(--ink);border:1px solid var(--edge);border-radius:999px;padding:4px 12px;
cursor:pointer;font:inherit;font-size:12px}#bar button.off{opacity:.35}#bar button:focus-visible{outline:2px solid var(--gold)}
svg{width:100%;height:100vh;cursor:grab}svg:active{cursor:grabbing}
.edge{stroke:#3d424d;stroke-width:1.2}.edge.hot{stroke:var(--gold);stroke-width:2}
.node text{fill:var(--ink);font-size:11px;paint-order:stroke;stroke:var(--bg);stroke-width:3px;pointer-events:none}
.node.dim{opacity:.15}.edge.dim{opacity:.08}
aside{background:var(--panel);border-left:1px solid var(--edge);padding:18px;overflow:auto}
aside h2{font-size:15px;margin:0 0 6px}aside .k{color:var(--dim);font-size:12px;text-transform:none}
.pill{display:inline-block;border-radius:4px;padding:1px 8px;font-weight:600;font-size:12px;color:#111}
.legend div{display:flex;align-items:center;gap:8px;margin:3px 0;color:var(--dim);font-size:12px}
.legend i{width:12px;height:12px;border-radius:50%;display:inline-block}.legend i.sq{border-radius:2px}
ul{padding-left:18px;margin:6px 0}li{margin:2px 0}a{color:var(--gold)}
</style></head><body>
<div style="position:relative">
<header><h1><b>MIHx01 DF</b> · findings graph</h1><p>__TITLE__ · drag nodes, scroll to zoom, click to focus</p></header>
<div id="bar"></div>
<svg id="g"><g id="vp"></g></svg>
</div>
<aside id="side"><h2>How to read this</h2>
<p class="k">Circles are findings, coloured by severity. Gold squares are evidence items. Lines show which evidence,
artifact or indicator supports each finding. Findings connected to several sources are stronger.</p>
<div class="legend" id="legend"></div><p class="k">Click any node to see its details here.</p></aside>
<script>
const G=__DATA__, SEV=__SEV__, KIND=__KIND__;
const svg=document.getElementById('g'), vp=document.getElementById('vp'), side=document.getElementById('side');
const W=()=>svg.clientWidth, H=()=>svg.clientHeight, NS='http://www.w3.org/2000/svg';
const byId={}; G.nodes.forEach((n,i)=>{byId[n.id]=n;const a=i/G.nodes.length*6.283;n.x=W()/2+Math.cos(a)*220;n.y=H()/2+Math.sin(a)*220;n.vx=0;n.vy=0});
const E=G.edges.filter(e=>byId[e.source]&&byId[e.target]);
const deg={};E.forEach(e=>{deg[e.source]=(deg[e.source]||0)+1;deg[e.target]=(deg[e.target]||0)+1});
const colour=n=>n.kind==='finding'?(SEV[n.severity]||'#ccc'):(KIND[n.kind]||'#ccc');
const radius=n=>n.kind==='finding'?7+Math.min(6,(deg[n.id]||0)):n.kind==='evidence'?11:6;
const lines=E.map(e=>{const l=document.createElementNS(NS,'line');l.setAttribute('class','edge');vp.appendChild(l);return l});
const groups=G.nodes.map(n=>{const g=document.createElementNS(NS,'g');g.setAttribute('class','node');g.setAttribute('tabindex','0');
 let s; if(n.kind==='evidence'){s=document.createElementNS(NS,'rect');const r=radius(n);s.setAttribute('x',-r);s.setAttribute('y',-r);s.setAttribute('width',2*r);s.setAttribute('height',2*r);s.setAttribute('rx',3)}
 else{s=document.createElementNS(NS,'circle');s.setAttribute('r',radius(n))}
 s.setAttribute('fill',colour(n));s.setAttribute('stroke','#0F1013');s.setAttribute('stroke-width','2');g.appendChild(s);
 const t=document.createElementNS(NS,'text');t.setAttribute('x',radius(n)+4);t.setAttribute('y',4);
 t.textContent=n.label.length>48?n.label.slice(0,47)+'…':n.label;g.appendChild(t);vp.appendChild(g);
 g.addEventListener('click',ev=>{ev.stopPropagation();focus(n)});g.addEventListener('keydown',ev=>{if(ev.key==='Enter')focus(n)});
 g.addEventListener('pointerdown',ev=>{ev.stopPropagation();drag=n;n.fixed=true;svg.setPointerCapture(ev.pointerId)});return g});
let drag=null, pan=null, scale=1, tx=0, ty=0, hidden=new Set();
function apply(){vp.setAttribute('transform',`translate(${tx},${ty}) scale(${scale})`)}
svg.addEventListener('wheel',ev=>{ev.preventDefault();const f=ev.deltaY<0?1.1:0.9;tx=ev.offsetX-(ev.offsetX-tx)*f;ty=ev.offsetY-(ev.offsetY-ty)*f;scale*=f;apply()},{passive:false});
svg.addEventListener('pointerdown',ev=>{pan={x:ev.clientX-tx,y:ev.clientY-ty}});
svg.addEventListener('pointermove',ev=>{if(drag){drag.x=(ev.offsetX-tx)/scale;drag.y=(ev.offsetY-ty)/scale;heat=Math.max(heat,0.3)}else if(pan){tx=ev.clientX-pan.x;ty=ev.clientY-pan.y;apply()}});
svg.addEventListener('pointerup',()=>{if(drag)drag.fixed=false;drag=null;pan=null});
svg.addEventListener('click',()=>focus(null));
let heat=1;
function step(){
  const N=G.nodes;
  for(let i=0;i<N.length;i++)for(let j=i+1;j<N.length;j++){const a=N[i],b=N[j];let dx=a.x-b.x,dy=a.y-b.y,d=dx*dx+dy*dy+0.01;
   if(d<160000){const f=900/d;dx*=f;dy*=f;a.vx+=dx;a.vy+=dy;b.vx-=dx;b.vy-=dy}}
  E.forEach(e=>{const a=byId[e.source],b=byId[e.target];const dx=b.x-a.x,dy=b.y-a.y,d=Math.sqrt(dx*dx+dy*dy)||1;const f=(d-80)*0.03;
   a.vx+=dx/d*f;a.vy+=dy/d*f;b.vx-=dx/d*f;b.vy-=dy/d*f});
  N.forEach(n=>{n.vx+=(W()/2-n.x)*0.012;n.vy+=(H()/2-n.y)*0.012;if(!n.fixed){n.x+=n.vx*heat;n.y+=n.vy*heat}n.vx*=0.6;n.vy*=0.6});
  heat*=0.985;
}
function fit(){
  const xs=G.nodes.map(n=>n.x), ys=G.nodes.map(n=>n.y);if(!xs.length)return;
  const x0=Math.min(...xs)-40,x1=Math.max(...xs)+260,y0=Math.min(...ys)-40,y1=Math.max(...ys)+40;
  scale=Math.min(W()/(x1-x0),(H()-110)/(y1-y0),1.6);tx=(W()-(x1-x0)*scale)/2-x0*scale;ty=110+((H()-110)-(y1-y0)*scale)/2-y0*scale;apply()}
for(let k=0;k<400;k++)step();
heat=0.05;
function tick(){
 if(heat>0.01)step();
 E.forEach((e,i)=>{const a=byId[e.source],b=byId[e.target];const l=lines[i];l.setAttribute('x1',a.x);l.setAttribute('y1',a.y);l.setAttribute('x2',b.x);l.setAttribute('y2',b.y)});
 G.nodes.forEach((n,i)=>groups[i].setAttribute('transform',`translate(${n.x},${n.y})`));
 requestAnimationFrame(tick)}
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function focus(n){
 const near=new Set(n?[n.id]:[]);if(n)E.forEach(e=>{if(e.source===n.id)near.add(e.target);if(e.target===n.id)near.add(e.source)});
 groups.forEach((g,i)=>g.classList.toggle('dim',!!n&&!near.has(G.nodes[i].id)));
 lines.forEach((l,i)=>{const e=E[i];const on=n&&(e.source===n.id||e.target===n.id);l.classList.toggle('hot',!!on);l.classList.toggle('dim',!!n&&!on)});
 if(!n){return}
 const links=E.filter(e=>e.source===n.id||e.target===n.id).map(e=>{const o=byId[e.source===n.id?e.target:e.source];return `<li>${esc(o.label)} <span class="k">${esc(e.label)}</span></li>`}).join('');
 side.innerHTML=`<h2>${esc(n.label)}</h2>`+(n.severity?`<span class="pill" style="background:${SEV[n.severity]}">${n.severity}</span> <span class="k">confidence ${esc(n.confidence)}</span>`:`<span class="k">${esc(n.kind)}</span>`)+
 (n.detail?`<p>${esc(n.detail)}</p>`:'')+`<p class="k">Connected to</p><ul>${links||'<li class="k">nothing</li>'}</ul><p><a href="#" onclick="focus(null);location.reload();return false">reset view</a></p>`}
const leg=document.getElementById('legend');
Object.entries(SEV).forEach(([k,c])=>leg.insertAdjacentHTML('beforeend',`<div><i style="background:${c}"></i>${k} finding</div>`));
[['evidence','sq'],['indicator',''],['artifact',''],['file',''],['module','']].forEach(([k,c])=>leg.insertAdjacentHTML('beforeend',`<div><i class="${c}" style="background:${KIND[k]}"></i>${k}</div>`));
const bar=document.getElementById('bar');
Object.keys(SEV).forEach(s=>{const n=G.nodes.filter(x=>x.severity===s).length;if(!n)return;const b=document.createElement('button');b.textContent=`${s} ${n}`;b.style.borderColor=SEV[s];
 b.onclick=()=>{hidden.has(s)?hidden.delete(s):hidden.add(s);b.classList.toggle('off');groups.forEach((g,i)=>g.style.display=hidden.has(G.nodes[i].severity)?'none':'');
 lines.forEach((l,i)=>{const e=E[i];l.style.display=(hidden.has(byId[e.source].severity)||hidden.has(byId[e.target].severity))?'none':''})};bar.appendChild(b)});
const fb=document.createElement('button');fb.textContent='fit to screen';fb.onclick=fit;bar.appendChild(fb);
window.addEventListener('resize',fit);
fit();tick();
</script></body></html>
"""
