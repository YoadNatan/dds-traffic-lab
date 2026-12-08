"""HTML reports. Each one is a single self-contained file (inline CSS, inline SVG
charts and a small script for tooltips); it opens offline in any browser.

    build_report(results_dir)          comparison of all runs of an experiment
    calc_report(model, results, cal)   calculator results  (ddslab calc --html)
    capture_report(metrics)            one analyzed capture (ddslab analyze --html)

Charts follow one palette: six fixed category colors (validated for colour
vision deficiency in light and dark mode), thin marks, hairline grids, a
legend for two or more series, a tooltip on every mark and a table view under
every chart."""
from __future__ import annotations

import html
import itertools
import json
import math
import time
from pathlib import Path
from typing import Callable, Iterable

from . import __version__
from .util import fmt_bytes, fmt_mbps, fmt_s, read_json, write_json

# The analyzer's seven categories, folded into six chart series (slot = colour).
GROUPS = [
    ("user_data", "נתוני משתמש", ("user_data",), 1),
    ("user_control", "בקרת אמינות (HEARTBEAT/ACKNACK)", ("user_control",), 2),
    ("spdp", "גילוי משתתפים (SPDP/SPDP2)", ("spdp",), 3),
    ("sedp", "גילוי נקודות קצה (SEDP)", ("sedp",), 4),
    ("discovery_control", "בקרת Discovery", ("discovery_control",), 5),
    ("other", "אחר (builtin אחר / לא RTPS)", ("builtin_other", "other"), 6),
]
DISCOVERY_GROUPS = ("spdp", "sedp", "discovery_control")

LIGHT = {"page": "#f9f9f9", "surface": "#ffffff", "ink": "#191919", "ink2": "#666666", "grid": "#e7e7e7",
         "axis": "#c2c2c2", "border": "rgba(11,11,11,.10)", "s1": "#257de0", "s2": "#f47230", "s3": "#00b894",
         "s4": "#f2a600", "s5": "#ee7fac", "s6": "#008a17", "s7": "#6a4ce2", "s8": "#ec4647",
         "good": "#0aac23", "warning": "#fbb315", "critical": "#dc3c3d", "shadow": "rgba(0,0,0,.12)"}
DARK = {"page": "#0b0b0b", "surface": "#191919", "ink": "#efefef", "ink2": "#9c9c9c", "grid": "#303030",
        "axis": "#474747", "border": "rgba(255,255,255,.10)", "s1": "#338ced", "s2": "#e76624", "s3": "#00a888",
        "s4": "#d28e05", "s5": "#e24d8b", "s6": "#0aac23", "s7": "#9887ef", "s8": "#eb6263",
        "good": "#0aac23", "warning": "#fbb315", "critical": "#dc3c3d", "shadow": "rgba(0,0,0,.5)"}

VB_W = 1060         # SVG viewBox width (about the page width, so text renders near 12 px)
_ids = itertools.count(1)


def esc(x) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _attr_json(d) -> str:
    return esc(json.dumps(d, ensure_ascii=False, separators=(",", ":")))


def _script_json(d) -> str:
    return json.dumps(d, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")


def _vars(d: dict) -> str:
    return ";".join(f"--{k}:{v}" for k, v in d.items())


def _css() -> str:
    slots = "".join(f".f{i}{{fill:var(--s{i})}}.k{i}{{stroke:var(--s{i})}}.b{i}{{background:var(--s{i})}}"
                    for i in range(1, 9))
    return (
        f":root{{color-scheme:light;{_vars(LIGHT)}}}"
        f"@media (prefers-color-scheme:dark){{:root:where(:not([data-theme=\"light\"])){{color-scheme:dark;{_vars(DARK)}}}}}"
        f":root[data-theme=\"dark\"]{{color-scheme:dark;{_vars(DARK)}}}"
        + slots + _CSS
    )


_CSS = r"""
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:14px/1.55 system-ui,-apple-system,"Segoe UI",Arial,sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 20px 64px}
header.top{display:flex;justify-content:space-between;align-items:flex-start;gap:16px}
h1{font-size:22px;margin:0 0 4px;font-weight:650}
h2{font-size:17px;margin:36px 0 8px;font-weight:650}
h3{font-size:14px;margin:18px 0 6px;font-weight:600}
p{margin:6px 0}
.sub{color:var(--ink2);margin:0}
.note{color:var(--ink2);font-size:13px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 18px;margin:10px 0}
.card>h3:first-child{margin-top:0}
ul.howto{margin:6px 0;padding-inline-start:20px}
ul.howto li{margin:3px 0}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;margin:2px 0 6px;color:var(--ink2);font-size:12.5px}
.li{display:inline-flex;align-items:center;gap:6px}
.sw{display:inline-block;width:10px;height:10px;border-radius:2px;flex:none}
.sw.line{height:2px;width:14px;border-radius:1px}
svg.chart{display:block;width:100%;height:auto;direction:ltr}
svg.chart text{font:12px system-ui,-apple-system,"Segoe UI",Arial,sans-serif;fill:var(--ink2)}
svg.chart .lbl{fill:var(--ink)}
svg.chart .val{fill:var(--ink);font-weight:600;font-variant-numeric:tabular-nums}
svg.chart .tick{font-variant-numeric:tabular-nums}
svg.chart .grid{stroke:var(--grid);stroke-width:1}
svg.chart .axis{stroke:var(--axis);stroke-width:1}
svg.chart .ref{stroke:var(--ink2);stroke-width:1}
svg.chart .mark{stroke:var(--ink2);stroke-width:1;opacity:.6}
svg.chart .ln{fill:none;stroke-width:2;stroke-linejoin:round;stroke-linecap:round}
svg.chart .hit{fill:transparent}
svg.chart .m{outline:none}
svg.chart .m:hover .mk,svg.chart .m:focus .mk{filter:brightness(1.18)}
svg.chart .m:focus-visible .hit{stroke:var(--ink);stroke-width:1.5}
svg.chart .dot{stroke:var(--surface);stroke-width:2}
svg.chart .xh{stroke:var(--ink2);stroke-width:1;visibility:hidden;pointer-events:none}
svg.chart .xdots{pointer-events:none}
svg.chart .ov{fill:transparent;outline:none}
svg.chart .ov:focus-visible{stroke:var(--ink);stroke-width:1}
#tip{position:fixed;z-index:10;pointer-events:none;background:var(--surface);color:var(--ink);border:1px solid var(--border);box-shadow:0 4px 16px var(--shadow);border-radius:8px;padding:8px 10px;font-size:12.5px;min-width:140px;max-width:360px}
#tip .h{color:var(--ink2);margin-bottom:4px}
#tip .r{display:flex;align-items:center;gap:8px;white-space:nowrap}
#tip .r b{font-variant-numeric:tabular-nums;unicode-bidi:isolate;direction:ltr}
#tip .k{width:12px;height:2px;border-radius:1px;flex:none}
.tw{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{padding:6px 8px;border-bottom:1px solid var(--grid);text-align:right;vertical-align:top}
th{color:var(--ink2);font-weight:600}
td.n,th.n{text-align:left;font-variant-numeric:tabular-nums;white-space:nowrap}
td.n{unicode-bidi:plaintext}
tr:last-child td{border-bottom:none}
details{margin:6px 0}
summary{cursor:pointer;color:var(--ink2);font-size:13px}
details.run{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:8px 16px;margin:10px 0}
details.run>summary{font-size:15px;color:var(--ink);font-weight:600;padding:4px 0}
.kpis{display:flex;flex-wrap:wrap;gap:10px;margin:8px 0}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:10px 14px;min-width:150px}
.kpi .l{color:var(--ink2);font-size:12.5px}
.kpi .v{font-size:20px;font-weight:600}
.st{display:inline-block;min-width:1.1em;text-align:center;font-weight:700}
.st.good{color:var(--good)}.st.warning{color:var(--warning)}.st.critical{color:var(--critical)}
.ltr{direction:ltr;unicode-bidi:isolate}
code{direction:ltr;unicode-bidi:isolate;font-size:12.5px}
button.theme{background:var(--surface);color:var(--ink);border:1px solid var(--border);border-radius:8px;padding:6px 10px;font:inherit;font-size:13px;cursor:pointer;white-space:nowrap}
footer{margin-top:40px;color:var(--ink2);font-size:12.5px}
@media print{button.theme{display:none}details{display:block}}
@media (forced-colors:active){svg.chart .mk{forced-color-adjust:none}}
"""

_JS = r"""
(function(){
var tip=document.getElementById('tip');
function clear(n){while(n.firstChild)n.removeChild(n.firstChild);}
function fill(d){clear(tip);
 if(d.h){var h=document.createElement('div');h.className='h';h.textContent=d.h;tip.appendChild(h);}
 (d.r||[]).forEach(function(r){var row=document.createElement('div');row.className='r';
  if(r[0]){var k=document.createElement('span');k.className='k b'+r[0];row.appendChild(k);}
  var b=document.createElement('b');b.textContent=r[1];row.appendChild(b);
  var s=document.createElement('span');s.textContent=r[2]||'';row.appendChild(s);tip.appendChild(row);});}
function place(x,y){tip.hidden=false;var w=tip.offsetWidth,h=tip.offsetHeight;
 var vw=document.documentElement.clientWidth,vh=document.documentElement.clientHeight;
 var left=x+14;if(left+w>vw-8)left=x-14-w;if(left<8)left=8;
 var top=y+14;if(top+h>vh-8)top=y-14-h;if(top<8)top=8;
 tip.style.left=left+'px';tip.style.top=top+'px';}
function hide(){tip.hidden=true;}
document.querySelectorAll('[data-tip]').forEach(function(el){
 var d=null;function get(){if(!d)d=JSON.parse(el.getAttribute('data-tip'));return d;}
 el.addEventListener('pointermove',function(e){fill(get());place(e.clientX,e.clientY);});
 el.addEventListener('pointerleave',hide);
 el.addEventListener('focus',function(){var r=el.getBoundingClientRect();fill(get());place(r.left+r.width/2,r.top+r.height/2);});
 el.addEventListener('blur',hide);});
document.querySelectorAll('svg[data-lc]').forEach(function(svg){
 var src=document.getElementById(svg.getAttribute('data-lc'));if(!src)return;
 var D=JSON.parse(src.textContent),ov=svg.querySelector('.ov'),xh=svg.querySelector('.xh'),dots=svg.querySelector('.xdots'),cur=-1;
 function toSvg(e){var p=svg.createSVGPoint();p.x=e.clientX;p.y=e.clientY;return p.matrixTransform(svg.getScreenCTM().inverse());}
 function nearest(x){var best=0,bd=Infinity;for(var i=0;i<D.px.length;i++){var dd=Math.abs(D.px[i]-x);if(dd<bd){bd=dd;best=i;}}return best;}
 function at(i,cx,cy){cur=i;var x=D.px[i];xh.setAttribute('x1',x);xh.setAttribute('x2',x);xh.style.visibility='visible';
  clear(dots);var rows=[];
  D.s.forEach(function(s){var y=s.py[i];
   if(y!==null){var c=document.createElementNS('http://www.w3.org/2000/svg','circle');c.setAttribute('cx',x);c.setAttribute('cy',y);c.setAttribute('r',4);c.setAttribute('class','dot f'+s.c);dots.appendChild(c);}
   rows.push([s.c,s.v[i]===null?'-':s.v[i],s.n]);});
  fill({h:D.xl[i],r:rows});
  if(cx===undefined){var pt=svg.createSVGPoint();pt.x=x;pt.y=D.y0;var q=pt.matrixTransform(svg.getScreenCTM());cx=q.x;cy=q.y;}
  place(cx,cy);}
 function off(){xh.style.visibility='hidden';clear(dots);hide();}
 ov.addEventListener('pointermove',function(e){var p=toSvg(e);at(nearest(p.x),e.clientX,e.clientY);});
 ov.addEventListener('pointerleave',off);
 ov.addEventListener('focus',function(){at(cur<0?D.px.length-1:cur);});
 ov.addEventListener('blur',off);
 ov.addEventListener('keydown',function(e){
  if(e.key==='ArrowLeft'||e.key==='ArrowRight'){e.preventDefault();var n=cur<0?0:cur+(e.key==='ArrowRight'?1:-1);
   at(Math.max(0,Math.min(D.px.length-1,n)));}
  else if(e.key==='Escape'){off();}});});
var btn=document.querySelector('button.theme');
if(btn){var modes=['auto','light','dark'],names={auto:'ערכת צבעים: לפי המערכת',light:'ערכת צבעים: בהירה',dark:'ערכת צבעים: כהה'},i=0;
 btn.addEventListener('click',function(){i=(i+1)%3;var m=modes[i];
  if(m==='auto')document.documentElement.removeAttribute('data-theme');else document.documentElement.setAttribute('data-theme',m);
  btn.textContent=names[m];});}
})();
"""


# ---------------------------------------------------------------------------
# small formatting helpers
# ---------------------------------------------------------------------------

def _f(x, fmt: Callable | str = "{:,.2f}") -> str:
    if x is None:
        return "-"
    try:
        if isinstance(fmt, str):
            return fmt.format(x)
        return fmt(x)
    except (TypeError, ValueError):
        return esc(x)


def _mbps(x) -> str:
    return fmt_mbps(x)


def _pct(x, digits: int = 0) -> str:
    return "-" if x is None else f"{x:.{digits}f}%"


def _secs(x) -> str:
    return fmt_s(x)


def _pps(x) -> str:
    return "-" if x is None else f"{x:,.0f}"


def _counts_label(counts: dict) -> str:
    return " · ".join(f"{r} {c}" for r, c in counts.items())


def _net_label(net: dict | None) -> str:
    if not net:
        return "-"
    bits = []
    if net.get("rate_mbit"):
        bits.append(f"{net['rate_mbit']:g} Mbit/s")
    if net.get("delay_ms"):
        bits.append(f"{net['delay_ms']:g} ms" + (f" ±{net['jitter_ms']:g}" if net.get("jitter_ms") else ""))
    if net.get("loss_pct"):
        bits.append(f"{net['loss_pct']:g}% אובדן")
    return net.get("name", "") + (f" ({', '.join(bits)})" if bits else "")


def _status(kind: str, label: str, ltr: bool = False) -> str:
    icon = {"good": "✓", "warning": "!", "critical": "✕"}[kind]
    text = f'<span class="ltr">{esc(label)}</span>' if ltr else esc(label)
    return f'<span class="st {kind}" aria-hidden="true">{icon}</span> {text}'


def _table(headers: list[str], rows: list[list[str]], num: Iterable[int] = (), caption: str = "") -> str:
    """Cells are HTML (escape text with esc()). `num` = indexes of numeric columns."""
    num = set(num)
    th = "".join(f'<th class="n">{esc(h)}</th>' if i in num else f"<th>{esc(h)}</th>" for i, h in enumerate(headers))
    body = []
    for r in rows:
        body.append("<tr>" + "".join(f'<td class="n">{c}</td>' if i in num else f"<td>{c}</td>"
                                     for i, c in enumerate(r)) + "</tr>")
    cap = f"<caption class=\"note\">{esc(caption)}</caption>" if caption else ""
    return f'<div class="tw"><table>{cap}<thead><tr>{th}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'


def _table_view(headers, rows, num=(), label: str = "טבלת נתונים") -> str:
    return f"<details><summary>{esc(label)}</summary>{_table(headers, rows, num)}</details>"


def _legend(items: list[tuple[str, int]], kind: str = "rect") -> str:
    if len(items) < 2:
        return ""
    cls = "sw line" if kind == "line" else "sw"
    return '<div class="legend">' + "".join(
        f'<span class="li"><i class="{cls} b{slot}"></i>{esc(name)}</span>' for name, slot in items) + "</div>"


def _kpis(items: list[tuple[str, str]]) -> str:
    return '<div class="kpis">' + "".join(
        f'<div class="kpi"><div class="l">{esc(l)}</div><div class="v ltr">{esc(v)}</div></div>' for l, v in items) + "</div>"


# ---------------------------------------------------------------------------
# axes
# ---------------------------------------------------------------------------

def _nice_ticks(lo: float, hi: float, n: int = 5) -> tuple[list[float], float]:
    if not (hi > lo):
        hi = lo + 1.0
    raw = (hi - lo) / n
    mag = 10 ** math.floor(math.log10(raw))
    step = next((m * mag for m in (1, 2, 2.5, 5, 10) if raw <= m * mag * (1 + 1e-9)), 10 * mag)
    start = math.floor(lo / step + 1e-9) * step
    end = math.ceil(hi / step - 1e-9) * step
    k = max(int(round((end - start) / step)), 1)
    return [start + i * step for i in range(k + 1)], step


def _tick_labels(ticks: list[float], step: float) -> list[str]:
    top = max((abs(t) for t in ticks), default=0)
    if top >= 10000:
        div, suf = (1e6, "M") if top >= 1e7 else (1e3, "K")
        return [("0" if t == 0 else f"{t / div:g}{suf}") for t in ticks]
    dec = 0
    while dec < 6 and abs(round(step, dec) - step) > 1e-9 * max(1.0, step):
        dec += 1
    return [f"{t:,.{dec}f}" for t in ticks]


def _clusters(pos: list[float], min_gap: float) -> list[list[int]]:
    """Group indexes whose (sorted) positions are closer than min_gap: one label per group."""
    order = sorted(range(len(pos)), key=lambda i: pos[i])
    groups: list[list[int]] = []
    for i in order:
        if groups and abs(pos[i] - pos[groups[-1][-1]]) < min_gap:
            groups[-1].append(i)
        else:
            groups.append([i])
    return groups


def _rbar(x: float, y: float, w: float, h: float, r: float) -> str:
    """Bar growing to the right: square at the baseline, rounded data end."""
    r = max(0.0, min(r, w, h / 2))
    if r < 0.05:
        return f"M{x:.2f},{y:.2f}h{w:.2f}v{h:.2f}h{-w:.2f}Z"
    return (f"M{x:.2f},{y:.2f}H{x + w - r:.2f}A{r:.2f},{r:.2f} 0 0 1 {x + w:.2f},{y + r:.2f}"
            f"V{y + h - r:.2f}A{r:.2f},{r:.2f} 0 0 1 {x + w - r:.2f},{y + h:.2f}H{x:.2f}Z")


# ---------------------------------------------------------------------------
# charts
# ---------------------------------------------------------------------------

def svg_hbars(rows: list[tuple[str, list[float | None]]], series: list[tuple[str, int]], *, unit: str,
              title: str, value_fmt: Callable[[float], str] = fmt_mbps, refs: Iterable[float] = (),
              ref_label: str = "") -> str:
    """Horizontal bars, stacked when there are several series. rows: [(label, [value per series])].
    refs: reference values (e.g. budgets) drawn as vertical lines when they fit the scale."""
    cid = f"c{next(_ids)}"
    n = len(rows)
    totals = [sum(v or 0.0 for v in vals) for _, vals in rows]
    vmax = max(totals, default=0.0)
    refs = sorted(set(float(r) for r in refs if r and r > 0))
    shown = [r for r in refs if vmax <= 0 or r <= vmax * 3]
    hidden = [r for r in refs if r not in shown]
    ticks, step = _nice_ticks(0.0, max([vmax] + shown) or 1.0)
    labels = _tick_labels(ticks, step)
    tmax = ticks[-1]
    longest = max((len(str(lbl)) for lbl, _ in rows), default=4)
    lw = min(max(70.0, 6.8 * longest + 12), 300.0)
    x0, x1 = lw + 10, VB_W - 70
    band, bar = 34, 20
    top = 24 if shown else 8
    plot_h = n * band
    height = top + plot_h + 32

    def sx(v: float) -> float:
        return x0 + (x1 - x0) * (v / tmax)

    out = [f'<svg class="chart" viewBox="0 0 {VB_W} {height}" role="img" aria-labelledby="{cid}t">'
           f'<title id="{cid}t">{esc(title)}</title>']
    for t, lab in zip(ticks, labels):
        x = sx(t)
        out.append(f'<line class="grid" x1="{x:.1f}" x2="{x:.1f}" y1="{top}" y2="{top + plot_h}"/>')
        out.append(f'<text class="tick" x="{x:.1f}" y="{top + plot_h + 16}" text-anchor="middle">{lab}</text>')
    out.append(f'<text class="tick" x="{x1:.1f}" y="{height - 2}" text-anchor="end">{esc(unit)}</text>')
    for r in shown:
        x = sx(r)
        out.append(f'<line class="ref" x1="{x:.1f}" x2="{x:.1f}" y1="{top - 4}" y2="{top + plot_h}"/>')
    xs_ref = [sx(r) for r in shown]
    for grp in _clusters(xs_ref, 40):
        x = max(xs_ref[i] for i in grp)
        lab = " / ".join(f"{shown[i]:g}" for i in sorted(grp, key=lambda i: shown[i]))
        out.append(f'<text class="tick" x="{x:.1f}" y="{top - 8}" text-anchor="{"end" if len(grp) > 1 else "middle"}">{lab}</text>')
    for i, (label, vals) in enumerate(rows):
        yc = top + i * band + band / 2
        y = yc - bar / 2
        out.append(f'<text class="lbl" x="{x0 - 8:.1f}" y="{yc + 4:.1f}" text-anchor="end">{esc(label)}</text>')
        nz = [j for j, v in enumerate(vals) if v and v > 0]
        cum = 0.0
        total = totals[i]
        for j, v in enumerate(vals):
            if not v or v <= 0:
                continue
            xa, xb = sx(cum), sx(cum + v)
            cum += v
            w = xb - xa
            is_last = j == nz[-1]
            gap = 0.0 if is_last else (2.0 if w > 4 else w * 0.3)
            vw = max(w - gap, 0.6)
            path = _rbar(xa, y, vw, bar, 4.0 if is_last else 0.0)
            name, slot = series[j]
            share = f" ({100 * v / total:.0f}%)" if len(series) > 1 and total > 0 else ""
            tipd = {"h": str(label), "r": [[slot, f"{value_fmt(v)} {unit}", name + share]]}
            if len(series) > 1:
                tipd["r"].append([None, f"{value_fmt(total)} {unit}", "סה\"כ"])
            aria = f"{label}: {name} {value_fmt(v)} {unit}"
            out.append(f'<g class="m" tabindex="0" data-tip="{_attr_json(tipd)}" aria-label="{esc(aria)}">'
                       f'<rect class="hit" x="{xa:.2f}" y="{top + i * band + 1}" width="{max(w, 4):.2f}" height="{band - 2}"/>'
                       f'<path class="mk f{slot}" d="{path}"/></g>')
        out.append(f'<text class="val" x="{sx(total) + 6:.1f}" y="{yc + 4:.1f}">{esc(value_fmt(total))}</text>')
    out.append(f'<line class="axis" x1="{x0:.1f}" x2="{x0:.1f}" y1="{top}" y2="{top + plot_h}"/>')
    out.append("</svg>")
    note = ""
    if shown and ref_label:
        note = f'<p class="note">{esc(ref_label)}: ' + ", ".join(f"{r:g}" for r in shown) + f" {esc(unit)}</p>"
    if hidden:
        note += ('<p class="note">מחוץ לטווח הציר: ' + ", ".join(f"{r:g}" for r in hidden) + f" {esc(unit)}</p>")
    return _legend(series) + "".join(out) + note


def svg_lines(xs: list[float], series: list[dict], *, title: str, y_unit: str, x_label: str,
              x_head: Callable[[float], str], y_fmt: Callable[[float], str] = fmt_mbps,
              markers: Iterable[tuple[float, str]] = (), refs: Iterable[tuple[float, str]] = (),
              points: Iterable[tuple[float, float, int, dict]] = (), height: int = 250,
              ref_group_label: Callable[[list[float]], str] = lambda vs: " / ".join(f"{v:g}" for v in sorted(vs))) -> str:
    """Line chart with a crosshair tooltip. series: [{"name", "slot", "ys": [v|None]}].
    markers: vertical event lines; refs: horizontal reference lines (budgets);
    points: extra dots (x, y, slot, tooltip-dict), e.g. measured runs."""
    cid = f"c{next(_ids)}"
    markers = [(x, l) for x, l in markers if x is not None]
    points = list(points)
    allv = [v for s in series for v in s["ys"] if v is not None] + [p[1] for p in points]
    vmax = max(allv, default=0.0)
    refs = [(v, l) for v, l in refs if v and v > 0]
    shown = [(v, l) for v, l in refs if vmax <= 0 or v <= vmax * 3]
    hidden = [(v, l) for v, l in refs if (v, l) not in shown]
    yt, ystep = _nice_ticks(0.0, max([vmax] + [v for v, _ in shown]) or 1.0)
    ylab = _tick_labels(yt, ystep)
    xall = list(xs) + [p[0] for p in points] + [m[0] for m in markers]
    xmin, xmax = (min(xall), max(xall)) if xall else (0.0, 1.0)
    if xmax <= xmin:
        xmax = xmin + 1
    xt, xstep = _nice_ticks(xmin, xmax, 8)
    xt = [t for t in xt if xmin - 1e-9 <= t <= xmax + 1e-9] or [xmin, xmax]
    xlab = _tick_labels(xt, xstep)
    end_labels = 1 <= len(series) <= 4
    left = 8 + 7 * max(len(s) for s in ylab)
    x0, x1 = left + 6, VB_W - (118 if end_labels else 16)
    top = 38 if markers else 12
    bottom = height - 30

    def sx(x: float) -> float:
        return x0 + (x1 - x0) * (x - xmin) / (xmax - xmin)

    def sy(y: float) -> float:
        return bottom - (bottom - top) * (y / yt[-1])

    out = [f'<svg class="chart" viewBox="0 0 {VB_W} {height}" role="img" aria-labelledby="{cid}t" data-lc="{cid}d">'
           f'<title id="{cid}t">{esc(title)}</title>']
    for t, lab in zip(yt, ylab):
        y = sy(t)
        out.append(f'<line class="grid" x1="{x0:.1f}" x2="{x1:.1f}" y1="{y:.1f}" y2="{y:.1f}"/>')
        out.append(f'<text class="tick" x="{x0 - 6:.1f}" y="{y + 4:.1f}" text-anchor="end">{lab}</text>')
    for t, lab in zip(xt, xlab):
        x = sx(t)
        out.append(f'<text class="tick" x="{x:.1f}" y="{bottom + 16}" text-anchor="middle">{lab}</text>')
    out.append(f'<text class="tick" x="{x1:.1f}" y="{height - 1}" text-anchor="end">{esc(x_label)}</text>')
    out.append(f'<line class="axis" x1="{x0:.1f}" x2="{x1:.1f}" y1="{bottom:.1f}" y2="{bottom:.1f}"/>')
    # event markers, labels staggered on two rows when close
    prev = [-1e9, -1e9]
    for x, lab in sorted(markers):
        px = sx(x)
        row = 0 if px - prev[0] > 70 else (1 if px - prev[1] > 70 else 0)
        prev[row] = px
        out.append(f'<line class="mark" x1="{px:.1f}" x2="{px:.1f}" y1="{top - 2}" y2="{bottom}"/>')
        out.append(f'<text class="tick" x="{px:.1f}" y="{top - 8 - 13 * row}" text-anchor="middle">{esc(lab)}</text>')
    ys_ref = [sy(v) for v, _ in shown]
    for y in ys_ref:
        out.append(f'<line class="ref" x1="{x0:.1f}" x2="{x1:.1f}" y1="{y:.1f}" y2="{y:.1f}"/>')
    for grp in _clusters(ys_ref, 14):
        y = min(ys_ref[i] for i in grp)
        lab = shown[grp[0]][1] if len(grp) == 1 else ref_group_label([shown[i][0] for i in grp])
        out.append(f'<text class="tick" x="{x1 - 4:.1f}" y="{y - 5:.1f}" text-anchor="end">{esc(lab)}</text>')
    # lines
    for s in series:
        seg: list[str] = []
        for x, y in zip(xs, s["ys"]):
            if y is None:
                if len(seg) > 1:
                    out.append(f'<polyline class="ln k{s["slot"]}" points="{" ".join(seg)}"/>')
                seg = []
                continue
            seg.append(f"{sx(x):.1f},{sy(y):.1f}")
        if len(seg) > 1:
            out.append(f'<polyline class="ln k{s["slot"]}" points="{" ".join(seg)}"/>')
        elif len(seg) == 1:
            cx, cy = seg[0].split(",")
            out.append(f'<circle class="dot f{s["slot"]}" cx="{cx}" cy="{cy}" r="4"/>')
    # direct end labels when they sit well apart
    if end_labels:
        ends = []
        for s in series:
            last = [(x, y) for x, y in zip(xs, s["ys"]) if y is not None]
            if last:
                ends.append((sy(last[-1][1]), s["name"], sx(last[-1][0])))
        ends.sort()
        if all(b[0] - a[0] >= 14 for a, b in zip(ends, ends[1:])):
            for y, name, x in ends:
                nm = name if len(name) <= 16 else name[:15] + "…"
                out.append(f'<text class="lbl" x="{x + 8:.1f}" y="{y + 4:.1f}">{esc(nm)}</text>')
    # crosshair layer
    out.append(f'<line class="xh" x1="0" x2="0" y1="{top}" y2="{bottom}"/><g class="xdots"></g>')
    out.append(f'<rect class="ov" tabindex="0" x="{x0:.1f}" y="{top}" width="{x1 - x0:.1f}" height="{bottom - top}" '
               f'aria-label="{esc(title)}: חצים ימינה/שמאלה לעבור בין נקודות"/>')
    for x, y, slot, tipd in points:
        px, py = sx(x), sy(y)
        out.append(f'<g class="m" tabindex="0" data-tip="{_attr_json(tipd)}" aria-label="{esc(tipd.get("h", ""))}">'
                   f'<circle class="hit" cx="{px:.1f}" cy="{py:.1f}" r="12"/>'
                   f'<circle class="mk dot f{slot}" cx="{px:.1f}" cy="{py:.1f}" r="5"/></g>')
    out.append("</svg>")
    data = {"px": [round(sx(x), 1) for x in xs], "xl": [x_head(x) for x in xs], "y0": top,
            "s": [{"n": s["name"], "c": s["slot"],
                   "py": [None if y is None else round(sy(y), 1) for y in s["ys"]],
                   "v": [None if y is None else f"{y_fmt(y)} {y_unit}" for y in s["ys"]]} for s in series]}
    note = ""
    if hidden:
        note = '<p class="note">מחוץ לטווח הציר: ' + ", ".join(esc(l) for _, l in hidden) + "</p>"
    legend = _legend([(s["name"], s["slot"]) for s in series], "line")
    return (legend + "".join(out) + f'<script type="application/json" id="{cid}d">{_script_json(data)}</script>'
            + note)


def _page(title: str, subtitle: str, body: str) -> str:
    return (
        "<!DOCTYPE html>\n<html lang=\"he\" dir=\"rtl\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>{esc(title)}</title><style>{_css()}</style></head><body><main>"
        f"<header class=\"top\"><div><h1>{esc(title)}</h1><p class=\"sub\">{subtitle}</p></div>"
        "<button class=\"theme\" type=\"button\">ערכת צבעים: לפי המערכת</button></header>"
        f"{body}<footer>נוצר על ידי ddslab {esc(__version__)} · {esc(time.strftime('%Y-%m-%d %H:%M'))}</footer>"
        f"</main><div id=\"tip\" hidden></div><script>{_JS}</script></body></html>\n"
    )


# ---------------------------------------------------------------------------
# metrics helpers
# ---------------------------------------------------------------------------

def _group_rates(by_category: dict, key: str = "link_mbps") -> list[float]:
    return [sum((by_category.get(c) or {}).get(key) or 0.0 for c in members) for _, _, members, _ in GROUPS]


def _group_volumes(block: dict | None, key: str = "link_bytes") -> list[float]:
    bc = (block or {}).get("by_category") or {}
    return [sum((bc.get(c) or {}).get(key) or 0.0 for c in members) for _, _, members, _ in GROUPS]


def _series_from_ts(ts: dict) -> tuple[list[float], list[dict]]:
    link = ts.get("link_mbps") or {}
    n = max((len(v) for v in link.values()), default=0)
    t0 = float(ts.get("t0") or 0.0)
    xs = [t0 + i for i in range(n)]
    series = []
    for key, name, members, slot in GROUPS:
        ys = [sum((link.get(c) or [])[i] if i < len(link.get(c) or []) else 0.0 for c in members) for i in range(n)]
        series.append({"key": key, "name": name, "slot": slot, "ys": ys})
    return xs, series


def merge_calibration(items: list[tuple[str, dict | None]]) -> dict | None:
    """Combine the calibration measured in several runs (weighted by samples).
    Returns {"calibration": {...}, "samples": {...}, "runs": [...]} or None."""
    acc: dict[str, list] = {}
    for run_id, cal in items:
        if not cal:
            continue
        samples = cal.get("_samples") or {}
        for k, v in cal.items():
            if k.startswith("_") or v is None:
                continue
            acc.setdefault(k, []).append((v, max(int(samples.get(k) or 1), 1), run_id))
    if not acc:
        return None
    out, smp = {}, {}
    for k, vals in acc.items():
        tot = sum(n for _, n, _ in vals)
        if all(isinstance(v, bool) for v, _, _ in vals):
            out[k] = sum(n for v, n, _ in vals if v) * 2 >= tot
        else:
            out[k] = sum(float(v) * n for v, n, _ in vals) / tot
        smp[k] = tot
    runs = sorted({r for vals in acc.values() for _, _, r in vals})
    return {"calibration": out, "samples": smp, "runs": runs}


# ---------------------------------------------------------------------------
# one run in detail (also the capture report)
# ---------------------------------------------------------------------------

def _run_detail(m: dict, plan: dict | None) -> str:
    out = []
    st = m.get("steady")
    su = m.get("startup") or {}
    kp = []
    if st:
        kp.append(("קצב יציב (Link)", f"{fmt_mbps(st['total']['link_mbps'])} Mbps"))
        kp.append(("חבילות לשנייה", _pps(st["total"]["pps"])))
        if (st.get("peak_1s") or {}).get("link_mbps") is not None:
            kp.append(("שנייה עמוסה ביותר", f"{fmt_mbps(st['peak_1s']['link_mbps'])} Mbps"))
    if su.get("system_all_matched_s") is not None:
        kp.append(("עלייה עד התאמה מלאה", fmt_s(su["system_all_matched_s"])))
    elif su.get("nodes"):
        kp.append(("צמתים שהותאמו", f"{su.get('nodes_matched')}/{su.get('nodes')}"))
    ua = su.get("until_all_matched")
    if ua:
        kp.append(("Discovery עד התאמה", fmt_bytes(ua["discovery_link_bytes"])))
    if kp:
        out.append(_kpis(kp))
    ts = m.get("timeseries")
    if ts and (ts.get("link_mbps") or {}):
        xs, series = _series_from_ts(ts)
        series = [s for s in series if any(s["ys"])]
        timing = (plan or {}).get("timing") or {}
        marks = [(0.0, "התחלה")]
        if timing.get("warmup_sec"):
            marks.append((float(timing["warmup_sec"]), "סוף חימום"))
        if su.get("system_all_matched_s") is not None:
            marks.append((su["system_all_matched_s"], "התאמה מלאה"))
        lj = m.get("late_join") or {}
        if lj.get("start_rel_s") is not None:
            marks.append((lj["start_rel_s"], "צומת מאוחר"))
        if timing.get("duration_sec"):
            marks.append((float(timing["duration_sec"]), "סוף"))
        if xs and series:
            out.append("<h3>קצב לאורך הריצה לפי סוג תעבורה</h3>")
            out.append(svg_lines(xs, series, title="קצב לאורך הריצה לפי סוג תעבורה (Link Mbps לשנייה)",
                                 y_unit="Mbps", x_label="שניות מההפעלה", x_head=lambda x: f"t = {x:g} ש'",
                                 markers=marks))
            disc = [s for s in series if s["key"] in DISCOVERY_GROUPS]
            if disc:
                out.append("<h3>Discovery לאורך הריצה</h3>")
                out.append(svg_lines(xs, disc, title="Discovery לאורך הריצה (Link Mbps לשנייה)", y_unit="Mbps",
                                     x_label="שניות מההפעלה", x_head=lambda x: f"t = {x:g} ש'", markers=marks,
                                     height=200))
            # table view (aggregated when long)
            k = max(1, math.ceil(len(xs) / 300))
            rows = []
            for i in range(0, len(xs), k):
                vals = [sum(s["ys"][i:i + k]) / len(s["ys"][i:i + k]) for s in series]
                rows.append([f"{xs[i]:g}"] + [fmt_mbps(v) for v in vals] + [fmt_mbps(sum(vals))])
            hdr = ["t (ש')"] + [s["name"] for s in series] + ["סה\"כ"]
            label = "טבלת נתונים" + (f" (ממוצע לכל {k} שניות)" if k > 1 else "")
            out.append(_table_view(hdr, rows, range(len(hdr)), label))
    if st:
        out.append("<h3>לפי סוג תעבורה (מצב יציב)</h3>")
        rows = []
        for key, name, members, slot in GROUPS:
            bc = st["by_category"]
            link = sum((bc.get(c) or {}).get("link_mbps") or 0 for c in members)
            ipm = sum((bc.get(c) or {}).get("ip_mbps") or 0 for c in members)
            pps = sum((bc.get(c) or {}).get("pps") or 0 for c in members)
            share = sum((bc.get(c) or {}).get("share") or 0 for c in members)
            rows.append([f'<span class="li"><i class="sw b{slot}"></i>{esc(name)}</span>', fmt_mbps(link),
                         fmt_mbps(ipm), _pps(pps), _pct(100 * share, 1)])
        rows.append(["<b>סה\"כ</b>", f"<b>{fmt_mbps(st['total']['link_mbps'])}</b>", fmt_mbps(st["total"]["ip_mbps"]),
                     _pps(st["total"]["pps"]), "100%"])
        out.append(_table(["סוג", "Link Mbps", "IP Mbps", "חבילות/ש'", "חלק מהבתים"], rows, range(1, 5)))
        extra = []
        if st.get("multicast_ip_mbps"):
            extra.append(f"Multicast: {fmt_mbps(st['multicast_ip_mbps'])} IP Mbps")
        if st.get("payload_share_of_ip") is not None:
            extra.append(f"payload כחלק מבתי ה-IP: {100 * st['payload_share_of_ip']:.0f}%")
        if extra:
            out.append(f'<p class="note">{esc(" · ".join(extra))}</p>')
        if st.get("by_topic"):
            out.append("<h3>לפי Topic (מצב יציב)</h3>")
            rows = [[f"<span class=\"ltr\">{esc(t)}</span>", fmt_mbps(v["link_mbps"]), fmt_mbps(v["data_ip_mbps"]),
                     fmt_mbps(v["ctrl_ip_mbps"]), _pps(v["pps"]), _f(v["samples_on_wire_per_s"], "{:,.1f}"),
                     fmt_mbps(v["payload_mbps"])] for t, v in st["by_topic"].items()]
            out.append(_table(["Topic", "Link Mbps", "נתונים IP Mbps", "בקרה IP Mbps", "חבילות/ש'",
                               "דגימות על הקו/ש'", "payload Mbps"], rows, range(1, 7)))
        if st.get("by_node"):
            nodes = sorted(st["by_node"].items(), key=lambda kv: -(kv[1].get("tx_link_mbps") or 0))
            out.append("<h3>לפי צומת (מצב יציב)</h3>")
            rows = [[f"<span class=\"ltr\">{esc(nm)}</span>", fmt_mbps(v.get("tx_link_mbps")), _pps(v.get("tx_pps")),
                     fmt_mbps(v.get("rx_ip_mbps")), _pps(v.get("rx_pps"))] for nm, v in nodes[:40]]
            cap = f"{len(nodes)} צמתים; מוצגים 40 השולחים הגדולים" if len(nodes) > 40 else ""
            out.append(_table(["צומת", "שליחה Link Mbps", "שליחה חבילות/ש'", "קבלה IP Mbps", "קבלה חבילות/ש'"],
                              rows, range(1, 5), cap))
            if st.get("unattributed_rx_ip_mbps"):
                out.append(f'<p class="note">קבלה שלא שויכה לצומת (Multicast או כתובת לא מוכרת): '
                           f'{fmt_mbps(st["unattributed_rx_ip_mbps"])} IP Mbps</p>')
    per_node = su.get("per_node") or {}
    if per_node:
        out.append("<h3>עלייה לפי צומת</h3>")
        items = sorted(per_node.items(), key=lambda kv: -((kv[1].get("start_rel_s") or 0) + (kv[1].get("matched_s") or 1e9)))
        rows = []
        for nm, v in items[:40]:
            fs = v.get("first_sample_s") or {}
            rows.append([f"<span class=\"ltr\">{esc(nm)}</span>" + (" (מאוחר)" if v.get("late") else ""),
                         esc(v.get("host") or "-"), _secs(v.get("start_rel_s")), _secs(v.get("participant_create_s")),
                         _secs(v.get("matched_s")) if v.get("matched_s") is not None else "לא הושלם",
                         _secs(min(fs.values())) if fs else "-", _secs(max(fs.values())) if fs else "-"])
        cap = f"{len(items)} צמתים; מוצגים 40 האיטיים" if len(items) > 40 else ""
        out.append(_table(["צומת", "מחשב", "הופעל ב-", "יצירת participant", "התאמה מלאה אחרי",
                           "דגימה ראשונה", "דגימה ראשונה מכל ה-Topics"], rows, range(2, 7), cap))
        out.append('<p class="note">הזמנים של כל צומת נמדדים מרגע שהוא הופעל.</p>')
    lj = m.get("late_join")
    if lj:
        out.append("<h3>הצטרפות צומת מאוחר</h3>")
        fs = lj.get("first_sample_s") or {}
        rows = [[f"<span class=\"ltr\">{esc(lj.get('node'))}</span>", _secs(lj.get("start_rel_s")),
                 _secs(lj.get("matched_s")) if lj.get("matched_s") is not None else "לא הושלם",
                 _secs(min(fs.values())) if fs else "-", fmt_bytes(lj.get("extra_discovery_link_bytes")),
                 fmt_bytes(lj.get("extra_total_link_bytes"))]]
        out.append(_table(["צומת", "הופעל ב-", "התאמה מלאה אחרי", "דגימה ראשונה אחרי", "Discovery נוסף",
                           "תעבורה נוספת"], rows, range(1, 6)))
        out.append('<p class="note">"נוסף" = הנפח בחלון ההצטרפות פחות אותו חלון ממש לפני ההצטרפות.</p>')
    dl = m.get("delivery") or {}
    if dl:
        out.append("<h3>מסירה והשהיה</h3>")
        out.append(_delivery_table([("", dl)]))
    cap = m.get("capture")
    if cap:
        info = [f"קבצים: {len(cap.get('files') or [])}", f"UDP: {cap.get('datagrams', 0):,}",
                f"הודעות RTPS: {cap.get('rtps_messages', 0):,}", f"לא RTPS: {cap.get('non_rtps', 0):,}",
                f"הודעת RTPS הגדולה: {cap.get('max_rtps_message', 0):,} B"]
        if cap.get("truncated"):
            info.append(f"חתוכות (snaplen): {cap['truncated']:,}")
        out.append(f'<p class="note">הקלטה: {esc(" · ".join(info))}</p>')
    errs = m.get("node_errors") or {}
    inc = m.get("incomplete_nodes") or []
    if errs or inc:
        out.append("<h3>שגיאות</h3>")
        if inc:
            out.append(f'<p>{_status("critical", "צמתים שלא סיימו:")}<span class="ltr">{esc(", ".join(inc[:20]))}</span></p>')
        rows = [[f"<span class=\"ltr\">{esc(k)}</span>", "<br>".join(esc(x) for x in v)] for k, v in list(errs.items())[:30]]
        if rows:
            out.append(_table(["צומת", "שגיאות"], rows))
    parts = m.get("participants") or {}
    if parts:
        names = sorted({v for v in parts.values() if v})
        out.append(f'<p class="note">משתתפים שזוהו בהקלטה: {len(parts)}'
                   + (f' (<span class="ltr">{esc(", ".join(names[:30]))}{" …" if len(names) > 30 else ""}</span>)' if names else "")
                   + "</p>")
    return "".join(out)


def _delivery_table(items: list[tuple[str, dict]]) -> str:
    rows = []
    with_run = any(r for r, _ in items)
    for run_id, dl in items:
        for t, v in dl.items():
            ls = v.get("latency_same_host") or {}
            lr = v.get("latency_cross_host") or {}
            loss = v.get("loss_pct")
            loss_cell = _pct(loss, 2)
            if loss is not None and loss > 0:
                loss_cell = _status("warning" if loss < 1 else "critical", loss_cell, ltr=True)
            row = [f"<span class=\"ltr\">{esc(t)}</span>", f"{v.get('sent', 0):,}", _pct(v.get("rate_achieved_pct"), 1),
                   f"{v.get('received', 0):,}", f"{v.get('lost', 0):,}", loss_cell,
                   _f(ls.get("p50_ms"), "{:.2f}"), _f(ls.get("p99_ms"), "{:.2f}"),
                   _f(lr.get("p50_ms"), "{:.2f}"), _f(lr.get("p99_ms"), "{:.2f}")]
            if with_run:
                row.insert(0, f"<span class=\"ltr\">{esc(run_id)}</span>")
            rows.append(row)
    hdr = ["Topic", "נשלחו", "מהיעד", "התקבלו", "אבדו", "אובדן", "p50 ms (אותו מחשב)", "p99 ms (אותו מחשב)",
           "p50 ms (בין מחשבים)", "p99 ms (בין מחשבים)"]
    num = list(range(1, len(hdr)))
    if with_run:
        hdr.insert(0, "ריצה")
        num = [i + 1 for i in num]
    return (_table(hdr, rows, num)
            + '<p class="note">"התקבלו" נספר בכל הקוראים יחד. "אבדו" = פערים במספרי הרצף. השהיה בין מחשבים מתוקנת '
              'לפי הפרש השעונים שנמדד מול הסוכן, ולכן הדיוק שלה כדיוק הסנכרון.</p>')


# ---------------------------------------------------------------------------
# experiment report
# ---------------------------------------------------------------------------

def _load_runs(results_dir: Path) -> list[dict]:
    exp = read_json(results_dir / "experiment.json", {}) or {}
    order = list(exp.get("runs") or [])
    found = {p.parent.name: p.parent for p in (results_dir / "runs").glob("*/plan.json")}
    names = [r for r in order if r in found] + sorted(r for r in found if r not in order)
    runs = []
    for name in names:
        d = found[name]
        plan = read_json(d / "plan.json")
        metrics = read_json(d / "metrics.json")
        note = None
        if metrics is None and (d / "run.json").exists():
            try:
                from .analyze import analyze_run
                metrics = analyze_run(d)
                write_json(d / "metrics.json", metrics)
            except Exception as e:  # keep the report going
                note = f"ניתוח נכשל: {type(e).__name__}: {e}"
        runs.append({"id": name, "dir": d, "plan": plan, "metrics": metrics, "note": note,
                     "execution": read_json(d / "execution.json")})
    return runs


def _initial_nodes(plan: dict) -> int:
    return len([n for n in plan["nodes"] if not n.get("late")])


def _late_role(plan: dict) -> str | None:
    late = [n for n in plan["nodes"] if n.get("late")]
    return late[0]["role"] if late else None


def _variant_features(vd: dict) -> list[str]:
    from .matrix import variant_from_dict
    try:
        return variant_from_dict(vd).features()
    except Exception:  # pragma: no cover - an old plan.json
        return []


def _variant_unmodeled(vd: dict) -> list[str]:
    from .matrix import variant_from_dict
    try:
        return variant_from_dict(vd).unmodeled()
    except Exception:  # pragma: no cover
        return []


def _estimate_for_run(plan: dict, cal) -> float | None:
    """Calculator estimate of the steady window of this run (time-weighted when a
    late joiner enters during the window)."""
    from .calc import calculate
    from .matrix import variant_from_dict
    from .model import model_from_plan_dict
    model = model_from_plan_dict(plan["model"])
    variant = variant_from_dict(plan["variant"])
    counts = dict(plan["scale"]["counts"])
    timing = plan["timing"]
    dur = float(timing.get("duration_sec") or 0)
    warm = float(timing.get("warmup_sec") or 0)
    base = calculate(model, variant, counts, cal, duration_sec=dur or None).total_steady_per_s.link_mbps
    role = _late_role(plan)
    at = timing.get("late_at_sec")
    if role and at is not None and dur > warm and warm < float(at) < dur:
        c2 = dict(counts)
        c2[role] = c2.get(role, 0) + 1
        with_late = calculate(model, variant, c2, cal, duration_sec=dur).total_steady_per_s.link_mbps
        f = (dur - float(at)) / (dur - warm)
        return base * (1 - f) + with_late * f
    return base


def build_report(results_dir: Path | str, out: Path | str | None = None) -> Path:
    from .constants import CALIBRATION_HELP, Calibration
    results_dir = Path(results_dir)
    runs = _load_runs(results_dir)
    exp = read_json(results_dir / "experiment.json", {}) or {}
    model = matrix = None
    model_err = None
    try:
        from .matrix import load_matrix
        from .model import load_model
        mp = results_dir / "traffic_model.yaml"
        if mp.exists():
            model = load_model(mp)
            xp = results_dir / "matrix.yaml"
            matrix = load_matrix(xp if xp.exists() else None, model)
    except Exception as e:
        model_err = f"{type(e).__name__}: {e}"
    if model is None and runs:
        from .model import model_from_plan_dict
        model = model_from_plan_dict(runs[0]["plan"]["model"])
    measured = [r for r in runs if r["metrics"]]
    merged = merge_calibration([(r["id"], (r["metrics"] or {}).get("calibration")) for r in measured])
    cal_path = None
    if merged:
        cal_path = results_dir / "calibration.json"
        write_json(cal_path, merged)
    budgets = list(model.network.budgets_mbps) if model else []
    link_overhead = model.network.link_overhead_bytes if model else 38

    b = []
    name = model.name if model else results_dir.name
    timing = runs[0]["plan"]["timing"] if runs else {}
    b.append('<section class="card"><h3>איך לקרוא את הדוח</h3><ul class="howto">'
             f"<li><b>Link Mbps</b>: הקצב על הקו כולל תקורת שכבת הקו ({link_overhead:g} בתים לחבילה). "
             "זה המספר שמשווים לרוחב הפס של הקישור. <b>IP Mbps</b> סופר מכותרת IP ומעלה.</li>"
             f"<li><b>מצב יציב</b>: החלון מסוף החימום ({_f(timing.get('warmup_sec'), '{:g}')} ש') ועד סוף הריצה "
             f"({_f(timing.get('duration_sec'), '{:g}')} ש'), בלי שלב העלייה.</li>"
             "<li><b>עלייה עד התאמה מלאה</b>: מהזמן המתוכנן להפעלה ועד שכל הצמתים מצאו את כל נקודות הקצה "
             "שהם אמורים למצוא.</li>"
             "<li><b>Discovery</b>: SPDP, SEDP ובקרת ה-Discovery, כפי שנספרו בהקלטה.</li>"
             "<li>כל גרף נפתח לטבלה (\"טבלת נתונים\"), ובכל סימון בגרף יש חלונית עם הערך.</li></ul></section>")
    if model_err:
        b.append(f'<p class="note">{_status("warning", "לא ניתן לטעון את קובץ המודל:")}{esc(model_err)}</p>')
    if not runs:
        b.append('<p>אין ריצות בתיקייה הזו.</p>')

    # ---- summary
    if runs:
        b.append("<h2>סיכום ריצות</h2>")
        rows = []
        for r in runs:
            p, m = r["plan"], r["metrics"] or {}
            st = (m.get("steady") or {}).get("total") or {}
            su = m.get("startup") or {}
            ua = su.get("until_all_matched") or {}
            lj = m.get("late_join") or {}
            dl = m.get("delivery") or {}
            lost = sum(v.get("lost", 0) for v in dl.values())
            recv = sum(v.get("received", 0) for v in dl.values())
            status = ""
            if r["note"]:
                status = _status("critical", r["note"])
            elif not r["metrics"]:
                status = _status("warning", "לא רצה (רק נוצרו קבצים)")
            elif m.get("incomplete_nodes"):
                status = _status("critical", f"{len(m['incomplete_nodes'])} צמתים לא סיימו")
            elif su.get("nodes") and su.get("system_all_matched_s") is None:
                status = _status("critical", "לא כל הצמתים הותאמו")
            else:
                status = _status("good", "תקין")
            rows.append([f"<span class=\"ltr\">{esc(r['id'])}</span>", esc(p["variant"]["name"]),
                         f"{_initial_nodes(p)}", esc(_net_label(p.get("network"))),
                         fmt_mbps(st.get("link_mbps")), _pps(st.get("pps")),
                         _secs(su.get("system_all_matched_s")), fmt_bytes(ua.get("discovery_link_bytes")),
                         _secs(lj.get("matched_s")) if lj else "-",
                         _pct(100.0 * lost / (lost + recv), 2) if (lost + recv) else "-",
                         _f((m.get("cpu") or {}).get("process_max_pct"), "{:.0f}%"), status])
        b.append(_table(["ריצה", "וריאנט", "צמתים", "רשת", "Link Mbps", "חבילות/ש'", "עלייה", "Discovery בעלייה",
                         "צומת מאוחר", "אובדן", "CPU (תהליך מקסימלי)", "מצב"], rows, [2, 4, 5, 6, 7, 8, 9, 10]))

    # ---- steady traffic
    if measured:
        b.append("<h2>תעבורה במצב יציב</h2>")
        rows = [(r["id"], _group_rates(r["metrics"]["steady"]["by_category"])) for r in measured
                if r["metrics"].get("steady")]
        if rows:
            b.append('<section class="card"><h3>קצב במצב יציב לפי סוג תעבורה (Link Mbps)</h3>')
            b.append(svg_hbars(rows, [(g[1], g[3]) for g in GROUPS], unit="Mbps",
                               title="קצב במצב יציב לפי סוג תעבורה", refs=budgets, ref_label="קווים אנכיים: תקציבי רוחב פס"))
            hdr = ["ריצה"] + [g[1] for g in GROUPS] + ["סה\"כ"]
            trows = [[f"<span class=\"ltr\">{esc(rid)}</span>"] + [fmt_mbps(v) for v in vals] + [fmt_mbps(sum(vals))]
                     for rid, vals in rows]
            b.append(_table_view(hdr, trows, range(1, len(hdr))))
            b.append("</section>")
        rows = []
        for r in measured:
            st = r["metrics"].get("steady")
            if not st:
                continue
            tot = st["total"]
            pk = st.get("peak_1s") or {}
            g = _group_rates(st["by_category"])
            row = [f"<span class=\"ltr\">{esc(r['id'])}</span>", fmt_mbps(tot["link_mbps"]), fmt_mbps(tot["ip_mbps"]),
                   _pps(tot["pps"]), fmt_mbps(pk.get("link_mbps")), _pps(pk.get("pps")),
                   _pct(100 * g[0] / tot["link_mbps"], 0) if tot.get("link_mbps") else "-",
                   fmt_mbps(st.get("multicast_ip_mbps"))]
            for bud in budgets:
                steady_u = tot["link_mbps"] / bud
                peak_u = (pk.get("link_mbps") or tot["link_mbps"]) / bud
                if steady_u > 1:
                    cell = _status("critical", f"{100 * steady_u:.0f}% חורג")
                elif peak_u > 1:
                    cell = _status("warning", f"{100 * steady_u:.0f}% (שיא {100 * peak_u:.0f}%)")
                else:
                    cell = _status("good", f"{100 * steady_u:.0f}%")
                row.append(cell)
            rows.append(row)
        if rows:
            hdr = ["ריצה", "Link Mbps", "IP Mbps", "חבילות/ש'", "שנייה עמוסה Mbps", "שנייה עמוסה חבילות",
                   "נתוני משתמש מהקצב", "Multicast IP Mbps"] + [f"ניצול {bud:g} Mbps" for bud in budgets]
            b.append(_table(hdr, rows, range(1, len(hdr))))
            if budgets:
                b.append('<p class="note">ניצול = קצב יציב חלקי התקציב. ✓ גם השנייה העמוסה בתוך התקציב; '
                         '! הקצב היציב בתוך התקציב אבל השנייה העמוסה חורגת; ✕ הקצב היציב עצמו חורג.</p>')

    # ---- startup
    started = [r for r in measured if (r["metrics"].get("startup") or {}).get("nodes")]
    if started or [r for r in measured if (r["metrics"].get("startup") or {}).get("until_all_matched")]:
        b.append("<h2>עלייה ו-Discovery</h2>")
        t_rows = [(r["id"], [r["metrics"]["startup"].get("system_all_matched_s")]) for r in started
                  if r["metrics"]["startup"].get("system_all_matched_s") is not None]
        v_rows = [(r["id"], [(r["metrics"]["startup"].get("until_all_matched") or {}).get("discovery_link_bytes")])
                  for r in measured if (r["metrics"].get("startup") or {}).get("until_all_matched")]
        if len(t_rows) > 1:
            b.append('<section class="card"><h3>זמן עד התאמה מלאה (שניות)</h3>')
            b.append(svg_hbars(t_rows, [("עלייה עד התאמה מלאה", 1)], unit="ש'", title="זמן עד התאמה מלאה",
                               value_fmt=lambda v: f"{v:.2f}"))
            b.append("</section>")
        if len(v_rows) > 1:
            vmax = max(v[0] or 0 for _, v in v_rows)
            div, unit = (1e6, "MB") if vmax >= 1e6 else (1e3, "kB")
            b.append(f'<section class="card"><h3>נפח Discovery עד התאמה מלאה ({unit}, כולל תקורת קו)</h3>')
            b.append(svg_hbars([(rid, [(v[0] or 0) / div]) for rid, v in v_rows], [("Discovery", 1)], unit=unit,
                               title="נפח Discovery עד התאמה מלאה", value_fmt=lambda v: f"{v:,.3g}"))
            b.append("</section>")
        rows = []
        for r in measured:
            su = r["metrics"].get("startup") or {}
            ua = su.get("until_all_matched") or su.get("first_10s") or {}
            gv = _group_volumes(ua)
            nm = su.get("node_matched_s") or {}
            fsd = su.get("node_first_sample_s") or {}
            rows.append([f"<span class=\"ltr\">{esc(r['id'])}</span>", f"{su.get('nodes_matched', '-')}/{su.get('nodes', '-')}",
                         _secs(su.get("system_all_matched_s")), _secs(nm.get("median")), _secs(nm.get("max")),
                         _secs(fsd.get("median")), fmt_bytes(ua.get("discovery_link_bytes")),
                         _pps(ua.get("discovery_pkts")), fmt_bytes(gv[2]), fmt_bytes(gv[3]), fmt_bytes(gv[4])])
        b.append(_table(["ריצה", "הותאמו", "התאמה מלאה (מערכת)", "חציון צומת", "הצומת האיטי", "דגימה ראשונה (חציון)",
                         "Discovery (Link)", "חבילות Discovery", "SPDP", "SEDP", "בקרת Discovery"], rows, range(1, 11)))
        b.append('<p class="note">נפח ה-Discovery נספר מ-5 שניות לפני ההפעלה ועד ההתאמה המלאה '
                 '(ואם לא הושגה: 10 השניות הראשונות). בתצורת static אין SEDP, ולכן הנפח קטן יותר.</p>')

    # ---- late join
    lates = [r for r in measured if r["metrics"].get("late_join")]
    if lates:
        b.append("<h2>הצטרפות צומת מאוחר למערכת רצה</h2>")
        rows = []
        for r in lates:
            lj = r["metrics"]["late_join"]
            fs = lj.get("first_sample_s") or {}
            rows.append([f"<span class=\"ltr\">{esc(r['id'])}</span>", f"<span class=\"ltr\">{esc(lj.get('node'))}</span>",
                         _secs(lj.get("start_rel_s")),
                         _secs(lj.get("matched_s")) if lj.get("matched_s") is not None else "לא הושלם",
                         _secs(min(fs.values())) if fs else "-", _secs(max(fs.values())) if fs else "-",
                         fmt_bytes(lj.get("extra_discovery_link_bytes")), fmt_bytes(lj.get("extra_total_link_bytes"))])
        b.append(_table(["ריצה", "צומת", "הופעל ב-", "התאמה מלאה אחרי", "דגימה ראשונה אחרי",
                         "דגימה מכל ה-Topics אחרי", "Discovery נוסף", "תעבורה נוספת (כולל שליחה חוזרת)"],
                        rows, range(2, 8)))

    # ---- delivery
    dls = [(r["id"], r["metrics"].get("delivery")) for r in measured if r["metrics"].get("delivery")]
    if dls:
        b.append("<h2>מסירה והשהיה</h2>")
        b.append(_delivery_table(dls))

    # ---- calculator vs measurement
    if model is not None and runs:
        b.append(_calc_section(model, matrix, runs, merged, budgets))

    # ---- calibration
    if merged:
        b.append("<h2>כיול</h2>")
        default = Calibration().to_dict()
        rows = []
        for k, v in merged["calibration"].items():
            dv = default.get(k)
            rows.append([f"<code>{esc(k)}</code>", esc(dv), _f(v, "{:,.3g}") if not isinstance(v, bool) else esc(v),
                         f"{merged['samples'].get(k, 0):,}", esc(CALIBRATION_HELP.get(k, ""))])
        b.append(_table(["פרמטר", "ברירת מחדל", "נמדד", "דגימות", "משמעות"], rows, [1, 2, 3]))
        b.append(f'<p class="note">הערכים נשמרו ב-<code>{esc(cal_path.name if cal_path else "")}</code> בתיקיית התוצאות. '
                 "כדי שהמחשבון ישתמש בהם:</p>"
                 f'<p><code>ddslab calc traffic_model.yaml --calibration {esc(str(cal_path) if cal_path else "")}</code></p>')

    # ---- per run
    if runs:
        b.append("<h2>פירוט לפי ריצה</h2>")
        for r in runs:
            p = r["plan"]
            head = (f"<span class=\"ltr\">{esc(r['id'])}</span> · {esc(p['variant']['name'])} · "
                    f"{_initial_nodes(p)} צמתים · {esc(_net_label(p.get('network')))}")
            feats = _variant_features(p["variant"])
            body = [f'<p class="note">תפקידים: <span class="ltr">{esc(_counts_label(p["scale"]["counts"]))}</span> · '
                    f"Discovery: {esc(p['discovery']['mode'])}/{esc(p['discovery']['peers'])}"
                    + (f" · {esc(p['variant'].get('description'))}" if p["variant"].get("description") else "") + "</p>"]
            if feats:
                body.append(f'<p class="note">הגדרות הווריאנט: <span class="ltr">{esc(" · ".join(feats))}</span></p>')
            if r["note"]:
                body.append(f"<p>{_status('critical', r['note'])}</p>")
            if r["metrics"]:
                body.append(_run_detail(r["metrics"], p))
            else:
                body.append('<p class="note">אין תוצאות לריצה הזו.</p>')
            b.append(f'<details class="run"><summary>{head}</summary>{"".join(body)}</details>')

    sub = (("ריצה אחת" if len(runs) == 1 else f"{len(runs)} ריצות") + f" · {esc(exp.get('created', ''))} · "
           f"<span class=\"ltr\">{esc(str(results_dir))}</span>")
    path = Path(out) if out else results_dir / "report.html"
    path.write_text(_page(f"דוח ניסוי תעבורת DDS: {name}", sub, "".join(b)), encoding="utf-8")
    return path


def _calc_section(model, matrix, runs: list[dict], merged: dict | None, budgets: list[float]) -> str:
    from .calc import calculate
    from .constants import Calibration
    from .matrix import Variant
    cal_d = Calibration()
    cal_m = None
    if merged:
        cal_m = Calibration(**{k: v for k, v in merged["calibration"].items()
                               if k in Calibration.__dataclass_fields__})
        cal_m.source = "calibration.json"
    cal = cal_m or cal_d
    b = ["<h2>מחשבון מול מדידה</h2>"]
    rows = []
    points = []
    variants = list(matrix.variants) if matrix else []
    if not variants:
        seen = {}
        for r in runs:
            seen.setdefault(r["plan"]["variant"]["name"], r["plan"]["variant"])
        from .matrix import variant_from_dict
        variants = [variant_from_dict(v) for v in seen.values()] or [Variant("baseline")]
    slot_of = {v.name: (i % 8) + 1 for i, v in enumerate(variants[:8])}
    for r in runs:
        p, m = r["plan"], r["metrics"] or {}
        try:
            e_def = _estimate_for_run(p, cal_d)
            e_cal = _estimate_for_run(p, cal_m) if cal_m else None
        except Exception as e:  # pragma: no cover - report must not fail on one run
            rows.append([f"<span class=\"ltr\">{esc(r['id'])}</span>", esc(f"{type(e).__name__}: {e}"), "", "", "", ""])
            continue
        meas = ((m.get("steady") or {}).get("total") or {}).get("link_mbps")
        ratio = (meas / (e_cal or e_def)) if (meas and (e_cal or e_def)) else None
        unmodeled = _variant_unmodeled(p["variant"])
        rows.append([f"<span class=\"ltr\">{esc(r['id'])}</span>", f"{_initial_nodes(p)}", fmt_mbps(e_def),
                     fmt_mbps(e_cal), fmt_mbps(meas), _f(ratio, "{:.2f}")
                     + (f' <span class="note">(המחשבון לא מחשב: {esc(", ".join(unmodeled))})</span>'
                        if unmodeled else "")])
        net = p.get("network") or {}
        shaped = any(net.get(k) for k in ("rate_mbit", "delay_ms", "jitter_ms", "loss_pct"))
        vname = p["variant"]["name"]
        if meas and not shaped and vname in slot_of and _late_role(p) is None:
            points.append((float(_initial_nodes(p)), meas, slot_of[vname],
                           {"h": f"נמדד: {r['id']}", "r": [[slot_of[vname], f"{fmt_mbps(meas)} Mbps", vname]]}))
        elif meas and not shaped and vname in slot_of:
            points.append((float(_initial_nodes(p)), meas, slot_of[vname],
                           {"h": f"נמדד: {r['id']} (כולל צומת מאוחר בחלק מהחלון)",
                            "r": [[slot_of[vname], f"{fmt_mbps(meas)} Mbps", vname]]}))
    b.append(_table(["ריצה", "צמתים", "הערכה (ברירות מחדל) Mbps", "הערכה (מכויל) Mbps", "נמדד Mbps",
                     "נמדד חלקי הערכה"], rows, range(1, 6)))
    b.append('<p class="note">ההערכה מחושבת לחלון היציב של כל ריצה (כולל הצומת המאוחר מרגע הצטרפותו). '
             "יחס קרוב ל-1 אומר שהמחשבון מתאר נכון את המערכת; אחרי כיול אפשר לסמוך עליו גם לגדלים שלא נמדדו.</p>")
    # sweep over the number of nodes
    base = model.counts()
    late_role = matrix.late_joiner.role if (matrix and matrix.late_joiner) else None
    stop_at = 1.5 * max(budgets) if budgets else None
    sweep: dict[str, list] = {v.name: [] for v in variants[:8]}
    count_sets, seen_n = [], set()
    for f in (0.25, 0.5, 0.75, 1, 1.25, 1.5, 2, 2.5, 3, 4, 5, 6, 8):
        c = {r: (int(math.ceil(k * f)) if k else 0) for r, k in base.items()}
        n = sum(c.values())
        if n < 2 or n in seen_n:
            continue
        seen_n.add(n)
        count_sets.append(c)
        res = {v.name: calculate(model, v, c, cal, late_join_role=late_role) for v in variants[:8]}
        for k, r in res.items():
            sweep[k].append(r)
        lowest = min(r.total_steady_per_s.link_mbps for r in res.values())
        if f >= 1 and ((stop_at and lowest > stop_at) or (not stop_at and f >= 4)):
            break
    xs = [float(sum(c.values())) for c in count_sets]
    series = [{"name": v, "slot": slot_of[v], "ys": [res.total_steady_per_s.link_mbps for res in rs]}
              for v, rs in sweep.items()]
    b.append(f'<section class="card"><h3>הערכת קצב יציב לפי מספר הצמתים (Link Mbps)</h3>'
             f'<p class="note">כל התפקידים גדלים יחד באותו יחס כמו במודל ({esc(_counts_label(base))}); '
             f'הסריקה נעצרת כשגם הווריאנט החסכוני עובר פי 1.5 מהתקציב הגדול. '
             f'כיול: {esc(cal.source)}.' + (" נקודות: ריצות שנמדדו ללא הגבלת רשת." if points else "") + "</p>")
    b.append(svg_lines(xs, series, title="הערכת קצב יציב לפי מספר הצמתים", y_unit="Mbps", x_label="צמתים",
                       x_head=lambda x: f"{x:g} צמתים", refs=[(bud, f"תקציב {bud:g} Mbps") for bud in budgets],
                       points=points))
    hdr = ["צמתים"] + [s["name"] for s in series]
    trows = [[f"{x:g}"] + [fmt_mbps(s["ys"][i]) for s in series] for i, x in enumerate(xs)]
    b.append(_table_view(hdr, trows, range(len(hdr))))
    b.append("</section>")
    dseries = [{"name": v, "slot": slot_of[v], "ys": [res.discovery.startup.link_bytes / 1e6 for res in rs]}
               for v, rs in sweep.items()]
    b.append('<section class="card"><h3>הערכת נפח Discovery בעלייה לפי מספר הצמתים (MB)</h3>')
    b.append(svg_lines(xs, dseries, title="הערכת נפח Discovery בעלייה לפי מספר הצמתים", y_unit="MB",
                       x_label="צמתים", x_head=lambda x: f"{x:g} צמתים", y_fmt=lambda v: f"{v:,.3g}"))
    trows = [[f"{x:g}"] + [f"{s['ys'][i]:,.3g}" for s in dseries] for i, x in enumerate(xs)]
    b.append(_table_view(hdr, trows, range(len(hdr))))
    b.append('<p class="note">גילוי משתתפים (SPDP) גדל בערך כריבוע מספר המשתתפים; '
             "בתצורת static חלק ה-SEDP נעלם.</p></section>")
    return "".join(b)


# ---------------------------------------------------------------------------
# calculator report
# ---------------------------------------------------------------------------

def calc_report(model, results: list, cal, path: str | Path) -> Path:
    b = []
    budgets = list(model.network.budgets_mbps)
    b.append('<section class="card"><h3>מה יש כאן</h3><ul class="howto">'
             "<li>הערכה בלי רשת ובלי DDS: המסגור (כותרות IP/UDP/RTPS וגדלי ה-submessages) מדויק; "
             "גדלים שתלויים ב-Connext הם ברירות מחדל עד שמכיילים מריצה מדודה.</li>"
             f"<li><b>Link Mbps</b> כולל {model.network.link_overhead_bytes:g} בתים לחבילה של שכבת הקו; "
             f"MTU {model.network.mtu}.</li>"
             f"<li>כיול: <code>{esc(cal.source)}</code></li>"
             + ("<li>SPDP2 (וריאנטים sdp2/static2) מוערך כאן כמו SPDP. ההכרזות שלו שונות (התקופתיות "
                "קטנות יותר), לכן את המספר הזה צריך למדוד בהרצה (<code>ddslab run</code>) לפני שמסתמכים עליו.</li>"
                if any(getattr(r, "discovery_mode", "sdp") in ("sdp2", "static2") for r in results) else "")
             + "</ul></section>")
    by_variant: dict[str, list] = {}
    for r in results:
        by_variant.setdefault(r.variant, []).append(r)
    slot_of = {v: (i % 8) + 1 for i, v in enumerate(list(by_variant)[:8])}
    multi_counts = any(len(rs) > 1 for rs in by_variant.values())
    if multi_counts:
        b.append("<h2>לפי מספר הצמתים</h2>")
        xs = sorted({float(r.nodes) for r in results})
        series = []
        dseries = []
        for v, rs in list(by_variant.items())[:8]:
            m = {float(r.nodes): r for r in rs}
            series.append({"name": v, "slot": slot_of[v],
                           "ys": [m[x].total_steady_per_s.link_mbps if x in m else None for x in xs]})
            dseries.append({"name": v, "slot": slot_of[v],
                            "ys": [m[x].discovery.startup.link_bytes / 1e6 if x in m else None for x in xs]})
        b.append('<section class="card"><h3>קצב יציב (Link Mbps)</h3>')
        b.append(svg_lines(xs, series, title="קצב יציב לפי מספר הצמתים", y_unit="Mbps", x_label="צמתים",
                           x_head=lambda x: f"{x:g} צמתים", refs=[(bud, f"תקציב {bud:g} Mbps") for bud in budgets]))
        hdr = ["צמתים"] + [s["name"] for s in series]
        b.append(_table_view(hdr, [[f"{x:g}"] + [fmt_mbps(s["ys"][i]) for s in series] for i, x in enumerate(xs)],
                             range(len(hdr))))
        b.append('</section><section class="card"><h3>נפח Discovery בעלייה (MB)</h3>')
        b.append(svg_lines(xs, dseries, title="נפח Discovery בעלייה לפי מספר הצמתים", y_unit="MB", x_label="צמתים",
                           x_head=lambda x: f"{x:g} צמתים", y_fmt=lambda v: f"{v:,.3g}"))
        b.append(_table_view(hdr, [[f"{x:g}"] + [_f(s["ys"][i], "{:,.3g}") for s in dseries] for i, x in enumerate(xs)],
                             range(len(hdr))))
        b.append("</section>")
    b.append("<h2>הרכב הקצב היציב</h2>")
    shown = results[:40]
    rows = [(f"{r.variant} · {r.nodes}", [r.data_per_s.link_mbps, r.control_per_s.link_mbps,
                                           r.discovery.steady_per_s.link_mbps]) for r in shown]
    b.append('<section class="card">')
    b.append(svg_hbars(rows, [(GROUPS[0][1], 1), (GROUPS[1][1], 2), ("Discovery תקופתי (SPDP)", 3)], unit="Mbps",
                       title="הרכב הקצב היציב (Link Mbps)", refs=budgets, ref_label="קווים אנכיים: תקציבי רוחב פס"))
    if len(results) > len(shown):
        b.append(f'<p class="note">מוצגות 40 מתוך {len(results)} תוצאות; כולן בטבלה למטה.</p>')
    b.append("</section>")
    rows = []
    for r in results:
        d = r.discovery
        fits = []
        for bud in r.budgets:
            if bud["steady_util"] > 1:
                fits.append(_status("critical", f"{bud['budget_mbps']:g} Mbps: {100 * bud['steady_util']:.0f}%", ltr=True))
            elif bud["peak_util"] > 1:
                fits.append(_status("warning", f"{bud['budget_mbps']:g} Mbps: {100 * bud['steady_util']:.0f}% (peak {100 * bud['peak_util']:.0f}%)", ltr=True))
            else:
                fits.append(_status("good", f"{bud['budget_mbps']:g} Mbps: {100 * bud['steady_util']:.0f}%", ltr=True))
        rows.append([esc(r.variant), f"{r.nodes}", fmt_mbps(r.data_per_s.link_mbps), fmt_mbps(r.control_per_s.link_mbps),
                     fmt_mbps(d.steady_per_s.link_mbps), f"<b>{fmt_mbps(r.total_steady_per_s.link_mbps)}</b>",
                     _pps(r.total_steady_per_s.pkts),
                     fmt_mbps(r.peak_data_per_s.link_mbps + r.control_per_s.link_mbps + d.steady_per_s.link_mbps),
                     fmt_bytes(d.startup.link_bytes), fmt_bytes(r.late_join.total.link_bytes) if r.late_join else "-",
                     "<br>".join(fits)])
    b.append(_table(["וריאנט", "צמתים", "נתונים", "בקרת אמינות", "Discovery", "סה\"כ Mbps", "חבילות/ש'", "שיא Mbps",
                     "Discovery בעלייה", "הצטרפות מאוחרת", "ניצול תקציב"], rows, range(1, 10)))
    b.append('<p class="note">"שיא" מחליף את קצב הנתונים הממוצע בקצב של רגע ה-burst. '
             "ניצול: ✓ גם השיא בתוך התקציב; ! הממוצע בתוך התקציב והשיא חורג; ✕ הממוצע חורג.</p>")
    for v, rs in list(by_variant.items())[:8]:
        r = rs[0]
        b.append(f"<h2>פירוט: {esc(v)} ({r.nodes} צמתים)</h2>")
        rows = [[f"<span class=\"ltr\">{esc(s.topic)}</span>", esc(s.role), f"{s.remote_readers}",
                 "Multicast" if s.multicast else "Unicast", "Reliable" if s.reliable else "Best effort",
                 _f(s.samples_per_s, "{:,.1f}"), _f(s.samples_per_msg, "{:.1f}"), _f(s.data_msg.ip_bytes, "{:,.0f}"),
                 fmt_mbps(s.data_per_s.link_mbps), _pps(s.data_per_s.pkts), _f(s.hb_per_s.msgs, "{:,.1f}"),
                 _f(s.ack_per_s_per_reader.msgs * s.remote_readers, "{:,.1f}")] for s in r.streams]
        b.append(_table(["Topic", "תפקיד כותב", "קוראים מרוחקים", "מסירה", "אמינות", "דגימות/ש'", "דגימות בהודעה",
                         "בתי IP להודעה", "Mbps", "חבילות/ש'", "HEARTBEAT/ש'", "ACKNACK/ש'"], rows, [2, 5, 6, 7, 8, 9, 10, 11],
                        "לכל צומת כותב אחד"))
        rows = [[esc(role), f"{x['nodes']}", fmt_mbps(x["tx"].link_mbps), _pps(x["tx"].pkts), fmt_mbps(x["rx"].link_mbps),
                 _pps(x["rx"].pkts)] for role, x in r.per_role.items() if x["nodes"]]
        b.append(_table(["תפקיד", "צמתים", "שליחה Mbps", "שליחה חבילות/ש'", "קבלה Mbps", "קבלה חבילות/ש'"], rows,
                        range(1, 6), "לצומת אחד מכל תפקיד"))
        if r.budgets:
            rows = [[f"{bud['budget_mbps']:g}", _pct(100 * bud["steady_util"]), _pct(100 * bud["peak_util"]),
                     _pct(100 * bud["max_node_tx_util"]), _pct(100 * bud["max_node_rx_util"]),
                     _secs(bud.get("startup_discovery_min_s")), _secs(bud.get("late_join_min_s"))] for bud in r.budgets]
            b.append(_table(["תקציב Mbps", "ניצול יציב", "ניצול בשיא", "צומת שולח עמוס", "צומת מקבל עמוס",
                             "Discovery בעלייה לפחות", "הצטרפות מאוחרת לפחות"], rows, range(0, 7)))
            b.append('<p class="note">"לפחות" = זמן ההעברה של נפח ה-Discovery ברוחב הפס שנשאר פנוי אחרי '
                     "התעבורה היציבה. זה גבול תחתון; הזמן בפועל תלוי גם בתזמוני Connext.</p>")
    path = Path(path)
    sub = ("תוצאה אחת" if len(results) == 1 else f"{len(results)} תוצאות") + f" · כיול: {esc(cal.source)}"
    path.write_text(_page(f"מחשבון קיבולת DDS: {model.name}", sub, "".join(b)), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# capture report
# ---------------------------------------------------------------------------

def capture_report(metrics: dict, path: str | Path) -> Path:
    path = Path(path)
    files = ((metrics.get("capture") or {}).get("files")) or []
    body = ('<section class="card"><h3>מה יש כאן</h3><p>ניתוח של הקלטה מכל מערכת RTI Connext. בלי plan.json '
            "שמות ה-Topics והצמתים נלקחים מההקלטה עצמה (שמות participant מ-SPDP), ואם הם לא הוקלטו מוצגים "
            "מזהי GUID.</p></section>") + _run_detail(metrics, None)
    sub = "קבצים: " + ", ".join(f'<span class="ltr">{esc(Path(f).name)}</span>' for f in files)
    path.write_text(_page("ניתוח הקלטת RTPS", sub, body), encoding="utf-8")
    return path
