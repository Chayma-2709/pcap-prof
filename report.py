"""
report.py - Report generation (HTML + PDF).

Produces two outputs:
  1. An interactive HTML report with Plotly charts and a sortable flow table.
  2. A static PDF report for IR/court documentation.
"""

import json
import os
from typing import List, Dict, Any
from datetime import datetime
from flows import Flow

try:
    from fpdf import FPDF
    HAS_FPDF = True
except ImportError:
    HAS_FPDF = False

# Threat label → colour for the HTML report
LABEL_COLOURS = {
    'C2_BEACON':         '#D85A30',
    'DNS_TUNNEL':        '#534AB7',
    'DATA_EXFIL':        '#BA7517',
    'ENCRYPTED_CHANNEL': '#0C7CB8',
    'SUSPICIOUS':        '#888780',
    'CLEAN':             '#1D9E75',
}

MITRE_MAP = {
    'C2_BEACON':           'T1071 / T1132',
    'DNS_TUNNEL':          'T1071.004 / T1048.003',
    'DATA_EXFIL':          'T1048',
    'ENCRYPTED_CHANNEL':   'T1573',
    'SUSPICIOUS':          'N/A',
    'CLEAN':               'N/A',
}


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PCAP Behaviour Profiler Report</title>
<script src="https://cdn.plot.ly/plotly-2.30.0.min.js"></script>
<style>
  :root {{
    --bg: #0f1117; --bg2: #1a1d27; --bg3: #22263a;
    --text: #e8e8f0; --muted: #888; --border: #2e3250;
    --green: #1D9E75; --red: #D85A30; --purple: #534AB7;
    --amber: #BA7517; --blue: #0C7CB8;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; padding: 2rem; }}
  h1 {{ font-size: 1.6rem; font-weight: 600; margin-bottom: .25rem; }}
  .meta {{ color: var(--muted); font-size: .85rem; margin-bottom: 2rem; }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .stat {{ background: var(--bg2); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; }}
  .stat .val {{ font-size: 1.8rem; font-weight: 700; }}
  .stat .lbl {{ font-size: .75rem; color: var(--muted); margin-top: .25rem; }}
  .section {{ background: var(--bg2); border: 1px solid var(--border); border-radius: 8px; padding: 1.5rem; margin-bottom: 1.5rem; }}
  .section h2 {{ font-size: 1rem; font-weight: 600; margin-bottom: 1rem; color: var(--muted); text-transform: uppercase; letter-spacing: .08em; }}
  table {{ width: 100%; border-collapse: collapse; font-size: .82rem; }}
  th {{ text-align: left; padding: .5rem .75rem; color: var(--muted); font-weight: 500; border-bottom: 1px solid var(--border); cursor: pointer; user-select: none; }}
  th:hover {{ color: var(--text); }}
  td {{ padding: .5rem .75rem; border-bottom: 1px solid var(--border); vertical-align: middle; }}
  tr:hover td {{ background: var(--bg3); }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: .75rem; font-weight: 600; }}
  .score-bar {{ height: 6px; border-radius: 3px; background: var(--bg3); width: 80px; display: inline-block; vertical-align: middle; margin-left: 6px; }}
  .score-fill {{ height: 100%; border-radius: 3px; }}
  .filter-bar {{ display: flex; gap: .5rem; margin-bottom: 1rem; flex-wrap: wrap; }}
  .filter-btn {{ padding: .3rem .8rem; border-radius: 4px; border: 1px solid var(--border); background: var(--bg3); color: var(--text); cursor: pointer; font-size: .8rem; }}
  .filter-btn.active {{ border-color: var(--green); color: var(--green); }}
  #chart-beacon, #chart-scores {{ width: 100%; height: 320px; }}
</style>
</head>
<body>

<h1>🔍 PCAP Behaviour Profiler</h1>
<div class="meta">
  Report generated: {generated_at} &nbsp;|&nbsp;
  PCAP: <code>{pcap_name}</code> &nbsp;|&nbsp;
  Flows analysed: {total_flows} &nbsp;|&nbsp;
  Flagged (≥{threshold}): {flagged_count}
</div>

<!-- Summary stats -->
<div class="stats">
  <div class="stat"><div class="val" style="color:var(--red)">{c2_count}</div><div class="lbl">C2 Beacons</div></div>
  <div class="stat"><div class="val" style="color:var(--purple)">{dns_count}</div><div class="lbl">DNS Tunnels</div></div>
  <div class="stat"><div class="val" style="color:var(--amber)">{exfil_count}</div><div class="lbl">Exfiltration</div></div>
  <div class="stat"><div class="val" style="color:var(--blue)">{enc_count}</div><div class="lbl">Encrypted Channels</div></div>
  <div class="stat"><div class="val">{total_flows}</div><div class="lbl">Total Flows</div></div>
  <div class="stat"><div class="val">{total_mb} MB</div><div class="lbl">Total Data</div></div>
</div>

<!-- Score distribution chart -->
<div class="section">
  <h2>Fused Score Distribution</h2>
  <div id="chart-scores"></div>
</div>

<!-- Top suspicious flows chart -->
<div class="section">
  <h2>Top 20 Suspicious Flows — Score Breakdown</h2>
  <div id="chart-beacon"></div>
</div>

<!-- Flow table -->
<div class="section">
  <h2>Flow Rankings</h2>
  <div class="filter-bar">
    <button class="filter-btn active" onclick="filterTable('ALL')">All</button>
    <button class="filter-btn" onclick="filterTable('C2_BEACON')">C2 Beacon</button>
    <button class="filter-btn" onclick="filterTable('DNS_TUNNEL')">DNS Tunnel</button>
    <button class="filter-btn" onclick="filterTable('DATA_EXFIL')">Exfiltration</button>
    <button class="filter-btn" onclick="filterTable('ENCRYPTED_CHANNEL')">Encrypted</button>
    <button class="filter-btn" onclick="filterTable('CLEAN')">Clean</button>
  </div>
  <table id="flow-table">
    <thead>
      <tr>
        <th onclick="sortTable(0)">#</th>
        <th onclick="sortTable(1)">Flow</th>
        <th onclick="sortTable(2)">Proto</th>
        <th onclick="sortTable(3)">Pkts</th>
        <th onclick="sortTable(4)">Bytes</th>
        <th onclick="sortTable(5)">Beacon ↕</th>
        <th onclick="sortTable(6)">Entropy ↕</th>
        <th onclick="sortTable(7)">Asymmetry ↕</th>
        <th onclick="sortTable(8)">DNS ↕</th>
        <th onclick="sortTable(9)">Fused Score ↕</th>
        <th onclick="sortTable(10)">Label</th>
        <th>MITRE</th>
      </tr>
    </thead>
    <tbody id="table-body">
    {table_rows}
    </tbody>
  </table>
</div>

<script>
const COLOURS = {LABEL_COLOURS_JSON};
const allData = {flow_data_json};

function scoreBadge(score, label) {{
  const pct = Math.round(score * 100);
  const col = score >= 0.7 ? '#D85A30' : score >= 0.5 ? '#BA7517' : score >= 0.3 ? '#534AB7' : '#1D9E75';
  return `<span style="color:${{col}}">${{pct}}%</span>
    <span class="score-bar"><span class="score-fill" style="width:${{pct}}%;background:${{col}}"></span></span>`;
}}

let currentFilter = 'ALL';
function filterTable(label) {{
  currentFilter = label;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.toggle('active', b.textContent.trim().replace(' ','_') === label || (label==='ALL' && b.textContent==='All')));
  renderTable();
}}

function renderTable() {{
  const rows = allData.filter(f => currentFilter === 'ALL' || f.threat_label === currentFilter);
  const tbody = document.getElementById('table-body');
  tbody.innerHTML = rows.map((f, i) => {{
    const col = COLOURS[f.threat_label] || '#888';
    return `<tr data-label="${{f.threat_label}}">
      <td>${{i+1}}</td>
      <td><code style="font-size:.75rem">${{f.flow_id}}</code></td>
      <td>${{f.protocol.toUpperCase()}}</td>
      <td>${{f.packets}}</td>
      <td>${{(f.total_bytes/1024).toFixed(1)}} KB</td>
      <td>${{scoreBadge(f.beacon_score)}}</td>
      <td>${{scoreBadge(f.entropy_score)}}</td>
      <td>${{scoreBadge(f.asymmetry_score)}}</td>
      <td>${{scoreBadge(f.dns_score)}}</td>
      <td>${{scoreBadge(f.fused_score)}}</td>
      <td><span class="badge" style="background:${{col}}22;color:${{col}}">${{f.threat_label}}</span></td>
      <td style="color:var(--muted);font-size:.75rem">${{f.mitre}}</td>
    </tr>`;
  }}).join('');
}}
renderTable();

// Score distribution histogram
const scores = allData.map(f => f.fused_score);
Plotly.newPlot('chart-scores', [{{
  x: scores, type: 'histogram', nbinsx: 20,
  marker: {{ color: scores.map(s => s >= 0.7 ? '#D85A30' : s >= 0.5 ? '#BA7517' : '#1D9E75') }},
  name: 'Flows'
}}], {{
  paper_bgcolor: 'transparent', plot_bgcolor: 'transparent',
  font: {{ color: '#888' }},
  xaxis: {{ title: 'Fused Score', color: '#888', gridcolor: '#2e3250' }},
  yaxis: {{ title: 'Flow Count', color: '#888', gridcolor: '#2e3250' }},
  margin: {{ t: 10, b: 40 }}
}}, {{responsive: true, displayModeBar: false}});

// Top flows breakdown bar chart
const top = allData.slice(0, 20);
Plotly.newPlot('chart-beacon', [
  {{ name: 'Beacon',    type: 'bar', x: top.map(f=>f.flow_id.substring(0,30)), y: top.map(f=>f.beacon_score),    marker:{{color:'#D85A30'}} }},
  {{ name: 'Entropy',   type: 'bar', x: top.map(f=>f.flow_id.substring(0,30)), y: top.map(f=>f.entropy_score),   marker:{{color:'#534AB7'}} }},
  {{ name: 'Asymmetry', type: 'bar', x: top.map(f=>f.flow_id.substring(0,30)), y: top.map(f=>f.asymmetry_score), marker:{{color:'#BA7517'}} }},
  {{ name: 'DNS',       type: 'bar', x: top.map(f=>f.flow_id.substring(0,30)), y: top.map(f=>f.dns_score),       marker:{{color:'#0C7CB8'}} }},
], {{
  barmode: 'stack',
  paper_bgcolor: 'transparent', plot_bgcolor: 'transparent',
  font: {{ color: '#888' }},
  xaxis: {{ color: '#888', gridcolor: '#2e3250', tickangle: -30, tickfont: {{ size: 9 }} }},
  yaxis: {{ color: '#888', gridcolor: '#2e3250', range: [0, 1] }},
  legend: {{ font: {{ color: '#888' }} }},
  margin: {{ t: 10, b: 100 }}
}}, {{responsive: true, displayModeBar: false}});

// Table sorting
let sortDir = {{}};
function sortTable(col) {{
  const keys = ['_idx','flow_id','protocol','packets','total_bytes','beacon_score','entropy_score','asymmetry_score','dns_score','fused_score','threat_label'];
  const key = keys[col];
  if (!key) return;
  sortDir[col] = !sortDir[col];
  allData.sort((a,b) => {{
    const va = a[key] ?? 0, vb = b[key] ?? 0;
    return sortDir[col] ? (va > vb ? 1 : -1) : (va < vb ? 1 : -1);
  }});
  renderTable();
}}
</script>
</body>
</html>"""


def _make_table_rows(flows: List[Flow], threshold: float) -> str:
    rows = []
    for i, f in enumerate(flows, 1):
        col = LABEL_COLOURS.get(f.threat_label, '#888')
        pct = int(f.fused_score * 100)
        bar = (
            f'<span style="color:{col}">{pct}%</span>'
            f'<span class="score-bar">'
            f'<span class="score-fill" style="width:{pct}%;background:{col}"></span>'
            f'</span>'
        )
        mitre = MITRE_MAP.get(f.threat_label, 'N/A')
        rows.append(
            f'<tr data-label="{f.threat_label}">'
            f'<td>{i}</td>'
            f'<td><code style="font-size:.75rem">{f.flow_id}</code></td>'
            f'<td>{f.protocol.upper()}</td>'
            f'<td>{f.packet_count}</td>'
            f'<td>{f.total_bytes // 1024} KB</td>'
            f'<td>{round(f.beacon_score*100)}%</td>'
            f'<td>{round(f.entropy_score*100)}%</td>'
            f'<td>{round(f.asymmetry_score*100)}%</td>'
            f'<td>{round(f.dns_score*100)}%</td>'
            f'<td>{bar}</td>'
            f'<td><span class="badge" style="background:{col}22;color:{col}">{f.threat_label}</span></td>'
            f'<td style="color:#888;font-size:.75rem">{mitre}</td>'
            f'</tr>'
        )
    return '\n'.join(rows)


def generate_html(flows: List[Flow],
                  pcap_path: str,
                  output_path: str,
                  threshold: float = 0.5) -> str:
    """Generate the interactive HTML report."""
    label_counts = {}
    for f in flows:
        label_counts[f.threat_label] = label_counts.get(f.threat_label, 0) + 1

    # Build JSON data for JS
    flow_dicts = []
    for f in flows:
        d = f.summary()
        d['mitre'] = MITRE_MAP.get(f.threat_label, 'N/A')
        flow_dicts.append(d)

    html = HTML_TEMPLATE.format(
        generated_at=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        pcap_name=os.path.basename(pcap_path),
        total_flows=len(flows),
        flagged_count=sum(1 for f in flows if f.fused_score >= threshold),
        threshold=threshold,
        c2_count=label_counts.get('C2_BEACON', 0),
        dns_count=label_counts.get('DNS_TUNNEL', 0),
        exfil_count=label_counts.get('DATA_EXFIL', 0),
        enc_count=label_counts.get('ENCRYPTED_CHANNEL', 0),
        total_mb=round(sum(f.total_bytes for f in flows) / 1_048_576, 1),
        table_rows=_make_table_rows(flows, threshold),
        flow_data_json=json.dumps(flow_dicts),
        LABEL_COLOURS_JSON=json.dumps(LABEL_COLOURS),
    )

    with open(output_path, 'w', encoding='utf-8') as fh:
        fh.write(html)

    return output_path


# ---------------------------------------------------------------------------
# PDF report
# ---------------------------------------------------------------------------

def generate_pdf(flows: List[Flow],
                 pcap_path: str,
                 output_path: str,
                 threshold: float = 0.5) -> str:
    """Generate a static PDF report."""
    if not HAS_FPDF:
        raise ImportError("fpdf2 is required for PDF output: pip install fpdf2")

    flagged = [f for f in flows if f.fused_score >= threshold]

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Title
    pdf.set_font('Helvetica', 'B', 16)
    pdf.cell(0, 10, 'PCAP Behaviour Profiler — Forensic Report', ln=True)
    pdf.set_font('Helvetica', '', 9)
    pdf.set_text_color(120, 120, 120)
    pdf.cell(0, 6, f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', ln=True)
    pdf.cell(0, 6, f'PCAP file: {os.path.basename(pcap_path)}', ln=True)
    pdf.cell(0, 6, f'Total flows: {len(flows)}  |  Flagged (>={threshold}): {len(flagged)}', ln=True)
    pdf.ln(6)

    # Methodology note
    pdf.set_text_color(0, 0, 0)
    pdf.set_font('Helvetica', 'B', 10)
    pdf.cell(0, 7, 'Methodology', ln=True)
    pdf.set_font('Helvetica', '', 8)
    pdf.multi_cell(0, 5,
        'This report was produced by statistical behavioural analysis of network flows. '
        'Four detectors are applied independently: beacon regularity (inter-arrival CV + periodogram), '
        'payload entropy (Shannon sliding-window), flow asymmetry (upload/download ratio), and '
        'DNS cadence (query rate + label length + label entropy). '
        'Scores are fused with weights 0.35/0.20/0.15/0.30 respectively. '
        'No signature matching is used. All findings require corroboration with '
        'additional evidence before attribution.')
    pdf.ln(4)

    # Flagged flows table
    pdf.set_font('Helvetica', 'B', 10)
    pdf.cell(0, 7, f'Flagged Flows (score >= {threshold})', ln=True)

    col_widths = [62, 16, 18, 18, 18, 18, 22, 28]
    headers   = ['Flow ID', 'Proto', 'Beacon', 'Entropy', 'Asym.', 'DNS', 'Fused', 'Label']

    pdf.set_font('Helvetica', 'B', 7)
    pdf.set_fill_color(230, 230, 240)
    for w, h in zip(col_widths, headers):
        pdf.cell(w, 6, h, border=1, fill=True)
    pdf.ln()

    pdf.set_font('Helvetica', '', 7)
    for f in flagged:
        row = [
            f.flow_id[:38],
            f.protocol.upper(),
            f'{f.beacon_score:.2f}',
            f'{f.entropy_score:.2f}',
            f'{f.asymmetry_score:.2f}',
            f'{f.dns_score:.2f}',
            f'{f.fused_score:.2f}',
            f.threat_label,
        ]
        for w, val in zip(col_widths, row):
            pdf.cell(w, 5, val, border=1)
        pdf.ln()

    pdf.output(output_path)
    return output_path
