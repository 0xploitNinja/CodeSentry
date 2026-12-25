"""
CodeSentry - Professional HTML Report Generator
By: 0xploitNinja
Minimal hacker-pro dark theme, ASVS 5.0, context-aware standards
"""

import html
import json
import os
from collections import Counter

from scanner import ScanResult, Finding


class ReportGenerator:
    def __init__(self, scan_result: ScanResult, output_dir: str = "."):
        self.result = scan_result
        self.output_dir = output_dir

    def _e(self, t): return html.escape(str(t))

    def _cat(self, f):
        r = f.rule.rule_id
        if "INJ" in r: return "Injection"
        if "AUTH" in r: return "Authentication"
        if "CRYPTO" in r: return "Cryptography"
        if "XSS" in r: return "Cross-Site Scripting"
        if "AC" in r: return "Access Control"
        if "SSRF" in r: return "SSRF"
        if "PATH" in r: return "Path Traversal"
        if "DESER" in r: return "Deserialization"
        if "LOG" in r: return "Logging"
        if "MOB" in r: return "Mobile Security"
        if "AI" in r: return "AI/LLM Security"
        if "MISC" in r: return "Misconfiguration"
        if "UPLOAD" in r: return "File Upload"
        return "General"

    # ── Standard summaries ──

    def _owasp_web(self):
        c = {"A01:2021":{"n":"Broken Access Control","f":[]},"A02:2021":{"n":"Cryptographic Failures","f":[]},"A03:2021":{"n":"Injection","f":[]},"A04:2021":{"n":"Insecure Design","f":[]},"A05:2021":{"n":"Security Misconfiguration","f":[]},"A06:2021":{"n":"Vulnerable Components","f":[]},"A07:2021":{"n":"Authentication Failures","f":[]},"A08:2021":{"n":"Data Integrity Failures","f":[]},"A09:2021":{"n":"Logging & Monitoring Failures","f":[]},"A10:2021":{"n":"Server-Side Request Forgery","f":[]}}
        for f in self.result.findings:
            if f.rule.standards.owasp_web:
                k = f.rule.standards.owasp_web.split(" - ")[0]
                if k in c: c[k]["f"].append(f)
        return c

    def _owasp_mob(self):
        c = {"M01":{"n":"Improper Credential Usage","f":[]},"M02":{"n":"Inadequate Supply Chain","f":[]},"M03":{"n":"Insecure Auth/Authz","f":[]},"M04":{"n":"Insufficient I/O Validation","f":[]},"M05":{"n":"Insecure Communication","f":[]},"M06":{"n":"Inadequate Privacy","f":[]},"M07":{"n":"Insufficient Binary Protection","f":[]},"M08":{"n":"Security Misconfiguration","f":[]},"M09":{"n":"Insecure Data Storage","f":[]},"M10":{"n":"Insufficient Cryptography","f":[]}}
        for f in self.result.findings:
            if f.rule.standards.owasp_mobile:
                k = f.rule.standards.owasp_mobile.split(" - ")[0]
                if k in c: c[k]["f"].append(f)
        return c

    def _owasp_ai(self):
        c = {"LLM01":{"n":"Prompt Injection","f":[]},"LLM02":{"n":"Insecure Output Handling","f":[]},"LLM03":{"n":"Training Data Poisoning","f":[]},"LLM04":{"n":"Model Denial of Service","f":[]},"LLM05":{"n":"Supply Chain Vulns","f":[]},"LLM06":{"n":"Sensitive Info Disclosure","f":[]},"LLM07":{"n":"Insecure Plugin Design","f":[]},"LLM08":{"n":"Excessive Agency","f":[]},"LLM09":{"n":"Overreliance","f":[]},"LLM10":{"n":"Model Theft","f":[]}}
        for f in self.result.findings:
            if f.rule.standards.owasp_ai:
                k = f.rule.standards.owasp_ai.split(" - ")[0]
                if k in c: c[k]["f"].append(f)
        return c

    def _asvs(self):
        c = {"V1":{"n":"Encoding & Sanitization","f":[]},"V2":{"n":"Validation & Business Logic","f":[]},"V4":{"n":"API & Web Service","f":[]},"V5":{"n":"File Handling","f":[]},"V6":{"n":"Authentication","f":[]},"V7":{"n":"Session Management","f":[]},"V8":{"n":"Authorization","f":[]},"V9":{"n":"Self-contained Tokens","f":[]},"V11":{"n":"Cryptography","f":[]},"V12":{"n":"Secure Communication","f":[]},"V13":{"n":"Configuration","f":[]},"V16":{"n":"Security Logging","f":[]}}
        for f in self.result.findings:
            if f.rule.standards.asvs:
                ch = f.rule.standards.asvs.split(".")[0].split(" ")[0]
                if ch in c: c[ch]["f"].append(f)
        return c

    def _masvs(self):
        c = {"MASVS-STORAGE":{"n":"Data Storage","f":[]},"MASVS-CRYPTO":{"n":"Cryptography","f":[]},"MASVS-AUTH":{"n":"Authentication & Authorization","f":[]},"MASVS-NETWORK":{"n":"Network Communication","f":[]},"MASVS-PLATFORM":{"n":"Platform Interaction","f":[]},"MASVS-CODE":{"n":"Code Quality","f":[]},"MASVS-RESILIENCE":{"n":"Resilience","f":[]}}
        for f in self.result.findings:
            if f.rule.standards.masvs:
                g = f.rule.standards.masvs.rsplit("-",1)[0]
                if g in c: c[g]["f"].append(f)
        return c

    def _aisvs(self):
        c = {"AISVS-3":{"n":"Input & Output Validation","f":[]},"AISVS-4":{"n":"Data Privacy & Protection","f":[]},"AISVS-5":{"n":"Agent Authorization & Control","f":[]}}
        for f in self.result.findings:
            if f.rule.standards.aisvs:
                s = f.rule.standards.aisvs.split(".")[0].split(" ")[0]
                if s in c: c[s]["f"].append(f)
        return c

    # ── Builders ──

    def _std_tbl(self, title, cats):
        p = sum(1 for v in cats.values() if not v["f"])
        rows = ""
        for k, v in cats.items():
            s = "fail" if v["f"] else "pass"
            i = "&#10008;" if v["f"] else "&#10004;"
            rows += f'<tr><td style="font-weight:600">{k}</td><td>{v["n"]}</td><td class="center {s}">{i}</td></tr>'
        return f"""<div class="std-block"><div class="std-hdr"><span class="t">{title}</span><span class="s"><b>{p}</b>/{len(cats)} passed</span></div>
<div class="tw"><table><thead><tr><th>ID</th><th>Category</th><th class="center">Status</th></tr></thead><tbody>{rows}</tbody></table></div></div>"""

    def _finding(self, f):
        sev = f.rule.severity
        cat = self._cat(f)
        # Attribute rows
        ar = f'<tr><td>Classification</td><td><code>{self._e(f.rule.cwe)}</code></td></tr>'
        for lbl, val in [("OWASP Category", f.rule.standards.owasp_web), ("OWASP Mobile", f.rule.standards.owasp_mobile), ("OWASP AI/LLM", f.rule.standards.owasp_ai), ("ASVS Mapping", f.rule.standards.asvs), ("MASVS Mapping", f.rule.standards.masvs), ("AISVS Mapping", f.rule.standards.aisvs)]:
            if val: ar += f'<tr><td>{lbl}</td><td>{self._e(val)}</td></tr>'
        ar += f'<tr><td>File</td><td><code>{self._e(f.file_path)}</code></td></tr><tr><td>Line</td><td><code>{f.line_number}</code></td></tr><tr><td>Detection</td><td>{self._e(f.detection_source)}</td></tr><tr><td>Confidence</td><td>{self._e(f.confidence)}</td></tr>'

        ss = f"{f.finding_id} {f.rule.name} {f.rule.cwe} {f.file_path} {cat} {sev}".lower()

        return f"""<details class="fc" id="finding-{f.finding_id}" data-severity="{sev}" data-category="{cat}" data-searchable="{self._e(ss)}">
<summary><svg class="ch" viewBox="0 0 16 16" fill="currentColor"><path d="M6.22 3.22a.75.75 0 011.06 0l4.25 4.25a.75.75 0 010 1.06l-4.25 4.25a.75.75 0 01-1.06-1.06L9.94 8 6.22 4.28a.75.75 0 010-1.06z"/></svg>
<span class="id">{self._e(f.finding_id)}</span><span class="tt">{self._e(f.rule.name)}</span><span class="badge badge-{sev.lower()}">{sev}</span><span class="ff">{self._e(f.file_path)}:{f.line_number}</span></summary>
<div class="fb">
<table class="attr-tbl"><thead><tr><th>Attribute</th><th>Value</th></tr></thead><tbody>{ar}</tbody></table>
<div class="blk blk-desc"><div class="blk-l">Description</div><p>{self._e(f.rule.description)}</p></div>
<div class="blk blk-impact"><div class="blk-l">Impact</div><p>{self._e(f.rule.impact)}</p></div>
<div class="blk blk-vuln"><div class="blk-l">Vulnerable Code</div><pre>{self._e(f.matched_code)}</pre></div>
<div class="blk blk-rem"><div class="blk-l">Remediation</div><p>{self._e(f.rule.remediation)}</p></div>
<div class="blk blk-sec"><div class="blk-l">Secure Code Example</div><pre>{self._e(f.rule.secure_example)}</pre></div>
<div class="blk blk-ver"><div class="blk-l">Remediation Verification</div><p>{self._e(f.rule.remediation_verification)}</p></div>
</div></details>"""

    def generate_html(self):
        r = self.result
        ctx = r.code_contexts
        n = len(r.findings)
        pr = r.pass_rate
        gc = "var(--green)" if pr>=80 else "var(--yellow)" if pr>=60 else "var(--orange)" if pr>=40 else "var(--red)"
        rad=60; circ=2*3.14159*rad; filled=(pr/100)*circ; gap=circ-filled

        sc = {"Critical":r.critical_count,"High":r.high_count,"Medium":r.medium_count,"Low":r.low_count,"Informational":r.info_count}
        ts = sum(sc.values()) or 1
        scol = {"Critical":"var(--red)","High":"var(--orange)","Medium":"var(--yellow)","Low":"var(--muted)","Informational":"#334"}
        bar = "".join(f'<div style="width:{(c/ts)*100:.1f}%;background:{scol[s]}"></div>' for s,c in sc.items() if c>0)
        leg = "".join(f'<span><span class="d" style="background:{scol[s]}"></span>{s}: {c}</span>' for s,c in sc.items() if c>0)

        tc = Counter(f.rule.name for f in r.findings)
        tc_html = "".join(f'<tr><td>{self._e(a)}</td><td class="center">{b}</td></tr>' for a,b in tc.most_common(5))

        rm = ""
        if r.repo_url: rm += f'<strong>Repo</strong> <code>{self._e(r.repo_url)}</code><br>'
        if r.branch: rm += f'<strong>Branch</strong> {self._e(r.branch)}<br>'
        if r.commit_sha: rm += f'<strong>Commit</strong> <code>{self._e(r.commit_sha)}</code><br>'

        cl = []
        if "web" in ctx: cl.append("Web")
        if "mobile" in ctx: cl.append("Mobile")
        if "ai" in ctx: cl.append("AI/LLM")
        ctx_str = " + ".join(cl) + " Application"

        sb = ""
        if "web" in ctx:
            sb += self._std_tbl("OWASP Top 10 — Web (2021)", self._owasp_web())
            sb += self._std_tbl("ASVS 5.0 — Verification Standard", self._asvs())
        if "mobile" in ctx:
            sb += self._std_tbl("OWASP Top 10 — Mobile", self._owasp_mob())
            sb += self._std_tbl("MASVS — Mobile Verification", self._masvs())
        if "ai" in ctx:
            sb += self._std_tbl("OWASP Top 10 — LLM/AI", self._owasp_ai())
            sb += self._std_tbl("AISVS — AI Verification", self._aisvs())

        cats = sorted({self._cat(f) for f in r.findings})
        co = "".join(f'<option value="{c}">{c}</option>' for c in cats)
        cards = "".join(self._finding(f) for f in r.findings)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CodeSentry — Security Report</title>
<style>
:root {{ color-scheme:dark; --bg:#0b0f14; --surface:#131921; --surface2:#1a2130; --border:#1f2937; --text:#e2e8f0; --muted:#8899aa; --accent:#00ff9d; --green:#00ff9d; --red:#ff4757; --orange:#ff8c42; --yellow:#ffd93d; --mono:'JetBrains Mono','SF Mono','Fira Code','Consolas',monospace; }}
*{{box-sizing:border-box;margin:0}} html{{scroll-behavior:smooth}}
body{{background:var(--bg);color:var(--text);font-family:'Inter',system-ui,-apple-system,sans-serif;line-height:1.6;font-size:14px}}
main{{max-width:1200px;margin:auto;padding:48px 32px}} code,pre{{font-family:var(--mono)}}

.hdr{{display:flex;justify-content:space-between;align-items:flex-start;padding-bottom:32px;border-bottom:1px solid var(--border);margin-bottom:48px}}
.hdr h1{{font-size:1.5rem;font-weight:700;color:var(--accent);text-shadow:0 0 20px rgba(0,255,157,0.15)}}
.hdr h1 span{{color:var(--text);font-weight:400}}
.hdr .sub{{color:var(--muted);font-size:0.8rem;margin-top:4px}}
.hdr .sub b{{color:var(--accent)}}
.hdr-r{{text-align:right;font-size:0.78rem;color:var(--muted);line-height:1.9}}
.hdr-r strong{{color:var(--text)}}

.sec{{margin-bottom:44px}}
.sec-t{{font-size:0.8rem;font-weight:700;text-transform:uppercase;letter-spacing:2px;color:var(--muted);margin-bottom:16px}}

.score{{display:flex;gap:40px;align-items:center}}
.ring{{position:relative;width:130px;height:130px;flex-shrink:0}}
.ring svg{{width:100%;height:100%;transform:rotate(-90deg)}}
.ring-c{{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}}
.ring-c .n{{font-size:1.5rem;font-weight:700}}
.ring-c .l{{font-size:0.6rem;color:var(--muted);text-transform:uppercase;letter-spacing:1.5px;margin-top:2px}}
.stats{{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;flex:1}}
.st .n{{font-size:1.3rem;font-weight:700}}
.st .l{{font-size:0.7rem;color:var(--muted);margin-top:1px}}

.sbar{{margin-top:20px}}
.sbar-b{{display:flex;height:6px;border-radius:3px;overflow:hidden;background:var(--border);margin:6px 0 10px}}
.sbar-b div{{height:100%}}
.sbar-l{{display:flex;gap:16px;font-size:0.75rem;color:var(--muted);flex-wrap:wrap}}
.sbar-l span{{display:flex;align-items:center;gap:4px}}
.sbar-l .d{{width:7px;height:7px;border-radius:50%}}

.tw{{border:1px solid var(--border);border-radius:6px;overflow:auto}}
table{{width:100%;border-collapse:collapse}}
th{{padding:8px 12px;text-align:left;font-size:0.65rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid var(--border);background:var(--surface)}}
td{{padding:8px 12px;border-bottom:1px solid var(--border);font-size:0.82rem}}
tbody tr:last-child td{{border-bottom:none}}
.center{{text-align:center}}
.pass{{color:var(--green);font-weight:600}}
.fail{{color:var(--red);font-weight:600}}

.badge{{display:inline-block;padding:1px 7px;border-radius:3px;font-size:0.65rem;font-weight:600;text-transform:uppercase;letter-spacing:0.5px;font-family:var(--mono)}}
.badge-critical{{background:rgba(255,71,87,0.12);color:var(--red)}}
.badge-high{{background:rgba(255,140,66,0.12);color:var(--orange)}}
.badge-medium{{background:rgba(255,217,61,0.12);color:var(--yellow)}}
.badge-low,.badge-informational{{background:rgba(136,153,170,0.1);color:var(--muted)}}

.std-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:14px}}
.std-block{{margin-bottom:0}}
.std-hdr{{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;font-size:0.8rem}}
.std-hdr .t{{font-weight:600}}
.std-hdr .s{{color:var(--muted)}}
.std-hdr .s b{{color:var(--green)}}

.filters{{display:grid;grid-template-columns:2fr 1fr 1fr auto;gap:6px;margin-bottom:10px}}
.filters input,.filters select,.filters button{{padding:7px 10px;border:1px solid var(--border);border-radius:5px;background:var(--surface);color:var(--text);font:inherit;font-size:0.82rem}}
.filters input:focus,.filters select:focus{{outline:none;border-color:var(--accent);box-shadow:0 0 0 2px rgba(0,255,157,0.08)}}
.filters button{{cursor:pointer;background:var(--surface2)}}
.filters button:hover{{background:var(--border)}}
#fc-count{{font-size:0.75rem;color:var(--muted);margin-bottom:14px}}

.fc{{border:1px solid var(--border);border-radius:6px;margin-bottom:3px}}
.fc:hover{{border-color:#2a3a4f}}
.fc[open]{{border-color:rgba(0,255,157,0.2)}}
.fc>summary{{display:flex;align-items:center;gap:8px;padding:10px 14px;cursor:pointer;list-style:none;user-select:none;font-size:0.82rem}}
.fc>summary::-webkit-details-marker,.fc>summary::marker{{display:none;content:""}}
.fc .ch{{width:12px;height:12px;color:var(--muted);transition:transform 0.15s;flex-shrink:0}}
.fc[open] .ch{{transform:rotate(90deg)}}
.fc .id{{font-family:var(--mono);font-size:0.72rem;color:var(--accent);min-width:55px}}
.fc .tt{{flex:1;font-weight:600;font-size:0.85rem}}
.fc .ff{{font-family:var(--mono);font-size:0.68rem;color:var(--muted);max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}

.fb{{padding:4px 14px 18px 36px;font-size:0.85rem}}
.fb .attr-tbl{{width:100%;border-collapse:collapse;margin-bottom:18px;border:1px solid var(--border);border-radius:5px;overflow:hidden}}
.fb .attr-tbl th{{padding:6px 12px;font-size:0.65rem;background:var(--surface2)}}
.fb .attr-tbl td{{padding:7px 12px;font-size:0.82rem;border-bottom:1px solid var(--border)}}
.fb .attr-tbl td:first-child{{color:var(--muted);font-weight:600;width:160px}}
.fb .attr-tbl tbody tr:last-child td{{border-bottom:none}}
.fb .attr-tbl code{{color:var(--accent);font-size:0.78rem}}

.fb .blk{{margin-bottom:12px}}
.fb .blk-l{{font-size:0.68rem;font-weight:700;text-transform:uppercase;letter-spacing:1px;margin-bottom:5px}}
.fb .blk p{{font-size:0.82rem;line-height:1.65}}
.fb .blk pre{{font-size:0.78rem;line-height:1.5;white-space:pre-wrap;overflow-wrap:anywhere;padding:10px 12px;border-radius:5px;border:1px solid var(--border);background:var(--bg)}}

.blk-desc .blk-l{{color:var(--muted)}}
.blk-impact{{background:rgba(255,71,87,0.04);border-radius:5px;padding:10px 12px}}
.blk-impact .blk-l{{color:var(--red)}}
.blk-vuln .blk-l{{color:var(--orange)}}
.blk-vuln pre{{color:var(--red);border-color:rgba(255,71,87,0.12)}}
.blk-rem .blk-l{{color:var(--green)}}
.blk-sec .blk-l{{color:var(--accent)}}
.blk-sec pre{{color:var(--green);border-color:rgba(0,255,157,0.1)}}
.blk-ver .blk-l{{color:var(--accent)}}
.blk-ver p{{color:var(--muted);font-size:0.78rem}}

.ft{{margin-top:48px;padding:16px 0;border-top:1px solid var(--border);display:flex;justify-content:space-between;font-size:0.7rem;color:var(--muted)}}
.ft b{{color:var(--accent)}}
[hidden]{{display:none!important}}
@media(max-width:768px){{main{{padding:20px 16px}}.hdr{{flex-direction:column;gap:10px}}.hdr-r{{text-align:left}}.score{{flex-direction:column;gap:20px}}.stats{{grid-template-columns:1fr 1fr}}.filters{{grid-template-columns:1fr}}.fb{{padding-left:14px}}.std-grid{{grid-template-columns:1fr}}}}
@media print{{:root{{--bg:#fff;--surface:#fff;--surface2:#f8f9fa;--border:#dee2e6;--text:#212529;--muted:#6c757d;--accent:#0d6efd;--green:#198754;--red:#dc3545;--orange:#fd7e14;--yellow:#ffc107}}.filters,#fc-count{{display:none}}.fc{{break-inside:avoid}}}}
</style>
</head>
<body>
<main>

<div class="hdr">
<div>
<h1>Code<span>Sentry</span></h1>
<div class="sub">{ctx_str} Security Assessment &mdash; By: <b>0xploitNinja</b></div>
</div>
<div class="hdr-r">
{rm}
<strong>Date</strong> {self._e(r.scan_date)}<br>
<strong>Languages</strong> {', '.join(r.languages_detected) or 'N/A'}<br>
<strong>Scope</strong> {r.files_scanned:,} files &middot; {r.lines_scanned:,} lines
</div>
</div>

<div class="sec">
<div class="sec-t">Executive Summary</div>
<div class="score">
<div class="ring">
<svg viewBox="0 0 140 140"><circle cx="70" cy="70" r="{rad}" fill="none" stroke="var(--border)" stroke-width="7"/><circle cx="70" cy="70" r="{rad}" fill="none" stroke="{gc}" stroke-width="7" stroke-dasharray="{filled:.0f} {gap:.0f}" stroke-linecap="round"/></svg>
<div class="ring-c"><span class="n" style="color:{gc}">{pr}%</span><span class="l">Secure Code</span></div>
</div>
<div class="stats">
<div class="st"><div class="n" style="color:var(--red)">{n}</div><div class="l">Total Findings</div></div>
<div class="st"><div class="n" style="color:var(--red)">{r.critical_count}</div><div class="l">Critical</div></div>
<div class="st"><div class="n" style="color:var(--orange)">{r.high_count}</div><div class="l">High</div></div>
<div class="st"><div class="n" style="color:var(--yellow)">{r.medium_count}</div><div class="l">Medium</div></div>
<div class="st"><div class="n">{r.low_count}</div><div class="l">Low</div></div>
<div class="st"><div class="n">{r.files_with_findings}/{r.files_scanned}</div><div class="l">Affected Files</div></div>
</div>
</div>
<div class="sbar">
<div class="sbar-b">{bar}</div>
<div class="sbar-l">{leg}</div>
</div>
</div>

<div class="sec">
<div class="sec-t">Top Vulnerability Categories</div>
<div class="tw"><table><thead><tr><th>Category</th><th class="center">Count</th></tr></thead><tbody>{tc_html or '<tr><td colspan="2" style="text-align:center;color:var(--muted)">No findings</td></tr>'}</tbody></table></div>
</div>

<div class="sec">
<div class="sec-t">Standards Compliance</div>
<div class="std-grid">{sb}</div>
</div>

<div class="sec">
<div class="sec-t">Detailed Security Findings</div>
<div class="filters">
<input id="fs" type="search" placeholder="Search by ID, title, CWE, file...">
<select id="fv"><option value="">All Severities</option><option value="Critical">Critical</option><option value="High">High</option><option value="Medium">Medium</option><option value="Low">Low</option><option value="Informational">Info</option></select>
<select id="fc"><option value="">All Categories</option>{co}</select>
<button id="fr" type="button">Reset</button>
</div>
<p id="fc-count">{n} findings</p>
{cards or '<p style="text-align:center;padding:32px;color:var(--green)">&#10004; Clean scan. No findings.</p>'}
</div>

<div class="ft"><span>Generated by <b>CodeSentry</b> &mdash; AI-Powered Secure Code Review</span><span>By: <b>0xploitNinja</b></span></div>
</main>
<script>
(function(){{const s=document.getElementById('fs'),v=document.getElementById('fv'),c=document.getElementById('fc'),rb=document.getElementById('fr'),ct=document.getElementById('fc-count'),cards=document.querySelectorAll('.fc');function g(){{let q=(s.value||'').toLowerCase(),sv=v.value,ca=c.value,n=0;cards.forEach(d=>{{let ok=(!q||d.dataset.searchable.includes(q))&&(!sv||d.dataset.severity===sv)&&(!ca||d.dataset.category===ca);d.hidden=!ok;if(ok)n++}});ct.textContent=n+' finding'+(n!==1?'s':'')}}s.addEventListener('input',g);v.addEventListener('change',g);c.addEventListener('change',g);rb.addEventListener('click',()=>{{s.value='';v.value='';c.value='';g()}});}})();
</script>
</body>
</html>"""

    def generate(self, filename="codesentry_report.html"):
        h = self.generate_html()
        p = os.path.join(self.output_dir, filename)
        with open(p, "w", encoding="utf-8") as f: f.write(h)
        return p

    def generate_json(self, filename="codesentry_report.json"):
        r = self.result
        rpt = {"tool":"CodeSentry","version":"1.0.0","author":"0xploitNinja",
            "scan_metadata":{"target":r.target,"scan_date":r.scan_date,"scan_duration":r.scan_duration,"files_scanned":r.files_scanned,"lines_scanned":r.lines_scanned,"languages":r.languages_detected,"code_contexts":list(r.code_contexts),"repo_url":r.repo_url,"branch":r.branch,"commit_sha":r.commit_sha},
            "summary":{"risk_score":r.risk_score,"pass_rate":r.pass_rate,"total_findings":len(r.findings),"critical":r.critical_count,"high":r.high_count,"medium":r.medium_count,"low":r.low_count,"informational":r.info_count,"files_with_findings":r.files_with_findings},
            "findings":[{"id":f.finding_id,"name":f.rule.name,"severity":f.rule.severity,"confidence":f.confidence,"cwe":f.rule.cwe,"file":f.file_path,"line":f.line_number,"code":f.matched_code,"description":f.rule.description,"impact":f.rule.impact,"remediation":f.rule.remediation,"remediation_verification":f.rule.remediation_verification,"secure_example":f.rule.secure_example,"detection_source":f.detection_source,"standards":{"owasp_web":f.rule.standards.owasp_web,"owasp_mobile":f.rule.standards.owasp_mobile,"owasp_ai":f.rule.standards.owasp_ai,"asvs":f.rule.standards.asvs,"masvs":f.rule.standards.masvs,"aisvs":f.rule.standards.aisvs}} for f in r.findings]}
        p = os.path.join(self.output_dir, filename)
        with open(p, "w", encoding="utf-8") as f: json.dump(rpt, f, indent=2)
        return p
