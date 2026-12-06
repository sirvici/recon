#!/usr/bin/env bash
# ============================================================
#  webrecon-advanced.sh
#  Integrated recon pipeline + single-page HTML report.
#  Authorized use only. Run only against domains you own
#  or have explicit written permission to test.
# ============================================================
set -uo pipefail

# ---------- Colors & helpers ----------
RED='\033[0;31m'; GRN='\033[0;32m'; YEL='\033[1;33m'; CYN='\033[0;36m'; NC='\033[0m'
info() { echo -e "${CYN}[*]${NC} $*"; }
ok()   { echo -e "${GRN}[+]${NC} $*"; }
warn() { echo -e "${YEL}[!]${NC} $*"; }
err()  { echo -e "${RED}[-]${NC} $*"; }
die()  { err "$*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
need() { have "$1" || die "'$1' not found. See install hints."; }
ask() {
  local p="$1" d="${2:-N}" a prompt='(y/N)'
  [[ $d == Y ]] && prompt='(Y/n)'
  read -rp "$p $prompt: " a || return 1
  a=${a:-$d}
  [[ ${a,,} == y || ${a,,} == yes ]]
}

# ---------- Globals ----------
TARGET=""; ORIGIN_IP=""; RECONFTW_BIN=""
SCAN_TARGET=""; SCAN_URL=""; SQLURL=""; OUT=""

# ---------- Legal gate ----------
cat <<'EOF'
==================================================================
 LEGAL NOTICE
 This script performs ACTIVE scanning. Run ONLY against domains
 you own or have explicit written permission to test.
==================================================================
EOF
read -rp "Do you have explicit authorization to test the target? (yes/no): " AUTH
[[ "${AUTH,,}" == "yes" ]] || die "Authorization not confirmed. Exiting."

# ---------- Inputs ----------
read -rp "Target domain (e.g. example.com): " TARGET_RAW
[[ -n "$TARGET_RAW" ]] || die "No target provided."
TARGET="${TARGET_RAW#http://}"; TARGET="${TARGET#https://}"; TARGET="${TARGET%%/*}"
TARGET="${TARGET,,}"; TARGET="${TARGET%.}"
[[ $TARGET =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ &&
   $TARGET == *.* && $TARGET != *..* && ${#TARGET} -le 253 ]] ||
  die "Enter a domain name without a port or path."
IFS=. read -ra labels <<< "$TARGET"
for label in "${labels[@]}"; do
  [[ ${#label} -le 63 && $label != -* && $label != *- ]] ||
    die "Invalid domain label."
done

read -rp "Full URL with a parameter for SQLi testing (blank to skip): " SQLURL
SQLURL="${SQLURL:-}"
if [[ -n $SQLURL ]]; then
  python3 - "$SQLURL" "$TARGET" <<'PY' || die "SQLi URL must use HTTP(S), contain a query parameter, and match the target domain."
import sys
from urllib.parse import urlsplit, parse_qsl
url, domain = sys.argv[1:]
try:
    parsed = urlsplit(url)
    valid = (parsed.scheme in ('http', 'https') and
             parsed.hostname == domain and
             parsed.port in (None, 80, 443) and
             bool(parse_qsl(parsed.query, keep_blank_values=True)) and
             not parsed.username and not parsed.password)
except ValueError:
    valid = False
sys.exit(0 if valid else 1)
PY
fi

# ---------- Output dir ----------
STAMP=$(date +%Y%m%d-%H%M%S)
OUT="recon-$(echo -n "$TARGET" | tr -c 'A-Za-z0-9._-' '_')-$STAMP"
mkdir -p "$OUT" || die "Cannot create output directory: $OUT"
LOG="$OUT/run.log"
exec > >(tee -a "$LOG") 2>&1
ok "Results directory: $OUT"

# ---------- Dependency probe ----------
info "Checking available tools…"
declare -A HAS
for t in nmap nikto curl wapiti sqlmap gobuster ffuf feroxbuster \
         subfinder amass nuclei dalfox docker snitch unwaf origindive cloudkill; do
  if have "$t"; then HAS[$t]=1; else HAS[$t]=0; fi
done
for p in "./reconftw.sh" "$HOME/reconftw/reconftw.sh" "/opt/reconftw/reconftw.sh" "$HOME/reconFTW/reconftw.sh"; do
  [[ -x "$p" ]] && RECONFTW_BIN="$p" && break
done
HAS[reconFTW]=$([[ -n "$RECONFTW_BIN" ]] && echo 1 || echo 0)

for t in curl python3; do need "$t"; done
[[ "${HAS[snitch]:-0}"     -eq 0 ]] && warn "snitch not found."
[[ "${HAS[reconFTW]:-0}"   -eq 0 ]] && warn "reconFTW not found."
[[ "${HAS[cloudkill]:-0}"  -eq 0 && "${HAS[unwaf]:-0}" -eq 0 && "${HAS[origindive]:-0}" -eq 0 ]] && warn "No origin-discovery tool."
[[ "${HAS[nuclei]:-0}"     -eq 0 ]] && warn "nuclei not found."

# ---------- Scheme detection ----------
SCHEME="https"
curl -skI --max-time 10 "https://$TARGET" >/dev/null 2>&1 || SCHEME="http"
BASE_URL="$SCHEME://$TARGET"
SCAN_TARGET="$TARGET"; SCAN_URL="$BASE_URL"
info "Target base URL: $BASE_URL"

# ============================================================
# PHASE 0 — Origin discovery
# ============================================================
if ask "Collect candidate origin IPs?" "N"; then
  info "PHASE 0 — Origin discovery"
  if [[ "${HAS[cloudkill]:-0}" -eq 1 ]]; then
    info "  → cloudkill (passive)"
    cloudkill scan "$TARGET" --profile pentester -f json -o "$OUT/cloudkill.json" 2>&1 \
      | tee "$OUT/cloudkill.log" || warn "  cloudkill passive failed"
    if ask "  → re-run cloudkill with --active?" "N"; then
      cloudkill scan "$TARGET" --profile pentester --active -f json -o "$OUT/cloudkill.json" 2>&1 \
        | tee -a "$OUT/cloudkill.log" || warn "  cloudkill active failed"
    fi
  fi
  [[ "${HAS[unwaf]:-0}" -eq 1 ]] && { info "  → unwaf"; unwaf -d "$TARGET" 2>&1 | tee "$OUT/unwaf.txt" || warn "  unwaf failed"; }
  [[ "${HAS[origindive]:-0}" -eq 1 ]] && { info "  → origindive"; origindive -d "$TARGET" --skip-waf -o "$OUT/origindive.txt" 2>&1 | tee "$OUT/origindive.log" || warn "  origindive failed"; }

  if [[ -f "$OUT/cloudkill.json" ]]; then
    ORIGIN_IP=$(python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    c = d.get("candidates") or d.get("results") or d.get("ips") or []
    if isinstance(c, dict): c = list(c.values())
    if c:
        def s(x): return x.get("confidence", x.get("score", 0)) or 0 if isinstance(x, dict) else 0
        try: c.sort(key=s, reverse=True)
        except Exception: pass
        f = c[0]
        v = f.get("ip") if isinstance(f, dict) else f
        if v: print(v)
except Exception: pass
' "$OUT/cloudkill.json" 2>/dev/null || true)
  fi
  if [[ -z "$ORIGIN_IP" ]]; then
    ORIGIN_IP=$(grep -hoE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$OUT/unwaf.txt" "$OUT/origindive.txt" 2>/dev/null \
                | grep -vE '^(1\.1\.1\.1|8\.8\.8\.8|8\.8\.4\.4|127\.|0\.0\.0\.0)' | sort -u | head -1 || true)
  fi
  if [[ -n "$ORIGIN_IP" ]]; then
    ok "Candidate origin IP: $ORIGIN_IP (reported only; scans remain on $TARGET)"
  else
    warn "No confident origin IP."
  fi
fi
info "Effective scan target: $SCAN_TARGET"

# ============================================================
# ENGINE SELECTION
# ============================================================
echo
echo "  1) snitch    2) reconFTW    3) Classic"
read -rp "Engine [1/2/3, default 1]: " ENGINE
ENGINE="${ENGINE:-1}"

if [[ "$ENGINE" == "1" ]]; then
  if [[ "${HAS[snitch]:-0}" -eq 0 ]]; then warn "snitch missing — Classic."; ENGINE=3
  else
    info "PHASE 1 — snitch"
    SNITCH_FLAGS=()
    ask "  --full-ports?" "N" && SNITCH_FLAGS+=(--full-ports)
    ask "  --sqli?"       "N" && SNITCH_FLAGS+=(--sqli)
    ask "  --enum-only?"  "N" && SNITCH_FLAGS+=(--enum-only)
    snitch scan "$SCAN_TARGET" --project "$OUT/snitch" ${SNITCH_FLAGS[@]+"${SNITCH_FLAGS[@]}"} \
      || warn "  snitch errors"
  fi
fi

if [[ "$ENGINE" == "2" ]]; then
  if [[ -z "$RECONFTW_BIN" ]]; then warn "reconFTW missing — Classic."; ENGINE=3
  else
    info "PHASE 1 — reconFTW"
    read -rp "  Mode [-r/-a/-z, default -r]: " RF_MODE; RF_MODE="${RF_MODE:--r}"
    [[ $RF_MODE == -r || $RF_MODE == -a || $RF_MODE == -z ]] || die "Invalid reconFTW mode."
    [[ "$RF_MODE" == "-a" ]] && { warn "Active attacks."; ask "  Confirm?" "N" || RF_MODE="-r"; }
    "$RECONFTW_BIN" -d "$SCAN_TARGET" "$RF_MODE" || warn "  reconFTW errors"
  fi
fi

if [[ "$ENGINE" == "3" ]]; then
  info "PHASE 1 — Classic"
  [[ "${HAS[nmap]:-0}" -eq 1 ]] && { info "  → nmap"; nmap -sT -sV -T2 --top-ports 1000 --max-retries 1 --host-timeout 15m -oN "$OUT/nmap.txt" "$SCAN_TARGET" || warn "  nmap errors"; }
  [[ "${HAS[nikto]:-0}" -eq 1 ]] && { info "  → nikto"; nikto -h "$SCAN_URL" -Tuning 1234b9a -Pause 1 -maxtime 20m -o "$OUT/nikto.htm" -Format htm || warn "  nikto errors"; }
  [[ "${HAS[wapiti]:-0}" -eq 1 ]] && { info "  → wapiti"; wapiti -u "$SCAN_URL" -f html -o "$OUT/wapiti" --flush-session || warn "  wapiti errors"; }
  [[ "${HAS[nuclei]:-0}" -eq 1 ]] && { info "  → nuclei"; nuclei -u "$SCAN_URL" -severity critical,high,medium -rl 5 -c 2 -o "$OUT/nuclei.txt" -silent || warn "  nuclei errors"; }
  [[ -n "$SQLURL" && "${HAS[dalfox]:-0}" -eq 1 ]] && ask "  → dalfox?" "N" && { info "  → dalfox"; dalfox scan "$SQLURL" --output "$OUT/dalfox.txt" --silence || warn "  dalfox errors"; }
  [[ -n "$SQLURL" && "${HAS[sqlmap]:-0}" -eq 1 ]] && ask "  → sqlmap?" "N" && { info "  → sqlmap"; sqlmap -u "$SQLURL" --batch --level=1 --risk=1 --output-dir="$OUT/sqlmap" --flush-session || warn "  sqlmap errors"; }
fi

# ============================================================
# GENERATE SINGLE-PAGE HTML REPORT
# ============================================================
info "Generating HTML report…"
cat > "$OUT/.report-gen.py" <<'PYEOF'
import sys, os, json, re, html, datetime
from pathlib import Path

out_dir = Path(sys.argv[1])
report_path = out_dir / "report.html"

def read(p, default=""):
    try: return Path(p).read_text(errors="ignore")
    except Exception: return default

def strip_html(s): return re.sub(r'<[^>]+>', '', s or '')

target = out_dir.name
m = re.match(r'recon-(.+)-(\d{8}-\d{6})$', target)
target = m.group(1) if m else target

# --- Collect ---
origin_data = []
ck = read(out_dir / "cloudkill.json")
if ck:
    try:
        d = json.loads(ck)
        c = d.get("candidates") or d.get("results") or d.get("ips") or []
        if isinstance(c, dict): c = list(c.values())
        for x in c[:10]:
            if isinstance(x, dict):
                origin_data.append({"ip": x.get("ip",""), "conf": x.get("confidence", x.get("score",""))})
            else:
                origin_data.append({"ip": str(x), "conf": ""})
    except Exception: pass

nuclei = []
for line in read(out_dir / "nuclei.txt").splitlines():
    line = line.strip()
    if not line: continue
    mm = re.match(r'\[([^\]]+)\]\s*\[([^\]]+)\]\s*(.*)', line)
    if mm:
        nuclei.append({"tpl": mm.group(1), "sev": mm.group(2), "url": mm.group(3)})
    else:
        nuclei.append({"tpl": line, "sev": "?", "url": ""})

ports = []
for line in read(out_dir / "nmap.txt").splitlines():
    mm = re.match(r'(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)\s*(.*)', line)
    if mm:
        ports.append({"port": mm.group(1), "proto": mm.group(2), "svc": mm.group(4), "ver": mm.group(5).strip()})

nikto_items = [l.strip().lstrip("+ ").strip()
               for l in strip_html(read(out_dir / "nikto.htm")).splitlines()
               if l.strip().startswith("+")]

wapiti_reports = sorted((out_dir / "wapiti").rglob("*.html")) if (out_dir / "wapiti").is_dir() else []

sqlmap_hits = []
for root, _, files in os.walk(out_dir / "sqlmap"):
    for f in files:
        if f == "log":
            for line in read(Path(root) / f).splitlines():
                if any(k in line for k in ("Parameter:", "Type:", "injectable", "vulnerable")):
                    sqlmap_hits.append(line.strip())

files = sorted(str(p.relative_to(out_dir)) for p in out_dir.rglob("*")
               if p.is_file() and p.name != "report.html" and not p.name.startswith(".report-gen"))

sev = {}
for n in nuclei: sev[n["sev"].lower()] = sev.get(n["sev"].lower(), 0) + 1
SEV_COLORS = {"critical":"#c00","high":"#e55","medium":"#f80","low":"#fb0","info":"#9bf","?":"#aaa"}
def col(s): return SEV_COLORS.get(s.lower(), "#888")
def esc(x): return html.escape(str(x))

phases_run = []
for check, label in [
    (out_dir/"cloudkill.json", "Origin discovery"),
    (out_dir/"nmap.txt", "Port scan"),
    (out_dir/"nikto.htm", "Nikto"),
    (out_dir/"wapiti", "Wapiti"),
    (out_dir/"nuclei.txt", "Nuclei"),
    (out_dir/"snitch", "Snitch"),
    (out_dir/"sqlmap", "sqlmap"),
    (out_dir/"dalfox.txt", "Dalfox"),
]:
    if check.exists(): phases_run.append(label)

html_out = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Recon Report — {esc(target)}</title>
<style>
*{{box-sizing:border-box}}
body{{font-family:-apple-system,system-ui,'Segoe UI',Roboto,sans-serif;margin:0;background:#f5f5f5;color:#222}}
header{{background:linear-gradient(135deg,#2a2a3a,#1a1a2a);color:#fff;padding:32px}}
header h1{{margin:0 0 8px;font-size:26px}}
header .meta{{opacity:.75;font-size:13px}}
main{{max-width:1200px;margin:24px auto;padding:0 16px}}
.card{{background:#fff;border-radius:10px;padding:22px;margin-bottom:18px;box-shadow:0 1px 4px rgba(0,0,0,.08)}}
.card h2{{margin-top:0;padding-bottom:8px;border-bottom:2px solid #eee;font-size:19px}}
.card h3{{font-size:15px;margin:18px 0 8px;color:#444}}
.badge{{display:inline-block;padding:2px 8px;border-radius:12px;color:#fff;font-size:11px;font-weight:600;margin:0 4px 4px 0}}
table{{width:100%;border-collapse:collapse;margin:8px 0;font-size:13px}}
th,td{{padding:8px 10px;text-align:left;border-bottom:1px solid #eee;vertical-align:top}}
th{{background:#fafafa;font-weight:600;color:#555}}
code{{background:#f0f0f0;padding:1px 6px;border-radius:4px;font-size:12px;word-break:break-all}}
ul{{margin:6px 0;padding-left:20px}} li{{margin:4px 0}}
.summary{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:8px}}
.stat{{background:#f8f8f8;padding:14px;border-radius:8px;text-align:center}}
.stat .n{{font-size:26px;font-weight:700;line-height:1.1}}
.stat .l{{font-size:11px;color:#666;text-transform:uppercase;letter-spacing:.5px}}
.empty{{color:#888;font-style:italic;margin:6px 0}}
.note{{background:#fff8e1;border-left:4px solid #f0b400;padding:12px 14px;border-radius:4px;margin:10px 0;font-size:13px}}
.files a{{color:#06c;text-decoration:none}} .files a:hover{{text-decoration:underline}}
footer{{text-align:center;padding:24px;color:#888;font-size:12px}}
</style></head><body>
<header><h1>Recon Report — {esc(target)}</h1>
<div class="meta">Generated {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · Folder <code>{esc(out_dir.name)}</code> · Phases run: {', '.join(phases_run) or 'none'}</div></header>
<main>
<section class="card"><h2>Executive Summary</h2><div class="summary">
<div class="stat"><div class="n">{len(origin_data)}</div><div class="l">Origin IPs</div></div>
<div class="stat"><div class="n">{len(ports)}</div><div class="l">Open Ports</div></div>
<div class="stat"><div class="n">{len(nuclei)}</div><div class="l">Nuclei Hits</div></div>
<div class="stat"><div class="n">{len(nikto_items)}</div><div class="l">Nikto Items</div></div>
<div class="stat"><div class="n">{len(sqlmap_hits)}</div><div class="l">SQLi Signals</div></div>
</div>
"""
if sev:
    html_out += '<h3>Nuclei by severity</h3>'
    for s, c in sorted(sev.items(), key=lambda x: -x[1]):
        html_out += f'<span class="badge" style="background:{col(s)}">{esc(s)}: {c}</span>'
html_out += '</section>'

# Origin
html_out += '<section class="card"><h2>Candidate Origin IPs</h2>'
if origin_data:
    html_out += '<table><tr><th>IP</th><th>Confidence</th></tr>'
    for o in origin_data:
        html_out += f'<tr><td><code>{esc(o["ip"])}</code></td><td>{esc(o["conf"])}</td></tr>'
    html_out += '</table>'
    html_out += '<div class="note">Candidates are informational. Verify ownership and scope before any direct testing.</div>'
else:
    html_out += '<p class="empty">No origin IP candidate recorded.</p>'
html_out += '</section>'

# Ports
html_out += '<section class="card"><h2>Open Ports (Nmap)</h2>'
if ports:
    html_out += '<table><tr><th>Port</th><th>Service</th><th>Version</th></tr>'
    for p in ports:
        html_out += f'<tr><td><code>{p["port"]}/{p["proto"]}</code></td><td>{esc(p["svc"])}</td><td>{esc(p["ver"])}</td></tr>'
    html_out += '</table>'
else:
    html_out += '<p class="empty">No nmap output.</p>'
html_out += '</section>'

# Nuclei
html_out += '<section class="card"><h2>Nuclei — CVEs &amp; Misconfigurations</h2>'
if nuclei:
    html_out += '<table><tr><th>Severity</th><th>Template</th><th>URL</th></tr>'
    for n in nuclei:
        html_out += f'<tr><td><span class="badge" style="background:{col(n["sev"])}">{esc(n["sev"])}</span></td><td>{esc(n["tpl"])}</td><td><code>{esc(n["url"])}</code></td></tr>'
    html_out += '</table>'
else:
    html_out += '<p class="empty">No Nuclei results recorded.</p>'
html_out += '</section>'

# Nikto
html_out += '<section class="card"><h2>Nikto — Web Server Findings</h2>'
if nikto_items:
    html_out += '<ul>'
    for it in nikto_items[:80]: html_out += f'<li>{esc(it)}</li>'
    html_out += '</ul>'
    if len(nikto_items) > 80:
        html_out += f'<p class="empty">… {len(nikto_items)-80} more (see nikto.htm)</p>'
else:
    html_out += '<p class="empty">No Nikto items parsed; check the raw report if present.</p>'
html_out += '</section>'

# Wapiti
html_out += '<section class="card"><h2>Wapiti Reports</h2>'
if wapiti_reports:
    html_out += '<ul>'
    for report in wapiti_reports[:40]:
        name = str(report.relative_to(out_dir))
        html_out += f'<li><a href="{esc(name)}">{esc(name)}</a></li>'
    html_out += '</ul>'
else:
    html_out += '<p class="empty">No Wapiti HTML report recorded.</p>'
html_out += '</section>'

# SQLi
html_out += '<section class="card"><h2>SQL Injection (sqlmap)</h2>'
if sqlmap_hits:
    html_out += '<ul>'
    for it in sqlmap_hits: html_out += f'<li><code>{esc(it)}</code></li>'
    html_out += '</ul>'
    html_out += '<div class="note">Confirmed injection points are critical. Do NOT exploit further without written authorization.</div>'
else:
    html_out += '<p class="empty">No sqlmap signals recorded.</p>'
html_out += '</section>'

# Files
html_out += '<section class="card"><h2>Raw Files</h2><div class="files"><ul>'
for f in files: html_out += f'<li><a href="{esc(f)}">{esc(f)}</a></li>'
html_out += '</ul></div></section>'

html_out += f"""
</main>
<footer>Generated by webrecon-advanced.sh · <strong>Authorized use only</strong> · Ref {esc(out_dir.name)}</footer>
</body></html>"""
report_path.write_text(html_out)
print(f"Report: {report_path}")
PYEOF

python3 "$OUT/.report-gen.py" "$OUT" || warn "Report generation failed"
rm -f "$OUT/.report-gen.py"

# ============================================================
# SUMMARY
# ============================================================
echo
ok "=== Scan complete ==="
echo "  Output: $OUT"
echo "  Report: $OUT/report.html"
echo
if [[ -f "$OUT/report.html" ]]; then
  ok "Open with: firefox $OUT/report.html"
fi
warn "Exploitation requires separate written authorization."
