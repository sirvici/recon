#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: domain-recon.sh --domain example.com [--mode narrow|wide] [--out DIR] [--max-hosts N] [--ports] [--shodan]

Run only against domains you are authorized to assess.
  narrow  DNS, HTTP(S), TLS, and optional httpx for the supplied domain (default)
  wide    Also discover subdomains with crt.sh, Subfinder, Amass, and Assetfinder
  --ports  Run a bounded Nmap TCP top-100-port check on each selected host
  --shodan Query Shodan's domain API (prompts for SHODAN_API_KEY if needed)

Requires: bash, curl, openssl, timeout; wide mode also requires jq.
Optional: dig (full DNS records), httpx (ProjectDiscovery), subfinder, amass,
          assetfinder, nmap. Without dig, getent provides address lookups.
Shodan results are saved as shodan.json; wide mode also considers its subdomains.
EOF
}

domain='' mode='narrow' out='' max_hosts=50 scan_ports=false use_shodan=false
while (($#)); do
  case "$1" in
    --domain|--mode|--out|--max-hosts)
      (($# >= 2)) || { usage >&2; exit 2; }
      case "$1" in
        --domain) domain=$2 ;;
        --mode) mode=$2 ;;
        --out) out=$2 ;;
        --max-hosts) max_hosts=$2 ;;
      esac
      shift 2 ;;
    -h|--help) usage; exit 0 ;;
    --ports) scan_ports=true; shift ;;
    --shodan) use_shodan=true; shift ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

domain=${domain,,}
domain=${domain%.}
if [[ ! $domain =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ||
      $domain != *.* || $domain == *..* || ${#domain} -gt 253 ]]; then
  printf 'Invalid domain: %s\n' "$domain" >&2; exit 2
fi
IFS=. read -ra labels <<< "$domain"
for label in "${labels[@]}"; do
  if ((${#label} > 63)) || [[ $label == -* || $label == *- ]]; then
    printf 'Invalid domain label: %s\n' "$label" >&2; exit 2
  fi
done
[[ $mode == narrow || $mode == wide ]] || { printf 'Mode must be narrow or wide\n' >&2; exit 2; }
[[ $max_hosts =~ ^[1-9][0-9]*$ ]] && ((max_hosts <= 500)) || {
  printf 'max-hosts must be between 1 and 500\n' >&2; exit 2;
}
for cmd in curl openssl timeout; do
  command -v "$cmd" >/dev/null || { printf 'Missing command: %s\n' "$cmd" >&2; exit 1; }
done
if [[ $mode == wide || $use_shodan == true ]]; then
  command -v jq >/dev/null || { printf 'Wide mode and Shodan need jq\n' >&2; exit 1; }
fi
if [[ $use_shodan == true ]]; then
  if [[ -z ${SHODAN_API_KEY:-} ]]; then
    if [[ ! -t 0 ]]; then
      printf 'Set SHODAN_API_KEY or run interactively to enter it\n' >&2; exit 2
    fi
    read -r -s -p 'Shodan API key: ' SHODAN_API_KEY
    printf '\n' >&2
  fi
  if [[ ! ${SHODAN_API_KEY:-} =~ ^[A-Za-z0-9]+$ || ${#SHODAN_API_KEY} -gt 128 ]]; then
    printf 'Invalid Shodan API key format\n' >&2; exit 2
  fi
fi

out=${out:-"recon-${domain}-$(date -u +%Y%m%dT%H%M%SZ)"}
mkdir -p -- "$out"
out=$(cd -- "$out" && pwd)
printf 'domain=%s\nmode=%s\nutc=%s\nmax_hosts=%s\n' \
  "$domain" "$mode" "$(date -u +%FT%TZ)" "$max_hosts" > "$out/overview.txt"
printf 'host\tscheme\tstatus\tremote_ip\tredirect\n' > "$out/http.tsv"
: > "$out/dns.txt"
: > "$out/tls.txt"
printf '%s\n' "$domain" > "$out/hosts.txt"
raw_hosts=$(mktemp)
cleanup() {
  rm -f -- "$raw_hosts"
  [[ -z ${ct_json:-} ]] || rm -f -- "$ct_json"
}
trap cleanup EXIT
: > "$raw_hosts"

if [[ $use_shodan == true ]]; then
  # Feed the URL through curl's config on stdin so the API key is not in argv.
  if printf 'url = "https://api.shodan.io/dns/domain/%s?key=%s"\n' \
      "$domain" "$SHODAN_API_KEY" | \
      curl --silent --fail --proto '=https' --connect-timeout 5 --max-time 20 \
        --config - -o "$out/shodan.json" && \
      jq -e '.subdomains | type == "array"' "$out/shodan.json" >/dev/null 2>&1; then
    if [[ $mode == wide ]]; then
      jq -r --arg domain "$domain" '.subdomains[] | . + "." + $domain' \
        "$out/shodan.json" >> "$raw_hosts"
    fi
    printf 'shodan=complete\n' >> "$out/overview.txt"
  else
    rm -f -- "$out/shodan.json"
    printf 'Shodan lookup failed; check the API key or account access\n' >&2
    printf 'shodan=failed\n' >> "$out/overview.txt"
  fi
fi

if [[ $mode == wide ]]; then
  ct_json=$(mktemp)
  if curl --silent --show-error --fail --connect-timeout 5 --max-time 25 \
      --proto '=https' --get --data-urlencode "q=%.${domain}" \
      --data-urlencode 'output=json' 'https://crt.sh/' -o "$ct_json"; then
    jq -r '.[].name_value? // empty' "$ct_json" 2>/dev/null >> "$raw_hosts" || \
      printf 'crt.sh returned invalid JSON\n' >&2
  else
    printf 'crt.sh unavailable; wide discovery incomplete\n' >&2
    printf 'discovery=crt.sh unavailable\n' >> "$out/overview.txt"
  fi
  if command -v subfinder >/dev/null; then
    timeout 120 subfinder -silent -d "$domain" >> "$raw_hosts" 2>> "$out/tools.log" || true
  fi
  if command -v amass >/dev/null; then
    timeout 120 amass enum -passive -d "$domain" >> "$raw_hosts" 2>> "$out/tools.log" || true
  fi
  if command -v assetfinder >/dev/null; then
    timeout 120 assetfinder --subs-only "$domain" >> "$raw_hosts" 2>> "$out/tools.log" || true
  fi
  # Filter all third-party results to the exact domain suffix before probing.
  while IFS= read -r name; do
    name=${name,,}
    name=${name#\*.}
    name=${name%.}
    [[ $name == *".$domain" ]] || continue
    [[ $name =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ && $name != *..* ]] || continue
    printf '%s\n' "$name"
  done < "$raw_hosts" | sort -u | \
    awk -v limit="$((max_hosts - 1))" 'NR <= limit' >> "$out/hosts.txt"
fi

if command -v httpx >/dev/null && httpx -h 2>&1 | grep -q -- '-status-code'; then
  timeout 180 httpx -l "$out/hosts.txt" -json -status-code -title -tech-detect \
    -t 2 -rl 2 -timeout 5 -silent > "$out/httpx.jsonl" 2>> "$out/tools.log" || true
fi

resolve_addresses() {
  if command -v dig >/dev/null; then
    { dig +time=2 +tries=1 +short "$1" A
      dig +time=2 +tries=1 +short "$1" AAAA; } 2>/dev/null || true
  else
    getent ahosts "$1" 2>/dev/null | awk '{print $1}' | sort -u || true
  fi
}

checked=0
while IFS= read -r host; do
  # Check only hosts under the supplied domain. No redirects are followed.
  [[ $host == "$domain" || $host == *".$domain" ]] || continue
  ((checked+=1))
  printf '\n[%s]\n' "$host" >> "$out/dns.txt"
  if command -v dig >/dev/null; then
    for record in A AAAA MX NS TXT CAA; do
      answers=$(dig +time=2 +tries=1 +short "$host" "$record" 2>/dev/null || true)
      [[ -n $answers ]] && printf '%s: %s\n' "$record" "$answers" >> "$out/dns.txt"
    done
  fi
  # Web and TLS probes only run for hosts with address records.
  addresses=$(resolve_addresses "$host")
  if ! command -v dig >/dev/null && [[ -n $addresses ]]; then
    printf 'Addresses: %s\n' "$addresses" >> "$out/dns.txt"
  fi
  [[ -n $addresses ]] || continue
  for scheme in http https; do
    result=$(curl --silent --show-error --output /dev/null \
      --connect-timeout 3 --max-time 8 --max-redirs 0 \
      --write-out '%{http_code}\t%{remote_ip}\t%{redirect_url}' \
      "$scheme://$host/" 2>/dev/null) || result='error\t\t'
    printf '%s\t%s\t%b\n' "$host" "$scheme" "$result" >> "$out/http.tsv"
  done
  cert=$(timeout 8 openssl s_client -connect "$host:443" -servername "$host" \
    </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates 2>/dev/null) || cert='unavailable'
  printf '\n[%s]\n%s\n' "$host" "$cert" >> "$out/tls.txt"
  if [[ $scan_ports == true ]]; then
    if command -v nmap >/dev/null; then
      timeout 90 nmap -sT -Pn -T2 --top-ports 100 --max-retries 1 \
        --host-timeout 60s --open "$host" >> "$out/nmap.txt" 2>> "$out/tools.log" || true
    else
      printf 'nmap missing; skipped port check for %s\n' "$host" >> "$out/tools.log"
    fi
  fi
done < "$out/hosts.txt"

printf 'checked_hosts=%s\n' "$checked" >> "$out/overview.txt"
printf 'Saved results to %s\n' "$out"
