# Domain recon

A bounded Bash script for reconnaissance of a domain you are authorized to assess.

## Run

```bash
chmod +x domain-recon.sh
./domain-recon.sh --domain example.com --mode narrow
./domain-recon.sh --domain example.com --mode wide --max-hosts 50
./domain-recon.sh --domain example.com --mode wide --shodan
```

`narrow` checks the supplied domain. `wide` also collects subdomains from crt.sh and, when installed, Subfinder, Amass, and Assetfinder. Discovered names are filtered to the supplied domain before probing. The default cap is 50 hosts.

Add `--ports` for a bounded Nmap TCP top-100-port check if port scanning is in scope. The script does not follow HTTP redirects.

`--shodan` queries Shodan's domain API. It prompts for `SHODAN_API_KEY` if the variable is unset. Keep your key out of the script and repository.

Requires Bash, curl, OpenSSL, and timeout. Wide mode and Shodan require jq. Optional tools: dig (full DNS records; otherwise getent is used for addresses), ProjectDiscovery httpx, Subfinder, Amass, Assetfinder, and Nmap.

Results are written to a timestamped `recon-*` directory by default. Use `--out DIR` to choose another location. Output includes `overview.txt`, `hosts.txt`, `dns.txt`, `http.tsv`, and `tls.txt`; optional tool results are saved alongside them.
