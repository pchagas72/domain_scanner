# Domain Scanner

**Domain Scanner** is a command-line tool for analyzing domains.  
It performs WHOIS and IP lookups, collects DNS and TLS details, fingerprints the web stack, checks common ports, discovers subdomains, and searches for email addresses.

Each successful scan adds a short **What this means** note for the results a security class usually writes up: certificate lifetime, SPF, DMARC, null MX, and open ports that are not ordinary web ports.

---

## Features

- **WHOIS and IP Lookup**  
  Retrieves domain owner, registrar, creation/expiration dates, and geolocation for name servers using `whoisdomain` and `ipinfo.io`. WHOIS needs the system `whois` command on `PATH`.

- **DNS Records**  
  Queries A, AAAA, MX, TXT, NS, CNAME, and `_dmarc` records. Notes explain SPF, DMARC, and a null MX.

- **SSL Certificate Scan**  
  Extracts certificate subject, issuer, and validity, and reports whether the certificate is expired or close to expiring.

- **Web Technology Scan**  
  Fetches the homepage and matches common server, CMS, and framework signatures.

- **Common Port Scan**  
  Checks a short list of common TCP ports and points out services that are unusual on a public host. Each connection times out instead of waiting forever.

- **Subdomain Scan**  
  Finds subdomains using a wordlist with multi-threaded scanning. The bundled wordlist is large, so pass `-w` for a short demo.

- **Email Search (Hunter.io)**  
  Queries the [Hunter.io](https://hunter.io/) API to find email addresses associated with the target domain. A missing API key skips this scan and does not fail the run.

---

## Installation

Clone the repository and install dependencies:

```bash
git clone https://github.com/yourusername/domain-scanner.git
cd domain-scanner
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

WHOIS lookups also need the system `whois` client:

```bash
# Debian/Ubuntu
sudo apt install whois

# Arch
sudo pacman -S whois
```

---

## Usage

Run the tool with a domain:

```bash
python main.py <domain>
```

This runs **all available scans** by default. The process exits with status 1 if any requested scan cannot complete. A skipped Hunter lookup, an empty port list, or a domain with no TXT records is still a successful scan.

### Run Specific Scans

```bash
python main.py example.com --whois --ssl --dns
```

Available options:

- `--whois` → Perform WHOIS and IP lookup
- `--dns` → Query DNS records, including DMARC
- `--ssl` → Scan the TLS certificate
- `--tech` → Fingerprint the web stack
- `--ports` → Scan common TCP ports
- `--subdomains` → Run a subdomain scan
- `--hunter` → Search for emails via Hunter.io
- `--scan-subdomains` → Also run the tech and port scans on every discovered name. This implies `--subdomains`.

### Extra Options

- `-w, --wordlist` → Custom wordlist for the subdomain scan
- `-t, --threads` → Threads for the subdomain scan (default: 50)
- `--sub-threads` → Threads for the follow-up tech and port scans (default: 20)
- `--ipinfo-key` → API key for [ipinfo.io](https://ipinfo.io)
- `--hunter-key` → API key for [hunter.io](https://hunter.io)
- `--config` → Path to a `.env` configuration file
- `--output` → Save the text report to a file. Each run replaces the file.
- `--json` → Export results to JSON. Technology names are written as a list. Optionally pass a filename; the default is `<domain>_output.json`.

Example:

```bash
python main.py example.com --dns --ssl --tech --ports --json results.json
python main.py example.com --subdomains -w wordlist.txt -t 100 --output results.txt
```

Paths in `--wordlist`, `--config`, and the env file are relative to the working directory.

---

## Configuration

You can configure the tool via a `.env` file.  
A sample is provided at `config/config.env.example`.

Available keys:

```ini
IPINFO_API_KEY=your_ipinfo_key_here
HUNTER_API_KEY=your_hunter_key_here
WORDLIST_PATH=config/subdomains.txt
THREADS=50
```

Pass it with `--config config/config.env.example`.

---

## Project Structure

```
.
├── main.py                # Entry point
├── scanners/              # DNS, WHOIS, SSL, tech, ports, subdomains, Hunter
├── utils/                 # Logging, config, and name resolution
├── config/                # Sample configuration and the subdomain wordlist
└── README.md
```

---

## License

This project is licensed under the MIT License.

---

## Roadmap / Future Work

- [x] Add DNS records scan (MX, TXT, A, CNAME), including DMARC.
- [ ] Support asynchronous subdomain scanning for performance.
- [ ] Add Shodan integration for host intelligence.
- [x] Export results to JSON.

---

## Contributing

Pull requests are welcome!  
For major changes, please open an issue first to discuss what you would like to change.

---

## Disclaimer

This tool is for **educational and security research purposes only**.  
Do not use it on domains you do not own or have permission to test.
