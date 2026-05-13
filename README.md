# Cyber Recon Map

Cyber Recon Map is a passive OSINT recon tool for domains. It collects public DNS, HTTP, security-header, tracker, technology and certificate-transparency signals, then turns them into an interactive HTML graph plus a JSON report.

It is designed for portfolio-friendly, ethical reconnaissance: no port scanning, no brute force, no fuzzing and no exploit attempts.

## Features

- Domain normalization from a domain or URL.
- DNS records through Cloudflare DNS-over-HTTPS: A, AAAA, MX, TXT, NS, CNAME, SOA and CAA.
- Certificate Transparency subdomain discovery through `crt.sh`.
- Passive subdomain IP resolution.
- HTTP/HTTPS profile with manual redirect chain.
- Security-header checks for HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy.
- Cookie hardening hints for Secure, HttpOnly and SameSite.
- Technology hints from headers, meta tags and HTML signatures.
- Tracker detection for common analytics/marketing scripts.
- Risk score and prioritized findings.
- Self-contained interactive HTML recon map.
- Machine-readable JSON report.

## Run

```powershell
cargo run --release -- example.com
```

Reports are written to:

```text
reports/example-com-recon.html
reports/example-com-recon.json
```

## Options

```powershell
cargo run --release -- example.com --subdomain-limit 80
cargo run --release -- https://example.com --out reports/example.html --json reports/example.json
cargo run --release -- example.com --no-crtsh
cargo run --release -- example.com --no-http
```

## Build

```powershell
cargo build --release
```

The release executable is created at `target/release/cyber-recon-map.exe`.

## Safety

Use this only on domains you own, have permission to assess, or are allowed to inspect through public passive sources. The tool intentionally avoids intrusive checks.
