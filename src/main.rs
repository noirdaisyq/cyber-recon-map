use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Utc};
use clap::Parser;
use regex::Regex;
use reqwest::Client;
use reqwest::header::{ACCEPT, LOCATION, SET_COOKIE};
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use url::Url;

const APP_USER_AGENT: &str = "CyberReconMap/0.1 passive-osint";
const DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";
const DEFAULT_SUBDOMAIN_LIMIT: usize = 45;

#[derive(Parser, Debug)]
#[command(
    name = "cyber-recon-map",
    version,
    about = "Passive OSINT recon graph generator for domains"
)]
struct Cli {
    /// Domain or URL to inspect, for example example.com or https://example.com
    target: String,

    /// HTML report path. Defaults to reports/<domain>-recon.html
    #[arg(short, long)]
    out: Option<PathBuf>,

    /// JSON report path. Defaults to reports/<domain>-recon.json
    #[arg(long)]
    json: Option<PathBuf>,

    /// Maximum certificate-transparency subdomains to resolve
    #[arg(long, default_value_t = DEFAULT_SUBDOMAIN_LIMIT)]
    subdomain_limit: usize,

    /// Request timeout in seconds
    #[arg(long, default_value_t = 14)]
    timeout: u64,

    /// Skip crt.sh subdomain discovery
    #[arg(long)]
    no_crtsh: bool,

    /// Skip HTTP profile collection
    #[arg(long)]
    no_http: bool,
}

#[derive(Debug, Clone)]
struct ScanConfig {
    subdomain_limit: usize,
    include_crtsh: bool,
    include_http: bool,
}

#[derive(Debug, Serialize)]
struct ReconReport {
    target: String,
    generated_at: DateTime<Utc>,
    summary: Summary,
    dns: DnsReport,
    http: Option<HttpProfile>,
    subdomains: Vec<SubdomainEntry>,
    findings: Vec<Finding>,
    graph: Graph,
    notes: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
struct Summary {
    risk_score: u8,
    risk_label: String,
    dns_records: usize,
    subdomains: usize,
    technologies: usize,
    trackers: usize,
    security_headers_present: usize,
    security_headers_missing: usize,
}

#[derive(Debug, Default, Serialize)]
struct DnsReport {
    records: Vec<DnsRecord>,
    errors: Vec<String>,
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct DnsRecord {
    record_type: String,
    name: String,
    value: String,
    ttl: u32,
    source: String,
}

#[derive(Debug, Serialize)]
struct HttpProfile {
    attempted_urls: Vec<String>,
    redirects: Vec<RedirectStep>,
    final_url: Option<String>,
    status: Option<u16>,
    title: Option<String>,
    headers: BTreeMap<String, String>,
    security_headers: Vec<SecurityHeaderCheck>,
    cookies: Vec<CookieSignal>,
    technologies: Vec<TechSignal>,
    trackers: Vec<TrackerSignal>,
    body_bytes: usize,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct RedirectStep {
    from: String,
    status: u16,
    to: String,
}

#[derive(Debug, Clone, Serialize)]
struct SecurityHeaderCheck {
    name: String,
    present: bool,
    value: Option<String>,
    severity: Severity,
}

#[derive(Debug, Clone, Serialize)]
struct CookieSignal {
    name: String,
    secure: bool,
    http_only: bool,
    same_site: bool,
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct TechSignal {
    name: String,
    evidence: String,
    confidence: u8,
}

#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct TrackerSignal {
    name: String,
    evidence: String,
}

#[derive(Debug, Clone, Serialize)]
struct SubdomainEntry {
    name: String,
    ips: Vec<String>,
    source: String,
}

#[derive(Debug, Clone, Serialize)]
struct Finding {
    severity: Severity,
    category: String,
    title: String,
    evidence: String,
    recommendation: String,
}

#[derive(Debug, Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize)]
struct Graph {
    nodes: Vec<GraphNode>,
    edges: Vec<GraphEdge>,
}

#[derive(Debug, Clone, Serialize)]
struct GraphNode {
    id: String,
    label: String,
    kind: String,
    details: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
struct GraphEdge {
    from: String,
    to: String,
    label: String,
}

#[derive(Debug, Deserialize)]
struct DnsJsonResponse {
    #[serde(rename = "Status")]
    status: i32,
    #[serde(rename = "Answer", default)]
    answer: Vec<DnsJsonAnswer>,
}

#[derive(Debug, Deserialize)]
struct DnsJsonAnswer {
    name: String,
    #[serde(rename = "type")]
    answer_type: u16,
    #[serde(rename = "TTL")]
    ttl: u32,
    data: String,
}

#[derive(Debug, Deserialize)]
struct CrtShEntry {
    name_value: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let target = normalize_target(&cli.target)?;
    let timeout = Duration::from_secs(cli.timeout.max(3));
    let client = Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(APP_USER_AGENT)
        .build()
        .context("failed to build HTTP client")?;
    let config = ScanConfig {
        subdomain_limit: cli.subdomain_limit.max(1),
        include_crtsh: !cli.no_crtsh,
        include_http: !cli.no_http,
    };

    println!("Cyber Recon Map");
    println!("Target: {target}");
    println!("Mode: passive OSINT only");

    let report = scan_target(&client, &target, &config).await;
    let safe_name = safe_filename(&target);
    let html_path = cli
        .out
        .unwrap_or_else(|| PathBuf::from(format!("reports/{safe_name}-recon.html")));
    let json_path = cli
        .json
        .unwrap_or_else(|| PathBuf::from(format!("reports/{safe_name}-recon.json")));

    write_parent_dir(&html_path)?;
    write_parent_dir(&json_path)?;
    fs::write(&json_path, serde_json::to_string_pretty(&report)?)
        .with_context(|| format!("failed to write {}", json_path.display()))?;
    fs::write(&html_path, render_html_report(&report)?)
        .with_context(|| format!("failed to write {}", html_path.display()))?;

    println!();
    println!(
        "Risk: {} / 100 ({})",
        report.summary.risk_score, report.summary.risk_label
    );
    println!("DNS records: {}", report.summary.dns_records);
    println!("Subdomains: {}", report.summary.subdomains);
    println!("Technologies: {}", report.summary.technologies);
    println!("Trackers: {}", report.summary.trackers);
    println!("HTML report: {}", html_path.display());
    println!("JSON report: {}", json_path.display());

    Ok(())
}

async fn scan_target(client: &Client, target: &str, config: &ScanConfig) -> ReconReport {
    let mut notes = vec![
        "Passive OSINT mode: no port scan, no fuzzing, no brute force.".to_owned(),
        "DNS data is queried through Cloudflare DNS-over-HTTPS.".to_owned(),
    ];
    let dns = collect_dns(client, target).await;
    let http = if config.include_http {
        Some(collect_http_profile(client, target).await)
    } else {
        notes.push("HTTP collection disabled by --no-http.".to_owned());
        None
    };
    let subdomains = if config.include_crtsh {
        discover_subdomains(client, target, config.subdomain_limit).await
    } else {
        notes.push("crt.sh subdomain discovery disabled by --no-crtsh.".to_owned());
        Vec::new()
    };

    let findings = build_findings(target, &dns, http.as_ref(), &subdomains);
    let summary = build_summary(&dns, http.as_ref(), &subdomains, &findings);
    let graph = build_graph(target, &dns, http.as_ref(), &subdomains, &findings);

    ReconReport {
        target: target.to_owned(),
        generated_at: Utc::now(),
        summary,
        dns,
        http,
        subdomains,
        findings,
        graph,
        notes,
    }
}

async fn collect_dns(client: &Client, domain: &str) -> DnsReport {
    let mut report = DnsReport::default();
    let mut seen = BTreeSet::new();
    for record_type in ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA"] {
        match query_dns(client, domain, record_type).await {
            Ok(records) => {
                for record in records {
                    if seen.insert(record.clone()) {
                        report.records.push(record);
                    }
                }
            }
            Err(err) => report.errors.push(format!("{record_type}: {err}")),
        }
    }
    report.records.sort();
    report
}

async fn query_dns(client: &Client, name: &str, record_type: &str) -> Result<Vec<DnsRecord>> {
    let response = client
        .get(DOH_ENDPOINT)
        .header(ACCEPT, "application/dns-json")
        .query(&[("name", name), ("type", record_type)])
        .send()
        .await
        .with_context(|| format!("DNS query failed for {record_type}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(anyhow!("DoH returned {status}"));
    }
    let payload: DnsJsonResponse = response.json().await?;
    if payload.status != 0 && payload.answer.is_empty() {
        return Ok(Vec::new());
    }

    Ok(payload
        .answer
        .into_iter()
        .map(|answer| DnsRecord {
            record_type: dns_type_name(answer.answer_type, record_type).to_owned(),
            name: trim_dot(&answer.name),
            value: normalize_dns_value(&answer.data),
            ttl: answer.ttl,
            source: "cloudflare-doh".to_owned(),
        })
        .collect())
}

async fn discover_subdomains(client: &Client, domain: &str, limit: usize) -> Vec<SubdomainEntry> {
    let url = "https://crt.sh/";
    let response = client
        .get(url)
        .query(&[
            ("q", format!("%.{}", domain)),
            ("output", "json".to_owned()),
        ])
        .send()
        .await;
    let Ok(response) = response else {
        return Vec::new();
    };
    if !response.status().is_success() {
        return Vec::new();
    }
    let Ok(text) = response.text().await else {
        return Vec::new();
    };
    let Ok(entries) = serde_json::from_str::<Vec<CrtShEntry>>(&text) else {
        return Vec::new();
    };

    let mut names = BTreeSet::new();
    for entry in entries {
        for raw in entry.name_value.lines() {
            let name = normalize_subdomain(raw);
            if name == domain || name.ends_with(&format!(".{domain}")) {
                names.insert(name);
            }
        }
    }

    let mut out = Vec::new();
    for name in names.into_iter().take(limit) {
        let mut ips = BTreeSet::new();
        for record_type in ["A", "AAAA"] {
            if let Ok(records) = query_dns(client, &name, record_type).await {
                for record in records {
                    ips.insert(record.value);
                }
            }
        }
        out.push(SubdomainEntry {
            name,
            ips: ips.into_iter().collect(),
            source: "crt.sh".to_owned(),
        });
    }
    out
}

async fn collect_http_profile(client: &Client, domain: &str) -> HttpProfile {
    let attempted_urls = vec![format!("https://{domain}/"), format!("http://{domain}/")];
    let mut errors = Vec::new();

    for start_url in &attempted_urls {
        match follow_http(client, start_url).await {
            Ok(profile) => {
                return HttpProfile {
                    attempted_urls,
                    ..profile
                };
            }
            Err(err) => errors.push(format!("{start_url}: {err}")),
        }
    }

    HttpProfile {
        attempted_urls,
        redirects: Vec::new(),
        final_url: None,
        status: None,
        title: None,
        headers: BTreeMap::new(),
        security_headers: Vec::new(),
        cookies: Vec::new(),
        technologies: Vec::new(),
        trackers: Vec::new(),
        body_bytes: 0,
        error: Some(errors.join(" | ")),
    }
}

async fn follow_http(client: &Client, start_url: &str) -> Result<HttpProfile> {
    let mut current = Url::parse(start_url)?;
    let mut redirects = Vec::new();
    let mut last_status = None;

    for _ in 0..8 {
        let response = client.get(current.clone()).send().await?;
        let status = response.status();
        last_status = Some(status.as_u16());
        let headers = response.headers().clone();

        if status.is_redirection() {
            let Some(location) = headers.get(LOCATION).and_then(|value| value.to_str().ok()) else {
                break;
            };
            let next = current.join(location)?;
            redirects.push(RedirectStep {
                from: current.to_string(),
                status: status.as_u16(),
                to: next.to_string(),
            });
            current = next;
            continue;
        }

        let final_url = current.to_string();
        let header_map = flatten_headers(&headers);
        let cookies = parse_cookies(&headers);
        let body = response.text().await.unwrap_or_default();
        let title = extract_title(&body);
        let security_headers = analyze_security_headers(&current, &header_map);
        let technologies = detect_technologies(&header_map, &body);
        let trackers = detect_trackers(&body);

        return Ok(HttpProfile {
            attempted_urls: Vec::new(),
            redirects,
            final_url: Some(final_url),
            status: Some(status.as_u16()),
            title,
            headers: header_map,
            security_headers,
            cookies,
            technologies,
            trackers,
            body_bytes: body.len(),
            error: None,
        });
    }

    Err(anyhow!(
        "redirect limit reached or response ended without body, last status {:?}",
        last_status
    ))
}

fn flatten_headers(headers: &reqwest::header::HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, value) in headers {
        let value = value.to_str().unwrap_or("<binary>").trim();
        out.entry(name.as_str().to_ascii_lowercase())
            .and_modify(|existing: &mut String| {
                existing.push_str(" | ");
                existing.push_str(value);
            })
            .or_insert_with(|| value.to_owned());
    }
    out
}

fn parse_cookies(headers: &reqwest::header::HeaderMap) -> Vec<CookieSignal> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|cookie| {
            let mut parts = cookie.split(';');
            let name = parts.next()?.split('=').next()?.trim();
            if name.is_empty() {
                return None;
            }
            let lower = cookie.to_ascii_lowercase();
            Some(CookieSignal {
                name: name.to_owned(),
                secure: lower.contains("; secure"),
                http_only: lower.contains("; httponly"),
                same_site: lower.contains("samesite="),
            })
        })
        .collect()
}

fn extract_title(body: &str) -> Option<String> {
    let document = Html::parse_document(body);
    let selector = Selector::parse("title").ok()?;
    let title = document
        .select(&selector)
        .next()?
        .text()
        .collect::<Vec<_>>()
        .join(" ");
    let title = collapse_ws(&title);
    (!title.is_empty()).then_some(title)
}

fn analyze_security_headers(
    url: &Url,
    headers: &BTreeMap<String, String>,
) -> Vec<SecurityHeaderCheck> {
    let mut checks = Vec::new();
    let expected = [
        ("strict-transport-security", Severity::High),
        ("content-security-policy", Severity::Medium),
        ("x-frame-options", Severity::Medium),
        ("x-content-type-options", Severity::Low),
        ("referrer-policy", Severity::Low),
        ("permissions-policy", Severity::Low),
    ];

    for (name, severity) in expected {
        let present = headers.contains_key(name);
        let severity = if present { Severity::Info } else { severity };
        let value = headers.get(name).cloned();
        let present = if name == "strict-transport-security" && url.scheme() != "https" {
            false
        } else {
            present
        };
        checks.push(SecurityHeaderCheck {
            name: name.to_owned(),
            present,
            value,
            severity,
        });
    }

    if headers
        .get("access-control-allow-origin")
        .is_some_and(|value| value.trim() == "*")
    {
        checks.push(SecurityHeaderCheck {
            name: "access-control-allow-origin".to_owned(),
            present: true,
            value: Some("*".to_owned()),
            severity: Severity::Medium,
        });
    }

    checks
}

fn detect_technologies(headers: &BTreeMap<String, String>, body: &str) -> Vec<TechSignal> {
    let mut signals = BTreeSet::new();
    let lower_body = body.to_ascii_lowercase();

    for (header, label) in [
        ("server", "Server header"),
        ("x-powered-by", "X-Powered-By"),
        ("x-generator", "X-Generator"),
    ] {
        if let Some(value) = headers.get(header) {
            signals.insert(TechSignal {
                name: classify_header_tech(value),
                evidence: format!("{label}: {}", shorten(value, 120)),
                confidence: 90,
            });
        }
    }

    for (name, needle, confidence) in [
        ("WordPress", "wp-content", 92),
        ("Next.js", "/_next/", 92),
        ("React", "react", 58),
        ("Vue", "vue", 58),
        ("Shopify", "cdn.shopify.com", 95),
        ("Wix", "static.wixstatic.com", 92),
        ("Squarespace", "static1.squarespace.com", 92),
        ("Cloudflare", "cf-ray", 88),
        ("Google Tag Manager", "googletagmanager.com", 86),
    ] {
        if lower_body.contains(needle)
            || headers
                .values()
                .any(|value| value.to_ascii_lowercase().contains(needle))
        {
            signals.insert(TechSignal {
                name: name.to_owned(),
                evidence: format!("matched `{needle}`"),
                confidence,
            });
        }
    }

    let document = Html::parse_document(body);
    if let Ok(selector) = Selector::parse("meta[name=generator], meta[name=Generator]") {
        for element in document.select(&selector) {
            if let Some(content) = element.value().attr("content") {
                signals.insert(TechSignal {
                    name: classify_header_tech(content),
                    evidence: format!("meta generator: {}", shorten(content, 120)),
                    confidence: 95,
                });
            }
        }
    }

    signals.into_iter().collect()
}

fn detect_trackers(body: &str) -> Vec<TrackerSignal> {
    let lower = body.to_ascii_lowercase();
    let mut signals = BTreeSet::new();
    for (name, needles) in [
        (
            "Google Analytics",
            &["google-analytics.com", "gtag/js", "analytics.js"][..],
        ),
        ("Google Tag Manager", &["googletagmanager.com"][..]),
        ("Meta Pixel", &["connect.facebook.net", "fbq("][..]),
        ("DoubleClick", &["doubleclick.net"][..]),
        ("Hotjar", &["hotjar.com", "hj("][..]),
        ("Microsoft Clarity", &["clarity.ms"][..]),
        ("Segment", &["segment.com/analytics", "cdn.segment.com"][..]),
        ("Mixpanel", &["mixpanel.com"][..]),
        ("Amplitude", &["amplitude.com"][..]),
        ("Yandex Metrica", &["mc.yandex.ru/metrika"][..]),
        ("Intercom", &["widget.intercom.io"][..]),
    ] {
        if let Some(needle) = needles.iter().find(|needle| lower.contains(**needle)) {
            signals.insert(TrackerSignal {
                name: name.to_owned(),
                evidence: (*needle).to_owned(),
            });
        }
    }
    signals.into_iter().collect()
}

fn build_findings(
    domain: &str,
    dns: &DnsReport,
    http: Option<&HttpProfile>,
    subdomains: &[SubdomainEntry],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Some(http) = http {
        if let Some(error) = &http.error {
            findings.push(Finding {
                severity: Severity::Medium,
                category: "HTTP".to_owned(),
                title: "HTTP profile failed".to_owned(),
                evidence: error.clone(),
                recommendation:
                    "Check whether the domain intentionally blocks automated passive requests."
                        .to_owned(),
            });
        }

        if let Some(final_url) = &http.final_url
            && final_url.starts_with("http://")
        {
            findings.push(Finding {
                severity: Severity::High,
                category: "Transport".to_owned(),
                title: "Final URL uses plain HTTP".to_owned(),
                evidence: final_url.clone(),
                recommendation: "Prefer HTTPS and redirect HTTP to HTTPS.".to_owned(),
            });
        }

        for check in &http.security_headers {
            if !check.present {
                findings.push(Finding {
                    severity: check.severity,
                    category: "Security headers".to_owned(),
                    title: format!("Missing {}", check.name),
                    evidence: "Header not present on final response".to_owned(),
                    recommendation: security_header_recommendation(&check.name).to_owned(),
                });
            } else if check.name == "access-control-allow-origin" {
                findings.push(Finding {
                    severity: Severity::Medium,
                    category: "Security headers".to_owned(),
                    title: "Wildcard CORS policy".to_owned(),
                    evidence: "access-control-allow-origin: *".to_owned(),
                    recommendation:
                        "Restrict CORS origins when credentials or private APIs are involved."
                            .to_owned(),
                });
            }
        }

        for cookie in &http.cookies {
            if !cookie.secure || !cookie.http_only || !cookie.same_site {
                findings.push(Finding {
                    severity: Severity::Low,
                    category: "Cookies".to_owned(),
                    title: format!("Cookie `{}` lacks hardening flags", cookie.name),
                    evidence: format!(
                        "Secure={}, HttpOnly={}, SameSite={}",
                        cookie.secure, cookie.http_only, cookie.same_site
                    ),
                    recommendation: "Set Secure, HttpOnly and SameSite where compatible."
                        .to_owned(),
                });
            }
        }

        if !http.trackers.is_empty() {
            findings.push(Finding {
                severity: Severity::Low,
                category: "Privacy".to_owned(),
                title: "Third-party tracking scripts detected".to_owned(),
                evidence: http
                    .trackers
                    .iter()
                    .map(|tracker| tracker.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                recommendation: "Document trackers in the privacy notice and gate them behind consent where required.".to_owned(),
            });
        }

        if let Some(server) = http.headers.get("server")
            && Regex::new(r"(?i)(apache|nginx|iis|openresty)/\d")
                .expect("valid regex")
                .is_match(server)
        {
            findings.push(Finding {
                severity: Severity::Low,
                category: "Fingerprinting".to_owned(),
                title: "Server header exposes version-like data".to_owned(),
                evidence: server.clone(),
                recommendation: "Consider reducing exact version disclosure in public headers."
                    .to_owned(),
            });
        }
    }

    let interesting_txt = dns
        .records
        .iter()
        .filter(|record| record.record_type == "TXT")
        .filter(|record| {
            let value = record.value.to_ascii_lowercase();
            value.contains("verification")
                || value.contains("google-site")
                || value.contains("facebook-domain")
                || value.contains("atlassian")
                || value.contains("github")
        })
        .count();
    if interesting_txt > 0 {
        findings.push(Finding {
            severity: Severity::Info,
            category: "DNS".to_owned(),
            title: "Verification TXT records expose SaaS footprint".to_owned(),
            evidence: format!("{interesting_txt} verification-like TXT records"),
            recommendation:
                "This is often normal, but it helps map third-party services tied to the domain."
                    .to_owned(),
        });
    }

    if subdomains.len() >= 30 {
        findings.push(Finding {
            severity: Severity::Medium,
            category: "Attack surface".to_owned(),
            title: "Large public subdomain footprint".to_owned(),
            evidence: format!(
                "{} certificate-transparency names sampled",
                subdomains.len()
            ),
            recommendation: "Review public subdomains and retire stale hosts.".to_owned(),
        });
    } else if subdomains.len() >= 10 {
        findings.push(Finding {
            severity: Severity::Low,
            category: "Attack surface".to_owned(),
            title: "Moderate public subdomain footprint".to_owned(),
            evidence: format!(
                "{} certificate-transparency names sampled",
                subdomains.len()
            ),
            recommendation: "Keep an inventory of public subdomains and owners.".to_owned(),
        });
    }

    if dns.records.is_empty() {
        findings.push(Finding {
            severity: Severity::Medium,
            category: "DNS".to_owned(),
            title: "No DNS records resolved".to_owned(),
            evidence: domain.to_owned(),
            recommendation: "Confirm the domain is correct and publicly delegated.".to_owned(),
        });
    }

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.title.cmp(&b.title)));
    findings
}

fn build_summary(
    dns: &DnsReport,
    http: Option<&HttpProfile>,
    subdomains: &[SubdomainEntry],
    findings: &[Finding],
) -> Summary {
    let mut score = 0u16;
    for finding in findings {
        score += match finding.severity {
            Severity::Info => 1,
            Severity::Low => 3,
            Severity::Medium => 8,
            Severity::High => 18,
        };
    }
    score += (subdomains.len() as u16 / 10).min(14);

    let security_headers_present = http
        .map(|profile| {
            profile
                .security_headers
                .iter()
                .filter(|check| check.present)
                .count()
        })
        .unwrap_or(0);
    let security_headers_missing = http
        .map(|profile| {
            profile
                .security_headers
                .iter()
                .filter(|check| !check.present)
                .count()
        })
        .unwrap_or(0);
    let trackers = http.map(|profile| profile.trackers.len()).unwrap_or(0);
    let technologies = http.map(|profile| profile.technologies.len()).unwrap_or(0);
    let risk_score = score.min(100) as u8;

    Summary {
        risk_score,
        risk_label: risk_label(risk_score).to_owned(),
        dns_records: dns.records.len(),
        subdomains: subdomains.len(),
        technologies,
        trackers,
        security_headers_present,
        security_headers_missing,
    }
}

fn build_graph(
    domain: &str,
    dns: &DnsReport,
    http: Option<&HttpProfile>,
    subdomains: &[SubdomainEntry],
    findings: &[Finding],
) -> Graph {
    let mut graph = Graph {
        nodes: Vec::new(),
        edges: Vec::new(),
    };

    graph.nodes.push(node(
        "root",
        domain,
        "root",
        &[
            ("Target", domain.to_owned()),
            ("Mode", "Passive OSINT".to_owned()),
        ],
    ));

    for record in &dns.records {
        let id = format!("dns:{}:{}", record.record_type, record.value);
        graph.nodes.push(node(
            &id,
            &format!("{} {}", record.record_type, shorten(&record.value, 34)),
            "dns",
            &[
                ("Type", record.record_type.clone()),
                ("Name", record.name.clone()),
                ("Value", record.value.clone()),
                ("TTL", record.ttl.to_string()),
            ],
        ));
        graph.edges.push(edge("root", &id, &record.record_type));
    }

    if let Some(http) = http {
        if let Some(final_url) = &http.final_url {
            graph.nodes.push(node(
                "http",
                "HTTP profile",
                "http",
                &[
                    ("Final URL", final_url.clone()),
                    (
                        "Status",
                        http.status
                            .map(|status| status.to_string())
                            .unwrap_or_default(),
                    ),
                    ("Title", http.title.clone().unwrap_or_default()),
                ],
            ));
            graph.edges.push(edge("root", "http", "web"));
        }

        for tech in &http.technologies {
            let id = format!("tech:{}", safe_id(&tech.name));
            graph.nodes.push(node(
                &id,
                &tech.name,
                "tech",
                &[
                    ("Evidence", tech.evidence.clone()),
                    ("Confidence", format!("{}%", tech.confidence)),
                ],
            ));
            graph.edges.push(edge("http", &id, "tech"));
        }

        for tracker in &http.trackers {
            let id = format!("tracker:{}", safe_id(&tracker.name));
            graph.nodes.push(node(
                &id,
                &tracker.name,
                "tracker",
                &[("Evidence", tracker.evidence.clone())],
            ));
            graph.edges.push(edge("http", &id, "tracker"));
        }
    }

    for subdomain in subdomains {
        let id = format!("sub:{}", subdomain.name);
        graph.nodes.push(node(
            &id,
            &shorten(&subdomain.name, 38),
            "subdomain",
            &[
                ("Name", subdomain.name.clone()),
                ("IPs", subdomain.ips.join(", ")),
                ("Source", subdomain.source.clone()),
            ],
        ));
        graph.edges.push(edge("root", &id, "ct"));
        for ip in &subdomain.ips {
            let ip_id = format!("ip:{ip}");
            graph
                .nodes
                .push(node(&ip_id, ip, "ip", &[("IP", ip.clone())]));
            graph.edges.push(edge(&id, &ip_id, "resolves"));
        }
    }

    for (index, finding) in findings.iter().enumerate() {
        let id = format!("finding:{index}");
        graph.nodes.push(node(
            &id,
            &shorten(&finding.title, 34),
            "finding",
            &[
                ("Severity", format!("{:?}", finding.severity)),
                ("Category", finding.category.clone()),
                ("Evidence", finding.evidence.clone()),
                ("Recommendation", finding.recommendation.clone()),
            ],
        ));
        graph.edges.push(edge("root", &id, "finding"));
    }

    dedupe_graph(graph)
}

fn node(id: &str, label: &str, kind: &str, details: &[(&str, String)]) -> GraphNode {
    GraphNode {
        id: id.to_owned(),
        label: label.to_owned(),
        kind: kind.to_owned(),
        details: details
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect(),
    }
}

fn edge(from: &str, to: &str, label: &str) -> GraphEdge {
    GraphEdge {
        from: from.to_owned(),
        to: to.to_owned(),
        label: label.to_owned(),
    }
}

fn dedupe_graph(graph: Graph) -> Graph {
    let mut node_ids = BTreeSet::new();
    let nodes = graph
        .nodes
        .into_iter()
        .filter(|node| node_ids.insert(node.id.clone()))
        .collect();
    let mut edge_ids = BTreeSet::new();
    let edges = graph
        .edges
        .into_iter()
        .filter(|edge| edge_ids.insert(format!("{}>{}:{}", edge.from, edge.to, edge.label)))
        .collect();
    Graph { nodes, edges }
}

fn render_html_report(report: &ReconReport) -> Result<String> {
    let report_json = serde_json::to_string(report)?;
    let html = HTML_TEMPLATE.replace("__REPORT_JSON__", &report_json);
    Ok(html)
}

fn normalize_target(input: &str) -> Result<String> {
    let mut raw = input.trim().to_ascii_lowercase();
    if raw.is_empty() {
        return Err(anyhow!("target is empty"));
    }

    if raw.contains("://") {
        let url = Url::parse(&raw).context("invalid URL")?;
        raw = url
            .host_str()
            .ok_or_else(|| anyhow!("URL has no host"))?
            .to_owned();
    } else if let Some((host, _path)) = raw.split_once('/') {
        raw = host.to_owned();
    }

    raw = raw.trim_matches('.').to_owned();
    if raw.starts_with("www.") && raw.matches('.').count() > 1 {
        raw = raw.trim_start_matches("www.").to_owned();
    }

    let valid = Regex::new(r"^[a-z0-9.-]+$").expect("valid regex");
    if !valid.is_match(&raw) || !raw.contains('.') || raw.contains("..") {
        return Err(anyhow!("target must be a public domain, got `{}`", input));
    }
    Ok(raw)
}

fn normalize_subdomain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("*.")
        .trim_matches('.')
        .to_ascii_lowercase()
}

fn normalize_dns_value(value: &str) -> String {
    let value = value.trim().trim_matches('"');
    trim_dot(value)
}

fn trim_dot(value: &str) -> String {
    value.trim().trim_end_matches('.').trim().to_owned()
}

fn dns_type_name(answer_type: u16, fallback: &str) -> &str {
    match answer_type {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        257 => "CAA",
        _ => fallback,
    }
}

fn classify_header_tech(value: &str) -> String {
    let lower = value.to_ascii_lowercase();
    for name in [
        "cloudflare",
        "nginx",
        "apache",
        "openresty",
        "iis",
        "express",
        "next.js",
        "wordpress",
        "shopify",
        "vercel",
        "netlify",
    ] {
        if lower.contains(name) {
            return title_case(name);
        }
    }
    shorten(value, 42)
}

fn title_case(value: &str) -> String {
    value
        .split(['-', '_', ' '])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn collapse_ws(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn shorten(value: &str, max_chars: usize) -> String {
    let clean = collapse_ws(value);
    if clean.chars().count() <= max_chars {
        return clean;
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = clean.chars().take(keep).collect();
    out.push_str("...");
    out
}

fn risk_label(score: u8) -> &'static str {
    match score {
        0..=24 => "Low",
        25..=54 => "Medium",
        55..=79 => "High",
        _ => "Critical",
    }
}

fn security_header_recommendation(name: &str) -> &'static str {
    match name {
        "strict-transport-security" => "Add HSTS after confirming HTTPS works for all subdomains.",
        "content-security-policy" => "Add a Content-Security-Policy to reduce XSS impact.",
        "x-frame-options" => {
            "Set X-Frame-Options or CSP frame-ancestors to reduce clickjacking risk."
        }
        "x-content-type-options" => "Set X-Content-Type-Options: nosniff.",
        "referrer-policy" => "Set a Referrer-Policy that limits sensitive URL leakage.",
        "permissions-policy" => {
            "Set a Permissions-Policy for browser features not needed by the site."
        }
        _ => "Review this header and make it explicit.",
    }
}

fn safe_filename(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .collect()
}

fn safe_id(value: &str) -> String {
    safe_filename(&value.to_ascii_lowercase())
}

fn write_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    Ok(())
}

const HTML_TEMPLATE: &str = r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Cyber Recon Map</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #07090f;
      --panel: #101520;
      --panel-2: #151b28;
      --line: #263244;
      --text: #edf6ff;
      --muted: #8fa1b7;
      --cyan: #50d8ff;
      --amber: #ffd166;
      --red: #ff5d6c;
      --green: #66e38f;
      --violet: #b78cff;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      background:
        linear-gradient(120deg, rgba(80, 216, 255, .09), transparent 38%),
        radial-gradient(circle at top right, rgba(183, 140, 255, .11), transparent 30%),
        var(--bg);
      color: var(--text);
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Arial, sans-serif;
    }
    header {
      padding: 28px 34px 16px;
      border-bottom: 1px solid rgba(143, 161, 183, .16);
    }
    h1 {
      margin: 0;
      font-size: 34px;
      letter-spacing: 0;
    }
    .subtitle {
      margin-top: 8px;
      color: var(--muted);
      font-size: 15px;
    }
    .shell {
      display: grid;
      grid-template-columns: 310px minmax(520px, 1fr) 360px;
      gap: 18px;
      padding: 18px;
    }
    .panel {
      background: rgba(16, 21, 32, .88);
      border: 1px solid rgba(143, 161, 183, .14);
      border-radius: 8px;
      box-shadow: 0 18px 50px rgba(0,0,0,.24);
    }
    .panel h2 {
      margin: 0;
      padding: 16px 18px 10px;
      font-size: 14px;
      color: #9be8ff;
      letter-spacing: 0;
      text-transform: uppercase;
    }
    .metrics {
      display: grid;
      gap: 10px;
      padding: 0 14px 14px;
    }
    .metric {
      background: var(--panel-2);
      border: 1px solid rgba(143, 161, 183, .12);
      border-radius: 6px;
      padding: 12px;
    }
    .metric .label {
      color: var(--muted);
      font-size: 12px;
    }
    .metric .value {
      margin-top: 6px;
      font-size: 28px;
      font-weight: 800;
    }
    .risk-low { color: var(--green); }
    .risk-medium { color: var(--amber); }
    .risk-high, .risk-critical { color: var(--red); }
    .search {
      margin: 0 14px 14px;
      width: calc(100% - 28px);
      border: 1px solid rgba(80,216,255,.25);
      background: #080b12;
      color: var(--text);
      border-radius: 6px;
      padding: 11px 12px;
      outline: none;
    }
    .graph-panel {
      min-height: 690px;
      position: relative;
      overflow: hidden;
    }
    svg {
      width: 100%;
      height: 690px;
      display: block;
    }
    .edge {
      stroke: rgba(143, 161, 183, .28);
      stroke-width: 1.2;
    }
    .edge-label {
      fill: rgba(237,246,255,.48);
      font-size: 10px;
      pointer-events: none;
    }
    .node circle {
      stroke: rgba(255,255,255,.62);
      stroke-width: 1.4;
      cursor: pointer;
      filter: drop-shadow(0 0 10px rgba(80,216,255,.18));
    }
    .node text {
      fill: #edf6ff;
      font-size: 11px;
      text-anchor: middle;
      pointer-events: none;
    }
    .hidden { opacity: .08; }
    .details {
      padding: 0 16px 16px;
      max-height: 310px;
      overflow: auto;
    }
    .details-row {
      border-top: 1px solid rgba(143, 161, 183, .12);
      padding: 10px 0;
    }
    .details-key {
      color: var(--muted);
      font-size: 12px;
      margin-bottom: 3px;
    }
    .details-value {
      font-size: 13px;
      overflow-wrap: anywhere;
    }
    .finding-list, .table-list {
      padding: 0 14px 14px;
      display: grid;
      gap: 10px;
      max-height: 420px;
      overflow: auto;
    }
    .finding {
      border: 1px solid rgba(143, 161, 183, .14);
      border-left-width: 4px;
      border-radius: 6px;
      background: #101722;
      padding: 10px;
    }
    .finding.high { border-left-color: var(--red); }
    .finding.medium { border-left-color: var(--amber); }
    .finding.low { border-left-color: var(--cyan); }
    .finding.info { border-left-color: var(--green); }
    .finding-title {
      font-weight: 800;
      font-size: 13px;
    }
    .finding-body {
      color: var(--muted);
      font-size: 12px;
      margin-top: 6px;
      overflow-wrap: anywhere;
    }
    .pill {
      display: inline-block;
      margin: 0 6px 6px 0;
      padding: 5px 8px;
      border: 1px solid rgba(80,216,255,.25);
      border-radius: 999px;
      color: #bfefff;
      background: rgba(80,216,255,.08);
      font-size: 12px;
    }
    .record {
      padding: 9px 0;
      border-top: 1px solid rgba(143, 161, 183, .1);
      font-size: 12px;
    }
    .record b { color: #ffde7a; }
    .record span {
      color: var(--muted);
      overflow-wrap: anywhere;
    }
    footer {
      padding: 4px 22px 24px;
      color: var(--muted);
      font-size: 12px;
    }
    @media (max-width: 1180px) {
      .shell { grid-template-columns: 1fr; }
      .graph-panel, svg { min-height: 620px; height: 620px; }
    }
  </style>
</head>
<body>
  <header>
    <h1>Cyber Recon Map</h1>
    <div class="subtitle" id="subtitle"></div>
  </header>
  <main class="shell">
    <aside class="panel">
      <h2>Scan Summary</h2>
      <div class="metrics" id="metrics"></div>
      <input class="search" id="search" placeholder="Filter graph nodes...">
      <h2>Technologies</h2>
      <div class="table-list" id="techList"></div>
    </aside>

    <section class="panel graph-panel">
      <svg id="graph" role="img" aria-label="Recon graph"></svg>
    </section>

    <aside class="panel">
      <h2>Node Details</h2>
      <div class="details" id="details"></div>
      <h2>Findings</h2>
      <div class="finding-list" id="findings"></div>
      <h2>DNS Records</h2>
      <div class="table-list" id="dnsList"></div>
    </aside>
  </main>
  <footer id="footer"></footer>
  <script>
    const report = __REPORT_JSON__;
    const colors = {
      root: '#ffd166',
      dns: '#50d8ff',
      http: '#66e38f',
      tech: '#b78cff',
      tracker: '#ff8fab',
      subdomain: '#f6a04d',
      ip: '#9ab7ff',
      finding: '#ff5d6c'
    };

    const subtitle = document.getElementById('subtitle');
    subtitle.textContent = `${report.target} · ${new Date(report.generated_at).toLocaleString()} · passive OSINT`;

    const metric = (label, value, extra = '') => `<div class="metric"><div class="label">${label}</div><div class="value ${extra}">${value}</div></div>`;
    const riskClass = `risk-${report.summary.risk_label.toLowerCase()}`;
    document.getElementById('metrics').innerHTML = [
      metric('Risk score', `${report.summary.risk_score}/100`, riskClass),
      metric('Subdomains', report.summary.subdomains),
      metric('DNS records', report.summary.dns_records),
      metric('Tech signals', report.summary.technologies),
      metric('Trackers', report.summary.trackers),
      metric('Missing headers', report.summary.security_headers_missing)
    ].join('');

    const techList = document.getElementById('techList');
    const tech = report.http?.technologies ?? [];
    techList.innerHTML = tech.length ? tech.map(t => `<span class="pill">${escapeHtml(t.name)} · ${t.confidence}%</span>`).join('') : '<div class="record"><span>No technology hints found.</span></div>';

    const dnsList = document.getElementById('dnsList');
    dnsList.innerHTML = report.dns.records.length
      ? report.dns.records.map(r => `<div class="record"><b>${escapeHtml(r.record_type)}</b> <span>${escapeHtml(r.value)}</span><br><span>${escapeHtml(r.name)} · TTL ${r.ttl}</span></div>`).join('')
      : '<div class="record"><span>No DNS records collected.</span></div>';

    const findings = document.getElementById('findings');
    findings.innerHTML = report.findings.length
      ? report.findings.map(f => `<div class="finding ${f.severity}"><div class="finding-title">${escapeHtml(f.title)}</div><div class="finding-body">${escapeHtml(f.category)} · ${escapeHtml(f.evidence)}</div><div class="finding-body">${escapeHtml(f.recommendation)}</div></div>`).join('')
      : '<div class="finding info"><div class="finding-title">No findings generated</div><div class="finding-body">The passive checks did not flag anything obvious.</div></div>';

    document.getElementById('footer').textContent = report.notes.join(' · ');

    const svg = document.getElementById('graph');
    const width = 980;
    const height = 690;
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
    const nodes = report.graph.nodes.map(n => ({...n}));
    const edges = report.graph.edges;
    const byId = new Map(nodes.map(n => [n.id, n]));
    layoutNodes(nodes, width, height);
    renderGraph(nodes, edges);
    showDetails(nodes.find(n => n.kind === 'root') ?? nodes[0]);

    document.getElementById('search').addEventListener('input', event => {
      const q = event.target.value.toLowerCase();
      for (const group of svg.querySelectorAll('[data-node]')) {
        const node = byId.get(group.dataset.node);
        const hit = !q || node.label.toLowerCase().includes(q) || node.kind.toLowerCase().includes(q) || JSON.stringify(node.details).toLowerCase().includes(q);
        group.classList.toggle('hidden', !hit);
      }
    });

    function layoutNodes(nodes, width, height) {
      const root = nodes.find(n => n.kind === 'root');
      if (root) { root.x = width / 2; root.y = height / 2; root.r = 31; }
      const buckets = {};
      for (const n of nodes) {
        if (n.kind === 'root') continue;
        (buckets[n.kind] ||= []).push(n);
      }
      const sectors = {
        subdomain: [-160, -35, 265],
        ip: [-210, -130, 330],
        dns: [130, 250, 255],
        http: [-12, 28, 205],
        tech: [35, 110, 235],
        tracker: [80, 145, 310],
        finding: [250, 330, 320]
      };
      for (const [kind, list] of Object.entries(buckets)) {
        const [a0, a1, radius] = sectors[kind] ?? [0, 360, 260];
        list.forEach((n, i) => {
          const t = list.length === 1 ? .5 : i / (list.length - 1);
          const angle = (a0 + (a1 - a0) * t) * Math.PI / 180;
          const jitter = (i % 3 - 1) * 22;
          n.x = width / 2 + Math.cos(angle) * (radius + jitter);
          n.y = height / 2 + Math.sin(angle) * (radius + jitter);
          n.r = kind === 'finding' ? 18 : kind === 'subdomain' ? 15 : 13;
        });
      }
    }

    function renderGraph(nodes, edges) {
      svg.innerHTML = '';
      const edgeLayer = document.createElementNS('http://www.w3.org/2000/svg', 'g');
      const nodeLayer = document.createElementNS('http://www.w3.org/2000/svg', 'g');
      svg.append(edgeLayer, nodeLayer);
      for (const e of edges) {
        const from = byId.get(e.from);
        const to = byId.get(e.to);
        if (!from || !to) continue;
        const line = svgEl('line', {x1: from.x, y1: from.y, x2: to.x, y2: to.y, class: 'edge'});
        edgeLayer.appendChild(line);
        if (['web','finding','tracker'].includes(e.label)) {
          const text = svgEl('text', {x: (from.x + to.x) / 2, y: (from.y + to.y) / 2 - 4, class: 'edge-label'});
          text.textContent = e.label;
          edgeLayer.appendChild(text);
        }
      }
      for (const n of nodes) {
        const group = svgEl('g', {class: 'node', transform: `translate(${n.x},${n.y})`});
        group.dataset.node = n.id;
        group.appendChild(svgEl('circle', {r: n.r, fill: colors[n.kind] ?? '#8fa1b7'}));
        const label = svgEl('text', {y: n.r + 15});
        label.textContent = n.label.length > 24 ? `${n.label.slice(0, 22)}...` : n.label;
        group.appendChild(label);
        group.addEventListener('click', () => showDetails(n));
        nodeLayer.appendChild(group);
      }
    }

    function showDetails(node) {
      if (!node) return;
      const rows = Object.entries(node.details ?? {}).map(([k, v]) => `<div class="details-row"><div class="details-key">${escapeHtml(k)}</div><div class="details-value">${escapeHtml(String(v || ''))}</div></div>`).join('');
      document.getElementById('details').innerHTML = `<div class="details-row"><div class="details-key">Kind</div><div class="details-value">${escapeHtml(node.kind)}</div></div><div class="details-row"><div class="details-key">Label</div><div class="details-value">${escapeHtml(node.label)}</div></div>${rows}`;
    }

    function svgEl(name, attrs) {
      const el = document.createElementNS('http://www.w3.org/2000/svg', name);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
      return el;
    }

    function escapeHtml(value) {
      return String(value).replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
    }
  </script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_url_to_domain() {
        assert_eq!(
            normalize_target("https://www.Example.com/path?q=1").unwrap(),
            "example.com"
        );
    }

    #[test]
    fn rejects_non_domain_input() {
        assert!(normalize_target("localhost").is_err());
    }

    #[test]
    fn trims_dns_dot() {
        assert_eq!(trim_dot("mail.example.com."), "mail.example.com");
    }

    #[test]
    fn risk_labels_are_stable() {
        assert_eq!(risk_label(10), "Low");
        assert_eq!(risk_label(40), "Medium");
        assert_eq!(risk_label(70), "High");
        assert_eq!(risk_label(95), "Critical");
    }
}
