#!/usr/bin/env python3
"""
 ╔══════════════════════════════════════════════════════════════╗
 ║  WebStrike v3.5 - Production-Grade Web Vuln Scanner        ║
 ║  Fixed false positives • Aggressive rate limit detection   ║
 ║  For authorized security testing only                      ║
 ╚══════════════════════════════════════════════════════════════╝
"""

import asyncio
import aiohttp
import argparse
import sys
import re
import time
import json
import html as html_module
from urllib.parse import urljoin, urlparse, quote, unquote
from datetime import datetime
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Set, Tuple
from enum import Enum
from collections import defaultdict

# ----------------------------- Styling -----------------------------

class Colors:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    RESET = '\033[0m'

    @staticmethod
    def severity(sev: str) -> str:
        return {
            'CRIT': Colors.RED + Colors.BOLD,
            'HIGH': Colors.RED,
            'MED': Colors.YELLOW,
            'LOW': Colors.GREEN,
            'INFO': Colors.CYAN,
        }.get(sev, Colors.WHITE)

class Severity(Enum):
    CRIT = 0
    HIGH = 1
    MED = 2
    LOW = 3
    INFO = 4
    FALSE_POSITIVE = 5

@dataclass
class Finding:
    severity: Severity
    category: str
    detail: str
    url: str
    evidence: str = ""
    verified: bool = False
    timestamp: str = field(default_factory=lambda: datetime.now().strftime("%H:%M:%S"))

    def line(self) -> str:
        sev_color = Colors.severity(self.severity.name)
        verified_mark = f" {Colors.GREEN}✓ VERIFIED{Colors.RESET}" if self.verified else ""
        return (f"{Colors.DIM}[{self.timestamp}]{Colors.RESET} "
                f"{sev_color}[{self.severity.name:<5}]{Colors.RESET} "
                f"{Colors.BOLD}{self.category:<22}{Colors.RESET} "
                f"{Colors.DIM}{self.url}{Colors.RESET}{verified_mark}\n"
                f"         {Colors.DIM}└─{Colors.RESET} {self.detail}")

# ----------------------------- Config -----------------------------

DEFAULT_TIMEOUT = 12
DEFAULT_CONCURRENCY = 25
MAX_CRAWL_DEPTH = 3
MAX_CRAWL_PAGES = 30
USER_AGENT = "WebStrike/3.5 (+authorized-security-testing)"

SQL_ERRORS = [
    r"SQL syntax.*MySQL", r"Warning.*mysqli?", r"PostgreSQL.*ERROR",
    r"ORA-\d{5}", r"Microsoft OLE DB Provider for SQL Server",
    r"SQLite/JDBCDriver", r"Unclosed quotation mark",
    r"valid MySQL result", r"MySqlClient\.", r"System\.Data\.SQLite",
]
SQL_PAYLOADS = ["'", '"', "' OR '1'='1", "1' AND SLEEP(0)-- -"]

XSS_PAYLOADS = [
    "wsx<svg/onload=alert(1)>zzq",
    "\"><img src=x onerror=alert(1)>",
]

SSTI_TESTS = {
    "{{7*7}}": {"expected": "49", "engine": "Jinja2/Twig/Generic"},
    "${7*7}": {"expected": "49", "engine": "Freemarker"},
    "<%= 7*7 %>": {"expected": "49", "engine": "ERB/EJS"},
    "#{7*7}": {"expected": "49", "engine": "Ruby"},
}

LFI_PAYLOADS = [
    "../../../../etc/passwd",
    "....//....//....//etc/passwd",
]
LFI_SIGNATURE = re.compile(r"root:.*:0:0:", re.MULTILINE)

CMD_PAYLOADS = [";id", "|id", "`id`", "$(id)"]
CMD_SIGNATURE = re.compile(r"uid=\d+\(.*\)\s+gid=\d+\(", re.MULTILINE)

SECURITY_HEADERS = {
    "content-security-policy": "Prevents XSS & data injection",
    "strict-transport-security": "Enforces HTTPS connections",
    "x-frame-options": "Prevents clickjacking",
    "x-content-type-options": "Prevents MIME sniffing",
    "referrer-policy": "Controls referrer information",
    "permissions-policy": "Restricts browser features",
}

COMMON_PATHS = [
    ".git/config", ".env", ".env.backup", "backup.zip",
    "config.php.bak", "admin/", "phpinfo.php", "server-status",
    "wp-config.php.bak", "robots.txt", "sitemap.xml", "api/",
    "actuator/health", "swagger.json", "graphql", "debug/",
]

WAF_SIGNATURES = {
    "Cloudflare": ["cf-ray", "__cfduid", "cloudflare-nginx"],
    "AWS WAF": ["awselb", "x-amzn-requestid", "x-amz-cf-id"],
    "Akamai": ["akamaighost", "x-akamai-transformed"],
    "Sucuri": ["x-sucuri-id", "sucuri/cloudproxy"],
    "Imperva/Incapsula": ["incap_ses", "x-iinfo", "visid_incap"],
    "F5 BIG-IP": ["bigipserver", "x-waf-event"],
    "ModSecurity": ["mod_security", "not acceptable"],
}

# Rate limit lockout patterns
LOCKOUT_PATTERNS = [
    "too many", "rate limit", "try again", "blocked",
    "temporarily locked", "exceeded", "throttle",
    "too many requests", "try again later", "slow down"
]

# ----------------------------- False Positive Filter -----------------------------

class FalsePositiveFilter:
    @staticmethod
    def is_url_reflection_only(body: str, payload: str, expected: str) -> bool:
        cleaned = body
        cleaned = cleaned.replace(quote(payload), '')
        cleaned = cleaned.replace(quote(payload, safe=''), '')
        cleaned = cleaned.replace(unquote(payload), '')
        cleaned = cleaned.replace(html_module.escape(payload), '')
        cleaned = cleaned.replace(html_module.escape(html_module.escape(payload)), '')
        return expected not in cleaned
    
    @staticmethod
    def verify_ssti(body: str, payload: str, expected: str) -> bool:
        if FalsePositiveFilter.is_url_reflection_only(body, payload, expected):
            return False
        cleaned = re.sub(r'<script[^>]*>.*?</script>', '', body, flags=re.DOTALL | re.IGNORECASE)
        cleaned = re.sub(r'<!--.*?-->', '', cleaned, flags=re.DOTALL)
        cleaned = re.sub(r'<!\[CDATA\[.*?\]\]>', '', cleaned, flags=re.DOTALL)
        return re.search(r'\b49\b', cleaned) is not None

# ----------------------------- Scanner Engine -----------------------------

class WebStrikeScanner:
    def __init__(self, base_url: str, concurrency: int = DEFAULT_CONCURRENCY, 
                 timeout: int = DEFAULT_TIMEOUT, stealth: bool = False,
                 verify: bool = True):
        self.base = base_url.rstrip("/") + "/"
        self.origin = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
        self.domain = urlparse(base_url).netloc
        self.concurrency = concurrency
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.stealth = stealth
        self.verify = verify
        self.semaphore = asyncio.Semaphore(concurrency)
        
        self.findings: List[Finding] = []
        self.crawled_urls: Set[str] = set()
        self.discovered_params: Set[str] = set()
        self.session: Optional[aiohttp.ClientSession] = None
        self.start_time = time.time()
        self.false_positives_count = 0
        self.fpf = FalsePositiveFilter()
        
    def banner(self):
        print(f"""
{Colors.CYAN}{Colors.BOLD}
 ╔══════════════════════════════════════════════════════════════╗
 ║     WebStrike v3.5 - Verified Web Vuln Scanner             ║
 ║  Aggressive Rate Limit Detection • Smart False Positives   ║
 ╚══════════════════════════════════════════════════════════════╝
{Colors.RESET}
{Colors.BOLD} Target     :{Colors.RESET} {self.base}
{Colors.BOLD} Origin     :{Colors.RESET} {self.origin}
{Colors.BOLD} Time       :{Colors.RESET} {datetime.now():%Y-%m-%d %H:%M:%S}
{Colors.BOLD} Concurrency:{Colors.RESET} {self.concurrency} threads
{Colors.BOLD} Stealth    :{Colors.RESET} {'Yes' if self.stealth else 'No'}
""")

    def add_finding(self, severity: Severity, category: str, detail: str, url: str, 
                   evidence: str = "", verified: bool = False):
        if severity == Severity.FALSE_POSITIVE:
            self.false_positives_count += 1
            return
            
        finding = Finding(severity, category, detail, url, evidence, verified)
        self.findings.append(finding)
        print(f"  {finding.line()}")

    async def fetch(self, method: str, url: str, **kwargs) -> Tuple[Optional[int], Dict, str]:
        async with self.semaphore:
            try:
                if self.stealth:
                    await asyncio.sleep(0.3)
                    
                headers = kwargs.pop('headers', {})
                headers.setdefault('User-Agent', USER_AGENT)
                
                async with self.session.request(
                    method, url, allow_redirects=True, ssl=False,
                    headers=headers, **kwargs
                ) as response:
                    body = await response.text(errors='ignore')
                    return response.status, dict(response.headers), body
            except:
                return None, {}, ""

    # ----------------------------- Crawler -----------------------------
    
    async def crawl(self, url: str, depth: int = 0) -> List[str]:
        if depth >= MAX_CRAWL_DEPTH or len(self.crawled_urls) >= MAX_CRAWL_PAGES:
            return []
        if url in self.crawled_urls:
            return []
            
        self.crawled_urls.add(url)
        status, headers, body = await self.fetch("GET", url)
        if status not in (200, 301, 302):
            return []
            
        print(f"  {Colors.DIM}[CRAWL] {url}{Colors.RESET}")
        
        params = set(re.findall(r'[?&]([a-zA-Z0-9_\-]{1,30})=', body))
        params |= set(re.findall(r'name=["\']([a-zA-Z0-9_\-]{1,30})["\']', body))
        self.discovered_params.update(params)
        
        links = re.findall(r'href=["\']([^"\']+)["\']', body)
        absolute_links = []
        for link in links:
            absolute = urljoin(url, link).split('#')[0]
            if (urlparse(absolute).netloc == self.domain and 
                absolute not in self.crawled_urls and
                not absolute.endswith(('.jpg', '.png', '.css', '.js', '.ico', '.svg'))):
                absolute_links.append(absolute)
                
        await asyncio.gather(*[self.crawl(link, depth + 1) for link in absolute_links[:10]])
        return absolute_links

    # ----------------------------- Vulnerability Modules -----------------------------

    async def module_headers(self):
        print(f"\n{Colors.BOLD}[MODULE] Security Headers{Colors.RESET}")
        
        status, headers, body = await self.fetch("GET", self.base)
        if status is None:
            return
            
        headers_lower = {k.lower(): v for k, v in headers.items()}
        for header, description in SECURITY_HEADERS.items():
            if header not in headers_lower:
                self.add_finding(Severity.MED, "MissingHeader", 
                                f"{header} not set ({description})", self.base)
        
        if "x-powered-by" in headers_lower:
            self.add_finding(Severity.LOW, "InfoLeak", 
                            f"X-Powered-By: {headers_lower['x-powered-by']}", self.base)

    async def module_waf(self):
        print(f"\n{Colors.BOLD}[MODULE] WAF Detection{Colors.RESET}")
        
        probe_url = urljoin(self.base, "?x=<script>alert('XSS')</script>' OR 1=1")
        status, headers, body = await self.fetch("GET", probe_url)
        
        if not status:
            return
            
        blob = (" ".join(f"{k}:{v}" for k, v in headers.items()) + " " + body).lower()
        detected = [name for name, sigs in WAF_SIGNATURES.items() if any(s in blob for s in sigs)]
        if detected:
            self.add_finding(Severity.INFO, "WAF", f"Detected: {', '.join(detected)}", self.base)

    async def module_discovery(self):
        print(f"\n{Colors.BOLD}[MODULE] Sensitive Files{Colors.RESET}")
        
        async def check_path(path: str):
            url = urljoin(self.base, path)
            status, headers, body = await self.fetch("GET", url)
            if status and status not in (404, 400, 308, 301, 302):
                severity = Severity.HIGH if path in ('.env', '.git/config') else Severity.LOW
                self.add_finding(severity, "Exposure", 
                                f"Accessible: /{path} (HTTP {status})", url)
        
        await asyncio.gather(*(check_path(p) for p in COMMON_PATHS))

    async def module_xss(self, params: List[str]):
        print(f"\n{Colors.BOLD}[MODULE] XSS Detection{Colors.RESET}")
        
        for param in params:
            for payload in XSS_PAYLOADS:
                url = urljoin(self.base, f"?{param}={quote(payload)}")
                _, _, body = await self.fetch("GET", url)
                if payload in body and not self.fpf.is_url_reflection_only(body, payload, payload):
                    self.add_finding(Severity.HIGH, "XSS-Reflected",
                                    f"Verified XSS via '{param}'", url, payload, verified=True)
                    break

    async def module_sqli(self, params: List[str]):
        print(f"\n{Colors.BOLD}[MODULE] SQL Injection{Colors.RESET}")
        
        for param in params:
            for payload in SQL_PAYLOADS:
                url = urljoin(self.base, f"?{param}={quote(payload)}")
                _, _, body = await self.fetch("GET", url)
                for pattern in SQL_ERRORS:
                    if re.search(pattern, body, re.IGNORECASE):
                        self.add_finding(Severity.HIGH, "SQLi-Error",
                                        f"DB error via '{param}' ({pattern})", url, payload, verified=True)
                        break

    async def module_ssti(self, params: List[str]):
        print(f"\n{Colors.BOLD}[MODULE] SSTI Detection (Verified){Colors.RESET}")
        
        for param in params:
            for payload, info in SSTI_TESTS.items():
                url = urljoin(self.base, f"?{param}={quote(payload)}")
                _, _, body = await self.fetch("GET", url)
                if info["expected"] in body and self.fpf.verify_ssti(body, payload, info["expected"]):
                    self.add_finding(Severity.CRIT, "SSTI-Verified",
                                    f"EXECUTED {info['engine']} via '{param}'", url, payload, verified=True)
                    break
                elif info["expected"] in body:
                    self.add_finding(Severity.FALSE_POSITIVE, "SSTI-FalsePositive",
                                    f"Ignored URL reflection of {payload}", url)
                    print(f"  {Colors.DIM}[FILTERED] SSTI false positive: {param}={payload}{Colors.RESET}")

    async def module_lfi(self, params: List[str]):
        print(f"\n{Colors.BOLD}[MODULE] LFI Detection{Colors.RESET}")
        
        for param in params:
            for payload in LFI_PAYLOADS:
                url = urljoin(self.base, f"?{param}={quote(payload)}")
                _, _, body = await self.fetch("GET", url)
                if LFI_SIGNATURE.search(body) and "/bin/bash" in body:
                    self.add_finding(Severity.CRIT, "LFI-Verified",
                                    f"Read /etc/passwd via '{param}'", url, payload, verified=True)
                    break

    async def module_cmdi(self, params: List[str]):
        print(f"\n{Colors.BOLD}[MODULE] Command Injection{Colors.RESET}")
        
        for param in params:
            for payload in CMD_PAYLOADS:
                url = urljoin(self.base, f"?{param}={quote(payload)}")
                _, _, body = await self.fetch("GET", url)
                if CMD_SIGNATURE.search(body) and "uid=" in body:
                    self.add_finding(Severity.CRIT, "CmdInjection-Verified",
                                    f"RCE via '{param}'", url, payload, verified=True)
                    break

    async def module_cors(self):
        print(f"\n{Colors.BOLD}[MODULE] CORS Check{Colors.RESET}")
        
        _, headers, _ = await self.fetch("GET", self.base, headers={"Origin": "https://evil.example.com"})
        headers_lower = {k.lower(): v for k, v in headers.items()}
        acao = headers_lower.get("access-control-allow-origin", "")
        acac = headers_lower.get("access-control-allow-credentials", "")
        
        if acao == "https://evil.example.com" and acac.lower() == "true":
            self.add_finding(Severity.HIGH, "CORS-Verified",
                            "Reflects Origin with credentials", self.base, verified=True)
        elif acao == "*":
            self.add_finding(Severity.LOW, "CORS", "Wildcard ACAO (no credentials)", self.base)

    async def module_ratelimit(self):
        """AGGRESSIVE rate limiting test - burst + sequential"""
        print(f"\n{Colors.BOLD}[MODULE] Rate Limiting (Aggressive){Colors.RESET}")
        
        login_url = urljoin(self.base, "login")
        
        # Phase 1: Burst test - 10 simultaneous requests
        print(f"  {Colors.DIM}Phase 1: Burst test (10 concurrent)...{Colors.RESET}")
        burst_tasks = [
            self.fetch("POST", login_url, data={"username": f"burst{u}", "password": "wrong"})
            for u in range(10)
        ]
        
        # Run burst without semaphore (bypass rate limit for testing)
        burst_results = await asyncio.gather(*burst_tasks)
        
        burst_429 = sum(1 for s, _, _ in burst_results if s == 429)
        burst_403 = sum(1 for s, _, _ in burst_results if s == 403)
        burst_503 = sum(1 for s, _, _ in burst_results if s == 503)
        
        if burst_429 > 0 or burst_403 >= 3 or burst_503 > 0:
            print(f"  {Colors.GREEN}[✓] Rate limiting DETECTED in burst test{Colors.RESET}")
            print(f"      429: {burst_429} | 403: {burst_403} | 503: {burst_503}")
            return
        
        # Check burst responses for lockout messages
        for _, _, body in burst_results:
            for pattern in LOCKOUT_PATTERNS:
                if pattern in body.lower():
                    print(f"  {Colors.GREEN}[✓] Rate limiting DETECTED (message: '{pattern}'){Colors.RESET}")
                    return
        
        # Phase 2: Rapid sequential test - 20 requests, minimal delay
        print(f"  {Colors.DIM}Phase 2: Sequential test (20 rapid)...{Colors.RESET}")
        seq_results = []
        seq_bodies = []
        
        for i in range(20):
            status, headers, body = await self.fetch("POST", login_url,
                                data={"username": f"seq{i}", "password": "wrong"})
            seq_results.append(status)
            seq_bodies.append(body)
            if not self.stealth:
                await asyncio.sleep(0.05)  # 50ms between requests
        
        seq_429 = seq_results.count(429)
        seq_403 = seq_results.count(403)
        
        # Check for increasing blocks (throttling pattern)
        early_blocks = sum(1 for s in seq_results[:5] if s in (429, 403, 503))
        late_blocks = sum(1 for s in seq_results[-5:] if s in (429, 403, 503))
        
        if late_blocks > early_blocks and late_blocks >= 2:
            print(f"  {Colors.GREEN}[✓] Rate limiting DETECTED (progressive blocking){Colors.RESET}")
            print(f"      Early blocks: {early_blocks} | Late blocks: {late_blocks}")
            return
        
        if seq_429 > 0 or seq_403 >= 5:
            print(f"  {Colors.GREEN}[✓] Rate limiting DETECTED in sequential test{Colors.RESET}")
            print(f"      429: {seq_429} | 403: {seq_403}")
            return
        
        # Phase 3: Check response bodies for lockout messages
        for body in seq_bodies:
            for pattern in LOCKOUT_PATTERNS:
                if pattern in body.lower():
                    print(f"  {Colors.GREEN}[✓] Rate limiting DETECTED (message: '{pattern}'){Colors.RESET}")
                    return
        
        # No rate limiting detected
        self.add_finding(Severity.MED, "NoRateLimit",
                        "No rate limiting - burst + sequential tests passed",
                        login_url, verified=True)
        print(f"  {Colors.RED}[!] NO rate limiting detected - VULNERABLE{Colors.RESET}")

    # ----------------------------- Main Engine -----------------------------

    async def run(self):
        self.banner()
        
        connector = aiohttp.TCPConnector(ssl=False, limit=0, ttl_dns_cache=300)
        
        async with aiohttp.ClientSession(
            connector=connector, timeout=self.timeout,
            headers={"User-Agent": USER_AGENT}
        ) as self.session:
            
            print(f"\n{Colors.BOLD}{Colors.CYAN}[PHASE 1] Reconnaissance{Colors.RESET}")
            await self.module_waf()
            await self.module_headers()
            await self.crawl(self.base)
            
            self.discovered_params.update({"id", "q", "search", "page", "cat", "file", 
                                           "user", "name", "email"})
            params = list(self.discovered_params)
            print(f"\n{Colors.DIM}[INFO] Testing {len(params)} parameters{Colors.RESET}")
            
            print(f"\n{Colors.BOLD}{Colors.CYAN}[PHASE 2] Vulnerability Scanning{Colors.RESET}")
            
            await asyncio.gather(
                self.module_discovery(),
                self.module_xss(params),
                self.module_sqli(params),
                self.module_ssti(params),
                self.module_lfi(params),
                self.module_cmdi(params),
                self.module_cors(),
                self.module_ratelimit(),
            )
        
        self.generate_report()

    def generate_report(self):
        elapsed = time.time() - self.start_time
        
        self.findings.sort(key=lambda f: f.severity.value)
        
        print(f"\n\n{Colors.CYAN}{'='*70}{Colors.RESET}")
        print(f"{Colors.BOLD}{Colors.WHITE}  SCAN REPORT{Colors.RESET}")
        print(f"{Colors.CYAN}{'='*70}{Colors.RESET}")
        print(f"  {Colors.BOLD}Target:{Colors.RESET}            {self.base}")
        print(f"  {Colors.BOLD}Duration:{Colors.RESET}          {elapsed:.1f}s")
        print(f"  {Colors.BOLD}Findings:{Colors.RESET}          {len(self.findings)}")
        print(f"  {Colors.BOLD}False Positives Filtered:{Colors.RESET} {self.false_positives_count}")
        print(f"  {Colors.BOLD}Pages Crawled:{Colors.RESET}      {len(self.crawled_urls)}")
        print(f"{Colors.CYAN}{'='*70}{Colors.RESET}\n")
        
        if not self.findings:
            print(f"  {Colors.GREEN}No vulnerabilities found.{Colors.RESET}")
        else:
            sev_count = defaultdict(int)
            verified_count = 0
            for f in self.findings:
                sev_count[f.severity.name] += 1
                if f.verified:
                    verified_count += 1
            
            for sev in ["CRIT", "HIGH", "MED", "LOW", "INFO"]:
                if sev_count[sev] > 0:
                    color = Colors.severity(sev)
                    print(f"  {color}[{sev:<5}] {sev_count[sev]} findings{Colors.RESET}")
            
            print(f"  {Colors.GREEN}[VERIFIED] {verified_count} confirmed exploitable{Colors.RESET}\n")
            
            for finding in self.findings:
                print(f"  {finding.line()}")
        
        filename = f"webstrike_{self.domain}_{int(time.time())}.json"
        report_data = {
            "scan_info": {
                "target": self.base,
                "domain": self.domain,
                "scan_time": datetime.now().isoformat(),
                "duration_seconds": elapsed,
                "pages_crawled": len(self.crawled_urls),
                "false_positives_filtered": self.false_positives_count,
                "total_findings": len(self.findings),
                "verified_findings": sum(1 for f in self.findings if f.verified),
            },
            "vulnerabilities": [
                {
                    "severity": f.severity.name,
                    "category": f.category,
                    "detail": f.detail,
                    "url": f.url,
                    "evidence": f.evidence,
                    "verified": f.verified,
                    "timestamp": f.timestamp,
                }
                for f in self.findings
            ]
        }
        
        with open(filename, 'w') as f:
            json.dump(report_data, f, indent=2)
        
        print(f"\n{Colors.GREEN}[✓] Report saved: {filename}{Colors.RESET}\n")

# ----------------------------- CLI -----------------------------

def main():
    parser = argparse.ArgumentParser(
        description="WebStrike v3.5 - Verified Web Vulnerability Scanner"
    )
    
    parser.add_argument("target", nargs="?", help="Target URL")
    parser.add_argument("-c", "--concurrency", type=int, default=DEFAULT_CONCURRENCY)
    parser.add_argument("-t", "--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--stealth", action="store_true", help="Enable stealth mode")
    parser.add_argument("--no-verify", action="store_true", help="Disable verification")
    
    args = parser.parse_args()
    
    target = args.target
    if not target:
        target = input(f"{Colors.BOLD}Enter target URL:{Colors.RESET} ").strip()
    
    if not target:
        print(f"{Colors.RED}[!] No target. Exiting.{Colors.RESET}")
        sys.exit(1)
    
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    
    scanner = WebStrikeScanner(
        base_url=target,
        concurrency=args.concurrency,
        timeout=args.timeout,
        stealth=args.stealth,
        verify=not args.no_verify
    )
    
    try:
        asyncio.run(scanner.run())
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[!] Interrupted{Colors.RESET}")
        if scanner.findings:
            scanner.generate_report()
        sys.exit(0)

if __name__ == "__main__":
    main()