"""
URL Classifier Service: API Calling URL vs. Normal Web Browser URL
------------------------------------------------------------------
Analyzes single URLs or batches using static heuristics and live HTTP probing
to classify whether each URL is an API Calling URL (Machine-to-Machine -> API Gateway)
or a Normal Web Browser URL (Human / Portal -> Forward Proxy / SWG).
"""

import io
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
import pandas as pd
import requests
import urllib3

# Suppress insecure SSL warnings for corporate proxies / internal gateways (e.g. Zscaler)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class APIURLClassifier:
    def __init__(self, timeout: int = 6):
        self.timeout = timeout

        # 1. Hostname heuristics
        self.api_host_regex = [
            r'(^|\.)(api[a-z0-9\-_]*|gateway[a-z0-9\-_]*|rest[a-z0-9\-_]*|apigee|grpc|ws|webservices|esign[a-z0-9\-_]*)\.',
            r'(^|\.)(connect|services|microservices|b2b|integration|partner-api)\.',
            r'execute-api\.[a-z0-9\-]+\.amazonaws\.com',
            r'\.azurewebsites\.net/api',
            r'\.cloudfunctions\.net',
            r'\.lambda-url\.[a-z0-9\-]+\.on\.aws',
        ]
        self.web_host_regex = [
            r'(^|\.)([a-z0-9\-_]*portal[a-z0-9\-_]*|www[a-z0-9\-_]*|web[a-z0-9\-_]*|app[a-z0-9\-_]*|dashboard[a-z0-9\-_]*|admin[a-z0-9\-_]*)\.',
            r'(^|\.)(help|docs|support|static|assets|careers)\.',
        ]

        # 2. Path heuristics
        self.api_path_regex = [
            r'/(api|apis|rest|v\d+|graphql|grpc|rpc|webhook|webhooks)/',
            r'/(oauth|oauth2|auth|authenticate)/',
            r'/(payment|payments|order|orders|transaction|transactions|verify|inquiry|eotp|checkout|transfer|esign|kyc)/',
            r'/(webservices|endpoints|services|soap)/',
            r'/(hunter|recordoutcomes|crosscore|decisionanalytics)/',
        ]
        self.web_path_regex = [
            r'/(home|index|dashboard|console|portal|ui|view|page|login|signin|signup|logout)/',
            r'/(downloads|resources|assets|images|css|js|faq|about|contact|help)/',
        ]

        # 3. Extensions
        self.api_ext_regex = [r'\.(json|xml|svc|asmx|wsdl|action|proto|schema)(\?|$)']
        self.web_ext_regex = [r'\.(html|htm|jsp|asp|aspx|php|css|js|png|jpg|jpeg|svg|ico|pdf|zip|docx?)(\?|$)']

        # 4. Query params
        self.api_query_regex = [r'(api_key|access_token|client_id|format=json|format=xml|wsdl|service=)']

    def clean_url(self, raw: str) -> str:
        u = raw.strip()
        if not re.match(r'^https?://', u, re.I):
            u = 'https://' + u
        return u

    def analyze_static(self, url: str) -> dict:
        parsed = urllib.parse.urlparse(url)
        host = parsed.netloc.lower().split(':')[0]
        path = parsed.path.lower()
        query = parsed.query.lower()

        points = 0
        findings = []

        # Subdomain / Hostname check
        for p in self.api_host_regex:
            if re.search(p, host):
                points += 30
                findings.append(f"[+30] Hostname matches API naming pattern: '{host}'")
                break
        for p in self.web_host_regex:
            if re.search(p, host):
                points -= 15
                findings.append(f"[-15] Hostname indicates human portal/web browsing: '{host}'")
                break

        # Path check
        for p in self.api_path_regex:
            if re.search(p, path):
                points += 30
                findings.append(f"[+30] URI path contains API resource pattern: '{p.strip('/')}'")
                break
        for p in self.web_path_regex:
            if re.search(p, path):
                points -= 15
                findings.append("[-15] URI path contains human UI/web portal keyword")
                break

        # Extensions check
        full_resource = path + ('?' + query if query else '')
        for p in self.api_ext_regex:
            if re.search(p, full_resource):
                points += 20
                findings.append("[+20] File extension indicates API/SOAP/WSDL endpoint")
                break
        for p in self.web_ext_regex:
            if re.search(p, full_resource):
                points -= 20
                findings.append("[-20] Extension indicates static asset / interactive web page")
                break

        # Query parameters
        for p in self.api_query_regex:
            if re.search(p, query):
                points += 15
                findings.append(f"[+15] Query parameter typical of API invocation: '{p}'")
                break

        # Port check
        if parsed.port and parsed.port not in [80, 443]:
            points += 10
            findings.append(f"[+10] Non-standard web port ({parsed.port}) commonly used for microservices")

        if not findings:
            findings.append("[0] Neutral URL structure (no strong static API or portal patterns)")

        return {"points": points, "findings": findings, "host": host, "path": path}

    def analyze_dynamic(self, url: str) -> dict:
        points = 0
        findings = []
        status_code = None
        content_type = ""

        headers = {
            "User-Agent": "CyberSec-Routing-Analyzer/1.0 (Enterprise Threat Platform)",
            "Accept": "application/json, text/xml, */*",
        }
        try:
            resp = requests.get(
                url,
                headers=headers,
                timeout=self.timeout,
                verify=False,
                allow_redirects=True,
            )
            status_code = resp.status_code
            ctype = resp.headers.get("Content-Type", "").lower()
            content_type = ctype.split(";")[0].strip() if ctype else "—"
            body = resp.text[:2000].lower()

            # Content-Type evaluation
            if "application/json" in ctype or "application/problem+json" in ctype:
                points += 35
                findings.append(f"[+35] Response Content-Type is structured JSON ({ctype})")
            elif "text/xml" in ctype or "application/xml" in ctype:
                points += 30
                findings.append(f"[+30] Response Content-Type is structured XML ({ctype})")
            elif "text/html" in ctype:
                points -= 25
                findings.append(f"[-25] Response Content-Type is HTML Document ({ctype})")
            elif content_type and content_type != "—":
                findings.append(f"[INFO] Response Content-Type: {content_type} (HTTP {status_code})")

            # Body examination
            if "<!doctype html" in body or "<html" in body:
                points -= 25
                findings.append("[-25] Response body contains HTML DOM tree (human web page)")
            else:
                try:
                    resp.json()
                    points += 20
                    findings.append("[+20] Response body parsed successfully as valid JSON")
                except Exception:
                    if "<soap:envelope" in body or "<wsdl:definitions" in body:
                        points += 20
                        findings.append("[+20] Response body contains SOAP envelope / WSDL specification")

            # HTTP Status Code
            if status_code in [401, 403]:
                if "json" in ctype or "xml" in ctype:
                    points += 20
                    findings.append(
                        f"[+20] HTTP {status_code} returned structured machine auth error (unauthenticated API probe)"
                    )
                else:
                    findings.append(f"[INFO] HTTP {status_code} returned (access restricted)")
            elif status_code == 405:
                points += 20
                findings.append("[+20] HTTP 405 Method Not Allowed (expects POST/PUT payload instead of GET)")

            # API Gateway specific headers
            gw_headers = [
                "x-ratelimit-limit",
                "x-request-id",
                "x-correlation-id",
                "x-kong-upstream-latency",
                "x-apigee-fault-code",
                "server",
            ]
            for gh in gw_headers:
                if gh in resp.headers:
                    val = resp.headers[gh]
                    if gh == "server" and any(k in val.lower() for k in ["envoy", "kong", "apigee", "zuul"]):
                        points += 15
                        findings.append(f"[+15] API Gateway server signature detected: Server: {val}")
                        break
                    elif gh != "server":
                        points += 10
                        findings.append(f"[+10] API Gateway tracking/rate-limit header: {gh}")
                        break

        except requests.exceptions.RequestException as e:
            findings.append(
                f"[INFO] Live network probe skipped/unreachable ({type(e).__name__}). Verdict derived from static analysis."
            )

        return {
            "points": points,
            "findings": findings,
            "status_code": status_code,
            "content_type": content_type or "—",
        }

    def evaluate(self, raw_url: str, probe: bool = True) -> dict:
        clean_u = self.clean_url(raw_url)
        st = self.analyze_static(clean_u)
        dy = (
            self.analyze_dynamic(clean_u)
            if probe
            else {
                "points": 0,
                "findings": ["[INFO] Dynamic live probe disabled (static inspection only)"],
                "status_code": None,
                "content_type": "—",
            }
        )

        total_points = st["points"] + dy["points"]
        score = max(0, min(100, 50 + total_points))

        if score >= 60:
            short_label = "API Calling URL"
            category = "API CALLING URL (MACHINE-TO-MACHINE)"
            routing = "ROUTE TO API GATEWAY"
            policy = [
                "mTLS / Client Certs: Passthrough or terminate at API Gateway (do not proxy-intercept).",
                "Authentication: Enforce OAuth2 / JWT / API Key validation.",
                "Rate Limiting: Throttle per partner / client ID quota.",
                "WAF Inspection: Inspect against OWASP API Top 10 (BOLA, payload injection).",
            ]
        elif score <= 40:
            short_label = "Normal Web Browser URL"
            category = "WEB BROWSING URL (HUMAN / PORTAL)"
            routing = "ROUTE TO FORWARD PROXY / SWG (e.g. Zscaler / Blue Coat)"
            policy = [
                "SSL Inspection: Enable standard proxy decryption & deep packet inspection.",
                "URL Filtering: Apply enterprise URL category & reputation policies.",
                "Threat Defense: Route through antivirus & DLP document sandboxing.",
                "User Authentication: Authenticate via corporate SSO / Captive Portal.",
            ]
        else:
            short_label = "Ambiguous / Hybrid"
            category = "AMBIGUOUS / HYBRID ENDPOINT"
            routing = "INSPECT CLIENT HEADERS AT INGRESS"
            policy = [
                "Dynamic Routing: Route to API Gateway if Accept: application/json or Authorization header is present.",
                "Route to Forward Proxy if modern browser headers (Sec-Fetch-Dest, Sec-CH-UA) are detected.",
            ]

        return {
            "url": clean_u,
            "raw_url": raw_url.strip(),
            "host": st["host"],
            "score": score,
            "static_points": st["points"],
            "dynamic_points": dy["points"],
            "short_label": short_label,
            "category": category,
            "routing": routing,
            "policy": policy,
            "status_code": dy.get("status_code"),
            "content_type": dy.get("content_type", "—"),
            "evidence": st["findings"] + dy["findings"],
        }


def parse_url_inputs(raw_text: str = "", uploaded_file=None) -> list:
    """Extract, clean, and deduplicate URLs from textarea input and optional uploaded file."""
    candidates = []

    if raw_text and raw_text.strip():
        for line in re.split(r"[\r\n,;]+", raw_text.strip()):
            item = line.strip()
            if item:
                candidates.append(item)

    if uploaded_file is not None:
        name = uploaded_file.name.lower()
        try:
            if name.endswith(".txt"):
                content = uploaded_file.getvalue().decode("utf-8", errors="ignore")
                for line in re.split(r"[\r\n,;]+", content):
                    item = line.strip()
                    if item:
                        candidates.append(item)
            elif name.endswith(".csv"):
                df = pd.read_csv(uploaded_file)
                url_cols = [c for c in df.columns if "url" in str(c).lower() or "domain" in str(c).lower() or "host" in str(c).lower()]
                target_col = url_cols[0] if url_cols else df.columns[0]
                for val in df[target_col].dropna():
                    item = str(val).strip()
                    if item and item.lower() != "nan":
                        candidates.append(item)
            elif name.endswith((".xlsx", ".xls")):
                df = pd.read_excel(uploaded_file)
                url_cols = [c for c in df.columns if "url" in str(c).lower() or "domain" in str(c).lower() or "host" in str(c).lower()]
                target_col = url_cols[0] if url_cols else df.columns[0]
                for val in df[target_col].dropna():
                    item = str(val).strip()
                    if item and item.lower() != "nan":
                        candidates.append(item)
        except Exception:
            pass

    seen = set()
    unique_urls = []
    for c in candidates:
        key = c.lower()
        if key not in seen:
            seen.add(key)
            unique_urls.append(c)
    return unique_urls


def classify_batch(urls: list, probe: bool = True, timeout: int = 6, max_workers: int = 8) -> list:
    """Evaluate a list of URLs concurrently while preserving original input order."""
    if not urls:
        return []
    classifier = APIURLClassifier(timeout=timeout)
    results = [None] * len(urls)
    workers = min(max_workers, max(1, len(urls)))

    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_map = {executor.submit(classifier.evaluate, url, probe): idx for idx, url in enumerate(urls)}
        for future in as_completed(future_map):
            idx = future_map[future]
            try:
                results[idx] = future.result()
            except Exception as exc:
                results[idx] = {
                    "url": classifier.clean_url(urls[idx]),
                    "raw_url": urls[idx],
                    "host": "—",
                    "score": 50,
                    "static_points": 0,
                    "dynamic_points": 0,
                    "short_label": "Ambiguous / Hybrid",
                    "category": "AMBIGUOUS / HYBRID ENDPOINT",
                    "routing": "INSPECT CLIENT HEADERS AT INGRESS",
                    "policy": ["Classification error encountered; inspect manually."],
                    "status_code": None,
                    "content_type": "—",
                    "evidence": [f"[ERROR] {type(exc).__name__}: {exc}"],
                }
    return results


def results_to_dataframe(results: list) -> pd.DataFrame:
    """Convert classifier result dicts into a clean summary DataFrame."""
    rows = []
    for idx, r in enumerate(results, 1):
        rows.append({
            "#": idx,
            "Target URL": r.get("url", ""),
            "Classification": r.get("short_label", ""),
            "Detailed Category": r.get("category", ""),
            "Confidence Score (/100)": r.get("score", 50),
            "Recommended Routing": r.get("routing", ""),
            "Static Pts": r.get("static_points", 0),
            "Dynamic Pts": r.get("dynamic_points", 0),
            "HTTP Status": r.get("status_code") if r.get("status_code") is not None else "—",
            "Content-Type": r.get("content_type", "—"),
            "Evidence Summary": " | ".join(r.get("evidence", [])),
        })
    return pd.DataFrame(rows)


def export_results_excel(df: pd.DataFrame) -> bytes:
    output = io.BytesIO()
    with pd.ExcelWriter(output, engine="openpyxl") as writer:
        df.to_excel(writer, index=False, sheet_name="URL_Classification")
    return output.getvalue()


def export_results_csv(df: pd.DataFrame) -> bytes:
    return df.to_csv(index=False).encode("utf-8")
