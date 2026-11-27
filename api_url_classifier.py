"""
Cyber Security Tool: API Calling URL vs. Forward Proxy Classifier
-----------------------------------------------------------------
Analyzes single URLs or batches to determine whether they should be routed to an
API Gateway (mTLS, token validation, rate-limiting) or Forward Proxy / SWG (SSL inspection, DLP, URL filter).

Can be run locally: python api_url_classifier.py
Or pasted directly into Google Colab.
"""

import re
import urllib.parse
import urllib3
import requests

# Suppress insecure SSL warnings for enterprise internal gateways/proxies
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class APIURLClassifier:
    def __init__(self, timeout=6):
        self.timeout = timeout
        
        # 1. Hostname heuristics
        self.api_host_regex = [
            r'(^|\.)(api[a-z0-9\-_]*|gateway[a-z0-9\-_]*|rest[a-z0-9\-_]*|apigee|grpc|ws|webservices|esign[a-z0-9\-_]*)\.',
            r'(^|\.)(connect|services|microservices|b2b|integration|partner-api)\.',
            r'execute-api\.[a-z0-9\-]+\.amazonaws\.com',
            r'\.azurewebsites\.net/api',
            r'\.cloudfunctions\.net',
            r'\.lambda-url\.[a-z0-9\-]+\.on\.aws'
        ]
        self.web_host_regex = [
            r'(^|\.)([a-z0-9\-_]*portal[a-z0-9\-_]*|www[a-z0-9\-_]*|web[a-z0-9\-_]*|app[a-z0-9\-_]*|dashboard[a-z0-9\-_]*|admin[a-z0-9\-_]*)\.',
            r'(^|\.)(help|docs|support|static|assets|careers)\.'
        ]

        # 2. Path heuristics
        self.api_path_regex = [
            r'/(api|apis|rest|v\d+|graphql|grpc|rpc|webhook|webhooks)/',
            r'/(oauth|oauth2|auth|authenticate)/',
            r'/(payment|payments|order|orders|transaction|transactions|verify|inquiry|eotp|checkout|transfer|esign|kyc)/',
            r'/(WebServices|endpoints|services|soap)/',
            r'/(hunter|recordoutcomes|crosscore|decisionanalytics)/'
        ]
        self.web_path_regex = [
            r'/(home|index|dashboard|console|portal|ui|view|page|login|signin|signup|logout)/',
            r'/(downloads|resources|assets|images|css|js|faq|about|contact|help)/'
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

        return {"points": points, "findings": findings, "host": host, "path": path}

    def analyze_dynamic(self, url: str) -> dict:
        points = 0
        findings = []
        headers = {
            "User-Agent": "CyberSec-Routing-Analyzer/1.0 (Enterprise Threat Platform)",
            "Accept": "application/json, text/xml, */*"
        }
        try:
            resp = requests.get(url, headers=headers, timeout=self.timeout, verify=False, allow_redirects=True)
            status = resp.status_code
            ctype = resp.headers.get("Content-Type", "").lower()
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
            if status in [401, 403]:
                if "json" in ctype or "xml" in ctype:
                    points += 20
                    findings.append(f"[+20] HTTP {status} returned structured machine auth error (unauthenticated API probe)")
            elif status == 405:
                points += 20
                findings.append("[+20] HTTP 405 Method Not Allowed (expects POST/PUT payload instead of GET)")

            # API Gateway specific headers
            gw_headers = ["x-ratelimit-limit", "x-request-id", "x-correlation-id", "x-kong-upstream-latency", "x-apigee-fault-code", "server"]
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
            findings.append(f"[INFO] Live network probe skipped/unreachable ({type(e).__name__}). Verdict derived from static analysis.")

        return {"points": points, "findings": findings}

    def evaluate(self, raw_url: str, probe: bool = True) -> dict:
        clean_u = self.clean_url(raw_url)
        st = self.analyze_static(clean_u)
        dy = self.analyze_dynamic(clean_u) if probe else {"points": 0, "findings": ["[INFO] Dynamic probe disabled"]}

        total_points = st["points"] + dy["points"]
        score = max(0, min(100, 50 + total_points))

        if score >= 60:
            category = "API CALLING URL (MACHINE-TO-MACHINE)"
            routing = "ROUTE TO API GATEWAY"
            policy = (
                "- mTLS / Client Certs: Passthrough or terminate at API Gateway (do not proxy-intercept).\n"
                "- Authentication: Enforce OAuth2 / JWT / API Key validation.\n"
                "- Rate Limiting: Throttle per partner / client ID quota.\n"
                "- WAF Inspection: Inspect against OWASP API Top 10 (BOLA, payload injection)."
            )
        elif score <= 40:
            category = "WEB BROWSING URL (HUMAN / PORTAL)"
            routing = "ROUTE TO FORWARD PROXY / SWG (e.g. Zscaler / Blue Coat)"
            policy = (
                "- SSL Inspection: Enable standard proxy decryption & deep packet inspection.\n"
                "- URL Filtering: Apply enterprise URL category & reputation policies.\n"
                "- Threat Defense: Route through antivirus & DLP document sandboxing.\n"
                "- User Authentication: Authenticate via corporate SSO / Captive Portal."
            )
        else:
            category = "AMBIGUOUS / HYBRID ENDPOINT"
            routing = "INSPECT CLIENT HEADERS AT INGRESS"
            policy = (
                "- Dynamic Routing: Route to API Gateway if Accept: application/json or Authorization header is present.\n"
                "- Route to Forward Proxy if modern browser headers (Sec-Fetch-Dest, Sec-CH-UA) are detected."
            )

        return {
            "url": clean_u,
            "score": score,
            "category": category,
            "routing": routing,
            "policy": policy,
            "evidence": st["findings"] + dy["findings"]
        }

def print_result(res: dict):
    print("\n" + "=" * 70)
    print(f" TARGET URL: {res['url']}")
    print("=" * 70)
    print(f" CLASSIFICATION       : {res['category']}")
    print(f" RECOMMENDED ROUTING  : >>> {res['routing']} <<<")
    print(f" API CONFIDENCE SCORE : {res['score']} / 100")
    print("-" * 70)
    print(" SECURITY & ROUTING POLICY:")
    print(res['policy'])
    print("-" * 70)
    print(" EVIDENCE & FINDINGS:")
    for item in res['evidence']:
        print(f"  * {item}")
    print("=" * 70 + "\n")

if __name__ == "__main__":
    classifier = APIURLClassifier()
    print("======================================================================")
    print("       CYBER SECURITY: API CALLING vs. FORWARD PROXY CLASSIFIER       ")
    print("======================================================================")
    
    while True:
        try:
            user_input = input("Enter URL to analyze (or type 'exit' / 'q' to quit): ").strip()
            if not user_input or user_input.lower() in ['exit', 'q', 'quit']:
                print("Exiting classifier.")
                break
            
            result = classifier.evaluate(user_input, probe=True)
            print_result(result)
        except KeyboardInterrupt:
            print("\nExiting.")
            break
