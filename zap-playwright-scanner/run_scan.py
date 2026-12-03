import os
import sys
import time
from urllib.parse import urljoin
from playwright.sync_api import sync_playwright
from zapv2 import ZAPv2

ZAP_HOST = os.getenv("ZAP_HOST", "127.0.0.1")
ZAP_PORT = os.getenv("ZAP_PORT", "8080")
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "changeme_secret_key")
TARGET_URL = os.getenv("TARGET_URL", "https://staging.example.com").rstrip("/")
SCAN_MODE = os.getenv("SCAN_MODE", "baseline").strip().lower()
CRAWL_ROUTES = [r.strip() for r in os.getenv("CRAWL_ROUTES", "/").split(",") if r.strip()]
LOGIN_PATH = os.getenv("LOGIN_PATH", "").strip()
APP_USER = os.getenv("APP_USER", "")
APP_PASS = os.getenv("APP_PASS", "")
USER_SELECTOR = os.getenv("USER_SELECTOR", 'input[name="username"]')
PASS_SELECTOR = os.getenv("PASS_SELECTOR", 'input[name="password"]')
SUBMIT_SELECTOR = os.getenv("SUBMIT_SELECTOR", 'button[type="submit"]')
EXCLUDE_REGEX = os.getenv("EXCLUDE_REGEX", ".*logout.*").strip()
BEARER_STORAGE_KEY = os.getenv("BEARER_STORAGE_KEY", "").strip()

PROXY_ADDR = f"http://{ZAP_HOST}:{ZAP_PORT}"
REPORT_DIR = "/app/reports"
os.makedirs(REPORT_DIR, exist_ok=True)

zap = ZAPv2(
    apikey=ZAP_API_KEY,
    proxies={"http": PROXY_ADDR, "https": PROXY_ADDR},
)


def crawl_with_playwright() -> None:
    print(f"[*] Starting Playwright Chromium via ZAP proxy {PROXY_ADDR}...")
    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            proxy={"server": PROXY_ADDR},
            args=[
                "--ignore-certificate-errors",
                "--no-sandbox",
                "--disable-dev-shm-usage",
            ],
        )
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()

        if LOGIN_PATH and APP_USER and APP_PASS:
            login_url = urljoin(f"{TARGET_URL}/", LOGIN_PATH.lstrip("/"))
            print(f"[*] Logging in at {login_url}...")
            page.goto(login_url, wait_until="networkidle", timeout=30000)
            page.fill(USER_SELECTOR, APP_USER)
            page.fill(PASS_SELECTOR, APP_PASS)
            page.click(SUBMIT_SELECTOR)
            page.wait_for_load_state("networkidle", timeout=30000)

            if BEARER_STORAGE_KEY:
                token = page.evaluate(f"() => localStorage.getItem({BEARER_STORAGE_KEY!r})")
                if token:
                    zap.replacer.add_rule(
                        description="InjectAuthToken",
                        enabled=True,
                        matchtype="REQ_HEADER",
                        matchregex=False,
                        matchstring="Authorization",
                        replacement=f"Bearer {token}",
                    )
                    print("[+] Injected Bearer token into ZAP Replacer.")

        for route in CRAWL_ROUTES:
            full_url = TARGET_URL if route == "/" else urljoin(f"{TARGET_URL}/", route.lstrip("/"))
            print(f"[*] Crawling {full_url}...")
            page.goto(full_url, wait_until="networkidle", timeout=30000)
            time.sleep(2)

        context.close()
        browser.close()
    print("[+] Playwright crawl complete.")


def run_zap_scans() -> None:
    print("[*] Waiting for ZAP Passive Scan queue...")
    while int(zap.pscan.records_to_scan) > 0:
        time.sleep(2)

    if SCAN_MODE != "active":
        print("[+] Baseline (Passive Scan) complete.")
        return

    urls = zap.core.urls(baseurl=TARGET_URL)
    if not urls:
        print(f"[!] Target {TARGET_URL} not found in ZAP Sites Tree; skipping Active Scan.")
        return

    if EXCLUDE_REGEX:
        zap.ascan.exclude_from_scan(regex=f"{TARGET_URL}{EXCLUDE_REGEX}" if not EXCLUDE_REGEX.startswith("http") else EXCLUDE_REGEX)

    print(f"[*] Starting ZAP Active Scan on {TARGET_URL}...")
    scan_id = zap.ascan.scan(url=TARGET_URL, recurse=True)
    while int(zap.ascan.status(scan_id)) < 100:
        print(f"    Active Scan progress: {zap.ascan.status(scan_id)}%")
        time.sleep(5)
    print("[+] ZAP Active Scan complete.")


def export_reports() -> None:
    html_path = os.path.join(REPORT_DIR, "zap_report.html")
    json_path = os.path.join(REPORT_DIR, "zap_report.json")

    with open(html_path, "w", encoding="utf-8") as f:
        f.write(zap.core.htmlreport())
    with open(json_path, "w", encoding="utf-8") as f:
        f.write(zap.core.jsonreport())

    alerts = zap.core.alerts(baseurl=TARGET_URL)
    high_risks = [a for a in alerts if a.get("risk") == "High"]
    print(f"[*] Alerts: {len(alerts)} total (High: {len(high_risks)}) -> saved to {REPORT_DIR}")
    if high_risks:
        sys.exit(1)


if __name__ == "__main__":
    zap.core.new_session(name="playwright_dast_session", overwrite=True)
    crawl_with_playwright()
    run_zap_scans()
    export_reports()
