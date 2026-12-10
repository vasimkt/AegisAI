from playwright.sync_api import sync_playwright

BASE_URL = "http://127.0.0.1:8000"


def run_ui_verification() -> None:
    console_errors = []
    page_errors = []

    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="chrome", headless=True)
        except Exception:
            browser = p.chromium.launch(channel="msedge", headless=True)
        context = browser.new_context(viewport={"width": 1366, "height": 860})
        page = context.new_page()
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        # 1. Open Login Page & test Corporate User Phishing Scanner
        page.goto(f"{BASE_URL}/login", wait_until="networkidle")
        page.get_by_text("Unified Intrusion Detection").wait_for(state="visible", timeout=8000)
        page.get_by_role("button", name="Corporate User").click()
        page.get_by_role("button", name="Sign In to AegisAI").click()
        page.wait_for_url("**/user")
        page.get_by_text("Phishing, Link & Domain Safety Checker").wait_for(state="visible", timeout=8000)

        # Verify User cannot open /analyst or /admin (403 Role Access Denied)
        page.goto(f"{BASE_URL}/admin", wait_until="networkidle")
        page.get_by_text("403 · Role Access Denied").wait_for(state="visible", timeout=8000)
        page.get_by_role("link", name="Return to My Authorized Workspace").click()
        page.wait_for_url("**/user")

        # Run a live Phishing check in browser UI
        page.get_by_role("button", name="Phishing Email Lure").click()
        page.get_by_role("button", name="Check Safety Now").click()
        page.get_by_text("Verdict: DANGEROUS THREAT").wait_for(state="visible", timeout=10000)
        page.get_by_role("button", name="Sign Out").click()
        page.wait_for_url("**/login")

        # 2. Sign in as Security Analyst
        page.get_by_role("button", name="Security Analyst").click()
        page.get_by_role("button", name="Sign In to AegisAI").click()
        page.wait_for_url("**/analyst")
        page.get_by_text("Security Analyst Operations Center").wait_for(state="visible", timeout=8000)
        page.get_by_text("College Website Continuous Security").wait_for(state="visible", timeout=8000)
        page.get_by_role("tab", name="Correlated Incidents").click()

        # Trigger live 3-module attack simulation and verify correlated incident appears
        page.get_by_role("button", name="Simulate Correlated 3-Module Attack").click()
        page.get_by_text("Correlated 3 AI detections").wait_for(state="visible", timeout=12000)
        page.get_by_text("Correlated Multi-Stage Attack Timeline").wait_for(state="visible", timeout=8000)

        # Investigate and resolve incident cleanly in browser
        page.get_by_role("button", name="Resolve Incident").click()
        page.get_by_text("updated to 'resolved'").wait_for(state="visible", timeout=8000)

        # Switch through Grouped Live Alerts, Log Explorer, and Network Intrusions tabs
        page.get_by_role("tab", name="Live Alerts (Grouped)").click()
        page.get_by_role("button", name="Grouped by Attack Type").wait_for(state="visible", timeout=8000)
        page.get_by_role("tab", name="Log Explorer").click()
        page.get_by_text("Ingest & Analyze New Log Event").wait_for(state="visible", timeout=8000)
        page.get_by_role("tab", name="Network Intrusions").click()
        page.get_by_text("Inspect Live Network Flow").wait_for(state="visible", timeout=8000)
        page.get_by_role("tab", name="MPTC Live Monitor").click()
        page.get_by_text("College Website Continuous Security").wait_for(state="visible", timeout=8000)
        page.get_by_role("button", name="Sign Out").click()
        page.wait_for_url("**/login")

        # 3. Sign in as Administrator
        page.get_by_role("button", name="Administrator").click()
        page.get_by_role("button", name="Sign In to AegisAI").click()
        page.wait_for_url("**/admin")
        page.get_by_text("Administrator Governance & Configuration").wait_for(state="visible", timeout=8000)
        page.get_by_role("tab", name="Rules & Thresholds").click()
        page.get_by_text("PHISH-ML-01").wait_for(state="visible", timeout=8000)
        page.get_by_role("tab", name="Security Reports & AI").click()
        page.get_by_text("Generate Security Report").wait_for(state="visible", timeout=8000)
        page.get_by_role("tab", name="System Audit Log").click()
        page.get_by_text("INCIDENT_RESOLVED").first.wait_for(state="visible", timeout=8000)
        page.get_by_role("tab", name="MPTC Watchdog").click()
        page.get_by_text("Security Advisor & Website Hardening Checklist").wait_for(state="visible", timeout=8000)

        browser.close()

    assert not page_errors, f"Page JS errors: {page_errors}"
    # Allow only non-fatal 403 resource logs if any, filter unexpected console errors
    unexpected = [e for e in console_errors if "403" not in e]
    assert not unexpected, f"Console errors: {unexpected}"
    print("PLAYWRIGHT_E2E_UI_PASS: User, Analyst, Admin workflows + RBAC verified in Chromium with 0 JS errors!")


if __name__ == "__main__":
    run_ui_verification()
