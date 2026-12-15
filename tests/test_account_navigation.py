"""Browser regression for duplicate cards and fresh inspection results in the built panel."""
import os
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlparse

import pytest


def test_account_tabs_and_inspection():
    if not os.environ.get("HST_BROWSER_TEST"):
        pytest.skip("Set HST_BROWSER_TEST=1 with Playwright and Chromium installed")
    from playwright.sync_api import sync_playwright, expect
    dist = Path(__file__).resolve().parents[1] / "web/dist"
    stamp = datetime.now(timezone.utc).isoformat()
    account = dict(id=1,username="demo",domain="shop.example",status="active",metrics={"memory_bytes":100},services={})
    sample = dict(observed_at=stamp,metrics=dict(memory_bytes=100,process_count=2,cpu_percent=14,http_requests=8,http_5xx=1))
    event = dict(id=8,message="HTTP 403",domain="shop.example",observed_at=stamp)
    calls = []
    def serve(route):
        req = route.request
        path = urlparse(req.url).path
        if path.startswith("/api/v1/"):
            calls.append((req.method,req.url))
            responses = {"me":dict(id=1,username="demo",role="super_admin",csrf="test"),
                         "1":account,"history":[sample],"live":{"samples":[dict(sample,metrics=dict(sample["metrics"],http_requests=42))],"active":True,"uid_available":True},
                         "logs":[event],"diagnosis":dict(event=event,summary="HTTP 403",possible_causes=[],evidence=[],next_steps=[]),
                         "inspect":{"id":12,"status":"pending"},
                         "12":{"status":"success","result":dict(observed_at=stamp,window_center=stamp,
                             metrics=dict(memory_bytes=2097152),domain="shop.example",sources=[dict(file="error.log",
                             matches=1,state="readable",records=[dict(scope="domain",observed_at=stamp,excerpt="AH01630",detail="Apache")])])}}
            return route.fulfill(json=responses.get(path.split("/")[-1],[]))
        file = dist/(path.lstrip("/") or "index.html")
        if file.is_file():
            return route.fulfill(path=file,content_type={".js":"application/javascript",".css":"text/css",
                                 ".html":"text/html"}.get(file.suffix,"application/octet-stream"))
        route.fulfill(status=404,body="")
    with sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path=os.environ.get("HST_CHROMIUM_PATH"),headless=True)
        page=browser.new_page()
        errors=[]
        page.on("pageerror",lambda e: errors.append(str(e)))
        page.route("http://console.test/**",serve)
        page.goto("http://console.test/#account/1/overview")
        for _ in range(3):
            page.get_by_role("button",name="منابع",exact=True).click()
            expect(page.locator(".live-memory")).to_have_count(1)
            page.get_by_role("button",name="خطاها",exact=True).click()
            expect(page.locator(".live-memory")).to_have_count(0)
            page.get_by_role("button",name="نمای کلی",exact=True).click()
            expect(page.locator(".live-memory")).to_have_count(1)
        expect(page.locator(".resource-charts article")).to_have_count(4)
        expect(page.locator(".resource-charts article").nth(2).locator("strong")).to_have_text("۴۲")
        page.locator(".chart-mode button").last.click()
        expect(page.locator(".resource-charts article").nth(2).locator("strong")).to_have_text("۸")
        page.locator(".chart-mode button").first.click()
        page.get_by_role("button",name="بررسی لحظه‌ای").click()
        expect(page.locator(".ram-values strong")).to_contain_text("MiB")
        page.locator(".account-errors tbody button").first.click()
        expect(page.locator(".account-errors .log-proof code")).to_have_text("AH01630")
        assert any(method=="POST" and url.endswith("/inspect?event_id=8") for method,url in calls)
        page.go_back()
        expect(page.locator(".live-memory")).to_have_count(0)
        assert not errors,errors
        browser.close()
