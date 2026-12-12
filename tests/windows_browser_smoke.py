"""Opt-in browser test, executed beside the installed-package lifecycle tests."""

import hashlib
import json
import os
import re
import secrets
import socket
import sys
from pathlib import Path

import yaml
from test_windows_lifecycle import running_host


def test_offline_wizard_browser(tmp_path):
    from playwright.sync_api import sync_playwright

    from repeater import main

    installed = Path(main.__file__).parent / "web" / "html"
    manifest = json.loads((installed / "frontend-build.json").read_text(encoding="utf-8"))
    assets = {
        p.relative_to(installed).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in installed.rglob("*")
        if p.is_file() and p.name != "frontend-build.json"
    }
    assert assets == manifest["files"]
    print("installed assets", len(assets), manifest["source"]["commit"], flush=True)
    root = tmp_path / "Browser node"
    path = root / "config.yaml"
    origin = "http://127.0.0.1:8000"
    with (
        socket.socket() as unused,
        running_host(root, tmp_path) as (get, status),
        sync_playwright() as pw,
    ):
        unused.bind(("127.0.0.1", 0))
        assert status["needs_setup"]
        before = yaml.safe_load(path.read_text(encoding="utf-8"))["windows_host"]["public_key"]
        assert hashlib.sha256(get("/")).hexdigest() == assets["index.html"]
        for name, digest in assets.items():
            if name.startswith("assets/"):
                assert hashlib.sha256(get("/" + name)).hexdigest() == digest, name
        presets = json.loads(get("/api/radio_presets"))["presets"]
        assert presets
        print("loopback assets matched; presets", len(presets), flush=True)
        browser = pw.chromium.launch(
            channel="msedge" if sys.platform == "win32" else None,
            args=["--disable-background-networking"],
        )
        try:
            print("browser", browser.version, flush=True)
            ctx = browser.new_context(
                locale="en-US", service_workers="block", viewport={"width": 1366, "height": 850}
            )
            ctx.route(
                "**/*",
                lambda route: (
                    route.continue_()
                    if route.request.url.startswith(origin + "/")
                    else route.abort()
                ),
            )
            page = ctx.new_page()
            page.set_default_timeout(15000)
            frames = []
            errors = []
            page.on("pageerror", lambda e: errors.append(type(e).__name__))

            def watch(ws):
                if "/ws/packets" in ws.url:
                    ws.on("framereceived", lambda frame: frames.append(len(frame)))

            page.on("websocket", watch)

            def click(label):
                page.get_by_role("button", name=label, exact=True).click()

            def shot(name):
                if os.environ.get("OH_TEST_SHOTS"):
                    page.screenshot(
                        path=str(Path(os.environ["OH_TEST_SHOTS"]) / (name + ".png")),
                        full_page=True,
                    )

            page.goto(origin, wait_until="domcontentloaded")
            page.get_by_text("Set Up New Repeater", exact=True).click()
            click("Next")
            page.locator("input[type=text]:visible").first.fill("North Ridge")
            click("Next")
            page.get_by_text("USB Connection", exact=True).wait_for()
            labels = page.locator("body").inner_text()
            assert not re.search("GPIO|CH341|SPI", labels)
            assert 0 <= labels.index("Network") < labels.index("USB Connection")
            assert page.get_by_role("button", name="Next", exact=True).is_enabled()
            page.wait_for_timeout(650)
            shot("connections")
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            toggle = page.locator(".screen-mobile-page > .absolute.top-4").bounding_box()
            progress = page.get_by_text("50% Complete", exact=True).bounding_box()
            assert (
                progress["x"] + progress["width"] <= toggle["x"]
                or progress["y"] >= toggle["y"] + toggle["height"]
            )
            shot("mobile")
            page.locator(".screen-mobile-page > .absolute.top-4 button").first.click()
            page.wait_for_function("document.documentElement.classList.contains('dark')")
            page.wait_for_function(
                "document.getAnimations().every(a => a.playState !== 'running' || "
                "a.effect?.getTiming().iterations === Infinity)"
            )
            shot("mobile-dark")
            # Measure the actual rendered unselected card, not just a theme class.
            card = page.get_by_text("USB Connection", exact=True)
            contrast = card.evaluate(r"""title => {
                const rgb = value => value.match(/[\d.]+/g).map(Number);
                function luminance(color) {
                    const linear = color.slice(0,3).map(v => v / 255).map(
                        v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
                    return linear[0]*0.2126 + linear[1]*0.7152 + linear[2]*0.0722;
                }
                let bg = [255,255,255];
                const ancestors = [];
                for (let n=title; n; n=n.parentElement) ancestors.unshift(n);
                for (const n of ancestors) {
                    const c = rgb(getComputedStyle(n).backgroundColor);
                    const a = c[3] ?? 1;
                    bg = bg.map((x,i) => x*(1-a)+c[i]*a);
                }
                return [title, title.nextElementSibling].map(node => {
                    const fg = luminance(rgb(getComputedStyle(node).color));
                    const back = luminance(bg);
                    return (Math.max(fg,back)+0.05)/(Math.min(fg,back)+0.05);
                });
            }""")
            print("USB dark card contrast", contrast, flush=True)
            assert min(contrast) >= 4.5
            page.set_viewport_size({"width": 1366, "height": 850})
            page.get_by_text("USB Connection", exact=True).click()
            click("Next")
            page.get_by_text("openHop Modem (USB-CDC)", exact=True).click()
            with page.expect_response("**/api/serial_ports") as refresh:
                click("Refresh")
            assert refresh.value.ok
            page.locator("input[type=checkbox]:visible").first.check()
            box = page.get_by_placeholder("COM3")
            box.fill("COM128")
            assert "/dev/" not in page.locator("body").inner_text()
            assert page.get_by_role("button", name="Next", exact=True).is_enabled()
            shot("usb")
            print(
                "USB refresh and manual COM128; returning to TCP without opening serial", flush=True
            )
            click("Back")
            page.get_by_text("Network Wi-Fi Based", exact=True).click()
            click("Next")
            page.get_by_text("openHop Modem (Wi-Fi / Ethernet)", exact=True).click()
            page.get_by_placeholder("openhop-modem.local").fill("127.0.0.1")
            page.get_by_placeholder("5055").fill(str(unused.getsockname()[1]))
            click("Next")
            page.get_by_text(presets[0]["title"], exact=True).first.wait_for()
            titles = page.locator("body").inner_text()
            assert all(p["title"] in titles for p in presets)
            page.wait_for_timeout(650)
            shot("presets")
            print("all regional titles rendered", len(presets), flush=True)
            page.get_by_text(presets[0]["title"], exact=True).first.click()
            click("Next")
            confirm = page.get_by_role("button", name="I Understand, Continue")
            if confirm.is_visible():
                page.locator("input[type=checkbox]:visible").last.check()
                confirm.click()
            pwd = secrets.token_urlsafe(22)
            fields = page.locator("input[type=password]:visible")
            fields.nth(0).fill(pwd)
            fields.nth(1).fill(pwd)
            with page.expect_response("**/api/setup_wizard") as response:
                click("Complete Setup")
            info = response.value.json()
            assert info.get("success") and info.get("restart_scheduled")
            print("setup saved; waiting for automatic restart", flush=True)
            page.locator("#username").wait_for(timeout=85000)
            assert not json.loads(get("/api/needs_setup"))["needs_setup"]
            saved = yaml.safe_load(path.read_text(encoding="utf-8"))
            assert saved["windows_host"]["public_key"] == before
            assert saved["repeater"]["node_name"] == "North Ridge"
            assert saved["modem_tcp"]["port"] == unused.getsockname()[1]
            page.locator("#username").fill("admin")
            page.locator("#password").fill(pwd)
            with page.expect_response(
                lambda r: "/api/stats" in r.url and r.status == 200, timeout=45000
            ) as stats:
                page.locator("button[type=submit]").click()
            assert stats.value.json()["public_key"] == before
            for _ in range(120):
                if frames:
                    break
                page.wait_for_timeout(250)
            assert frames and not errors
            print(
                "dashboard received authenticated stats and WebSocket data; fingerprint unchanged",
                flush=True,
            )
        finally:
            browser.close()
    assert (tmp_path / "daemon.log").read_text(encoding="utf-8", errors="replace").count(
        "Shutdown: services stopped"
    ) == 2
