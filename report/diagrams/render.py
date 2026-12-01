"""Render every .svg in this folder to a .png at 2x scale with headless Chrome (Playwright).
    python render.py"""
from pathlib import Path

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent

with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome", headless=True)
    for svg in sorted(HERE.glob("*.svg")):
        w, h = (int(v) for v in __import__("re").search(r'width="(\d+)" height="(\d+)"', svg.read_text(encoding="utf-8")).groups())
        page = browser.new_page(device_scale_factor=2, viewport={"width": w, "height": h})
        page.goto(svg.as_uri())
        page.screenshot(path=str(svg.with_suffix(".png")))
        page.close()
        print("rendered", svg.with_suffix(".png").name)
    browser.close()
