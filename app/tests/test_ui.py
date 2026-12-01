"""Browser smoke test: drives the real UI in headless Chrome (Playwright, channel="chrome").
Checks that the client crypto works in a browser under the strict CSP and Subresource Integrity."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pyotp
import pytest

from server.config import settings

pw = pytest.importorskip("playwright.sync_api")
APP = Path(__file__).resolve().parent.parent
PORT = 8765
PAPER = b"%PDF-1.7 CS3002 Final Exam (UI test). Q1: Why is GCM an AEAD mode?"


@pytest.fixture(scope="module")
def server():
    if socket.socket().connect_ex(("127.0.0.1", PORT)) == 0:
        pytest.skip(f"port {PORT} is busy")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "server.main:app", "--port", str(PORT)], cwd=APP,
                            env=os.environ.copy(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            httpx.get(f"http://127.0.0.1:{PORT}/api/config")
            break
        except httpx.HTTPError:
            time.sleep(0.5)
    yield f"http://127.0.0.1:{PORT}"
    proc.terminate()


def test_register_mfa_upload_download_verify_in_a_real_browser(server, tmp_path):
    errors = []
    with pw.sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="chrome", headless=True)
        except Exception as e:
            pytest.skip(f"Chrome not available: {e}")
        page = browser.new_page(accept_downloads=True)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.goto(server)
        assert not page.is_visible("#totp-row")             # hidden until the server asks for a code

        # Register the first account (it becomes the IT administrator).
        page.click("text=Register")
        page.fill("#form-register [name=email]", "it.admin@uni.edu")
        page.fill("#form-register [name=password]", "a long test passphrase")
        page.fill("#form-register [name=password2]", "a long test passphrase")
        page.click("#form-register button[type=submit]")
        page.wait_for_selector("#view-recovery:not([hidden])", timeout=60000)
        assert len(page.text_content("#recovery-code").replace("-", "")) == 32
        page.click("#btn-recovery-done")

        # Log in; administrators must set up two-factor authentication first.
        page.fill("#form-login [name=email]", "it.admin@uni.edu")
        page.fill("#form-login [name=password]", "a long test passphrase")
        page.click("#form-login button[type=submit]")
        page.wait_for_selector("#view-mfa:not([hidden])", timeout=60000)
        secret = page.text_content("#mfa-secret").replace(" ", "")
        page.fill("#form-mfa [name=code]", pyotp.TOTP(secret).now())
        page.click("#form-mfa button[type=submit]")
        page.wait_for_selector("#view-docs:not([hidden])")

        # Upload: encrypted in the browser.
        page.set_input_files("#form-upload [name=file]", files=[{
            "name": "CS3002_Final_SetA.pdf", "mimeType": "application/pdf", "buffer": PAPER}])
        page.click("#form-upload button[type=submit]")
        page.wait_for_selector("#doc-rows >> text=CS3002_Final_SetA.pdf", timeout=60000)

        # Open, verify the signature, decrypt, download.
        page.click("#doc-rows >> text=CS3002_Final_SetA.pdf")
        page.wait_for_selector("#view-doc:not([hidden])")
        try:
            with page.expect_download(timeout=20000) as dl:
                page.click("text=Verify and download")
        except pw.TimeoutError:
            pytest.fail(f"no download; page said: {page.text_content('#flash')!r}; errors: {errors}")
        target = tmp_path / "downloaded.pdf"
        dl.value.save_as(target)
        assert target.read_bytes() == PAPER
        assert dl.value.suggested_filename == "CS3002_Final_SetA.pdf"

        # Rollback check: pretend this browser once saw version 5; opening version 1 now must warn.
        page.click("#btn-doc-back")
        page.evaluate("() => { for (const k of Object.keys(localStorage)) if (k.startsWith('ev-seen-')) localStorage.setItem(k, '5'); }")
        page.click("#doc-rows >> text=CS3002_Final_SetA.pdf")
        page.wait_for_selector("#flash >> text=went back from version 5 to 1")

        # Administration: the audit chain verifies.
        page.click("#btn-doc-back")
        page.click("#tab-admin")
        page.click("#btn-verify")
        page.wait_for_selector("#flash >> text=Audit chain intact")
        browser.close()

    # The only expected console error: the "am I logged in?" check on first load answers 401.
    assert [e for e in errors if "401" not in e] == [], errors
    stored = b"".join(p.read_bytes() for p in settings.blob_dir.rglob("*") if p.is_file())
    assert stored and PAPER not in stored and b"CS3002" not in stored   # the server only got ciphertext
