#!/usr/bin/env python3
"""Drive real Safari and collect browser/TLS fingerprint artifacts."""

import argparse
import base64
import json
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.request


def webdriver_request(method, url, payload=None, timeout=30):
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    return json.loads(raw.decode("utf-8")) if raw else {}


def wait_http(url, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2):
                return True
        except Exception:
            time.sleep(0.5)
    return False


def wait_file(path, timeout=90):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists() and path.stat().st_size > 0:
            return True
        time.sleep(0.5)
    return False


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")


def start_safaridriver(out_dir):
    log = open(out_dir / "safaridriver.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        ["safaridriver", "-p", "4444"],
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    if not wait_http("http://127.0.0.1:4444/status", timeout=30):
        proc.terminate()
        return None, log
    return proc, log


def create_session(base):
    capabilities = [
        {"browserName": "safari", "acceptInsecureCerts": True},
        {"browserName": "safari"},
    ]
    last_error = None
    for always_match in capabilities:
        payload = {"capabilities": {"alwaysMatch": always_match}}
        try:
            response = webdriver_request("POST", base + "/session", payload, timeout=90)
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            last_error = "HTTP %s: %s" % (exc.code, body)
            continue
        value = response.get("value", response)
        session_id = value.get("sessionId") or response.get("sessionId")
        if session_id:
            return session_id, value.get("capabilities", {})
        last_error = json.dumps(response)
    raise RuntimeError("SafariDriver did not return a session id: " + str(last_error))


def navigate(base, session_id, url, timeout=60):
    return webdriver_request(
        "POST",
        base + "/session/" + session_id + "/url",
        {"url": url},
        timeout=timeout,
    )


def execute(base, session_id, script):
    response = webdriver_request(
        "POST",
        base + "/session/" + session_id + "/execute/sync",
        {"script": script, "args": []},
        timeout=30,
    )
    return response.get("value")


def screenshot(base, session_id, out_dir):
    try:
        response = webdriver_request(
            "GET", base + "/session/" + session_id + "/screenshot", timeout=30
        )
        raw = base64.b64decode(response.get("value", ""))
        if raw:
            (out_dir / "safari-screenshot.png").write_bytes(raw)
    except Exception as exc:
        print("screenshot failed:", exc, file=sys.stderr)


def capture_with_webdriver(base, out_dir):
    session_id, capabilities = create_session(base)
    summary = {"session_id": session_id, "capabilities": capabilities}
    try:
        navigate(base, session_id, "http://127.0.0.1:8787/")
        if not wait_file(out_dir / "javascript-fingerprint.json", timeout=60):
            if not (out_dir / "javascript-fingerprint-basic.json").exists():
                raise RuntimeError("JavaScript fingerprint was not posted")
            summary["full_js_timeout"] = True
        screenshot(base, session_id, out_dir)
        summary["webdriver_ua"] = execute(base, session_id, "return navigator.userAgent;")
        summary["webdriver_vendor"] = execute(base, session_id, "return navigator.vendor;")
        summary["webdriver_platform"] = execute(base, session_id, "return navigator.platform;")

        # This navigation may fail after the server closes the connection. The
        # ClientHello is already captured before the close.
        try:
            navigate(base, session_id, "https://127.0.0.1:8443/tls", timeout=30)
        except Exception as exc:
            summary["tls_navigation_error"] = str(exc)
        wait_file_if_any(out_dir, "hello-*.bin", timeout=20)

        navigate(base, session_id, "https://tls.peet.ws/api/all", timeout=60)
        time.sleep(3)
        body = execute(
            base,
            session_id,
            "return document.body ? document.body.innerText : '';",
        )
        save_peet(body, out_dir)
    finally:
        try:
            webdriver_request("DELETE", base + "/session/" + session_id, timeout=20)
        except Exception:
            pass
    return summary


def wait_file_if_any(out_dir, pattern, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if list(out_dir.glob(pattern)):
            return True
        time.sleep(0.5)
    return False


def save_peet(body, out_dir):
    if not body:
        return
    try:
        parsed = json.loads(body)
        write_json(out_dir / "tls-peet.json", parsed)
    except Exception:
        (out_dir / "tls-peet.txt").write_text(body, encoding="utf-8")


def capture_with_open(out_dir):
    summary = {"mode": "open -a Safari fallback"}
    subprocess.run(["open", "-a", "Safari", "http://127.0.0.1:8787/"], check=False)
    summary["javascript_captured"] = wait_file(
        out_dir / "javascript-fingerprint.json", timeout=90
    )
    subprocess.run(
        ["open", "-a", "Safari", "https://127.0.0.1:8443/tls"], check=False
    )
    summary["clienthello_captured"] = wait_file_if_any(
        out_dir, "hello-*.bin", timeout=20
    )
    subprocess.run(
        ["open", "-a", "Safari", "https://tls.peet.ws/api/all"], check=False
    )
    time.sleep(8)
    try:
        body = subprocess.check_output(
            [
                "osascript",
                "-e",
                'tell application "Safari" to get text of current tab of front window',
            ],
            text=True,
            timeout=20,
        ).strip()
        save_peet(body, out_dir)
    except Exception as exc:
        summary["peet_extract_error"] = str(exc)
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="tools/safari-fingerprint-capture/out")
    args = parser.parse_args()
    out_dir = pathlib.Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if not wait_http("http://127.0.0.1:8787/health", timeout=30):
        raise SystemExit("local fingerprint server is not ready")

    driver, driver_log = start_safaridriver(out_dir)
    summary = {}
    if driver is not None:
        try:
            summary = capture_with_webdriver("http://127.0.0.1:4444", out_dir)
        except Exception as exc:
            summary = {"webdriver_error": str(exc)}
            print("WebDriver capture failed:", exc, file=sys.stderr)
        finally:
            driver.terminate()
            try:
                driver.wait(timeout=10)
            except Exception:
                driver.kill()
            driver_log.close()

    if not (out_dir / "javascript-fingerprint.json").exists() and not (
        out_dir / "javascript-fingerprint-basic.json"
    ).exists():
        summary["fallback"] = capture_with_open(out_dir)

    write_json(out_dir / "capture-summary.json", summary)
    print("capture complete:", out_dir)
    for path in sorted(out_dir.iterdir()):
        if path.is_file():
            print(" ", path.name, path.stat().st_size)


if __name__ == "__main__":
    main()
