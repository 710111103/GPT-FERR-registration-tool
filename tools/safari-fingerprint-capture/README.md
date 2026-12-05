# Safari fingerprint capture

This tool captures a real macOS Safari fingerprint. It needs a Mac or a
GitHub-hosted macOS runner; it cannot capture Safari from Windows.

## GitHub Actions

Run `.github/workflows/safari-fingerprint-capture.yml` manually:

1. Open the repository's **Actions** tab.
2. Select **Safari Fingerprint Capture**.
3. Choose `macos-26` and start the workflow.
4. Download the `safari-fingerprint-<run-id>` artifact.

The workflow records the macOS and Safari versions first. If the selected
runner does not provide macOS 26 / Safari 26, its artifact is not suitable for
calibrating the Safari 26.3 profile.

## Artifacts

- `hello-*.bin`: first complete TLS record from Safari, including the raw
  ClientHello.
- `hello-*.json`: negotiated TLS version, cipher, ALPN and connection metadata.
- `javascript-fingerprint.json`: navigator, screen, WebGL, Canvas, Audio,
  fonts, locale, permissions and feature checks.
- `tls-peet.json`: the normalized TLS/JA3/JA4/HTTP2 report from
  `https://tls.peet.ws/api/all`, opened in the same Safari session.
- `clienthello-compare.json`: field-by-field diff between the real Safari
  ClientHello and the local `safari_27_2` Go profile.
- `peet-compare.json`: JA3/JA4/peetprint, HTTP/2 settings, pseudo-header order
  and request-header comparison against the local Go profile.
- `fetch-h2-requests.jsonl`: headers sent by Safari for a real cross-origin
  HTTP/2 `fetch()` request.
- `http-requests.jsonl`: headers received by the local capture page.
- `safari-screenshot.png`: Safari page screenshot from WebDriver.
- `capture-summary.json`: WebDriver result and fallback diagnostics.
- `server.log`, `safaridriver.log`: troubleshooting logs.

The capture page does not log in to any account and does not receive passwords,
mailbox codes or cookies.

## Manual run on a Mac

Create a trusted local certificate and enable Safari automation:

```bash
mkdir -p tools/safari-fingerprint-capture/out/certs
go run ./tools/safari-fingerprint-capture -generate-only \
  -key tools/safari-fingerprint-capture/out/certs/key.pem \
  -cert tools/safari-fingerprint-capture/out/certs/cert.pem
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain \
  tools/safari-fingerprint-capture/out/certs/cert.pem
sudo safaridriver --enable
```

Start the capture servers:

```bash
go run ./tools/safari-fingerprint-capture
```

In another terminal, drive Safari:

```bash
python3 tools/safari-fingerprint-capture/capture.py
```

Everything is written to `tools/safari-fingerprint-capture/out/`.

## Comparing with the Go profile

Use `work/tls-fingerprint-audit` for reference. A full comparator should compare:

- ClientHello extension order and payload lengths
- cipher suite order
- supported groups and key shares
- ALPN
- TLS1.3 GREASE placement
- HTTP/2 SETTINGS, pseudo-header order and header order

Do not infer Safari 26.3 from a Safari 15 or Safari 16 capture.
