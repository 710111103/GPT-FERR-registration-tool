package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

type captureState struct {
	dir      string
	cert     tls.Certificate
	sequence atomic.Int64
	mu       sync.Mutex
}

func main() {
	tlsAddr := flag.String("tls-addr", "127.0.0.1:8443", "TLS ClientHello capture address")
	httpAddr := flag.String("http-addr", "127.0.0.1:8787", "HTTP fingerprint page address")
	h2Addr := flag.String("h2-addr", "127.0.0.1:8444", "local HTTP/2 fetch capture address")
	outDir := flag.String("dir", "tools/safari-fingerprint-capture/out", "output directory")
	certFile := flag.String("cert", "tools/safari-fingerprint-capture/out/certs/cert.pem", "TLS certificate")
	keyFile := flag.String("key", "tools/safari-fingerprint-capture/out/certs/key.pem", "TLS private key")
	generateOnly := flag.Bool("generate-only", false, "generate the local certificate and exit")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		log.Fatal(err)
	}
	if err := ensureCertificate(*certFile, *keyFile); err != nil {
		log.Fatalf("create certificate: %v", err)
	}
	if *generateOnly {
		log.Printf("certificate ready: cert=%s key=%s", *certFile, *keyFile)
		return
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("load certificate: %v", err)
	}
	state := &captureState{dir: *outDir, cert: cert}

	go func() {
		if err := state.serveTLS(*tlsAddr); err != nil {
			log.Fatalf("TLS capture server: %v", err)
		}
	}()
	go func() {
		if err := state.serveHTTP(*httpAddr); err != nil {
			log.Fatalf("HTTP capture server: %v", err)
		}
	}()
	go func() {
		if err := state.serveH2(*h2Addr); err != nil {
			log.Fatalf("HTTP/2 capture server: %v", err)
		}
	}()
	log.Printf("fingerprint capture ready: http=%s tls=%s h2=%s out=%s", *httpAddr, *tlsAddr, *h2Addr, *outDir)
	select {}
}

func ensureCertificate(certFile, keyFile string) error {
	if _, err := os.Stat(certFile); err == nil {
		if _, err := os.Stat(keyFile); err == nil {
			return nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o755); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	template := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyFile), 0o755); err != nil {
		return err
	}
	return os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

func (s *captureState) serveTLS(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{s.cert},
		MinVersion:   tls.VersionTLS12,
		// Offer both protocols so Safari sends its normal browser ClientHello.
		NextProtos: []string{"h2", "http/1.1"},
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handleTLSConn(conn, cfg)
	}
}

func (s *captureState) handleTLSConn(conn net.Conn, cfg *tls.Config) {
	defer conn.Close()
	id := fmt.Sprintf("hello-%d-%d", time.Now().UnixMilli(), s.sequence.Add(1))
	recorder := &recordingConn{
		Conn: conn,
		path: filepath.Join(s.dir, id+".bin"),
	}
	tlsConn := tls.Server(recorder, cfg)
	_ = tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		s.writeJSON(id+"-error.json", map[string]any{
			"id":       id,
			"error":    err.Error(),
			"remote":   conn.RemoteAddr().String(),
			"captured": recorder.capturedBytes(),
		})
		return
	}
	state := tlsConn.ConnectionState()
	s.writeJSON(id+".json", map[string]any{
		"id":               id,
		"remote":           conn.RemoteAddr().String(),
		"server_name":      state.ServerName,
		"version":          tlsVersionName(state.Version),
		"cipher_suite":     tls.CipherSuiteName(state.CipherSuite),
		"negotiated_alpn":  state.NegotiatedProtocol,
		"did_resume":       state.DidResume,
		"captured_bytes":   recorder.capturedBytes(),
		"clienthello_file": id + ".bin",
	})
}

func (s *captureState) writeJSON(name string, value any) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		log.Printf("marshal %s: %v", name, err)
		return
	}
	if err := os.WriteFile(filepath.Join(s.dir, name), raw, 0o644); err != nil {
		log.Printf("write %s: %v", name, err)
	}
}

func (s *captureState) serveHTTP(addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handlePage)
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("/capture/js", s.handleJSCapture)
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.logRequestsTo("http-requests.jsonl", mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}

func (s *captureState) serveH2(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{s.cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "*")
		w.Header().Set("Access-Control-Max-Age", "600")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		headers := make(map[string]string, len(r.Header))
		for key := range r.Header {
			headers[key] = r.Header.Get(key)
		}
		s.writeJSON("fetch-h2-response.json", map[string]any{
			"http_version": r.Proto,
			"headers":      headers,
			"remote":       r.RemoteAddr,
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":           true,
			"http_version": r.Proto,
			"headers":      headers,
		})
	})
	srv := &http.Server{
		Handler:           s.logRequestsTo("fetch-h2-requests.jsonl", mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		return err
	}
	return srv.Serve(tlsLn)
}

func (s *captureState) logRequestsTo(filename string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers := make(map[string][]string, len(r.Header))
		for key, values := range r.Header {
			headers[key] = values
		}
		entry := map[string]any{
			"time":       time.Now().UTC().Format(time.RFC3339Nano),
			"method":     r.Method,
			"url":        r.URL.String(),
			"remote":     r.RemoteAddr,
			"user_agent": r.UserAgent(),
			"headers":    headers,
		}
		raw, _ := json.Marshal(entry)
		s.mu.Lock()
		f, err := os.OpenFile(filepath.Join(s.dir, filename), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			_, _ = f.Write(append(raw, '\n'))
			_ = f.Close()
		}
		s.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

func (s *captureState) handleJSCapture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	name := "javascript-fingerprint.json"
	if object, ok := value.(map[string]any); ok {
		if stage, _ := object["captureStage"].(string); stage == "basic" {
			name = "javascript-fingerprint-basic.json"
		}
	}
	s.writeJSON(name, value)
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (s *captureState) handlePage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, fingerprintPage)
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

// recordingConn saves the first complete TLS record. A normal ClientHello is
// contained in the first record; fragmented Hellos are accumulated across reads.
type recordingConn struct {
	net.Conn
	path string

	mu       sync.Mutex
	buf      bytes.Buffer
	need     int
	finished bool
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if !c.finished {
			_, _ = c.buf.Write(p[:n])
			if c.need == 0 && c.buf.Len() >= 5 {
				c.need = 5 + int(binary.BigEndian.Uint16(c.buf.Bytes()[3:5]))
			}
			if c.need > 0 && c.buf.Len() >= c.need {
				raw := c.buf.Bytes()[:c.need]
				if werr := os.WriteFile(c.path, raw, 0o644); werr != nil {
					log.Printf("write ClientHello: %v", werr)
				}
				c.finished = true
			}
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordingConn) capturedBytes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.finished {
		return c.need
	}
	return c.buf.Len()
}

const fingerprintPage = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Safari Fingerprint Capture</title>
  <style>
    body { font: 14px -apple-system, BlinkMacSystemFont, sans-serif; margin: 32px; }
    code { background: #f2f2f2; padding: 2px 5px; border-radius: 4px; }
  </style>
</head>
<body>
  <h1>Safari Fingerprint Capture</h1>
  <p>Collecting browser environment. Status: <code id="status">running</code></p>
  <script>
  (async function () {
    const out = { capturedAt: new Date().toISOString(), location: location.href };
    const put = (key, value) => { try { out[key] = value; } catch (_) {} };
    const withTimeout = (promise, ms, label) => Promise.race([
      promise,
      new Promise((_, reject) => setTimeout(() => reject(new Error(label + ' timeout')), ms))
    ]);
    const postCapture = async (stage) => {
      out.captureStage = stage;
      const response = await fetch('/capture/js', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(out)
      });
      document.getElementById('status').textContent = stage + ' sent ' + response.status;
      return response;
    };
    const ownKeys = (target) => {
      try { return Object.getOwnPropertyNames(target).sort(); } catch (_) { return []; }
    };
    const sha256 = async (value) => {
      try {
        const data = typeof value === 'string' ? new TextEncoder().encode(value) : value;
        const hash = await withTimeout(crypto.subtle.digest('SHA-256', data), 3000, 'digest');
        return Array.from(new Uint8Array(hash)).map(x => x.toString(16).padStart(2, '0')).join('');
      } catch (_) { return null; }
    };

    put('userAgent', navigator.userAgent);
    put('appVersion', navigator.appVersion);
    put('appName', navigator.appName);
    put('appCodeName', navigator.appCodeName);
    put('platform', navigator.platform);
    put('vendor', navigator.vendor);
    put('vendorSub', navigator.vendorSub);
    put('product', navigator.product);
    put('productSub', navigator.productSub);
    put('language', navigator.language);
    put('languages', Array.from(navigator.languages || []));
    put('hardwareConcurrency', navigator.hardwareConcurrency);
    put('deviceMemoryPresent', 'deviceMemory' in navigator);
    put('userAgentDataPresent', 'userAgentData' in navigator);
    put('maxTouchPoints', navigator.maxTouchPoints);
    put('webdriver', navigator.webdriver);
    put('cookieEnabled', navigator.cookieEnabled);
    put('onLine', navigator.onLine);
    put('pdfViewerEnabled', navigator.pdfViewerEnabled);
    put('doNotTrack', navigator.doNotTrack);
    put('navigatorOwnKeys', ownKeys(navigator));
    put('navigatorPrototypeKeys', ownKeys(Object.getPrototypeOf(navigator)));
    put('windowKeys', ownKeys(window).slice(0, 1500));
    put('windowEnumerableKeys', Object.keys(window));
    put('screen', {
      width: screen.width, height: screen.height,
      availWidth: screen.availWidth, availHeight: screen.availHeight,
      colorDepth: screen.colorDepth, pixelDepth: screen.pixelDepth,
      innerWidth, innerHeight, outerWidth, outerHeight,
      devicePixelRatio: window.devicePixelRatio
    });
    put('timezone', Intl.DateTimeFormat().resolvedOptions());
    put('dateString', new Date(1700000000000).toString());
    put('timezoneOffset', new Date(1700000000000).getTimezoneOffset());
    put('performance', {
      timeOrigin: performance.timeOrigin,
      now: performance.now(),
      memoryPresent: !!performance.memory,
      memory: performance.memory ? {
        jsHeapSizeLimit: performance.memory.jsHeapSizeLimit,
        totalJSHeapSize: performance.memory.totalJSHeapSize,
        usedJSHeapSize: performance.memory.usedJSHeapSize
      } : null
    });
    put('plugins', Array.from(navigator.plugins || []).map(p => ({
      name: p.name, filename: p.filename, description: p.description, length: p.length
    })));
    put('mimeTypes', Array.from(navigator.mimeTypes || []).map(m => ({
      type: m.type, suffixes: m.suffixes, description: m.description, enabledPlugin: m.enabledPlugin && m.enabledPlugin.name
    })));
    try { await postCapture('basic'); } catch (e) { out.basicPostError = String(e); }

    if ('userAgentData' in navigator) {
      try {
        out.userAgentData = {
          brands: navigator.userAgentData.brands,
          mobile: navigator.userAgentData.mobile,
          platform: navigator.userAgentData.platform,
          highEntropy: await withTimeout(navigator.userAgentData.getHighEntropyValues([
            'architecture','bitness','model','platformVersion','uaFullVersion','fullVersionList','wow64'
          ]), 3000, 'userAgentData')
        };
      } catch (e) { out.userAgentDataError = String(e); }
    }
    if (navigator.connection) {
      put('connection', {
        effectiveType: navigator.connection.effectiveType,
        downlink: navigator.connection.downlink,
        rtt: navigator.connection.rtt,
        saveData: navigator.connection.saveData
      });
    }

    try {
      const canvas = document.createElement('canvas');
      canvas.width = 300; canvas.height = 150;
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.textBaseline = 'top';
        ctx.font = '16px Arial';
        ctx.fillStyle = '#f60';
        ctx.fillRect(10, 10, 100, 40);
        ctx.fillStyle = '#069';
        ctx.fillText('Safari fingerprint 26.3', 12, 12);
        ctx.strokeStyle = 'rgba(102,204,0,0.7)';
        ctx.arc(180, 80, 45, 0, Math.PI * 2, true);
        ctx.stroke();
        out.canvasDataURL = canvas.toDataURL();
        out.canvasHash = await sha256(canvas.toDataURL());
      }
    } catch (e) { out.canvasError = String(e); }

    try {
      const canvas = document.createElement('canvas');
      const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
      if (gl) {
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        out.webgl = {
          vendor: gl.getParameter(gl.VENDOR),
          renderer: gl.getParameter(gl.RENDERER),
          unmaskedVendor: ext ? gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) : null,
          unmaskedRenderer: ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : null,
          version: gl.getParameter(gl.VERSION),
          shadingLanguageVersion: gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
          maxTextureSize: gl.getParameter(gl.MAX_TEXTURE_SIZE),
          maxVertexAttribs: gl.getParameter(gl.MAX_VERTEX_ATTRIBS),
          maxViewportDims: Array.from(gl.getParameter(gl.MAX_VIEWPORT_DIMS) || []),
          vendorParam: gl.getParameter(37445),
          rendererParam: gl.getParameter(37446),
          supportedExtensions: gl.getSupportedExtensions()
        };
      }
    } catch (e) { out.webglError = String(e); }

    try {
      const AudioCtor = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (AudioCtor) {
        const ctx = new AudioCtor(1, 44100, 44100);
        const osc = ctx.createOscillator();
        const comp = ctx.createDynamicsCompressor();
        osc.type = 'triangle';
        osc.frequency.value = 10000;
        comp.threshold.value = -50;
        comp.knee.value = 40;
        comp.ratio.value = 12;
        comp.attack.value = 0;
        comp.release.value = 0.25;
        osc.connect(comp);
        comp.connect(ctx.destination);
        osc.start(0);
        const rendered = await withTimeout(ctx.startRendering(), 7000, 'audio rendering');
        const samples = rendered.getChannelData(0);
        const slice = Array.from(samples.slice(4500, 5500));
        out.audio = {
          sampleRate: rendered.sampleRate,
          length: rendered.length,
          firstSamples: slice.slice(0, 40),
          hash: await sha256(slice.join(','))
        };
      }
    } catch (e) { out.audioError = String(e); }

    try {
      const candidates = [
        'Arial','Helvetica','Times New Roman','Courier New','Menlo','Monaco',
        'SF Pro Text','SF Pro Display','PingFang SC','Hiragino Sans','Apple Color Emoji'
      ];
      const generic = ['monospace','sans-serif','serif'];
      const measure = (font) => {
        const canvas = document.createElement('canvas');
        const ctx = canvas.getContext('2d');
        ctx.font = '16px ' + font;
        return ctx.measureText('mmmmmmmmmmlli').width;
      };
      const bases = {};
      generic.forEach(font => { bases[font] = measure(font); });
      out.fonts = {};
      candidates.forEach(font => {
        out.fonts[font] = generic.map(base => measure("'"+font+"', "+base) !== bases[base]);
      });
    } catch (e) { out.fontsError = String(e); }

    const media = [
      '(prefers-color-scheme: dark)', '(prefers-reduced-motion: reduce)',
      '(prefers-contrast: more)', '(forced-colors: active)', '(hover: hover)',
      '(pointer: fine)', '(any-pointer: fine)', '(display-mode: browser)'
    ];
    out.mediaQueries = {};
    media.forEach(q => { try { out.mediaQueries[q] = matchMedia(q).matches; } catch (_) {} });

    if (navigator.storage && navigator.storage.estimate) {
      try { out.storage = await withTimeout(navigator.storage.estimate(), 3000, 'storage'); } catch (e) { out.storageError = String(e); }
    }
    if (navigator.permissions && navigator.permissions.query) {
      out.permissions = {};
      for (const name of ['notifications','camera','microphone','geolocation']) {
        try { out.permissions[name] = (await withTimeout(navigator.permissions.query({name}), 3000, 'permission')).state; }
        catch (e) { out.permissions[name] = 'error: ' + String(e); }
      }
    }
    out.featureChecks = {
      webkitSpeechRecognition: 'webkitSpeechRecognition' in window,
      webkitRequestAnimationFrame: 'webkitRequestAnimationFrame' in window,
      webkitCancelAnimationFrame: 'webkitCancelAnimationFrame' in window,
      webkitOfflineAudioContext: 'webkitOfflineAudioContext' in window,
      webkitAudioContext: 'webkitAudioContext' in window,
      Notification: 'Notification' in window,
      PublicKeyCredential: 'PublicKeyCredential' in window,
      indexDB: 'indexedDB' in window,
      serviceWorker: 'serviceWorker' in navigator,
      chromeObject: 'chrome' in window,
      safariObject: 'safari' in window
    };

    try {
      const localFetch = await withTimeout(
        fetch('https://127.0.0.1:8444/fetch', {cache: 'no-store', credentials: 'omit'}),
        10000,
        'local h2 fetch'
      );
      out.localFetchStatus = localFetch.status;
      out.localFetchBody = await withTimeout(localFetch.text(), 5000, 'local h2 body');
    } catch (e) {
      out.localFetchError = String(e);
    }

    try {
      const peet = await withTimeout(
        fetch('https://tls.peet.ws/api/all', {cache: 'no-store', credentials: 'omit'}),
        10000,
        'peet fetch'
      );
      out.peetFetchStatus = peet.status;
      if (peet.ok) {
        out.peetFetch = await withTimeout(peet.json(), 5000, 'peet json');
      }
    } catch (e) {
      out.peetFetchError = String(e);
    }

    try {
      await postCapture('full');
      document.title = 'capture-complete';
    } catch (e) {
      document.getElementById('status').textContent = 'error ' + String(e);
      document.title = 'capture-error';
    }
  })();
  </script>
</body>
</html>`
