package main

import (
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/http2"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
)

var safariProfile = profiles.NewClientProfile(
	tls.HelloSafari_26_3,
	map[http2.SettingID]uint32{
		http2.SettingEnablePush:           0,
		http2.SettingMaxConcurrentStreams: 100,
		http2.SettingInitialWindowSize:    2097152,
		http2.SettingNoRFC7540Priorities:  1,
	},
	[]http2.SettingID{
		http2.SettingEnablePush,
		http2.SettingMaxConcurrentStreams,
		http2.SettingInitialWindowSize,
		http2.SettingNoRFC7540Priorities,
	},
	[]string{":method", ":scheme", ":authority", ":path"},
	10420225,
	nil,
	nil,
	0,
	false,
	nil, nil, 0, nil, false,
)

type report struct {
	Match        bool     `json:"match"`
	Differences  []string `json:"differences"`
	TLS          any      `json:"tls"`
	HTTP2        any      `json:"http2"`
	ReferenceTLS any      `json:"reference_tls"`
	ReferenceH2  any      `json:"reference_http2"`
}

func main() {
	safariFile := flag.String("safari", "", "tls.peet.ws report captured from real Safari")
	outFile := flag.String("out", "", "optional comparison JSON output")
	referenceOut := flag.String("reference-out", "", "optional raw Go reference report")
	includePriority := flag.Bool("priority", false, "send priority: u=0, i")
	acceptEncoding := flag.String("accept-encoding", "", "explicit Accept-Encoding for the Go request")
	flag.Parse()
	if strings.TrimSpace(*safariFile) == "" {
		log.Fatal("-safari is required")
	}
	safariRaw, err := os.ReadFile(*safariFile)
	if err != nil {
		log.Fatalf("read Safari report: %v", err)
	}
	var safari map[string]any
	if err := json.Unmarshal(safariRaw, &safari); err != nil {
		log.Fatalf("parse Safari report: %v", err)
	}
	referenceRaw, err := fetchReference(*includePriority, *acceptEncoding)
	if err != nil {
		log.Fatalf("fetch Go reference: %v", err)
	}
	if *referenceOut != "" {
		if err := os.MkdirAll(filepath.Dir(*referenceOut), 0o755); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*referenceOut, referenceRaw, 0o644); err != nil {
			log.Fatal(err)
		}
	}
	var reference map[string]any
	if err := json.Unmarshal(referenceRaw, &reference); err != nil {
		log.Fatalf("parse Go report: %v; body=%s", err, truncate(string(referenceRaw), 300))
	}
	differences := compareReports(safari, reference)
	result := report{
		Match:        len(differences) == 0,
		Differences:  differences,
		TLS:          safari["tls"],
		HTTP2:        safari["http2"],
		ReferenceTLS: reference["tls"],
		ReferenceH2:  reference["http2"],
	}
	raw, _ := json.MarshalIndent(result, "", "  ")
	if *outFile != "" {
		if err := os.MkdirAll(filepath.Dir(*outFile), 0o755); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*outFile, raw, 0o644); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Print(string(raw), "\n")
}

func fetchReference(includePriority bool, acceptEncoding string) ([]byte, error) {
	client, err := tlsclient.NewHttpClient(
		tlsclient.NewNoopLogger(),
		tlsclient.WithClientProfile(safariProfile),
		tlsclient.WithTimeoutSeconds(20),
		tlsclient.WithNotFollowRedirects(),
		tlsclient.WithDisableHttp3(),
	)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, "https://tls.peet.ws/api/all", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	if includePriority {
		req.Header.Set("Priority", "u=0, i")
	}
	if acceptEncoding != "" {
		req.Header.Set("Accept-Encoding", acceptEncoding)
	}
	req.Header[http.HeaderOrderKey] = []string{
		"sec-fetch-dest", "user-agent", "accept", "sec-fetch-site",
		"sec-fetch-mode", "accept-language", "priority", "accept-encoding",
	}
	req.Header[http.PHeaderOrderKey] = []string{":method", ":scheme", ":authority", ":path"}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var reader io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		reader = gz
	}
	return io.ReadAll(reader)
}

func compareReports(safari, reference map[string]any) []string {
	var differences []string
	fields := []struct {
		name string
		path []string
	}{
		{"tls.ja3_hash", []string{"tls", "ja3_hash"}},
		{"tls.ja4", []string{"tls", "ja4"}},
		{"tls.peetprint_hash", []string{"tls", "peetprint_hash"}},
		{"http2.akamai_fingerprint", []string{"http2", "akamai_fingerprint"}},
		{"http2.akamai_fingerprint_hash", []string{"http2", "akamai_fingerprint_hash"}},
	}
	for _, field := range fields {
		left := valueAt(safari, field.path...)
		right := valueAt(reference, field.path...)
		if !reflect.DeepEqual(left, right) {
			differences = append(differences, fmt.Sprintf("%s: safari=%v reference=%v", field.name, left, right))
		}
	}
	leftHeaders := headersFromReport(safari)
	rightHeaders := headersFromReport(reference)
	if !reflect.DeepEqual(leftHeaders, rightHeaders) {
		differences = append(differences, fmt.Sprintf("http2.headers: safari=%v reference=%v", leftHeaders, rightHeaders))
	}
	return differences
}

func valueAt(root map[string]any, path ...string) any {
	var current any = root
	for _, key := range path {
		object, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = object[key]
	}
	return current
}

func headersFromReport(root map[string]any) []string {
	http2, _ := root["http2"].(map[string]any)
	frames, _ := http2["sent_frames"].([]any)
	for _, raw := range frames {
		frame, _ := raw.(map[string]any)
		if frame["frame_type"] != "HEADERS" {
			continue
		}
		values, _ := frame["headers"].([]any)
		out := make([]string, 0, len(values))
		for _, value := range values {
			out = append(out, fmt.Sprint(value))
		}
		return out
	}
	return nil
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}
