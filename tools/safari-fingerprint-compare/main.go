package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	http "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	tls "github.com/bogdanfinn/utls"
	"golang.org/x/crypto/cryptobyte"
)

var safari26Profile = profiles.NewClientProfile(
	tls.HelloSafari_26_3,
	profiles.Safari_16_0.GetSettings(),
	profiles.Safari_16_0.GetSettingsOrder(),
	profiles.Safari_16_0.GetPseudoHeaderOrder(),
	profiles.Safari_16_0.GetConnectionFlow(),
	profiles.Safari_16_0.GetPriorities(),
	profiles.Safari_16_0.GetHeaderPriority(),
	profiles.Safari_16_0.GetStreamID(),
	profiles.Safari_16_0.GetAllowHTTP(),
	nil, nil, 0, nil, false,
)

type clientHelloFingerprint struct {
	CipherSuites           []uint16        `json:"cipher_suites"`
	CipherSuitesNoGrease   []uint16        `json:"cipher_suites_no_grease"`
	ExtensionOrder         []uint16        `json:"extension_order"`
	ExtensionOrderNoGrease []uint16        `json:"extension_order_no_grease"`
	Curves                 []uint16        `json:"curves"`
	CurvesNoGrease         []uint16        `json:"curves_no_grease"`
	PointFormats           []uint8         `json:"point_formats"`
	SignatureAlgorithms    []uint16        `json:"signature_algorithms"`
	SupportedVersions      []uint16        `json:"supported_versions"`
	ALPN                   []string        `json:"alpn"`
	GreasePositions        greasePositions `json:"grease_positions"`
}

type greasePositions struct {
	Cipher    []int `json:"cipher"`
	Extension []int `json:"extension"`
	Curve     []int `json:"curve"`
}

type comparison struct {
	CaptureFile string                 `json:"capture_file"`
	Profile     string                 `json:"profile"`
	Match       bool                   `json:"match"`
	Differences []string               `json:"differences"`
	Safari      clientHelloFingerprint `json:"safari"`
	Reference   clientHelloFingerprint `json:"reference"`
}

func main() {
	captureFile := flag.String("capture", "", "raw TLS first record captured from Safari")
	profile := flag.String("profile", "safari_26_3", "Go TLS profile to compare")
	outFile := flag.String("out", "", "optional JSON output path")
	referenceOut := flag.String("reference-out", "", "optional path to save the reference ClientHello")
	flag.Parse()
	if strings.TrimSpace(*captureFile) == "" {
		log.Fatal("-capture is required")
	}
	safariRaw, err := os.ReadFile(*captureFile)
	if err != nil {
		log.Fatalf("read capture: %v", err)
	}
	safariFP, err := analyze(safariRaw)
	if err != nil {
		log.Fatalf("parse Safari ClientHello: %v", err)
	}
	referenceRaw, err := captureProfileHello(*profile)
	if err != nil {
		log.Fatalf("capture reference profile %q: %v", *profile, err)
	}
	if *referenceOut != "" {
		if err := os.MkdirAll(filepath.Dir(*referenceOut), 0o755); err != nil {
			log.Fatalf("create reference directory: %v", err)
		}
		if err := os.WriteFile(*referenceOut, referenceRaw, 0o644); err != nil {
			log.Fatalf("write reference ClientHello: %v", err)
		}
	}
	referenceFP, err := analyze(referenceRaw)
	if err != nil {
		log.Fatalf("parse reference ClientHello: %v", err)
	}
	differences := compare(safariFP, referenceFP)
	result := comparison{
		CaptureFile: *captureFile,
		Profile:     *profile,
		Match:       len(differences) == 0,
		Differences: differences,
		Safari:      safariFP,
		Reference:   referenceFP,
	}
	raw, _ := json.MarshalIndent(result, "", "  ")
	if *outFile != "" {
		if err := os.MkdirAll(filepath.Dir(*outFile), 0o755); err != nil {
			log.Fatalf("create output directory: %v", err)
		}
		if err := os.WriteFile(*outFile, raw, 0o644); err != nil {
			log.Fatalf("write report: %v", err)
		}
	}
	fmt.Print(string(raw), "\n")
}

func compare(safari, reference clientHelloFingerprint) []string {
	type field struct {
		name  string
		left  any
		right any
	}
	fields := []field{
		{"cipher_suites_no_grease", safari.CipherSuitesNoGrease, reference.CipherSuitesNoGrease},
		{"extension_order_no_grease", safari.ExtensionOrderNoGrease, reference.ExtensionOrderNoGrease},
		{"curves_no_grease", safari.CurvesNoGrease, reference.CurvesNoGrease},
		{"point_formats", safari.PointFormats, reference.PointFormats},
		{"signature_algorithms", safari.SignatureAlgorithms, reference.SignatureAlgorithms},
		{"supported_versions", safari.SupportedVersions, reference.SupportedVersions},
		{"alpn", safari.ALPN, reference.ALPN},
		{"grease_positions", safari.GreasePositions, reference.GreasePositions},
	}
	var differences []string
	for _, item := range fields {
		if !reflect.DeepEqual(item.left, item.right) {
			differences = append(differences, fmt.Sprintf("%s: safari=%v reference=%v", item.name, item.left, item.right))
		}
	}
	return differences
}

func captureProfileHello(profileName string) ([]byte, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()

	if profileName != "safari_26_3" && profileName != "safari_27_2" {
		return nil, fmt.Errorf("unsupported reference profile %q", profileName)
	}
	client, err := tlsclient.NewHttpClient(
		tlsclient.NewNoopLogger(),
		tlsclient.WithClientProfile(safari26Profile),
		tlsclient.WithTimeoutSeconds(5),
		tlsclient.WithNotFollowRedirects(),
		tlsclient.WithInsecureSkipVerify(),
	)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()

	done := make(chan struct{})
	go func() {
		defer close(done)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+ln.Addr().String()+"/", nil)
		resp, _ := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
	}()

	conn, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	if header[0] != 22 {
		return nil, fmt.Errorf("record type = %d, want handshake", header[0])
	}
	payload := make([]byte, int(binary.BigEndian.Uint16(header[3:5])))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	_ = conn.Close()
	<-done
	return append(header, payload...), nil
}

func analyze(raw []byte) (clientHelloFingerprint, error) {
	spec, err := (&tls.Fingerprinter{AllowBluntMimicry: true}).RawClientHello(raw)
	if err != nil {
		return clientHelloFingerprint{}, err
	}
	fp := clientHelloFingerprint{}
	for index, id := range spec.CipherSuites {
		fp.CipherSuites = append(fp.CipherSuites, id)
		if isGrease(id) {
			fp.GreasePositions.Cipher = append(fp.GreasePositions.Cipher, index)
		} else {
			fp.CipherSuitesNoGrease = append(fp.CipherSuitesNoGrease, id)
		}
	}

	var body, skipped, extensions cryptobyte.String
	data := cryptobyte.String(raw[5:])
	if !data.Skip(1) || !data.ReadUint24LengthPrefixed(&body) || !body.Skip(34) ||
		!body.ReadUint8LengthPrefixed(&skipped) || !body.ReadUint16LengthPrefixed(&skipped) ||
		!body.ReadUint8LengthPrefixed(&skipped) || !body.ReadUint16LengthPrefixed(&extensions) {
		return fp, fmt.Errorf("invalid ClientHello framing")
	}
	for index := 0; !extensions.Empty(); index++ {
		var id uint16
		var payload cryptobyte.String
		if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&payload) {
			return fp, fmt.Errorf("invalid extension framing")
		}
		fp.ExtensionOrder = append(fp.ExtensionOrder, id)
		if isGrease(id) {
			fp.GreasePositions.Extension = append(fp.GreasePositions.Extension, index)
		} else {
			fp.ExtensionOrderNoGrease = append(fp.ExtensionOrderNoGrease, id)
		}
	}

	for _, extension := range spec.Extensions {
		switch value := extension.(type) {
		case *tls.ALPNExtension:
			fp.ALPN = append(fp.ALPN, value.AlpnProtocols...)
		case *tls.SupportedCurvesExtension:
			for index, curve := range value.Curves {
				id := uint16(curve)
				fp.Curves = append(fp.Curves, id)
				if isGrease(id) {
					fp.GreasePositions.Curve = append(fp.GreasePositions.Curve, index)
				} else {
					fp.CurvesNoGrease = append(fp.CurvesNoGrease, id)
				}
			}
		case *tls.SupportedPointsExtension:
			fp.PointFormats = append(fp.PointFormats, value.SupportedPoints...)
		case *tls.SignatureAlgorithmsExtension:
			for _, algorithm := range value.SupportedSignatureAlgorithms {
				id := uint16(algorithm)
				if !isGrease(id) {
					fp.SignatureAlgorithms = append(fp.SignatureAlgorithms, id)
				}
			}
		case *tls.SupportedVersionsExtension:
			for _, version := range value.Versions {
				if !isGrease(version) {
					fp.SupportedVersions = append(fp.SupportedVersions, version)
				}
			}
		}
	}
	return fp, nil
}

func isGrease(id uint16) bool {
	return id&0x0f0f == 0x0a0a && byte(id>>8) == byte(id)
}
