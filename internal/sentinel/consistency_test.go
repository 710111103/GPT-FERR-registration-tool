package sentinel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func decodeConfigArray(t *testing.T, token string) []any {
	t.Helper()
	trimmed := strings.TrimSpace(token)
	if strings.HasPrefix(trimmed, "{") {
		var envelope struct {
			P string `json:"p"`
		}
		if err := json.Unmarshal([]byte(trimmed), &envelope); err == nil && envelope.P != "" {
			trimmed = envelope.P
		}
	}
	trimmed = strings.TrimPrefix(trimmed, "gAAAAAC")
	trimmed = strings.TrimPrefix(trimmed, "gAAAAAB")
	trimmed = strings.TrimSuffix(trimmed, "~S")
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		t.Fatalf("decode sentinel p: %v", err)
	}
	var arr []any
	if err := json.Unmarshal(raw, &arr); err != nil {
		t.Fatalf("decode config JSON: %v", err)
	}
	return arr
}

func TestSyntheticConfigUsesAccountHardware(t *testing.T) {
	req := Request{
		UserAgent:           "Mozilla/5.0 Chrome/152.0.0.0 Safari/537.36",
		ChromeMajor:         "152",
		Language:            "de-DE",
		Languages:           LanguagesFor("de-DE"),
		Timezone:            "Europe/Berlin",
		Screen:              "1366x768",
		DeviceID:            "did-test",
		Flow:                "authorize_continue",
		BuildID:             "build-test",
		HardwareConcurrency: 12,
		DeviceMemory:        4,
		DevicePixelRatio:    1.25,
		JSHeapSizeLimit:     2147483648,
		WebGLVendor:         "Google Inc. (NVIDIA)",
		WebGLRenderer:       "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060)",
		CanvasSeed:          "canvas-test",
		AudioSeed:           "canvas-test",
	}
	arr := buildConfigArray(req, time.Unix(1_800_000_000, 0), 0, 0)
	if got := arr[0]; got != 2134 {
		t.Fatalf("screen sum = %v, want 2134", got)
	}
	if got := arr[2]; got != int64(2147483648) {
		t.Fatalf("heap limit = %v, want 2147483648", got)
	}
	if got := arr[16]; got != 12 {
		t.Fatalf("hardwareConcurrency = %v, want 12", got)
	}
	if got := arr[7]; got != "de-DE" {
		t.Fatalf("language = %v, want de-DE", got)
	}
}

func TestSyntheticAndNodeShareHardwareFields(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	runner, err := filepath.Abs(filepath.Join("..", "..", "sentinel", "sentinel-runner.js"))
	if err != nil {
		t.Fatal(err)
	}
	req := Request{
		UserAgent:           "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
		ChromeMajor:         "152",
		Language:            "de-DE",
		Languages:           LanguagesFor("de-DE"),
		Timezone:            "Europe/Berlin",
		Screen:              "1366x768",
		DeviceID:            "do-not-share-device",
		Flow:                "authorize_continue",
		BuildID:             "build-test",
		Platform:            "Windows",
		PlatformVersion:     "10.0.0",
		Architecture:        "x86",
		Bitness:             "64",
		HardwareConcurrency: 12,
		DeviceMemory:        4,
		DevicePixelRatio:    1.25,
		JSHeapSizeLimit:     2147483648,
		WebGLVendor:         "Google Inc. (NVIDIA)",
		WebGLRenderer:       "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)",
		CanvasSeed:          "canvas-test",
		AudioSeed:           "canvas-test",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	syntheticP, err := NewSynthetic().Requirements(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	nodeP, err := NewNode(nodeBin, runner).Requirements(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	synthetic := decodeConfigArray(t, syntheticP)
	node := decodeConfigArray(t, nodeP)
	for _, index := range []int{0, 2, 4, 6, 7, 8, 16, 24} {
		if fmt.Sprint(synthetic[index]) != fmt.Sprint(node[index]) {
			t.Fatalf("config[%d] differs: synthetic=%v (%T) node=%v (%T)", index, synthetic[index], synthetic[index], node[index], node[index])
		}
	}
}

func TestRunnerCanvasAndWebGLUseProfileSeed(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	runner, err := filepath.Abs(filepath.Join("..", "..", "sentinel", "sentinel-runner.js"))
	if err != nil {
		t.Fatal(err)
	}
	const script = `
const runner = require(process.argv[1]);
function make(seed) {
  const canvas = runner.createCanvas(300, 150, false, {
    canvasSeed: seed,
    webglVendor: "Google Inc. (NVIDIA)",
    webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060)",
  });
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#f2f2f2";
  ctx.fillRect(0, 0, 300, 150);
  ctx.fillStyle = "#4a4a4a";
  ctx.font = "14px Arial";
  ctx.fillText("fingerprint", 22, 48);
  const gl = canvas.getContext("webgl");
  const debug = gl.getExtension("WEBGL_debug_renderer_info");
  return {
    data: canvas.toDataURL(),
    vendor: gl.getParameter(debug.UNMASKED_VENDOR_WEBGL),
    renderer: gl.getParameter(debug.UNMASKED_RENDERER_WEBGL),
    pixel: Array.from(ctx.getImageData(22, 32, 4, 4).data),
  };
}
process.stdout.write(JSON.stringify({a: make("seed-a"), b: make("seed-a"), c: make("seed-b")}));
`
	cmd := exec.Command(nodeBin, "-e", script, runner)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("canvas probe failed: %v\n%s", err, raw)
	}
	var got struct {
		A struct {
			Data     string `json:"data"`
			Vendor   string `json:"vendor"`
			Renderer string `json:"renderer"`
			Pixel    []int  `json:"pixel"`
		} `json:"a"`
		B struct {
			Data string `json:"data"`
		} `json:"b"`
		C struct {
			Data string `json:"data"`
		} `json:"c"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode probe: %v\n%s", err, raw)
	}
	if !strings.HasPrefix(got.A.Data, "data:image/png;base64,") || got.A.Data == got.C.Data {
		t.Fatalf("canvas output is not seeded/varied")
	}
	if got.A.Data != got.B.Data {
		t.Fatalf("same seed produced different canvas output")
	}
	if got.A.Vendor != "Google Inc. (NVIDIA)" || !strings.Contains(got.A.Renderer, "RTX 3060") {
		t.Fatalf("webgl identity = %q / %q", got.A.Vendor, got.A.Renderer)
	}
	if len(got.A.Pixel) == 0 {
		t.Fatalf("canvas pixels are empty")
	}
}

func TestRunnerCanvasAndAudioUseDifferentDomainTags(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	runner, err := filepath.Abs(filepath.Join("..", "..", "sentinel", "sentinel-runner.js"))
	if err != nil {
		t.Fatal(err)
	}
	const script = `
const runner = require(process.argv[1]);
const seed = "domain-separated-account-seed";
function canvasData() {
  const canvas = runner.createCanvas(48, 24, false, {canvasSeed: seed});
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#f2f2f2";
  ctx.fillRect(0, 0, 48, 24);
  ctx.fillStyle = "#4a4a4a";
  ctx.fillText("seed", 4, 18);
  return canvas.toDataURL();
}
function audioData() {
  const AudioContext = runner.createAudioContext({audioSeed: seed});
  const context = new AudioContext();
  const oscillator = context.createOscillator();
  return String(context.sampleRate) + ":" + String(oscillator.frequency.value);
}
process.stdout.write(JSON.stringify({
  canvas: canvasData(),
  canvasAgain: canvasData(),
  audio: audioData(),
  audioAgain: audioData(),
  canvasDomain: runner.createSeededRandom(seed + ":canvas:48x24")(),
  audioDomain: runner.createSeededRandom(seed + ":audio")(),
}));
`
	cmd := exec.Command(nodeBin, "-e", script, runner)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("domain probe failed: %v\n%s", err, raw)
	}
	var got struct {
		Canvas       string  `json:"canvas"`
		CanvasAgain  string  `json:"canvasAgain"`
		Audio        string  `json:"audio"`
		AudioAgain   string  `json:"audioAgain"`
		CanvasDomain float64 `json:"canvasDomain"`
		AudioDomain  float64 `json:"audioDomain"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode domain probe: %v\n%s", err, raw)
	}
	if got.Canvas == "" || got.Canvas != got.CanvasAgain {
		t.Fatal("Canvas output is empty or not stable for the shared account seed")
	}
	if got.Audio == "" || got.Audio != got.AudioAgain {
		t.Fatal("Audio output is empty or not stable for the shared account seed")
	}
	if got.Canvas == got.Audio || got.CanvasDomain == got.AudioDomain {
		t.Fatal("Canvas and Audio were not separated by their domain tags")
	}
}

func TestRunnerUsesSingleAccountNoiseSeedForCanvasAndAudio(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	runner, err := filepath.Abs(filepath.Join("..", "..", "sentinel", "sentinel-runner.js"))
	if err != nil {
		t.Fatal(err)
	}
	const script = `
const runner = require(process.argv[1]);
const seed = "one-sided-account-seed";
function canvasProbe(options) {
  const canvas = runner.createCanvas(48, 24, false, options);
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#f2f2f2";
  ctx.fillRect(0, 0, 48, 24);
  ctx.fillStyle = "#4a4a4a";
  ctx.fillText("seed", 4, 18);
  return canvas.toDataURL();
}
function audioProbe(options) {
  const AudioContext = runner.createAudioContext(options);
  const context = new AudioContext();
  const oscillator = context.createOscillator();
  return context.sampleRate + ":" + oscillator.frequency.value;
}
process.stdout.write(JSON.stringify({
  seeds: {
    canvasOnly: runner.resolveAccountNoiseSeed({canvasSeed: seed}),
    audioOnly: runner.resolveAccountNoiseSeed({audioSeed: seed}),
    neither: runner.resolveAccountNoiseSeed({}),
  },
  conflictError: (() => {
    try {
      runner.resolveAccountNoiseSeed({canvasSeed: seed, audioSeed: "other-seed"});
      return "";
    } catch (error) {
      return String(error && error.message || error);
    }
  })(),
  canvasFromCanvasSeed: canvasProbe({canvasSeed: seed}),
  canvasFromAudioSeed: canvasProbe({audioSeed: seed}),
  audioFromCanvasSeed: audioProbe({canvasSeed: seed}),
  audioFromAudioSeed: audioProbe({audioSeed: seed}),
}));
`
	cmd := exec.Command(nodeBin, "-e", script, runner)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("noise seed probe failed: %v\n%s", err, raw)
	}
	var got struct {
		Seeds                map[string]string `json:"seeds"`
		ConflictError        string            `json:"conflictError"`
		CanvasFromCanvasSeed string            `json:"canvasFromCanvasSeed"`
		CanvasFromAudioSeed  string            `json:"canvasFromAudioSeed"`
		AudioFromCanvasSeed  string            `json:"audioFromCanvasSeed"`
		AudioFromAudioSeed   string            `json:"audioFromAudioSeed"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode noise seed probe: %v\n%s", err, raw)
	}
	const seed = "one-sided-account-seed"
	if got.Seeds["canvasOnly"] != seed || got.Seeds["audioOnly"] != seed {
		t.Fatalf("one-sided seeds did not resolve to the same account seed: %+v", got.Seeds)
	}
	if got.Seeds["neither"] == "" {
		t.Fatal("missing seeds did not resolve to a shared default")
	}
	if !strings.Contains(got.ConflictError, "canvas/audio seed mismatch") {
		t.Fatalf("conflicting seeds were not rejected: %q", got.ConflictError)
	}
	if got.CanvasFromCanvasSeed == "" || got.CanvasFromCanvasSeed != got.CanvasFromAudioSeed {
		t.Fatal("Canvas output changed when the shared seed was supplied through audioSeed")
	}
	if got.AudioFromCanvasSeed == "" || got.AudioFromCanvasSeed != got.AudioFromAudioSeed {
		t.Fatal("Audio output changed when the shared seed was supplied through canvasSeed")
	}
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isReactDocumentKey(key string) bool {
	for _, prefix := range []string{"_reactListening", "__reactContainer$"} {
		if strings.HasPrefix(key, prefix) {
			suffix := strings.TrimPrefix(key, prefix)
			return len(suffix) == 12 && isHexString(suffix)
		}
	}
	return false
}

// TestSyntheticSampleSlotsMatchSDKShape 锁定 [10]/[11]/[12] 与真 sdk.js 的结构：
// [10] 是 键名−String(值)，[11] 是 document 纯键名，[12] 是 window 纯键名，
// 且三者在多次调用之间必须变化，避免写死常量成为可对比的标记。
func TestSyntheticSampleSlotsMatchSDKShape(t *testing.T) {
	navKeys := make(map[string]bool, len(navigatorProtoSampleKeys))
	for _, key := range navigatorProtoSampleKeys {
		navKeys[key] = true
	}
	docKeys := make(map[string]bool, len(documentSampleKeys))
	for _, key := range documentSampleKeys {
		docKeys[key] = true
	}
	winKeys := make(map[string]bool, len(windowSampleKeys))
	for _, key := range windowSampleKeys {
		winKeys[key] = true
	}

	req := Request{
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
		Language:  "en-US",
		Languages: LanguagesFor("en-US"),
		Timezone:  "UTC",
		Screen:    "1920x1080",
		DeviceID:  "did-shape-test",
	}

	seen10 := make(map[string]bool)
	seen11 := make(map[string]bool)
	seen12 := make(map[string]bool)
	for i := 0; i < 200; i++ {
		arr := buildConfigArray(req, time.Unix(1_800_000_000, 0), 0.0, 0.0)
		s10, ok := arr[10].(string)
		if !ok {
			t.Fatalf("config[10] type = %T, want string", arr[10])
		}
		s11, ok := arr[11].(string)
		if !ok {
			t.Fatalf("config[11] type = %T, want string", arr[11])
		}
		s12, ok := arr[12].(string)
		if !ok {
			t.Fatalf("config[12] type = %T, want string", arr[12])
		}

		if strings.Contains(s10, "\u2212") {
			parts := strings.SplitN(s10, "\u2212", 2)
			key, value := parts[0], parts[1]
			if !navKeys[key] || key == "doNotTrack" {
				t.Fatalf("config[10] has unexpected navigator key %q in %q", key, s10)
			}
			if key == "credentials" {
				if value != "[object CredentialsContainer]" {
					t.Fatalf("config[10] credentials value = %q", value)
				}
			} else if value != "function "+key+"() { [native code] }" {
				t.Fatalf("config[10] native function value = %q, want function %s() { [native code] }", value, key)
			}
		} else if s10 != "doNotTrack" {
			t.Fatalf("config[10] = %q, want doNotTrack or <key>−<value>", s10)
		}

		if !docKeys[s11] && !isReactDocumentKey(s11) {
			t.Fatalf("config[11] = %q, not a document key", s11)
		}
		if !winKeys[s12] {
			t.Fatalf("config[12] = %q, not a window key", s12)
		}

		seen10[s10] = true
		seen11[s11] = true
		seen12[s12] = true
	}
	if len(seen10) < 5 {
		t.Fatalf("config[10] only produced %d distinct values in 200 calls", len(seen10))
	}
	if len(seen11) < 20 {
		t.Fatalf("config[11] only produced %d distinct values in 200 calls", len(seen11))
	}
	if len(seen12) < 20 {
		t.Fatalf("config[12] only produced %d distinct values in 200 calls", len(seen12))
	}
}

func TestSyntheticScriptSrcSlotIsAccountStable(t *testing.T) {
	base := Request{DeviceID: "did-script-stable", BuildID: "prod-abc123"}
	first := scriptSrcSample(base)
	for i := 0; i < 16; i++ {
		if got := scriptSrcSample(base); got != first {
			t.Fatalf("script src 不稳定: %q != %q", got, first)
		}
	}
	if strings.Contains(first, "20260810913b") {
		t.Fatalf("script src 仍是硬编码值: %q", first)
	}
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		seen[scriptSrcSample(Request{DeviceID: fmt.Sprintf("did-%d", i), BuildID: "prod-abc123"})] = true
	}
	if len(seen) < 3 {
		t.Fatalf("script src 池未分散: %d 种", len(seen))
	}
}

// dx 无法解码时（服务器字段残缺、base64 损坏）必须退回本地合成轨迹，
// 保证注册流程不中断；合成形态与真 SDK 的 t 一致：base64(轨迹 XOR p)。
func TestSyntheticTraceFallbackWhenDXInvalid(t *testing.T) {
	req := Request{
		DeviceID:            "did-trace",
		BuildID:             "prod-abc123",
		Timezone:            "Asia/Shanghai",
		Screen:              "1920x1080",
		Language:            "zh-CN",
		Languages:           LanguagesFor("zh-CN"),
		HardwareConcurrency: 8,
		JSHeapSizeLimit:     4294967296,
	}
	ch := Challenge{
		Token:     "tok-trace",
		Turnstile: json.RawMessage(`{"required":true,"dx":"` + strings.Repeat("A", 20000) + `"}`),
	}
	p := "gAAAAAC" + strings.Repeat("B", 600) + "~S"
	out, err := NewSynthetic().Solve(context.Background(), req, ch, p)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		T string `json:"t"`
	}
	if err := json.Unmarshal([]byte(out), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.T == "" {
		t.Fatal("t 为空")
	}
	if strings.HasPrefix(envelope.T, "{") {
		t.Fatalf("t 仍是 challenge 原文: %q", envelope.T)
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.T)
	if err != nil {
		t.Fatalf("t 不是合法 base64: %v", err)
	}
	key := []byte(p)
	plain := make([]byte, len(raw))
	for i := range raw {
		plain[i] = raw[i] ^ key[i%len(key)]
	}
	if !json.Valid(plain) {
		t.Fatalf("t XOR p 后不是合法 JSON")
	}
	if !strings.HasPrefix(string(plain), "[[8,62,") {
		t.Fatalf("trace 首帧不符: %q", string(plain[:20]))
	}
	var frames []json.RawMessage
	if err := json.Unmarshal(plain, &frames); err != nil {
		t.Fatal(err)
	}
	if len(frames) < 40 || len(frames) > 120 {
		t.Fatalf("trace 帧数异常: %d", len(frames))
	}
	if len(envelope.T) < 900 || len(envelope.T) > 2600 {
		t.Fatalf("t 长度异常: %d", len(envelope.T))
	}
}

// Solve 在 dx 合法时必须走真 sdk.js 路径：t 由服务器下发的 DX 程序执行得出，
// 不再是"本地合成 JSON 再 XOR"的形似产物。
func TestSyntheticSolveUsesRealDXProgram(t *testing.T) {
	dx, key := loadDXFixture(t)
	req := Request{
		DeviceID:            "did-real-dx",
		BuildID:             "prod-abc123",
		Timezone:            "Asia/Shanghai",
		Screen:              "1920x1080",
		Language:            "zh-CN",
		Languages:           LanguagesFor("zh-CN"),
		UserAgent:           "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
		Platform:            "Win32",
		HardwareConcurrency: 8,
		DeviceMemory:        8,
		DevicePixelRatio:    1,
		JSHeapSizeLimit:     4294967296,
		CanvasSeed:          "canvas-seed-real",
	}
	ch := Challenge{
		Token:     "tok-real-dx",
		Turnstile: json.RawMessage(`{"required":true,"dx":"` + dx + `"}`),
	}
	out, err := NewSynthetic().Solve(context.Background(), req, ch, key)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		T string `json:"t"`
		C string `json:"c"`
		P string `json:"p"`
	}
	if err := json.Unmarshal([]byte(out), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.T == "" {
		t.Fatal("t 为空")
	}
	if envelope.C != ch.Token || envelope.P != key {
		t.Fatalf("信封字段串了: c=%q p=%q", envelope.C, envelope.P)
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.T)
	if err != nil {
		t.Fatalf("t 不是合法 base64: %v", err)
	}
	if json.Valid(raw) {
		t.Fatal("t 仍是本地合成的 JSON 轨迹，没有走真 DX 程序")
	}
	if len(envelope.T) < 700 || len(envelope.T) > 2200 {
		t.Fatalf("t 长度异常: %d", len(envelope.T))
	}
}
