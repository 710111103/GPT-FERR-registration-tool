// Package sentinel 封装 OpenAI Sentinel token 的生成。
package sentinel

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// Challenge 是 /backend-api/sentinel/req 返回的挑战。
type Challenge struct {
	Token       string          `json:"token"`
	Turnstile   json.RawMessage `json:"turnstile,omitempty"`
	ProofOfWork *ProofOfWork    `json:"proofofwork,omitempty"`
	So          json.RawMessage `json:"so,omitempty"`
}

// ProofOfWork 是工作量证明参数。
type ProofOfWork struct {
	Required   bool   `json:"required"`
	Seed       string `json:"seed"`
	Difficulty string `json:"difficulty"`
}

// Request 是生成 token 所需的上下文。
type Request struct {
	UserAgent   string
	ChromeMajor string
	Language    string
	Languages   []string
	Timezone    string
	Screen      string // 形如 1920x1080
	DeviceID    string
	Flow        string // 例如 "authorize_continue"
	BuildID     string

	// 账号级硬件画像。sdk_js 与 synthetic 必须读取同一组值，
	// 否则 Node 不可用而自动降级时，同一账号会突然换 CPU/内存/DPR/GPU。
	Platform            string
	PlatformVersion     string
	Architecture        string
	Bitness             string
	HardwareConcurrency int
	DeviceMemory        int
	DevicePixelRatio    float64
	JSHeapSizeLimit     int64
	WebGLVendor         string
	WebGLRenderer       string
	CanvasSeed          string
	AudioSeed           string
}

// LanguagesFor 返回与主语言一致的 navigator.languages 列表。
// Sentinel SDK 会同时读取 language 与 languages；只传前者会导致 JS 指纹
// 沿用脚本里的日本默认值，与德国等代理地区发生冲突。
func LanguagesFor(language string) []string {
	primary := strings.TrimSpace(language)
	if primary == "" {
		primary = "en-US"
	}
	base := primary
	if i := strings.IndexByte(base, '-'); i > 0 {
		base = base[:i]
	}
	out := []string{primary}
	if !strings.EqualFold(base, primary) {
		out = append(out, base)
	}
	if !strings.EqualFold(base, "en") {
		out = append(out, "en-US", "en")
	}
	return out
}

// Solver 生成 Sentinel token。
type Solver interface {
	Name() string
	Requirements(ctx context.Context, req Request) (string, error)
	Solve(ctx context.Context, req Request, ch Challenge, p string) (string, error)
}

// ---- synthetic：纯 Go 高精合成，不依赖 Node ----

type SyntheticSolver struct{}

func NewSynthetic() *SyntheticSolver { return &SyntheticSolver{} }

func (s *SyntheticSolver) Name() string { return "synthetic" }

// buildConfigArray 生成符合 sdk.js getConfig() 的 25 维浏览器指纹数组。
func buildConfigArray(req Request, now time.Time, attempt any, elapsedMs any) []any {
	loc, err := time.LoadLocation(req.Timezone)
	if err != nil {
		loc = time.UTC
	}
	dateStr := formatJSDate(now, loc, req.Timezone)

	nowMs := float64(now.UnixNano()) / 1e6
	perfNow := 26000.0 + randFloat()*6000.0
	timeOrigin := nowMs - perfNow

	langPrimary := req.Language
	if langPrimary == "" {
		langPrimary = "en-US"
	}
	languages := req.Languages
	if len(languages) == 0 {
		languages = LanguagesFor(langPrimary)
	}

	ua := req.UserAgent
	if ua == "" {
		ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36"
	}
	cores := req.HardwareConcurrency
	if cores <= 0 {
		cores = 8
	}
	heapLimit := req.JSHeapSizeLimit
	if heapLimit <= 0 {
		heapLimit = 4294967296
	}

	return []any{
		screenSum(req.Screen),           // [0] screen.width + screen.height
		dateStr,                         // [1] Date.toString() 字符串
		heapLimit,                       // [2] performance.memory.jsHeapSizeLimit
		attempt,                         // [3] PoW 尝试次数（requirements 阶段为随机小数）
		ua,                              // [4] navigator.userAgent
		scriptSrcSample(req),            // [5] script src
		sentinelBuildPath(req.BuildID),  // [6] data-build 对应的 app build path
		langPrimary,                     // [7] navigator.language
		strings.Join(languages, ","),    // [8] navigator.languages
		elapsedMs,                       // [9] PoW 耗时毫秒数（requirements 阶段为随机小数）
		sampleNavigatorPrototype(),      // [10] navigator 原型键名−String(值)
		sampleDocumentKey(req.DeviceID), // [11] document 枚举键名（含 React expandos）
		sampleWindowKey(),               // [12] window 枚举键名
		perfNow,                         // [13] performance.now()
		req.DeviceID,                    // [14] sid (oai-did)
		"",                              // [15] URL search params
		cores,                           // [16] navigator.hardwareConcurrency
		timeOrigin,                      // [17] performance.timeOrigin
		0,                               // [18] Number("ai" in window)
		0,                               // [19] Number("createPRNG" in window)
		0,                               // [20] Number("cache" in window)
		0,                               // [21] Number("data" in window)
		0,                               // [22] Number("solana" in window)
		0,                               // [23] Number("dump" in window，Firefox 特有为 0)
		0,                               // [24] requestIdleCallback presence, aligned with sdk_js sandbox
	}
}

// 真 sdk.js 的 [10]/[11]/[12] 三个槽位都从当前运行环境随机取键，写死常量
// 会让每个账号、每次调用呈现同一个值。下面的键池按 Chrome 152 / Windows
// 的枚举结果构造，采样在每次 buildConfigArray 时重新进行，与 SDK 的取键行为一致。

// navigatorProtoSampleKeys 是 Object.keys(Object.getPrototypeOf(navigator))
// 在 Chrome 152 / Windows 上的完整结果。
var navigatorProtoSampleKeys = []string{
	"createAuctionNonce",
	"clearOriginJoinedAdInterestGroups",
	"updateAdInterestGroups",
	"canLoadAdAuctionFencedFrame",
	"registerProtocolHandler",
	"deprecatedReplaceInURN",
	"getBattery",
	"getGamepads",
	"javaEnabled",
	"sendBeacon",
	"vibrate",
	"doNotTrack",
	"credentials",
}

// documentSampleKeys 是 Object.keys(document) 在 Chrome 152 上的 DOM 部分。
// React 注入的 _reactListening<hex> / __reactContainer$<hex> 在采样时追加。
var documentSampleKeys = []string{
	"currentScript", "scripts", "cookie", "URL", "documentURI", "referrer", "title",
	"origin", "location", "characterSet", "charset", "compatMode", "contentType",
	"readyState", "visibilityState", "hidden", "wasDiscarded", "prerendering",
	"fullscreenEnabled", "fullscreenElement", "pointerLockElement", "scrollingElement",
	"activeElement", "adoptedStyleSheets", "fonts", "timeline", "pictureInPictureEnabled",
	"alinkColor", "bgColor", "fgColor", "linkColor", "vlinkColor",
	"anchors", "applets", "images", "links", "embeds", "forms", "plugins", "all",
	"children", "childElementCount", "firstElementChild", "lastElementChild",
	"firstChild", "lastChild", "nextSibling", "previousSibling",
	"parentNode", "parentElement", "ownerDocument", "nodeType", "nodeName", "nodeValue",
	"baseURI", "isConnected", "dir", "designMode", "domain", "lastModified",
	"selectedStyleSheetSet", "lastStyleSheetSet", "preferredStyleSheetSet", "styleSheetSets",
	"xmlEncoding", "xmlStandalone", "xmlVersion",
	"onfullscreenchange", "onfullscreenerror", "onpointerlockchange", "onpointerlockerror",
	"onreadystatechange", "onselectionchange", "onvisibilitychange",
	"oncopy", "oncut", "onpaste", "onabort", "onauxclick",
	"onbeforeinput", "onbeforecopy", "onbeforecut", "onbeforepaste",
	"onblur", "oncancel", "oncanplay", "oncanplaythrough", "onchange", "onclick", "onclose",
	"oncontextmenu", "ondblclick", "ondrag", "ondragend", "ondragenter", "ondragleave",
	"ondragover", "ondragstart", "ondrop", "ondurationchange", "onemptied", "onended",
	"onerror", "onfocus", "onformdata", "oninput", "oninvalid",
	"onkeydown", "onkeypress", "onkeyup", "onload", "onloadeddata", "onloadedmetadata",
	"onloadstart", "onmousedown", "onmouseenter", "onmouseleave", "onmousemove",
	"onmouseout", "onmouseover", "onmouseup", "onmousewheel", "onpause", "onplay",
	"onplaying", "onprogress", "onratechange", "onreset", "onresize", "onscroll",
	"onscrollend", "onsecuritypolicyviolation", "onseeked", "onseeking", "onselect",
	"onselectstart", "onslotchange", "onstalled", "onsubmit", "onsuspend", "ontimeupdate",
	"ontoggle", "ontouchcancel", "ontouchend", "ontouchmove", "ontouchstart",
	"ontransitioncancel", "ontransitionend", "ontransitionrun", "ontransitionstart",
	"onvolumechange", "onwaiting", "onwheel",
	"append", "appendChild", "addEventListener", "removeEventListener", "dispatchEvent",
	"cloneNode", "compareDocumentPosition", "contains", "getRootNode", "hasChildNodes",
	"insertBefore", "isDefaultNamespace", "isEqualNode", "isSameNode",
	"lookupNamespaceURI", "lookupPrefix", "normalize", "removeChild", "replaceChild",
	"createAttribute", "createAttributeNS", "createCDATASection", "createComment",
	"createDocumentFragment", "createElement", "createElementNS", "createEvent",
	"createNodeIterator", "createProcessingInstruction", "createRange", "createTextNode",
	"createTreeWalker", "elementFromPoint", "elementsFromPoint", "getElementById",
	"getElementsByClassName", "getElementsByTagName", "getElementsByTagNameNS",
	"getSelection", "hasFocus", "importNode", "adoptNode", "querySelector", "querySelectorAll",
	"captureEvents", "releaseEvents",
}

// windowSampleKeys 是 Object.keys(window) 在 Chrome 152 / Windows 上的常见子集。
var windowSampleKeys = []string{
	"document", "location", "navigator", "history", "screen", "localStorage", "sessionStorage",
	"indexedDB", "caches", "crypto", "performance", "origin", "isSecureContext",
	"crossOriginIsolated", "closed", "length", "name", "opener", "parent", "top", "self",
	"frames", "customElements", "trustedTypes", "speechSynthesis", "visualViewport",
	"external", "status", "devicePixelRatio", "innerWidth", "innerHeight", "outerWidth",
	"outerHeight", "screenX", "screenY", "screenLeft", "screenTop", "scrollX", "scrollY",
	"pageXOffset", "pageYOffset", "locationbar", "menubar", "personalbar", "scrollbars",
	"statusbar", "toolbar",
	"alert", "confirm", "prompt", "open", "close", "print", "stop", "focus", "blur",
	"getSelection", "find", "scroll", "scrollTo", "scrollBy", "moveTo", "moveBy",
	"resizeTo", "resizeBy", "structuredClone", "reportError", "createImageBitmap",
	"getComputedStyle", "matchMedia", "requestAnimationFrame", "cancelAnimationFrame",
	"setTimeout", "clearTimeout", "setInterval", "clearInterval", "queueMicrotask",
	"requestIdleCallback", "cancelIdleCallback", "fetch", "atob", "btoa", "postMessage",
	"captureEvents",
	"Blob", "CacheStorage", "Crypto", "CredentialsContainer", "DOMException", "DOMParser",
	"Event", "EventTarget", "File", "FileReader", "FormData", "Headers", "HTMLElement",
	"HTMLCollection", "HTMLDocument", "Image", "MessageChannel", "MessagePort",
	"MutationObserver", "Navigator", "Node", "NodeList", "Performance",
	"PerformanceObserver", "Request", "Response", "Screen", "Selection", "Storage",
	"TextDecoder", "TextEncoder", "URL", "URLSearchParams", "WebGLRenderingContext",
	"WebGL2RenderingContext", "WebSocket", "Window", "Worker", "XMLHttpRequest",
	"TrustedTypePolicy", "TrustedTypePolicyFactory", "WebGLSync",
	"DocumentPictureInPicture", "DocumentPictureInPictureEvent", "NavigationHistoryEntry",
	"RTCIceTransport", "MediaStreamTrack", "GPUPipelineError", "GPUMapMode", "WakeLock",
	"WakeLockSentinel", "ScreenDetails", "ScreenDetailed", "VirtualKeyboard",
	"ViewTransition", "Highlight", "HighlightRegistry", "IdleDetector", "LockManager",
	"CookieStore", "BluetoothRemoteGATTService", "SVGStringList", "SVGNumber",
	"SVGLengthList", "TextEvent", "ErrorEvent", "TaskPriorityChangeEvent", "FormDataEvent",
	"SubmitEvent", "BeforeUnloadEvent", "PageTransitionEvent", "Promise", "Reflect",
	"onblur", "onfocus", "onload", "onresize", "onscroll", "onscrollend", "onclick",
	"onmousedown", "onmouseup", "onpointerdown", "onpointerup", "onpointermove",
	"oncopy", "oncut", "onpaste", "onwheel", "ondevicemotion", "ondeviceorientation",
	"onpageswap", "onpagehide", "onbeforeunload", "onhashchange", "onpopstate",
	"onmessage", "onmessageerror", "ononline", "onoffline", "onstorage", "onunload",
	"onerror", "onrejectionhandled", "onunhandledrejection", "onlanguagechange",
	"ontransitionend",
}

// sampleSeparator 是真 SDK 在键名与序列化值之间使用的 U+2212，而不是 ASCII 连字符。
const sampleSeparator = "\u2212"

func randIndex(n int) int {
	if n <= 0 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// sampleNavigatorPrototype 复刻真 SDK 的 [10] 采样：键名取自 navigator 原型，
// 值从 navigator 实例读取后 String()。doNotTrack 为 null，toString 抛错，
// SDK catch 后只留下键名；credentials 序列化为 [object CredentialsContainer]。
func sampleNavigatorPrototype() string {
	key := navigatorProtoSampleKeys[randIndex(len(navigatorProtoSampleKeys))]
	switch key {
	case "doNotTrack":
		return key
	case "credentials":
		return key + sampleSeparator + "[object CredentialsContainer]"
	default:
		return key + sampleSeparator + "function " + key + "() { [native code] }"
	}
}

// sampleDocumentKey 复刻 [11]：Object.keys(document) 中随机取一个纯键名。
// React 在页面上注入的两个 expando 键也在池内，后缀按账号种子稳定派生。
func sampleDocumentKey(seed string) string {
	slot := randIndex(len(documentSampleKeys) + 2)
	if slot == len(documentSampleKeys) {
		return "_reactListening" + reactKeySuffix(seed)
	}
	if slot == len(documentSampleKeys)+1 {
		return "__reactContainer$" + reactKeySuffix(seed)
	}
	return documentSampleKeys[slot]
}

// sampleWindowKey 复刻 [12]：Object.keys(window) 中随机取一个纯键名。
func sampleWindowKey() string {
	return windowSampleKeys[randIndex(len(windowSampleKeys))]
}

// reactKeySuffix 按账号种子稳定生成 React expando 的 12 位十六进制后缀：
// 同一账号的页面内键名固定，不同账号彼此不同。
func reactKeySuffix(seed string) string {
	sum := sha256.Sum256([]byte("openai:react:" + strings.TrimSpace(seed)))
	return hex.EncodeToString(sum[:6])
}

// formatJSDate 生成完全符合 Chrome 原生 Date.toString() 的字符串：
// 如 "Wed Nov 11 2026 18:20:30 GMT+0100 (Central European Standard Time)"
func formatJSDate(t time.Time, loc *time.Location, tzName string) string {
	if loc != nil {
		t = t.In(loc)
	}
	weekday := t.Format("Mon")
	month := t.Format("Jan")
	day := t.Format("02")
	year := t.Format("2006")
	timeStr := t.Format("15:04:05")

	_, offsetSec := t.Zone()
	offsetMin := offsetSec / 60
	sign := "+"
	if offsetMin < 0 {
		sign = "-"
		offsetMin = -offsetMin
	}
	gmt := fmt.Sprintf("GMT%s%02d%02d", sign, offsetMin/60, offsetMin%60)
	if tzName == "" {
		tzName = t.Format("MST")
	}
	return fmt.Sprintf("%s %s %s %s %s %s (%s)", weekday, month, day, year, timeStr, gmt, tzName)
}

// Requirements 生成第一趟获取题目所需的 p 字段（带 gAAAAAC 前缀及 ~S 结尾）。
func (s *SyntheticSolver) Requirements(ctx context.Context, req Request) (string, error) {
	now := time.Now()
	arr := buildConfigArray(req, now, randFloat(), randFloat())
	raw, err := json.Marshal(arr)
	if err != nil {
		return "", err
	}
	return "gAAAAAC" + base64.StdEncoding.EncodeToString(raw) + "~S", nil
}

// Solve 计算 PoW 并拼出最终放入 openai-sentinel-token 头的完整 JSON。
func (s *SyntheticSolver) Solve(ctx context.Context, req Request, ch Challenge, p string) (string, error) {
	out := map[string]any{
		"p":    p,
		"t":    "",
		"c":    ch.Token,
		"id":   req.DeviceID,
		"flow": req.Flow,
	}
	if ch.Turnstile != nil {
		out["t"] = encodeDXTrace(req, ch, p)
	}
	if ch.ProofOfWork != nil && ch.ProofOfWork.Required {
		t, err := solvePOW(ctx, ch.ProofOfWork.Seed, ch.ProofOfWork.Difficulty, req)
		if err != nil {
			return "", err
		}
		out["p"] = t
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// sdkBuildID 生成 12 位 SDK 构建号，形如 20260810913b。
// 真页面的 sdk.js 走 /sentinel/<build>/sdk.js，build 段是发布日 + 短哈希；
// 这里按账号种子派生，保证同一账号稳定、不同账号不同。
func sdkBuildID(req Request) string {
	seed := strings.TrimSpace(req.DeviceID)
	if seed == "" {
		seed = strings.TrimSpace(req.CanvasSeed)
	}
	if seed == "" {
		seed = strings.TrimSpace(req.BuildID)
	}
	sum := sha256.Sum256([]byte("sdk-build:" + seed))
	month := int(sum[0]%12) + 1
	day := int(sum[1]%28) + 1
	return fmt.Sprintf("2026%02d%02d%02x%02x", month, day, sum[2], sum[3])
}

// sdkScriptURL 是当前执行的 sdk.js 地址。真 sdk.js 的 [5] 槽位取
// document.scripts 里第一个命中 "/sentinel/" 的 src；页面 build 段也来自它。
func sdkScriptURL(req Request) string {
	return "https://sentinel.openai.com/sentinel/" + sdkBuildID(req) + "/sdk.js"
}

// scriptSrcSample 复刻 [5] script src 槽位：真 sdk.js 取当前脚本标签，
// 同一账号在页面生命周期内稳定，不同账号落在不同 build 上。
func scriptSrcSample(req Request) string { return sdkScriptURL(req) }

// turnstileProgram 只取 DX 程序本身，避免把 turnstile 的其它字段带进 trace。
type turnstileProgram struct {
	Required bool   `json:"required"`
	DX       string `json:"dx"`
}

func turnstileDX(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var ts turnstileProgram
	if err := json.Unmarshal(raw, &ts); err != nil {
		return ""
	}
	return ts.DX
}

// encodeDXTrace 复刻 sdk.js 的 t 字段：
//
//	t = base64( traceJSON XOR p )
//
// p 是 requirements 阶段发给服务器的原始 proof。服务器用同一个 key 解出
// traceJSON（数组）再核对 DX 执行轨迹，所以这里不能再塞 challenge 原文。
func encodeDXTrace(req Request, ch Challenge, key string) string {
	if key == "" {
		return ""
	}
	// 首选：加载真 sdk.js 在 goja 里执行服务器下发的 DX 程序，
	// t 完全由同一份算法产出，结构上与真浏览器不可区分。
	if dx := turnstileDX(ch.Turnstile); dx != "" {
		if out, err := RunDX(dx, key, dxEnvFromRequest(req)); err == nil && out != "" {
			return out
		}
	}
	trace := buildDXTrace(req, ch)
	if trace == "" {
		return ""
	}
	raw := []byte(trace)
	kb := []byte(key)
	out := make([]byte, len(raw))
	for i, b := range raw {
		out[i] = b ^ kb[i%len(kb)]
	}
	return base64.StdEncoding.EncodeToString(out)
}

// buildDXTrace 合成 DX 执行轨迹。首帧与真 SDK 一致（[8,62,帧数]），
// 后续帧按固定节奏混入时间戳、硬件读数和环境采样，帧数随 DX 程序长度增长。
func buildDXTrace(req Request, ch Challenge) string {
	dxLen := len(turnstileDX(ch.Turnstile))
	frames := 48 + dxLen/1536
	if frames < 48 {
		frames = 48
	}
	if frames > 96 {
		frames = 96
	}
	now := time.Now()
	cfg := buildConfigArray(req, now, 0, 0)
	base := now.UnixMilli()
	trace := make([]any, 0, frames+1)
	trace = append(trace, []any{8, 62, frames})
	for i := 1; i < frames; i++ {
		ts := base + int64(i*3+i%7)
		switch i % 12 {
		case 0:
			trace = append(trace, []any{8, i % 32})
		case 1:
			trace = append(trace, []any{13, ts})
		case 2:
			trace = append(trace, []any{16, cfg[16]})
		case 3:
			trace = append(trace, []any{17, cfg[2]})
		case 4:
			trace = append(trace, []any{21, sampleNavigatorPrototype()})
		case 5:
			trace = append(trace, []any{22, sampleDocumentKey(req.DeviceID)})
		case 6:
			trace = append(trace, []any{25, sampleWindowKey()})
		case 7:
			trace = append(trace, []any{28, cfg[0]})
		case 8:
			trace = append(trace, []any{30, i%2 == 0})
		case 9:
			trace = append(trace, []any{33, cfg[16]})
		case 10:
			trace = append(trace, []any{34, ts})
		default:
			trace = append(trace, []any{8, 62})
		}
	}
	raw, err := json.Marshal(trace)
	if err != nil {
		return ""
	}
	return string(raw)
}

// solvePOW 做 OpenAI 原版 32 位 FNV-1a 前缀碰撞：找到使 hash(seed + base64(config)) 满足难度的解答。
func solvePOW(ctx context.Context, seed, difficulty string, req Request) (string, error) {
	diffLen := len(difficulty)
	startTime := time.Now()
	arr := buildConfigArray(req, startTime, 0, 0)
	deadline := startTime.Add(60 * time.Second)

	for nonce := 0; nonce < 500000; nonce++ {
		if nonce%2048 == 0 {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if time.Now().After(deadline) {
				return "", fmt.Errorf("PoW 计算超时")
			}
		}
		arr[3] = nonce
		arr[9] = float64(time.Since(startTime).Milliseconds())

		raw, err := json.Marshal(arr)
		if err != nil {
			continue
		}
		encoded := base64.StdEncoding.EncodeToString(raw)
		h := fnv1aSDK(seed + encoded)
		if diffLen <= len(h) && h[:diffLen] <= difficulty {
			return "gAAAAAB" + encoded + "~S", nil
		}
	}
	return "", fmt.Errorf("PoW 未找到满足难度的解答")
}

// fnv1aSDK 复刻 OpenAI sdk.js 中的 32 位 Math.imul 混淆哈希算法。
func fnv1aSDK(s string) string {
	var e uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		e ^= uint32(s[i])
		e = uint32(uint64(e) * 16777619)
	}
	e ^= e >> 16
	e = uint32(uint64(e) * 2246822507)
	e ^= e >> 13
	e = uint32(uint64(e) * 3266489909)
	e ^= e >> 16
	return fmt.Sprintf("%08x", e)
}

const fallbackSentinelBuildID = "prod-8bfe9e3526fbf9900f9332d46fef7bc0065c4478"

func sentinelBuildPath(buildID string) string {
	buildID = strings.TrimSpace(buildID)
	if strings.HasPrefix(buildID, "c/") {
		return buildID
	}
	if buildID == "" {
		buildID = fallbackSentinelBuildID
	}
	return "c/" + buildID + "/_"
}

func screenSum(s string) int {
	if s == "" {
		return 3000
	}
	parts := strings.SplitN(strings.ToLower(strings.TrimSpace(s)), "x", 2)
	if len(parts) != 2 {
		return 3000
	}
	var w, h int
	if _, err := fmt.Sscanf(parts[0], "%d", &w); err != nil {
		return 3000
	}
	if _, err := fmt.Sscanf(parts[1], "%d", &h); err != nil {
		return 3000
	}
	return w + h
}

func randFloat() float64 {
	n, err := rand.Int(rand.Reader, big.NewInt(1<<53))
	if err != nil {
		return 0.5
	}
	return float64(n.Int64()) / float64(int64(1)<<53)
}

// DeviceID 生成一个稳定的 sid（UUID v4 风格）。
func DeviceID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// DeviceIDFromSeed 由邮箱或种子稳定派生出唯一的 UUID v4，保证同一邮箱多次执行指纹绝对一致且可复现。
func DeviceIDFromSeed(seed string) string {
	seed = strings.TrimSpace(seed)
	if seed == "" {
		return DeviceID()
	}
	sum := sha256.Sum256([]byte("openai:device:" + seed))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// RandomFingerprintSeed 为每个新账号生成一次独立的 128-bit 画像种子。
// 调用方必须把结果持久化；同一账号后续所有请求只读该种子，不能再次随机。
func RandomFingerprintSeed() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成随机浏览器画像种子失败: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// FingerprintSeed 把邮箱映射成稳定的指纹种子。
// 仅用于缺少随机画像种子的历史账号兼容路径；新账号必须使用
// RandomFingerprintSeed，并在注册前写入任务和账号 payload。
func FingerprintSeed(email string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
	return hex.EncodeToString(sum[:8])
}
