package sentinel

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/dop251/goja"
)

//go:embed assets/sdk.js
var sdkJSSource string

//go:embed assets/env.js
var envJSSource string

//go:embed assets/perf-surface.json
var perfSurfaceJSON []byte

//go:embed assets/window-props.json
var windowPropsJSON []byte

// DXEnv 是执行 turnstile DX 程序所需的浏览器环境面。
// 同一账号必须传入同一组值，否则 t 会随请求漂移。
type DXEnv struct {
	// Seed 决定噪声与随机采样的确定性；通常用账号画像种子。
	Seed string

	UserAgent           string
	Language            string
	Languages           []string
	Platform            string
	Vendor              string
	HardwareConcurrency int
	DeviceMemory        int
	DevicePixelRatio    float64
	ScreenWidth         int
	ScreenHeight        int
	AvailWidth          int
	AvailHeight         int
	ColorDepth          int
	Timezone            string
	TimezoneName        string
	HeapLimit           int64
	DeviceID            string

	// Href / Host / Pathname 描述页面地址；留空时用 chatgpt.com 默认值。
	Href     string
	Host     string
	Pathname string

	// ScriptSrcs 是 document.scripts 的 src 列表，顺序即标签顺序。
	ScriptSrcs []string

	// NowMs 是当前毫秒时间戳；0 表示用 time.Now()。
	NowMs float64
	// TimeOriginMs 是 performance.timeOrigin；0 表示由 NowMs 推算。
	TimeOriginMs float64
	// PerfNow 是 performance.now() 起点。
	PerfNow float64

	// Telemetry 覆盖默认的 window.__oai_so_* 会话遥测。nil 表示按种子自动生成。
	Telemetry map[string]any

	// PerfEntries 覆盖默认的 performance 条目回放；nil 表示用内置真机快照。
	PerfEntries []map[string]any

	// TraceSink 可选：捕获 btoa 前的明文轨迹，用于与真 SDK 对比调试。
	TraceSink func(plain string)
}

// DXHostFuncs 暴露给 JS 桩的时间格式化函数。
type dxHost struct {
	loc *time.Location
}

func (h dxHost) dateParts(ms float64) map[string]any {
	t := time.UnixMilli(int64(ms)).In(h.loc)
	year, month, day := t.Date()
	hour, minute, second := t.Clock()
	_, offset := t.Zone()
	return map[string]any{
		"year":      year,
		"month":     int(month) - 1,
		"day":       day,
		"weekday":   int(t.Weekday()),
		"hour":      hour,
		"minute":    minute,
		"second":    second,
		"ms":        t.Nanosecond() / 1e6,
		"tzName":    t.Format("MST"),
		"offsetMin": offset / 60,
	}
}

var (
	sdkProgramOnce sync.Once
	sdkProgram     *goja.Program
	sdkProgramErr  error

	perfSurfaceOnce sync.Once
	perfSurface     []map[string]any

	windowPropsOnce sync.Once
	windowProps     []string
)

// defaultWindowProps 返回真 Chrome 的 window 构造器/函数名集合。
// 缺了这批名字，DX 的表面采样会认为当前 JS 上下文是被裁剪过的。
func defaultWindowProps() []string {
	windowPropsOnce.Do(func() {
		var names []string
		if err := json.Unmarshal(windowPropsJSON, &names); err != nil {
			return
		}
		windowProps = names
	})
	return windowProps
}

// defaultPerfEntries 解析内置的真机 performance 快照（导航 + 资源条目）。
// DX 程序会数条目/看时序来判断页面是否加载充分，条目为空会让轨迹提前收尾。
func defaultPerfEntries() []map[string]any {
	perfSurfaceOnce.Do(func() {
		var doc struct {
			PerfEntries []map[string]any `json:"perfEntries"`
		}
		if err := json.Unmarshal(perfSurfaceJSON, &doc); err != nil {
			perfSurface = nil
			return
		}
		out := make([]map[string]any, 0, len(doc.PerfEntries))
		for _, ent := range doc.PerfEntries {
			if len(ent) == 0 {
				continue
			}
			out = append(out, ent)
		}
		perfSurface = out
	})
	return perfSurface
}

// DecodeDX 把挑战里的 dx 还原成指令数组：
// base64 解码后与 p 逐字节循环异或，再按 JSON 解析。
func DecodeDX(dx, key string) ([]any, error) {
	dx = strings.TrimSpace(dx)
	if dx == "" {
		return nil, fmt.Errorf("dx 为空")
	}
	raw, err := base64.StdEncoding.DecodeString(dx)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(dx)
		if err != nil {
			return nil, fmt.Errorf("dx 不是合法 base64: %w", err)
		}
	}
	if key == "" {
		return nil, fmt.Errorf("dx 密钥为空")
	}
	kb := []byte(key)
	plain := make([]byte, len(raw))
	for i, b := range raw {
		plain[i] = b ^ kb[i%len(kb)]
	}
	var out []any
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, fmt.Errorf("dx 解码后不是指令数组: %w", err)
	}
	return out, nil
}

// RunDX 在 goja 里加载真 sdk.js 并执行 Et(dx, key)，返回服务器认可的 t 字段。
func RunDX(dx, key string, env DXEnv) (out string, err error) {
	dx = strings.TrimSpace(dx)
	if dx == "" {
		return "", fmt.Errorf("dx 为空")
	}
	if key == "" {
		return "", fmt.Errorf("dx 密钥为空")
	}
	if _, derr := DecodeDX(dx, key); derr != nil {
		return "", derr
	}

	vm := goja.New()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("DX 执行 panic: %v", r)
		}
	}()

	envMap := buildDXEnvMap(env)
	if err := vm.Set("__ENV", envMap); err != nil {
		return "", fmt.Errorf("注入环境失败: %w", err)
	}

	host := vm.NewObject()
	hd := dxHost{loc: envLocation(env)}
	if err := host.Set("dateParts", func(call goja.FunctionCall) goja.Value {
		ms := call.Argument(0).ToFloat()
		v := hd.dateParts(ms)
		obj := vm.NewObject()
		for _, k := range []string{"year", "month", "day", "weekday", "hour", "minute", "second", "ms", "offsetMin"} {
			_ = obj.Set(k, vm.ToValue(v[k]))
		}
		_ = obj.Set("tzName", vm.ToValue(v["tzName"]))
		return obj
	}); err != nil {
		return "", fmt.Errorf("注入 host.dateParts 失败: %w", err)
	}
	if err := vm.Set("__host", host); err != nil {
		return "", fmt.Errorf("注入 host 失败: %w", err)
	}

	if env.TraceSink != nil {
		sink := env.TraceSink
		if err := vm.Set("__hostTrace", func(call goja.FunctionCall) goja.Value {
			sink(jsBinaryString(call.Argument(0).String()))
			return goja.Undefined()
		}); err != nil {
			return "", fmt.Errorf("注入 trace 钩子失败: %w", err)
		}
	}

	if _, err := vm.RunString(envJSSource); err != nil {
		return "", fmt.Errorf("浏览器环境桩初始化失败: %w", err)
	}

	sdkProgramOnce.Do(func() {
		patched := patchSDKForDX(sdkJSSource)
		sdkProgram, sdkProgramErr = goja.Compile("sdk.js", patched, false)
	})
	if sdkProgramErr != nil {
		return "", fmt.Errorf("sdk.js 编译失败: %w", sdkProgramErr)
	}
	if _, err := vm.RunProgram(sdkProgram); err != nil {
		return "", fmt.Errorf("sdk.js 加载失败: %w", err)
	}

	// sdk.js 初始化时会把部分 __oai_so_* 键清空，执行前补回来。
	if _, err := vm.RunString(`(function(){try{var t=(globalThis.__ENV&&globalThis.__ENV.telemetry)||{};for(var k in t){if(globalThis[k]===undefined)globalThis[k]=t[k];}}catch(e){}})()`); err != nil {
		return "", fmt.Errorf("遥测键回填失败: %w", err)
	}

	sdkVal := vm.Get("SentinelSDK")
	if sdkVal == nil || goja.IsUndefined(sdkVal) || goja.IsNull(sdkVal) {
		return "", fmt.Errorf("sdk.js 未导出 SentinelSDK")
	}
	sdkObj := sdkVal.ToObject(vm)
	fnVal := sdkObj.Get("__Et")
	if fnVal == nil || goja.IsUndefined(fnVal) {
		return "", fmt.Errorf("sdk.js 未导出 __Et（补丁未命中）")
	}
	fn, ok := goja.AssertFunction(fnVal)
	if !ok {
		return "", fmt.Errorf("__Et 不是函数")
	}

	res, callErr := fn(goja.Undefined(), vm.ToValue(dx), vm.ToValue(key))
	if callErr != nil {
		return "", fmt.Errorf("DX 执行失败: %w", callErr)
	}
	if p, ok := res.Export().(*goja.Promise); ok {
		// goja 在离开 VM 时已排空微任务；仍未落定时再驱动一轮。
		if p.State() == goja.PromiseStatePending {
			_, _ = vm.RunString("0")
		}
		switch p.State() {
		case goja.PromiseStateFulfilled:
			res = p.Result()
		case goja.PromiseStateRejected:
			return "", fmt.Errorf("DX 返回 rejected: %v", p.Result())
		default:
			return "", fmt.Errorf("DX 返回未落定的 Promise")
		}
	}
	if res == nil || goja.IsUndefined(res) || goja.IsNull(res) {
		return "", fmt.Errorf("DX 返回空值")
	}
	out = strings.TrimSpace(res.String())
	if out == "" {
		return "", fmt.Errorf("DX 返回空字符串")
	}
	return out, nil
}

// patchSDKForDX 在 sdk.js 的 IIFE 返回值上补出 Et/D/F 三个内部入口。
func patchSDKForDX(src string) string {
	// goja 的 TypeError 文案仍是老 V8 格式；真 Chrome 152 已改成
	// "Cannot read properties of undefined (reading 'x')"。
	// _t 是唯一的轨迹分块 XOR 入口，第一个参数就是明文块，
	// 在这一层归一化可以同时覆盖 trace 与错误字段。
	const xorAnchor = "function _t(t,n){"
	if !strings.Contains(src, "__dxNorm") && strings.Contains(src, xorAnchor) {
		src = strings.Replace(src, xorAnchor,
			"function _t(t,n){return _t0(__dxNorm(\"\"+t),n)}function _t0(t,n){", 1)
	}
	const anchor = ",t.token=je,t}({});"
	const patched = ",t.token=je,t.__Et=Et,t.__D=D,t.__F=F,t}({});"
	if strings.Contains(src, patched) {
		return src
	}
	if strings.Contains(src, anchor) {
		return strings.Replace(src, anchor, patched, 1)
	}
	const altAnchor = ",t.token=je,t}"
	if i := strings.LastIndex(src, altAnchor); i >= 0 {
		return src[:i] + ",t.token=je,t.__Et=Et,t.__D=D,t.__F=F,t}" + src[i+len(altAnchor):]
	}
	return src
}

func envLocation(env DXEnv) *time.Location {
	tz := strings.TrimSpace(env.Timezone)
	if tz == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return time.UTC
	}
	return loc
}

func buildDXEnvMap(env DXEnv) map[string]any {
	nowMs := env.NowMs
	if nowMs <= 0 {
		nowMs = float64(time.Now().UnixMilli())
	}
	loc := envLocation(env)
	abbr := time.UnixMilli(int64(nowMs)).In(loc).Format("MST")
	_, offset := time.UnixMilli(int64(nowMs)).In(loc).Zone()

	lang := strings.TrimSpace(env.Language)
	if lang == "" {
		lang = "en-US"
	}
	langs := env.Languages
	if len(langs) == 0 {
		langs = LanguagesFor(lang)
	}
	ua := env.UserAgent
	if ua == "" {
		ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36"
	}
	sw, sh := env.ScreenWidth, env.ScreenHeight
	if sw <= 0 {
		sw = 1920
	}
	if sh <= 0 {
		sh = 1080
	}
	aw, ah := env.AvailWidth, env.AvailHeight
	if aw <= 0 {
		aw = sw
	}
	if ah <= 0 {
		ah = sh - 40
	}
	dpr := env.DevicePixelRatio
	if dpr <= 0 {
		dpr = 1
	}
	cores := env.HardwareConcurrency
	if cores <= 0 {
		cores = 8
	}
	mem := env.DeviceMemory
	if mem <= 0 {
		mem = 8
	}
	heap := env.HeapLimit
	if heap <= 0 {
		heap = 4294705152
	}
	perfNow := env.PerfNow
	if perfNow <= 0 {
		perfNow = 12.5
	}
	origin := env.TimeOriginMs
	if origin <= 0 {
		origin = nowMs - perfNow
	}
	host := strings.TrimSpace(env.Host)
	if host == "" {
		host = "chatgpt.com"
	}
	href := strings.TrimSpace(env.Href)
	if href == "" {
		href = "https://" + host + "/"
	}
	pathname := strings.TrimSpace(env.Pathname)
	if pathname == "" {
		pathname = "/"
	}
	srcs := env.ScriptSrcs
	if len(srcs) == 0 {
		srcs = []string{"https://" + host + "/_next/static/chunks/main-app.js"}
	}
	telemetry := env.Telemetry
	if telemetry == nil {
		telemetry = defaultDXTelemetry(env.Seed, perfNow, sw, sh)
	}
	perfEntries := env.PerfEntries
	if perfEntries == nil {
		perfEntries = defaultPerfEntries()
	}
	return map[string]any{
		"seed":                env.Seed,
		"userAgent":           ua,
		"language":            lang,
		"languages":           langs,
		"platform":            env.Platform,
		"vendor":              env.Vendor,
		"hardwareConcurrency": cores,
		"deviceMemory":        mem,
		"devicePixelRatio":    dpr,
		"screenWidth":         sw,
		"screenHeight":        sh,
		"availWidth":          aw,
		"availHeight":         ah,
		"colorDepth":          env.ColorDepth,
		"timezone":            env.Timezone,
		"tzName":              abbr,
		"tzOffsetMin":         offset / 60,
		"heapLimit":           heap,
		"nowMs":               nowMs,
		"timeOrigin":          origin,
		"perfNow":             perfNow,
		"href":                href,
		"host":                host,
		"pathname":            pathname,
		"scriptSrcs":          srcs,
		"deviceId":            env.DeviceID,
		"telemetry":           telemetry,
		"perfEntries":         perfEntries,
		"windowProps":         defaultWindowProps(),
	}
}

// defaultDXTelemetry 生成与真浏览器会话观察器同构的 __oai_so_* 键。
// 全部由账号种子确定性派生，保证同一账号每次注册的遥测一致。
func defaultDXTelemetry(seed string, t0 float64, w, h int) map[string]any {
	if t0 <= 0 {
		t0 = 12.5
	}
	hsh := fnv.New64a()
	_, _ = hsh.Write([]byte("dx-telemetry:" + seed))
	r := rand.New(rand.NewSource(int64(hsh.Sum64())))

	start := t0 - 8085.5
	keys := []string{"A", "n", "n", "a", " ", "W", "i", "l", "s", "o", "n", "2", "t", "e", "s", "t", "1", "2", "3", "Enter"}
	kd := make([]map[string]any, 0, len(keys)*2)
	kt := start + 1200
	for i, k := range keys {
		kt += 140 + r.Float64()*90
		kd = append(kd, map[string]any{
			"ctrlKey": false, "metaKey": false, "altKey": false,
			"shiftKey": i == 0 || i == 5,
			"key":      k, "type": "keydown", "t": kt,
		})
		kd = append(kd, map[string]any{
			"ctrlKey": false, "metaKey": false, "altKey": false,
			"shiftKey": i == 0 || i == 5,
			"key":      k, "type": "keyup", "t": kt + 70 + r.Float64()*40,
		})
	}

	px := float64(maxInt(240, w/2))
	py := float64(maxInt(180, h/2))
	pt := start + 300
	htot := 0.0
	pm := make([]map[string]any, 0, 260)
	for j := 0; j < 260; j++ {
		ddx := (r.Float64() - 0.5) * 28
		ddy := (r.Float64() - 0.5) * 22
		px += ddx
		py += ddy
		pt += 45 + r.Float64()*55
		htot += math.Hypot(ddx, ddy)
		pm = append(pm, map[string]any{"clientX": int(math.Round(px)), "clientY": int(math.Round(py)), "type": "pointermove", "t": pt})
	}
	lastT := float64(kd[len(kd)-1]["t"].(float64))

	return map[string]any{
		"__oai_so_t0":  start,
		"__oai_so_h":   kd,
		"__oai_so_hi":  len(kd),
		"__oai_so_hp":  2,
		"__oai_so_hw":  1,
		"__oai_so_s":   3,
		"__oai_so_k":   len(keys),
		"__oai_so_kp":  len(keys),
		"__oai_so_we":  1,
		"__oai_so_wb":  0,
		"__oai_so_wl":  1,
		"__oai_so_fs":  1,
		"__oai_so_fs2": 1,
		"__oai_so_fn":  0,
		"__oai_so_p":   pm,
		"__oai_so_pc":  len(pm),
		"__oai_so_i": []map[string]any{
			{"type": "pointerdown", "clientX": int(math.Round(px)), "clientY": int(math.Round(py)), "t": pt + 80},
			{"type": "pointerup", "clientX": int(math.Round(px)), "clientY": int(math.Round(py)), "t": pt + 132},
			{"type": "click", "clientX": int(math.Round(px)), "clientY": int(math.Round(py)), "t": pt + 168},
			{"type": "scroll", "clientX": int(math.Round(px)), "clientY": int(math.Round(py)), "t": pt + 240},
		},
		"__oai_so_uk":  keys,
		"__oai_so_uin": len(keys),
		"__oai_so_ui": []map[string]any{
			{"type": "input", "value": "An", "t": lastT - 1440},
			{"type": "input", "value": "Anna Wilson2", "t": lastT},
			{"type": "change", "value": "Anna Wilson2", "t": lastT + 90},
		},
		"__oai_so_m":   len(pm),
		"__oai_so_ht":  htot,
		"__oai_so_hc":  len(pm),
		"__oai_so_bc":  4,
		"__oai_so_bm":  1,
		"__oai_so_ss":  1,
		"__oai_so_ss2": 1,
		"__oai_so_sn":  1,
		"__oai_so_cs":  1,
		"__oai_so_cs2": 1,
		"__oai_so_cn":  4,
		"__oai_so_st":  1,
		"__oai_so_sw":  120,
		"__oai_so_sp":  1,
		"__oai_so_spt": 2,
		"__oai_so_sx0": int(math.Round(px)),
		"__oai_so_sy0": int(math.Round(py)),
		"__oai_so_lx":  int(math.Round(px)),
		"__oai_so_ly":  int(math.Round(py)),
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// jsBinaryString 把 JS 二进制字符串（每个码元 0..255）还原成原始字节。
func jsBinaryString(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		if r <= 0xFF {
			b = append(b, byte(r))
			continue
		}
		b = append(b, []byte(string(r))...)
	}
	return string(b)
}

// dxEnvFromRequest 把账号画像映射成 DX 执行环境。
// 这里必须只用 Request 上已持久化的字段，保证同一账号多次注册环境一致。
func dxEnvFromRequest(req Request) DXEnv {
	w, h := parseScreenSize(req.Screen)
	seed := strings.TrimSpace(req.CanvasSeed)
	if seed == "" {
		seed = strings.TrimSpace(req.AudioSeed)
	}
	if seed == "" {
		seed = req.DeviceID
	}
	lang := req.Language
	if lang == "" {
		lang = "en-US"
	}
	langs := req.Languages
	if len(langs) == 0 {
		langs = LanguagesFor(lang)
	}
	srcs := []string{sdkScriptURL(req)}
	return DXEnv{
		Seed:                seed,
		UserAgent:           req.UserAgent,
		Language:            lang,
		Languages:           langs,
		Platform:            req.Platform,
		HardwareConcurrency: req.HardwareConcurrency,
		DeviceMemory:        req.DeviceMemory,
		DevicePixelRatio:    req.DevicePixelRatio,
		ScreenWidth:         w,
		ScreenHeight:        h,
		ColorDepth:          24,
		Timezone:            req.Timezone,
		HeapLimit:           req.JSHeapSizeLimit,
		DeviceID:            req.DeviceID,
		ScriptSrcs:          srcs,
	}
}

func parseScreenSize(s string) (int, int) {
	s = strings.ToLower(strings.TrimSpace(s))
	parts := strings.SplitN(s, "x", 2)
	if len(parts) != 2 {
		return 1920, 1080
	}
	var w, h int
	if _, err := fmt.Sscanf(parts[0], "%d", &w); err != nil || w <= 0 {
		w = 1920
	}
	if _, err := fmt.Sscanf(parts[1], "%d", &h); err != nil || h <= 0 {
		h = 1080
	}
	return w, h
}
