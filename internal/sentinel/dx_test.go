package sentinel

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// buildFixtureDX 把测试夹具里的指令数组重新编码成服务器下发的 dx 形态。
func buildFixtureDX(t *testing.T, ops []any, key string) string {
	t.Helper()
	plain, err := json.Marshal(ops)
	if err != nil {
		t.Fatalf("序列化指令失败: %v", err)
	}
	kb := []byte(key)
	out := make([]byte, len(plain))
	for i, b := range plain {
		out[i] = b ^ kb[i%len(kb)]
	}
	return base64.StdEncoding.EncodeToString(out)
}

func loadDXFixture(t *testing.T) (dx string, key string) {
	t.Helper()
	raw, err := os.ReadFile("testdata/ops_dx.json")
	if err != nil {
		t.Fatalf("读取 dx 夹具失败: %v", err)
	}
	var ops []any
	if err := json.Unmarshal(raw, &ops); err != nil {
		t.Fatalf("解析 dx 夹具失败: %v", err)
	}
	kb, err := os.ReadFile("testdata/dx_key.txt")
	if err != nil {
		t.Fatalf("读取 dx key 失败: %v", err)
	}
	key = strings.TrimSpace(string(kb))
	return buildFixtureDX(t, ops, key), key
}

func fixtureDXEnv() DXEnv {
	return DXEnv{
		Seed:                "fixture-seed-001",
		UserAgent:           "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
		Language:            "en-US",
		Languages:           []string{"en-US", "en"},
		Platform:            "Win32",
		HardwareConcurrency: 8,
		DeviceMemory:        8,
		DevicePixelRatio:    1,
		ScreenWidth:         1920,
		ScreenHeight:        1080,
		AvailWidth:          1920,
		AvailHeight:         1040,
		ColorDepth:          24,
		Timezone:            "Asia/Shanghai",
		HeapLimit:           4294705152,
		DeviceID:            "did-fixture-001",
		NowMs:               1763200000000,
		ScriptSrcs:          []string{"https://chatgpt.com/_next/static/chunks/main-app.js"},
	}
}

func TestDecodeDXReturnsInstructionList(t *testing.T) {
	dx, key := loadDXFixture(t)
	ops, err := DecodeDX(dx, key)
	if err != nil {
		t.Fatalf("DecodeDX 失败: %v", err)
	}
	if len(ops) < 50 {
		t.Fatalf("指令数异常: %d", len(ops))
	}
	first, ok := ops[0].([]any)
	if !ok || len(first) == 0 {
		t.Fatalf("首条指令格式异常: %#v", ops[0])
	}
	if _, err := DecodeDX(dx[:len(dx)/2], key); err == nil {
		t.Fatal("半截 dx 不应解码成功")
	}
}

func TestRunDXProducesValidTrace(t *testing.T) {
	dx, key := loadDXFixture(t)
	env := fixtureDXEnv()
	out, err := RunDX(dx, key, env)
	if err != nil {
		t.Fatalf("RunDX 失败: %v", err)
	}
	if out == "" {
		t.Fatal("t 为空")
	}
	if strings.HasPrefix(out, "{") {
		t.Fatalf("t 仍是 challenge 原文: %q", out[:minInt(20, len(out))])
	}
	raw, err := base64.StdEncoding.DecodeString(out)
	if err != nil {
		t.Fatalf("t 不是合法 base64: %v", err)
	}
	if len(out) < 700 || len(out) > 2200 {
		t.Fatalf("t 长度异常: %d", len(out))
	}
	if len(raw) < 400 {
		t.Fatalf("t 解码后长度异常: %d", len(raw))
	}
}

func TestRunDXIsDeterministicPerAccount(t *testing.T) {
	dx, key := loadDXFixture(t)
	env := fixtureDXEnv()
	first, err := RunDX(dx, key, env)
	if err != nil {
		t.Fatalf("RunDX 失败: %v", err)
	}
	second, err := RunDX(dx, key, env)
	if err != nil {
		t.Fatalf("RunDX 第二次失败: %v", err)
	}
	if first != second {
		t.Fatalf("同一账号同一环境 t 不稳定: %d vs %d", len(first), len(second))
	}

	other := env
	other.DeviceID = "did-fixture-002"
	other.Seed = "fixture-seed-002"
	other.HardwareConcurrency = 16
	other.DevicePixelRatio = 2
	other.ScreenWidth = 2560
	other.ScreenHeight = 1440
	third, err := RunDX(dx, key, other)
	if err != nil {
		t.Fatalf("RunDX 第三个环境失败: %v", err)
	}
	if third == first {
		t.Fatal("不同账号画像产出了完全相同的 t")
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
