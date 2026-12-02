package channel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wild-work3/minimax-ext/internal/minimax"
	"github.com/wild-work3/ww3-protocol/chat"
)

// 离线端到端：本地 httptest 假上游，验证 chat.generate 全链路
// （前缀校验 → 未知模型本地拒绝 → 出站转换 → SSE 解析 → 统一事件）。
// 绝不触碰真实上游（AGENTS §6）。
func TestGenerateOffline(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != minimax.EpMessages {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		if got := r.Header.Get("Authorization"); !strings.HasPrefix(got, "Bearer ") {
			t.Errorf("缺少 Bearer 鉴权: %q", got)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for _, line := range []string{
			`event: message_start`,
			`data: {"type":"message_start","message":{"usage":{"input_tokens":9,"output_tokens":0}}}`,
			``,
			`event: content_block_start`,
			`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			``,
			`event: content_block_delta`,
			`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"pong"}}`,
			``,
			`event: content_block_stop`,
			`data: {"type":"content_block_stop","index":0}`,
			``,
			`event: message_delta`,
			`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}`,
			``,
			`event: message_stop`,
			`data: {"type":"message_stop"}`,
		} {
			fmt.Fprintln(w, line)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	// 直接落一条凭据（避开登录流程，登录已由 login 包单测覆盖）
	auths := filepath.Join(dataDir, "auths")
	if err := os.MkdirAll(auths, 0o700); err != nil {
		t.Fatal(err)
	}
	cred := map[string]any{
		"auth": map[string]any{
			"accessToken": "mmoat_test", "refreshToken": "mmort_test",
			"expiresAt": time.Now().Add(time.Hour).Unix(), "uid": "u1", "nickname": "tester",
		},
		"account": map[string]any{"uid": "u1", "nickname": "tester"},
	}
	b, _ := json.Marshal(cred)
	if err := os.WriteFile(filepath.Join(auths, "minimax-u1.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	d := NewDaemon(dataDir)
	var events []string
	var text strings.Builder
	emit := func(ev string, payload any) error {
		events = append(events, ev)
		if ev == "text.delta" {
			text.WriteString(payload.(map[string]any)["content"].(string))
		}
		return nil
	}

	cfgRaw, _ := json.Marshal(map[string]any{"base_url": srv.URL})
	req := chat.GenerateRequest{
		Model:         "minimax/MiniMax-M3.1-Flash-Preview",
		Messages:      []chat.ChatMessage{{Role: "user", Content: "ping"}},
		Stream:        true,
		ChannelConfig: cfgRaw,
	}
	raw, _ := json.Marshal(req)
	res, e := d.generate(context.Background(), raw, emit)
	if e != nil {
		t.Fatalf("generate 失败: %s %s", e.Kind, e.Message)
	}
	if text.String() != "pong" {
		t.Fatalf("正文=%q", text.String())
	}
	if gotBody["stream"] != true {
		t.Fatalf("上游 stream 必须为 true: %v", gotBody["stream"])
	}
	if _, ok := gotBody["tool_choice"]; ok {
		t.Fatalf("不应下发 tool_choice")
	}
	want := []string{"text.delta", "finish_reason", "usage", "completed"}
	if strings.Join(events, ",") != strings.Join(want, ",") {
		t.Fatalf("事件序列=%v，期望 %v", events, want)
	}
	var u chat.Usage
	if err := json.Unmarshal(res, &u); err != nil {
		t.Fatal(err)
	}
	if u.PromptTokens != 9 || u.CompletionTokens != 3 || u.TotalTokens != 12 {
		t.Fatalf("usage 不对: %+v", u)
	}

	// 未知模型必须本地拒绝（上游一次都不该被请求）
	bad := req
	bad.Model = "minimax/MiniMax-不存在"
	rawBad, _ := json.Marshal(bad)
	if _, e := d.generate(context.Background(), rawBad, emit); e == nil || e.Kind != "model_blocked" {
		t.Fatalf("未知模型应被本地拒绝，得到 %+v", e)
	}
	// 前缀不对同样拒绝
	bad2 := req
	bad2.Model = "raccoon/whatever"
	rawBad2, _ := json.Marshal(bad2)
	if _, e := d.generate(context.Background(), rawBad2, emit); e == nil || e.Kind != "model_blocked" {
		t.Fatalf("异渠道模型应被拒绝，得到 %+v", e)
	}
}

// 上游非 2xx：必须走 rc == nil 分支（陷阱 21），不能空指针 panic。
func TestGenerateUpstreamError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"token expired"}}`))
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	auths := filepath.Join(dataDir, "auths")
	_ = os.MkdirAll(auths, 0o700)
	b, _ := json.Marshal(map[string]any{"auth": map[string]any{
		"accessToken": "mmoat_x", "expiresAt": time.Now().Add(time.Hour).Unix(), "uid": "u2",
	}})
	_ = os.WriteFile(filepath.Join(auths, "minimax-u2.json"), b, 0o600)

	d := NewDaemon(dataDir)
	cfgRaw, _ := json.Marshal(map[string]any{"base_url": srv.URL})
	raw, _ := json.Marshal(chat.GenerateRequest{
		Model:         "minimax/MiniMax-M3",
		Messages:      []chat.ChatMessage{{Role: "user", Content: "x"}},
		ChannelConfig: cfgRaw,
	})
	_, e := d.generate(context.Background(), raw, func(string, any) error { return nil })
	if e == nil {
		t.Fatal("应报错")
	}
	if e.Kind != "session_dead" {
		t.Fatalf("401 应判为 session_dead，得到 %s", e.Kind)
	}
}
