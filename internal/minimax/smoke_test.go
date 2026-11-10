package minimax

import (
	"encoding/json"
	"strings"
	"testing"
)

// 离线自测：只跑纯函数（出站转换 + 入站 SSE 解析），不触碰真实上游。
func TestBuildMessagesBodyBasic(t *testing.T) {
	raw := []byte(`{"model":"MiniMax-M3.1-Flash-Preview","stream":true,
		"messages":[{"role":"system","content":"S"},{"role":"user","content":"hi"}],
		"max_tokens":64,"temperature":0.3}`)
	entry, known := catalogEntryForTest("MiniMax-M3.1-Flash-Preview")
	out, err := buildMessagesBody(raw, entry, known)
	if err != nil {
		t.Fatalf("buildMessagesBody: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if m["stream"] != true {
		t.Fatalf("stream 必须恒为 true: %v", m["stream"])
	}
	if _, ok := m["max_tokens"]; !ok {
		t.Fatalf("max_tokens 缺失")
	}
	sys, ok := m["system"].([]any)
	if !ok || len(sys) != 1 {
		t.Fatalf("system 必须是顶层块数组: %v", m["system"])
	}
	msgs := m["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("system 角色应被提升到顶层，messages 只剩 user: %v", msgs)
	}
	if _, ok := m["tool_choice"]; ok {
		t.Fatalf("不应下发 tool_choice")
	}
}

func TestParseStreamAnthropic(t *testing.T) {
	body := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"usage":{"input_tokens":10,"cache_read_input_tokens":5,"cache_creation_input_tokens":2,"output_tokens":0}}}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"想"}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"deadbeef"}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":0}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"你好"}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":1}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
	}, "\n")

	var events []string
	var text, reasoning strings.Builder
	emit := func(ev string, payload any) error {
		events = append(events, ev)
		switch ev {
		case "text.delta":
			text.WriteString(payload.(map[string]any)["content"].(string))
		case "reasoning.delta":
			reasoning.WriteString(payload.(map[string]any)["content"].(string))
		}
		return nil
	}
	u, finish, err := ParseStream(strings.NewReader(body), emit, "MiniMax-M3.1-Flash-Preview")
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if text.String() != "你好" {
		t.Fatalf("正文=%q（signature_delta 不得注入正文）", text.String())
	}
	if reasoning.String() != "想" {
		t.Fatalf("reasoning=%q", reasoning.String())
	}
	if finish != "stop" {
		t.Fatalf("finish=%q", finish)
	}
	if u == nil || u.PromptTokens != 17 {
		t.Fatalf("promptTokens 应为 in+cached+write=17，得到 %+v", u)
	}
	if u.CompletionTokens != 7 || u.TotalTokens != 24 {
		t.Fatalf("output/total 不对: %+v", u)
	}
	if u.Cache == nil || u.Cache.Cached != 5 || u.Cache.Write != 2 {
		t.Fatalf("cache 明细不对: %+v", u.Cache)
	}
}

func TestKnownModelRejects(t *testing.T) {
	c := New(Config{})
	if c.KnownModel("minimax/MiniMax-不存在") {
		t.Fatalf("未知模型必须判为未知")
	}
	if !c.KnownModel("minimax/MiniMax-M3.1-Flash-Preview") {
		t.Fatalf("静态表里的模型应判为已知")
	}
}

// catalogEntryForTest 取静态目录里的一条（测试辅助）。
func catalogEntryForTest(id string) (catalogEntry, bool) {
	for _, e := range staticCatalog {
		if e.ID == id {
			return e, true
		}
	}
	return catalogEntry{}, false
}
