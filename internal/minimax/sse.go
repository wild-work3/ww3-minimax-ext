// sse.go 入站转换：上游的 **Anthropic Messages SSE**（协议 §5）→ 本插件统一事件流。
//
// 与旧版（dev/internal/minimax/sse.go）的差异只在**出口形态**：旧版把上游 SSE 转成
// OpenAI Chat SSE 字节流，再交给主仓的 upstream.Stream 规范化；插件没有那一层，
// 所以这里直接把每个增量 emit 成统一事件（text.delta / reasoning.delta / tool_call.delta），
// 由 worker 统一发 finish_reason / usage / completed。**事件语义与旧版逐条对齐**。
//
// 事件表（协议 §5）与本文件的对应关系：
//
//	message_start        → 取 message.usage（input / cache_read / cache_creation）
//	ping                 → 忽略（保活）
//	content_block_start  → text / thinking 只建状态；tool_use 立即下发 id+name
//	content_block_delta  → text_delta / thinking_delta / input_json_delta（累积 partial_json）
//	content_block_stop   → 交出累积好的块（tool_use 在此一次性给出完整 arguments JSON）
//	message_delta        → 取 delta.stop_reason 与 usage.output_tokens
//	message_stop         → 收尾
//	error                → **抛错**（不静默收尾）
//
// 三个必须记住的坑（协议 §5 要点）：
//  1. `signature_delta` **必须忽略**（它是思维链签名，不是正文；当文本下发会把十六进制
//     签名串注入回答）；
//  2. `thinking` 块映射为 `reasoning.delta`（否则思考内容污染正文）；
//  3. 收尾要把缓冲区余量按整行再走一遍（见 ParseStream 的注释），否则截断流里最后那条
//     `message_delta` 会丢，而 `stop_reason` 与 usage 都在它上面。
package minimax

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/wild-work3/ww3-protocol/chat"
)

// Emitter 是统一事件的下发回调（与 plugin.Emit 同形，避免本包依赖 plugin 包）。
type Emitter func(event string, payload any) error

// blockState 一个内容块的累积状态。
type blockState struct {
	kind string // thinking / text / tool_use
	// text 累积 thinking / text 块的文本（只用于"块是否为空"的判读；
	// 增量本身是即时下发的，不攒整块）。
	text strings.Builder
	// json 累积 tool_use 的 partial_json。
	json strings.Builder
	name string
	id   string
	// openaiIdx 该 tool_use 在统一 tool_call 序列里的下标（由服务端 index 映射而来）。
	openaiIdx int
}

// anthropicStreamReader 逐行读上游 Anthropic SSE，逐帧 emit 统一事件。
type anthropicStreamReader struct {
	src  *bufio.Reader
	emit Emitter

	// blocks 处于「已 start 未 stop」的块（按服务端下发的 index 索引，
	// **不自己计数**——协议 §5：index 直接用服务端下发的）。
	blocks map[int]*blockState
	// nextTool 下一个统一 tool_call 下标。
	nextTool int
	// blockSeen 是否出现过任何内容块（用于空响应判定）。
	blockSeen bool

	// 累积用量（见 cacheusage.go）。
	inTokens, outTokens          int64
	cachedTokens, writeTokens    int64
	thinkingTokens               int64
	cacheReported, writeReported bool
	thinkingReported             bool

	stopReason string
	// abnormal 记录传输层中断（连接被掐 / 空闲看门狗判死）。
	abnormal error
}

// ParseStream 解析上游 Anthropic SSE，边解析边 emit 增量事件。
//
// 返回 (usage, finishReason, error)。finishReason 已按协议 §5 的映射表翻成统一口径
// （tool_use→tool_calls、max_tokens→length、其余/缺失→stop）；error 非 nil 时
// 调用方**必须**报错（不补 completed）——截断与空响应都不得伪装成正常收尾。
func ParseStream(r io.Reader, emit Emitter, model string) (*chat.Usage, string, error) {
	s := &anthropicStreamReader{
		src:    bufio.NewReaderSize(r, 64*1024),
		emit:   emit,
		blocks: map[int]*blockState{},
	}
	var emitErr error
	for {
		line, err := s.src.ReadBytes('\n')
		if len(line) > 0 {
			// ⚠️ **先处理这一行，再判 err**：被截断的流里最后一行（往往正是承载
			// stop_reason 与 usage 的 message_delta）**没有换行符**，bufio.ReadBytes
			// 会把它连同 io.EOF 一起交出来。先判 err 就 return 会整条丢掉它
			// —— stop_reason 与 usage 全在它上面（协议 §5 末条要点）。
			if e := s.convertLine(line); e != nil {
				if e == errEmitStop {
					emitErr = e
				} else {
					return s.usage(), openAIFinish(s.stopReason), e
				}
				break
			}
		}
		if err != nil {
			if err != io.EOF && s.abnormal == nil {
				s.abnormal = err
			}
			break // 上游已结束（正常或异常）：不再向它读
		}
	}
	if emitErr != nil {
		// 下游（core）已经断开：这不是上游故障，原样上抛让 worker 判 Cancel。
		return s.usage(), openAIFinish(s.stopReason), emitErr
	}
	if err := s.finalize(); err != nil {
		return s.usage(), openAIFinish(s.stopReason), err
	}
	_ = model // 保留形参：错误文案里将来要带模型名（当前错误文案已自解释）
	return s.usage(), openAIFinish(s.stopReason), nil
}

// errEmitStop 标记"下游 emit 失败"，与上游错误区分（前者不该记成渠道故障）。
var errEmitStop = fmt.Errorf("emit 中断")

// finalize 在「上游流已结束」时判定收尾是否合法。
//
// 三种必须报错的形态（都不发 completed，R36：截断不得伪装正常收尾）：
//   - 传输层中断（连接被掐 / 空闲看门狗判死）→ 流被从中间砍断；
//   - 内容块中途结束（有 content_block_start 却没收 stop）→ 疑似截断，
//     把半个 tool_call arguments 交给客户端只会得到 "tool input was not fully received"；
//   - 一个内容块都没出现过 → **空响应要抛错**（协议 §5）。
//
// 正常 EOF（帧完整、只是上游没发 message_stop）不算截断：兜底收尾即可，
// 否则会把「上游本就不发 message_stop」当成故障。
func (s *anthropicStreamReader) finalize() error {
	if s.abnormal != nil {
		if s.abnormal == ErrIdleTimeout {
			return ErrIdleTimeout
		}
		return fmt.Errorf("minimax：上游流读取中断（%v）", s.abnormal)
	}
	if len(s.blocks) > 0 {
		return fmt.Errorf("minimax：上游流在内容块中途结束（%d 个块未收到 stop，疑似截断）", len(s.blocks))
	}
	return s.contentError()
}

// contentError 空响应判定：一个内容块都没发出 → 错误（协议 §5）。
// message_stop 路径与 EOF 路径共用同一个判据，避免两条收尾路径的口径漂移。
func (s *anthropicStreamReader) contentError() error {
	if !s.blockSeen {
		return fmt.Errorf("minimax：上游返回空响应（没有任何内容块）")
	}
	return nil
}

// usage 汇总本次流的用量（口径见 cacheusage.go）。
func (s *anthropicStreamReader) usage() *chat.Usage {
	pt := s.promptTokens()
	u := &chat.Usage{
		PromptTokens:     int(pt),
		CompletionTokens: int(s.outTokens),
		TotalTokens:      int(pt + s.outTokens),
	}
	// 缓存字段**没上报就不给 Cache**（缺失 ≠ 0）：面板据此区分"0% 命中"与"未知"。
	if c, cr, w, wr := s.cacheDetails(); cr || wr {
		u.Cache = &chat.CacheUsage{Cached: c, CachedReported: cr, Write: w, WriteReported: wr}
	}
	// 来源标记：三维 token 都来自上游 usage（W3-34）。total 是本地相加得来的
	// （上游 Anthropic 只给 input/output），故清掉 TotalReported，不谎报实报。
	u.MarkReported()
	u.TotalReported = false
	return u
}

// convertLine 处理单行上游 SSE。返回非 nil 表示必须终止（上游错误帧或下游 emit 失败）。
func (s *anthropicStreamReader) convertLine(line []byte) error {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}
	var payload []byte
	switch {
	case bytes.HasPrefix(trimmed, []byte("data:")):
		payload = bytes.TrimSpace(trimmed[len("data:"):])
	case trimmed[0] == '{':
		// 兼容不带 `data:` 前缀的裸 JSON 行（上游形态不完全统一，日志里出现过两种）。
		payload = trimmed
	default:
		// `event:` / `id:` / 注释 / 空行一律丢弃：帧类型由载荷自带的 type 字段决定
		// （协议 §5：帧自带 type 字段，同时兼容 event: 行）。
		return nil
	}
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
		return nil
	}
	var ev map[string]any
	if err := json.Unmarshal(payload, &ev); err != nil {
		return nil
	}
	switch strOf(ev["type"]) {
	case "message_start":
		if msg, ok := ev["message"].(map[string]any); ok {
			if u, ok := msg["usage"].(map[string]any); ok {
				s.captureUsage(u)
			}
		}
		return nil

	case "content_block_start":
		block, _ := ev["content_block"].(map[string]any)
		idx := int(intOf(ev, "index"))
		st := &blockState{
			kind: strOf(block["type"]),
			name: strOf(block["name"]),
			id:   strOf(block["id"]),
		}
		s.blocks[idx] = st
		switch st.kind {
		case "text", "thinking":
			// 开始不下发任何事件：后续 delta 自带语义。
			s.blockSeen = true
			return nil
		case "tool_use":
			s.blockSeen = true
			st.openaiIdx = s.nextTool
			s.nextTool++
			if st.id == "" {
				st.id = "toolu_" + randomHex(8)
			}
			// id / name 在块开始时下发，arguments 在 stop 时下发（两段式，与统一事件惯例一致）。
			return s.emitEvent("tool_call.delta", map[string]any{
				"index": st.openaiIdx, "id": st.id, "type": "function",
				"name": st.name, "arguments_fragment": "",
			})
		}
		return nil

	case "content_block_delta":
		idx := int(intOf(ev, "index"))
		st := s.blocks[idx]
		if st == nil {
			return nil
		}
		delta, _ := ev["delta"].(map[string]any)
		switch strOf(delta["type"]) {
		case "text_delta":
			text := strOf(delta["text"])
			if text == "" {
				return nil
			}
			st.text.WriteString(text)
			return s.emitEvent("text.delta", map[string]any{"content": text})
		case "thinking_delta":
			text := strOf(delta["thinking"])
			if text == "" {
				return nil
			}
			st.text.WriteString(text)
			// thinking → reasoning.delta：**不得混进正文**（协议 §5 要点）。
			return s.emitEvent("reasoning.delta", map[string]any{"content": text})
		case "input_json_delta":
			partial := strOf(delta["partial_json"])
			if partial == "" {
				return nil
			}
			// 累积，到 content_block_stop 一次性交出完整 JSON（避免把半个 JSON 交给客户端）。
			st.json.WriteString(partial)
			return nil
		}
		// signature_delta 落到这里 → 忽略。
		// ⚠️ **必须忽略**（协议 §5 要点第一条）：它是思维链块签名，不是正文；
		// 一旦当成文本下发，回答里会多出一长串十六进制签名。
		return nil

	case "content_block_stop":
		idx := int(intOf(ev, "index"))
		st := s.blocks[idx]
		if st == nil {
			return nil
		}
		delete(s.blocks, idx)
		if st.kind != "tool_use" {
			return nil
		}
		args := strings.TrimSpace(st.json.String())
		if args == "" {
			// 无参工具：给一个完整 JSON，别把空串交出去（客户端会 JSON.parse 失败）。
			args = "{}"
		}
		return s.emitEvent("tool_call.delta", map[string]any{
			"index": st.openaiIdx, "arguments_fragment": args,
		})

	case "message_delta":
		if d, ok := ev["delta"].(map[string]any); ok {
			if sr := strOf(d["stop_reason"]); sr != "" {
				s.stopReason = sr
			}
		}
		if u, ok := ev["usage"].(map[string]any); ok {
			s.captureUsage(u)
		}
		// 这里不发收尾事件：message_stop 才是终点；若上游没发 message_stop 就断流，
		// ParseStream 的 finalize 会用已捕获的 stopReason 收尾（**stop_reason 与 usage
		// 都在这一帧上**，这也是必须处理无换行尾行的原因）。
		return nil

	case "message_stop":
		// 收尾前先做空响应判定：**message_stop 也不能掩盖「一个块都没发出」**
		// （协议 §5：空响应要抛错；否则 UI 表现为「干净地停下、无任何报错」）。
		return s.contentError()

	case "error":
		msg := ""
		if e, ok := ev["error"].(map[string]any); ok {
			msg = strOf(e["message"])
			if msg == "" {
				msg = strOf(e["type"])
			}
		}
		if msg == "" {
			msg = "上游未给出错误详情"
		}
		// 流内错误**必须抛错**：静默收尾会让 UI 表现为「干净地停止、无任何报错」
		// （协议 §5：这正是参考实现专门修过的形态）。
		return fmt.Errorf("minimax：上游错误帧：%s", msg)

	case "ping":
		return nil
	}
	return nil
}

// emitEvent 下发一条统一事件；下游失败时返回 errEmitStop（与上游错误区分）。
func (s *anthropicStreamReader) emitEvent(event string, payload any) error {
	if s.emit == nil {
		return nil
	}
	if err := s.emit(event, payload); err != nil {
		return errEmitStop
	}
	return nil
}

// openAIFinish 按协议 §5 的映射表把 stop_reason 映射成统一 finish_reason：
//
//	tool_use → tool_calls；max_tokens → length；refusal → stop；未知 / 缺失 → stop。
//
// ⚠️ 与 monkeycode 的差异：monkeycode 在 stop_reason 缺失时会按「出现过 tool_calls」
// 兜底成 tool_calls；本渠道**不做**这个兜底 —— 协议 §5 明确写了「未知/缺失 → stop，
// 不编造成 error」，而这里能观测到的唯一事实就是服务端给的 stop_reason。
func openAIFinish(stop string) string {
	switch stop {
	case "tool_use":
		return "tool_calls"
	case "max_tokens":
		return "length"
	default:
		// refusal / end_turn / stop_sequence / 未知 / 缺失
		return "stop"
	}
}

// intOf 取数值字段（JSON 数字统一是 float64）。
func intOf(m map[string]any, key string) int64 {
	v, _ := numOf(m, key)
	return v
}

// randomHex 生成 n 字节随机数的 hex（tool_use id 兜底用）。
func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}
