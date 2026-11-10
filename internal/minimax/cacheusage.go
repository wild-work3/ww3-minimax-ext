// cacheusage.go 上游 Anthropic SSE 的用量计量（协议 §5 的 usage 字段表）。
//
// 字段语义（逐条来自协议 §5 与参考实现 minimax-sse 的注释）：
//
//	message_start.usage.input_tokens              非缓存输入
//	message_start.usage.cache_read_input_tokens   缓存**命中**（input 的子集）
//	message_start.usage.cache_creation_input_tokens 缓存**写入**（也是 input 的子集）
//	message_delta.usage.output_tokens             输出（**累积值**，不是增量）
//	usage.output_tokens_details.thinking_tokens   思考 token（output 的子集，不相加）
//
// ⚠️ 三个必须照做的口径：
//  1. `output_tokens` 是累积值 ⇒ 用 **max 语义**捕获，不能用 += （否则每来一帧
//     message_delta 就把输出翻倍）；
//  2. `promptTokens()` 返回**总输入** = 非缓存 + 命中 + 写入。命中数是它的**子集**，
//     若把命中数单独报成 prompt_tokens，面板的缓存利用率会 >100%；
//  3. 缓存字段**没上报 ≠ 0**：`cache_read_input_tokens` 键不存在时不能报
//     `cached=0`（那会让面板显示"0% 命中"，而事实是"上游没告诉我们"）。
package minimax

import "encoding/json"

// captureUsage 用 max 语义捕获一帧 usage（幂等：重复帧不会把计数翻倍）。
func (s *anthropicStreamReader) captureUsage(u map[string]any) {
	if v, ok := numOf(u, "input_tokens"); ok {
		s.inTokens = max64(s.inTokens, v)
	}
	if v, ok := numOf(u, "cache_read_input_tokens"); ok {
		s.cachedTokens = max64(s.cachedTokens, v)
		// 键存在即视为"上报过"（即使值是 0——那是有意义的 0）。
		s.cacheReported = true
	}
	if v, ok := numOf(u, "cache_creation_input_tokens"); ok {
		s.writeTokens = max64(s.writeTokens, v)
		s.writeReported = true
	}
	if v, ok := numOf(u, "output_tokens"); ok {
		s.outTokens = max64(s.outTokens, v)
	}
	// 思考 token 是 output 的子集，单独记但**不参与** total 计算。
	if d, ok := u["output_tokens_details"].(map[string]any); ok {
		if v, ok := numOf(d, "thinking_tokens"); ok {
			s.thinkingTokens = max64(s.thinkingTokens, v)
			s.thinkingReported = true
		}
	}
}

// promptTokens 返回**总输入**（非缓存 + 缓存命中 + 缓存写入）。
//
// 协议 §5 明确：cache_read / cache_creation 都是 input 的**子集**，
// 所以总输入必须把三者相加（上游的 input_tokens 只算"没命中缓存的那部分"）。
func (s *anthropicStreamReader) promptTokens() int64 {
	return s.inTokens + s.cachedTokens + s.writeTokens
}

// cacheDetails 产出统一的 cache 计量；两者都没上报时返回 nil（**缺失 ≠ 0**）。
func (s *anthropicStreamReader) cacheDetails() (cached int, cachedReported bool, write int, writeReported bool) {
	return int(s.cachedTokens), s.cacheReported, int(s.writeTokens), s.writeReported
}

// numOf 取数值字段（JSON 数字统一是 float64）；ok=false 表示**字段不存在**
// （与"存在且为 0"区分开——这是缓存计量正确性的关键）。
func numOf(m map[string]any, key string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	v, exists := m[key]
	if !exists || v == nil {
		return 0, false
	}
	var n int64
	switch t := v.(type) {
	case float64:
		n = int64(t)
	case int:
		n = int64(t)
	case int64:
		n = t
	case json.Number:
		if x, err := t.Int64(); err == nil {
			n = x
		}
	default:
		return 0, false
	}
	// 负数钳到 0，但仍算"已上报"（上报一个负数说明上游确实给了这个字段）。
	if n < 0 {
		n = 0
	}
	return n, true
}

// max64 取较大值。
func max64(a, b int64) int64 {
	if b > a {
		return b
	}
	return a
}
