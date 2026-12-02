// classify.go 上游错误的分类（协议 §8）：把 HTTP 状态码 + 响应体映射成 errkind.Kind。
//
// 分类是**唯一**决定上层行为的输入（要不要换号、要不要重试、要不要报"余额不足"），
// 所以这里的每一条判据都直接来自协议 §8 的实测记录，不自行加启发式。
package minimax

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// Classify 把上游非 200 响应分类成 errkind.Kind（协议 §8 的判别表，顺序即优先级）。
//
// 顺序理由（每一条都是实测出来的）：
//  1. 402 是 MiniMax 的"余额/额度不足"专用码 → HardCredit（换号可解）；
//  2. 429 → SoftRate（退避可解）；
//  3. 401/403 → SessionDead（令牌死了，必须刷新/重登，重试无意义）；
//  4. 404 → NotFound（模型/端点不存在）；
//  5. ≥500 → Server（上游故障，可重试）；
//  6. ≥400 的细分：业务码 bad_params / 2013 与三条已知文案 → BadParams，
//     其余 → Client。这条细分很重要：BadParams 不该触发换号（换号也一样失败），
//     而 Client 的其它形态（如未知 4xx）同样不该罚号。
//
// 返回空 Kind 表示"不是错误"（调用方只在非 2xx 时调用，故实际上总能落到 Server）。
func Classify(status int, body string) errkind.Kind {
	switch {
	case status == 402:
		return errkind.HardCredit
	case status == 429:
		return errkind.SoftRate
	case status == 401 || status == 403:
		return errkind.SessionDead
	case status == 404:
		return errkind.NotFound
	case status >= 500:
		return errkind.Server
	case status >= 400:
		lower := strings.ToLower(body)
		if CodeMarker(body, "bad_params") || CodeMarker(body, "2013") ||
			strings.Contains(lower, "requires adaptive thinking") ||
			strings.Contains(lower, "does not follow tool call") ||
			strings.Contains(lower, "unsupported content type") {
			return errkind.BadParams
		}
		return errkind.Client
	}
	return errkind.Server
}

// classifyErr 构造一个带分类的渠道错误（响应体原文截断后进 Msg，供排障）。
func classifyErr(status int, raw []byte) error {
	return &Error{Kind: Classify(status, string(raw)), Status: status, Msg: snippet(raw)}
}

// AsError 把任意 error 归一成 *Error（已是 *Error 就原样返回，否则按 fallback 归类）。
func AsError(err error, fallback errkind.Kind) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) && e != nil {
		if e.Kind == "" {
			e.Kind = fallback
		}
		return e
	}
	return &Error{Kind: kindOfNetErr(err, fallback), Msg: err.Error()}
}

// kindOfNetErr 把传输层错误细分：连接类错误可重试（Conn），其余按 fallback。
func kindOfNetErr(err error, fallback errkind.Kind) errkind.Kind {
	if err == nil {
		return fallback
	}
	var ne net.Error
	if errors.As(err, &ne) {
		if ne.Timeout() {
			return errkind.Conn
		}
		return errkind.Conn
	}
	if errors.Is(err, ErrIdleTimeout) {
		return errkind.IdleTimeout
	}
	return fallback
}

// badParamsBody 构造本地合成的 400 响应体（出站转换失败时用）。
//
// 为什么本地合成而不是返回 error：见 Client.ChatStream 的注释——把"请求不合法"
// 表达成一个**看起来像上游返回的 400**，上层就会走 BadParams 分支（不罚号、不换号），
// 而不会把它当成渠道故障。
func badParamsBody(err error) []byte {
	msg := "minimax："
	if err != nil {
		msg += err.Error()
	} else {
		msg += "请求参数不合法"
	}
	return []byte(fmt.Sprintf(`{"error":{"message":%q,"type":"invalid_request_error","code":"bad_params"}}`, msg))
}

// oauthErrorMessage 从 OAuth 错误响应里挑出可读的错误串（只取结构化字段，不回显原文）。
func oauthErrorMessage(raw []byte) string {
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
		Message     string `json:"message"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return "（响应体非 JSON，未记录）"
	}
	for _, s := range []string{e.Error, e.Description, e.Message} {
		if strings.TrimSpace(s) != "" {
			return truncate(s, 200)
		}
	}
	return "（上游未给出结构化错误字段）"
}
