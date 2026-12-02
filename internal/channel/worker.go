package channel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"wild-work3/minimax-ext/internal/minimax"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/plugin"
	"github.com/wild-work3/ww3-protocol/stat"
)

// generate 实现 chat.generate 流式对话。
func (d *Daemon) generate(ctx context.Context, raw Raw, emit plugin.Emit) (Raw, *Err) {
	var req chat.GenerateRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "请求体解析失败: %v", err)
	}
	// 陷阱 20：渠道配置在 req.ChannelConfig 里（不是顶层 params），
	// 而 mergeConfig 会用请求内嵌配置覆盖外层 config.json。
	cfg := channelConfig(raw)
	cfg = mergeConfig(cfg, req)

	// ⚠️ **未知模型必须本地拒绝**（AGENTS §6 红线）：
	// 上游对未知模型可能**静默回落到默认模型并返回 200**，静默消耗额度且用户无感。
	// 这一步必须在发请求**之前**，否则额度已经花掉了。
	if err := checkModel(req.Model, d.client(cfg)); err != nil {
		return nil, errf(errkind.ModelBlocked, errkind.ScopeModel, "%s", err.Error())
	}

	a, rerr := d.account(ctx, cfg, req.AccountUID)
	if rerr != nil {
		return nil, errf(rerr.Kind, scopeOfKind(rerr.Kind), "%s", rerr.Msg)
	}
	client := d.client(cfg)

	body, err := buildUpstreamBody(&req)
	if err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "构造上游请求失败: %v", err)
	}

	start := time.Now()
	rc, status, respBody, err := client.ChatStream(ctx, a, body)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return nil, errf(errkind.Cancel, errkind.ScopeRequest, "请求已取消")
		}
		e := minimax.AsError(err, errkind.Server)
		d.recordChat(cfg, a, req.Model, false, e.Kind, nil, 0, time.Since(start))
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "上游请求失败: %s", e.Msg)
	}
	// 陷阱 21：**先判 rc == nil 再 defer rc.Close()** —— 非 2xx 时 rc 为 nil，
	// 先 defer 会空指针 panic。
	if rc == nil {
		kind := minimax.Classify(status, string(respBody))
		d.recordChat(cfg, a, req.Model, false, kind, nil, 0, time.Since(start))
		return nil, errf(kind, scopeOfKind(kind), "上游返回 %d: %s", status, snippetOf(respBody))
	}
	defer rc.Close()

	// 首字延迟：包一层 emit 记录**第一个**增量事件的时刻（ParseStream 不认识墙钟，
	// 且我们不想在流解析器里塞时钟依赖）。
	var firstTokenMs int64
	var firstOnce bool
	wrapped := func(event string, payload any) error {
		if !firstOnce {
			switch event {
			case "text.delta", "reasoning.delta", "tool_call.delta":
				firstOnce = true
				firstTokenMs = time.Since(start).Milliseconds()
			}
		}
		return emit(event, payload)
	}

	usage, finish, perr := minimax.ParseStream(rc, minimax.Emitter(wrapped), req.Model)
	if perr != nil {
		if errors.Is(perr, context.Canceled) || ctx.Err() != nil {
			return nil, errf(errkind.Cancel, errkind.ScopeRequest, "请求已取消")
		}
		e := minimax.AsError(perr, errkind.Server)
		if errors.Is(perr, minimax.ErrIdleTimeout) {
			e = minimax.AsError(perr, errkind.IdleTimeout)
		}
		d.recordChat(cfg, a, req.Model, false, e.Kind, usage, int(firstTokenMs), time.Since(start))
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "流式读取失败: %s", e.Msg)
	}

	if finish == "" {
		finish = "stop"
	}
	if usage == nil {
		usage = &chat.Usage{}
	}
	usage.TimeMs = time.Since(start).Milliseconds()
	usage.FirstTokenMs = firstTokenMs
	_ = emit("finish_reason", map[string]any{"reason": finish})
	_ = emit("usage", usage)
	_ = emit("completed", map[string]any{})

	d.recordChat(cfg, a, req.Model, true, "", usage, int(firstTokenMs), time.Since(start))
	return mustJSON(usage), nil
}

// checkModel 校验模型 ID：必须在本工具认识的模型表里。
//
// 两道判据都要（旧版 provider 路由同款）：
//  1. 带其它渠道前缀 ⇒ 这条请求根本不该路由到本插件（core 路由错了，报 ModelBlocked 而不是硬发）；
//  2. 模型不在目录/兜底表里 ⇒ **本地拒绝**，绝不发给上游碰运气。
func checkModel(model string, c *minimax.Client) error {
	m := strings.TrimSpace(model)
	if m == "" {
		return errors.New("请求缺 model 字段")
	}
	// core 渠道路由①级命中（渠道 ID == 前缀）时会剥掉前缀下发裸名（W3-24），
	// 因此 `minimax/X` 与裸名 `X` 两种形态都接受；其它前缀查表自然不中而拒绝。
	m = strings.TrimPrefix(m, PluginID+"/")
	if !c.KnownModel(m) {
		return errors.New("未知模型 " + m + "：本渠道不支持该模型（为避免上游静默回落消耗额度，已在本地拒绝）")
	}
	return nil
}

// buildUpstreamBody 构造**中间形态**（OpenAI Chat 形状）的请求体。
//
// 为什么还要这一层：minimax 的出站转换（messages.go）以 OpenAI Chat 形状为输入
// （旧版上游协议就是这么定义的），所以这里把 chat.GenerateRequest 组装成那个形状，
// 由 minimax.ChatStream 再投影成 Anthropic Messages。
//
// 刻意**不**做（与 raccoon 的差异，均有旧版取证）：
//   - 不下发 tool_choice（协议 §4 的字段表里没有它）；
//   - 不注入 stream_options（Anthropic 协议没有这个概念，usage 在 SSE 帧里自带）；
//   - 不删 reasoning_effort / thinking —— 这两个正是 thinkingFor 决策表的输入。
func buildUpstreamBody(req *chat.GenerateRequest) ([]byte, error) {
	m := map[string]any{}
	if len(req.Extra) > 0 {
		if err := json.Unmarshal(req.Extra, &m); err != nil {
			return nil, err
		}
	}
	// 插件协议字段不属于上游请求体，逐项剔除（防 Extra 里带进来）。
	delete(m, "channel_config")
	delete(m, "account_uid")
	delete(m, "conversation_id")
	delete(m, "tool_choice")

	// model 写**裸上游名**：ChatStream 会再 TrimModel 一次，这里先做是为了让
	// modelOf(body) 在日志/错误文案里直接可读。
	m["model"] = strings.TrimPrefix(strings.TrimSpace(req.Model), PluginID+"/")
	m["messages"] = req.Messages
	// stream 恒 true（协议 §4：不透传客户端 stream）。
	m["stream"] = true
	if len(req.Tools) > 0 {
		m["tools"] = req.Tools
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if req.MaxTokens != nil && *req.MaxTokens > 0 {
		m["max_tokens"] = *req.MaxTokens
	}
	// 思考档位：ReasoningEffort 优先；空则按 Thinking 布尔给出 on/none
	// （thinkingFor 的输入就是这一个字符串，见 messages.go 的 effortOf）。
	if e := strings.TrimSpace(req.ReasoningEffort); e != "" {
		m["reasoning_effort"] = e
	} else if req.Thinking {
		m["reasoning_effort"] = "on"
	}
	return json.Marshal(m)
}

// snippetOf 截断响应体用于错误文案（不含凭据：非 2xx 体里只有错误信息）。
func snippetOf(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return "空响应"
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// recordChat 记录一次对话统计（fail-open）。
func (d *Daemon) recordChat(cfg minimax.Config, a *minimax.Auth, model string, ok bool, kind errkind.Kind, usage *chat.Usage, firstTokenMs int, dtime time.Duration) {
	if d.stat == nil {
		return
	}
	rec := statRecord{
		Kind:  stat.KindChat,
		OK:    ok,
		Model: model,
		Time:  dtime,
	}
	if a != nil {
		rec.Account = a.UID
		rec.Region = a.RegionOf()
	}
	if kind != "" {
		rec.ErrKind = kind
	}
	rec.FirstTokenMs = firstTokenMs
	if usage != nil {
		rec.PromptTokens = usage.PromptTokens
		rec.CompletionTokens = usage.CompletionTokens
		rec.TotalTokens = usage.TotalTokens
		rec.PromptReported = usage.PromptReported
		rec.CompletionReported = usage.CompletionReported
		rec.TotalReported = usage.TotalReported
		if usage.Cache != nil {
			rec.CachedTokens = usage.Cache.Cached
			rec.CachedReported = usage.Cache.CachedReported
		}
		if rec.FirstTokenMs == 0 && usage.FirstTokenMs > 0 {
			rec.FirstTokenMs = int(usage.FirstTokenMs)
		}
	} else {
		rec.PromptTokens = -1
		rec.CompletionTokens = -1
		rec.TotalTokens = -1
	}
	d.appendStat(rec, cfg)
}
