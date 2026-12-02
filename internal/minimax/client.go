// client.go MiniMax Code 的上游客户端：推理（Anthropic Messages 流）、令牌续期、
// 积分、签到、模型目录共用一份 HTTP 装配（协议 §1–§8）。
//
// 与旧版（dev/internal/minimax/client.go）的差异只有三处，都是插件化带来的：
//  1. 所有方法带 ctx（旧版多数方法用 context.Background()，插件里必须能被 core 取消）；
//  2. 删掉 Stream/Aggregate（旧版依赖主仓 upstream.StreamCapture/Aggregate 把 SSE 规范化）；
//     插件直接把增量 emit 成统一事件，见 sse.go；
//  3. 日志走注入的 Logf（插件进程的日志文件），不再直接 log.Printf 到 stderr。
package minimax

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/meta"
)

// Logf 是包级日志钩子（channel 包装配时注入；nil 时静默）。
// 为什么用钩子而不是直接 import cli：本包要能在单测里被无副作用地引用。
var Logf = func(format string, a ...any) {}

// Client 是上游客户端。一个实例可服务多个账号（凭据按调用传入，不驻留在客户端里）。
type Client struct {
	// HTTP 是业务请求（目录/积分/签到）用的客户端：带总超时。
	HTTP *http.Client
	// StreamHTTP 是推理流用的客户端：**无总超时**（长思考会被硬掐），
	// 靠 idle 看门狗兜底。
	StreamHTTP *http.Client
	// IdleTimeout 流式空闲看门狗阈值。
	IdleTimeout time.Duration
	// Base 覆盖 API 主机（联调/自建反代）。
	Base string
	// Account 覆盖账号主机（**仅供测试**指向 httptest；生产恒为 AccountHost）。
	Account string

	catMu   sync.RWMutex
	dynamic []catalogEntry
}

// New 按配置构造客户端。
func New(cfg Config) *Client {
	tr := newTransport(cfg.Proxy)
	c := &Client{
		HTTP:        &http.Client{Timeout: requestTimeout, Transport: tr},
		StreamHTTP:  &http.Client{Transport: tr},
		IdleTimeout: DefaultIdleTimeout,
		Base:        cfg.Base(),
	}
	return c
}

// newTransport 构造共用 Transport。
//
// ⚠️ 强制 HTTP/1.1（`TLSNextProto` 置空 map）：Anthropic Messages 的 SSE 在
// HTTP/2 下曾观测到分帧异常（与 monkeycode 同款取舍）；且 SSE 不需要多路复用。
func newTransport(proxy string) *http.Transport {
	tr := &http.Transport{
		Proxy: proxyFunc(proxy),
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSHandshakeTimeout:   10 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
	}
	return tr
}

// proxyFunc 把配置里的代理串转成 http.ProxyFromEnvironment 兼容的函数。
func proxyFunc(proxy string) func(*http.Request) (*url.URL, error) {
	s := strings.TrimSpace(proxy)
	if s == "" {
		return http.ProxyFromEnvironment
	}
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		return http.ProxyURL(u)
	}
	return http.ProxyFromEnvironment
}

// apiHost 返回业务主机（可被 Base 覆盖）。
func (c *Client) apiHost() string {
	if s := strings.TrimRight(strings.TrimSpace(c.Base), "/"); s != "" {
		return s
	}
	return APIHost
}

// accountHost 返回账号/OAuth 主机。
func (c *Client) accountHost() string {
	if s := strings.TrimRight(strings.TrimSpace(c.Account), "/"); s != "" {
		return s
	}
	return AccountHost
}

// streamClient 返回流式请求客户端。
func (c *Client) streamClient() *http.Client {
	if c.StreamHTTP != nil {
		return c.StreamHTTP
	}
	return c.HTTP
}

// idleTimeout 返回生效的空闲看门狗阈值。
func (c *Client) idleTimeout() time.Duration {
	if c.IdleTimeout > 0 {
		return c.IdleTimeout
	}
	return DefaultIdleTimeout
}

// ---------------------------------------------------------------------------
// 推理
// ---------------------------------------------------------------------------

// ChatStream 发起一次流式推理，返回 SSE 响应体。
//
// 返回约定（与旧版逐条一致，**不要**改成返回 error）：
//   - 出站转换失败：返回 (nil, 400, badParamsBody(err), nil)。**本地合成 400**，
//     不返回 Go error —— 上层据此走 BadParams 分支（不罚号、不换号）；
//   - 上游 >= 400：返回 (nil, status, 原文, nil)，由上层 Classify；
//   - 成功：返回 (idleReader, 200, nil, nil)。
func (c *Client) ChatStream(ctx context.Context, a *Auth, body []byte) (io.ReadCloser, int, []byte, error) {
	model := upstreamModelName(modelOf(body))
	entry, known := c.catalogEntry(model)
	out, berr := buildMessagesBody(body, entry, known)
	if berr != nil {
		return nil, http.StatusBadRequest, badParamsBody(berr), nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiHost()+EpMessages, strings.NewReader(string(out)))
	if err != nil {
		return nil, 0, nil, err
	}
	// ⚠️ 只需要这三个头。**不需要 anthropic-version**（协议 §1.3 实测：本端点不校验它，
	// 加了反而多一处可能被上游拒绝的形态）。
	req.Header.Set("Authorization", "Bearer "+tokenOf(a))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	resp, err := c.streamClient().Do(req)
	if err != nil {
		return nil, 0, nil, err
	}
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		return nil, resp.StatusCode, raw, nil
	}
	return NewIdleReader(resp.Body, c.idleTimeout()), resp.StatusCode, nil, nil
}

// ---------------------------------------------------------------------------
// 令牌续期
// ---------------------------------------------------------------------------

// RefreshToken 用 refresh_token 换新令牌（就地更新 a；调用方负责写回磁盘）。
//
// ⚠️ MiniMax 的 refresh token **会轮换**：成功返回后必须立刻 Store.Save(a)，
// 否则进程崩溃就丢掉了唯一有效的 refresh token（旧版不变量 20 的坑）。
func (c *Client) RefreshToken(ctx context.Context, a *Auth) error {
	if a == nil {
		return &Error{Kind: errkind.SessionDead, Msg: "minimax：凭据为空"}
	}
	if strings.TrimSpace(a.RefreshToken) == "" {
		return &Error{Kind: errkind.SessionDead, Msg: "minimax：账号没有 refresh_token"}
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {a.RefreshToken},
		"client_id":     {OAuthClientID},
		"scope":         {OAuthScope},
		"audience":      {OAuthAudience},
	}
	status, raw, err := c.postForm(ctx, c.accountHost()+EpToken, form)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		msg := oauthErrorMessage(raw)
		// 终态判据优先看结构化错误串（invalid_grant/expired/revoked），其次看原文——
		// 这两种信封上游都用过，漏认一种就会把死令牌当可重试。
		if hitsTerminal(msg) || hitsTerminal(string(raw)) {
			return &Error{Kind: errkind.SessionDead, Status: status, Msg: "minimax：refresh_token 已失效（" + msg + "）"}
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return &Error{Kind: errkind.SessionDead, Status: status, Msg: "minimax：续期被拒（" + msg + "）"}
		}
		return &Error{Kind: Classify(status, string(raw)), Status: status, Msg: "minimax：续期失败（" + msg + "）"}
	}
	var g struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return &Error{Kind: errkind.Server, Status: status, Msg: "minimax：续期响应不是 JSON"}
	}
	// 硬校验（协议 §3.7）：任一条不满足即报错，绝不"部分接受"——
	// 半张凭据落盘比直接失败更难排查。
	if strings.TrimSpace(g.AccessToken) == "" {
		return &Error{Kind: errkind.Server, Status: status, Msg: "minimax：续期响应缺 access_token"}
	}
	if tt := strings.TrimSpace(g.TokenType); tt != "" && !strings.EqualFold(tt, "bearer") {
		return &Error{Kind: errkind.Server, Status: status, Msg: "minimax：续期响应 token_type 不是 bearer（" + tt + "）"}
	}
	// scope 整体缺失放行（部分 OAuth 实现不回传），存在则必须含 agent.default。
	if s := strings.TrimSpace(g.Scope); s != "" && !hasScope(s, OAuthScope) {
		return &Error{Kind: errkind.Server, Status: status, Msg: "minimax：续期响应 scope 不含 " + OAuthScope}
	}
	if g.ExpiresIn <= 0 {
		// access_token 不是 JWT，没有 exp 可解；没有正数 expires_in 就算不出到期时刻。
		return &Error{Kind: errkind.Server, Status: status,
			Msg: fmt.Sprintf("minimax：续期响应 expires_in=%d（必须为正数）", g.ExpiresIn)}
	}
	a.AccessToken = g.AccessToken
	// refresh_token 缺失时**回退旧值**（不是清空）：轮换是可选的，清空会让账号彻底失效。
	if strings.TrimSpace(g.RefreshToken) != "" {
		a.RefreshToken = g.RefreshToken
	}
	a.ExpiresAt = time.Now().Add(time.Duration(g.ExpiresIn) * time.Second).Unix()
	return nil
}

// ---------------------------------------------------------------------------
// 积分 / 签到
// ---------------------------------------------------------------------------

// UserResource 返回积分余额（整数值）。
func (c *Client) UserResource(ctx context.Context, a *Auth) (int64, error) {
	sum, _, err := c.UserResourceDetail(ctx, a)
	return sum, err
}

// UserResourceDetail 返回 (余额, 明细项)。
//
// 积分接口的语义坑（协议 §7.2）：
//   - `total_count` **不是余额**，它是 `details` 的**条数**；
//   - 余额 = Σ `details[].remaining_amount`（字符串 "800.00"，需截断取整）。
func (c *Client) UserResourceDetail(ctx context.Context, a *Auth) (int64, []meta.ResourceItem, error) {
	tok := tokenOf(a)
	if tok == "" {
		return 0, nil, &Error{Kind: errkind.SessionDead, Msg: "minimax：账号没有 access_token"}
	}
	status, raw, err := c.getJSON(ctx, c.apiHost()+EpCreditDetails, tok)
	if err != nil {
		return 0, nil, err
	}
	if status >= 400 {
		return 0, nil, classifyErr(status, raw)
	}
	top, err := decodeObject(raw)
	if err != nil {
		return 0, nil, &Error{Kind: errkind.Server, Status: status, Msg: "minimax：积分响应不是 JSON"}
	}
	body := businessObject(top)
	if code, msg, ok := baseResp(body, top); ok && code != 0 {
		return 0, nil, &Error{Kind: errkind.Client, Status: status,
			Msg: fmt.Sprintf("minimax：积分接口业务码 %d %s", code, msg)}
	}
	var sum int64
	for _, d := range detailsArray(body) {
		sum += amountOf(d["remaining_amount"])
	}
	f := float64(sum)
	items := []meta.ResourceItem{{
		Name:   "积分余额",
		Total:  &f,
		Remain: &f,
		Usable: true,
		Key:    "credits",
	}}
	return sum, items, nil
}

// DailyCheckin 执行签到（丢弃报告，只保留错误）。
func (c *Client) DailyCheckin(ctx context.Context, a *Auth) error {
	_, err := c.DailyCheckinReport(ctx, a)
	return err
}

// CheckinReport 是一次签到的结果（旧版 provider.CheckinReport 的插件内等价物）。
type CheckinReport struct {
	// Status ∈ CheckinClaimed / CheckinAlreadyClaimed / CheckinNoToken / CheckinError。
	Status string
	// Amount 本次获得的积分数（仅 Claimed 有意义）。
	Amount int64
	// Msg 给用户看的一句话。
	Msg string
}

// DailyCheckinReport 执行签到并返回结构化报告。
//
// 幂等判据是 **claim_result 业务码，不是 HTTP 状态码**（协议 §7.1）：
// 重复领取同样回 HTTP 200，只靠状态码判会让「今天已领过」被当成失败反复重领。
func (c *Client) DailyCheckinReport(ctx context.Context, a *Auth) (CheckinReport, error) {
	tok := tokenOf(a)
	if tok == "" {
		return CheckinReport{Status: CheckinNoToken, Msg: "无 access_token"}, nil
	}
	endpoint := c.apiHost() + EpSigninClaim + "?timezone_id=" + url.QueryEscape(timezoneID())
	status, raw, err := c.postJSON(ctx, endpoint, tok, []byte("{}"))
	if err != nil {
		return CheckinReport{Status: CheckinError, Msg: err.Error()}, err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return CheckinReport{Status: CheckinError, Msg: snippet(raw)},
			&Error{Kind: errkind.SessionDead, Status: status, Msg: snippet(raw)}
	}
	if status >= 400 {
		return CheckinReport{Status: CheckinError, Msg: snippet(raw)}, classifyErr(status, raw)
	}
	top, err := decodeObject(raw)
	if err != nil {
		return CheckinReport{Status: CheckinError, Msg: "签到响应解析失败"}, nil
	}
	body := businessObject(top)
	if code, msg, ok := baseResp(body, top); ok && code != 0 {
		return CheckinReport{Status: CheckinError, Msg: fmt.Sprintf("签到失败：业务码 %d %s", code, msg)}, nil
	}
	switch result := intOfRaw(body["claim_result"]); result {
	case SigninClaimAlreadyClaimed:
		return CheckinReport{Status: CheckinAlreadyClaimed, Msg: "今日已领取"}, nil
	case SigninClaimClaimed:
		points := intOfRaw(body["points"])
		return CheckinReport{Status: CheckinClaimed, Amount: points,
			Msg: fmt.Sprintf("签到成功 +%d", points)}, nil
	default:
		return CheckinReport{Status: CheckinError,
			Msg: fmt.Sprintf("未知领取结果 claim_result=%d", result)}, nil
	}
}

// ---------------------------------------------------------------------------
// HTTP 小工具
// ---------------------------------------------------------------------------

// getJSON 发一个带 Bearer 的 GET，返回 (状态码, 响应体)。
func (c *Client) getJSON(ctx context.Context, endpoint, token string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, nil, err
	}
	c.businessHeaders(req, token, false)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, raw, nil
}

// postJSON 发一个带 Bearer 的 POST，返回 (状态码, 响应体)。
func (c *Client) postJSON(ctx context.Context, endpoint, token string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(body)))
	if err != nil {
		return 0, nil, err
	}
	c.businessHeaders(req, token, true)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, raw, nil
}

// businessHeaders 设置业务接口的公共请求头。
func (c *Client) businessHeaders(req *http.Request, token string, hasBody bool) {
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if hasBody {
		req.Header.Set("Content-Type", "application/json")
	}
}

// postForm 发一个 form-urlencoded 的 POST（OAuth 用；返回原始 body 与状态码）。
//
// 非 2xx 也要读 body：本渠道的错误信封（authorization_pending / invalid_grant 等）
// 就在 body 里。这里用 oauthTimeout 包一层 ctx（OAuth 端点的独立超时，与业务的
// requestTimeout 分开）。
func (c *Client) postForm(ctx context.Context, endpoint string, form url.Values) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, oauthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	// 复用业务 Transport（连接池/代理/超时策略同一份），但换一个不带总超时的客户端：
	// OAuth 的超时由上面那层 ctx 控制。
	client := &http.Client{Transport: c.HTTP.Transport}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

// tokenOf 取凭据里的 access_token（nil 安全）。
func tokenOf(a *Auth) string {
	if a == nil {
		return ""
	}
	return strings.TrimSpace(a.AccessToken)
}

// modelOf 取请求体里的 model 字段（解析失败返回空）。
func modelOf(body []byte) string {
	var w struct {
		Model string `json:"model"`
	}
	if json.Unmarshal(body, &w) != nil {
		return ""
	}
	return w.Model
}
