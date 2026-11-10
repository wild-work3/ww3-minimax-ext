// login.go MiniMax Code（中国版）的 OAuth **设备码 + PKCE** 登录。
//
// 形态（协议事实来源：旧版 dev/internal/login_minimax/login.go，其依据是
// docs/ref-ofm-渠道-lobsterai-minimax.md §3，389–451 行）：
//  1. Start：生成 PKCE → `POST {AccountHost}/oauth2/device/code` 申请设备码 →
//     把 device_code / code_verifier / interval / 轮询截止时间写进 flow 文件 →
//     **立即**返回 `verification_uri_complete`（浏览器窗口只在用户点击后的瞬态激活
//     窗口内有效，约 5 秒，故 Begin 不能阻塞在轮询上）。
//  2. 用户在自己的浏览器里完成授权（点链接或手输 user_code）。
//  3. Poll：由 core 每 `next_poll_ms` 起一个**新进程**调一次 auth.status；本包按上游
//     下发的 interval（**单位秒**）节流，到点才 `POST {AccountHost}/oauth2/token` 换 token。
//     **不起本地回调端口**。
//  4. 成功后删除 flow 文件并落盘 `auths/minimax-<uid>.json`。
//
// W3-20：渠道插件无常驻进程，auth.begin 与后续的 auth.status 落在**不同进程**里，
// 因此 flow 必须落盘（`<data>/auths/flows/<flow_id>.json`），不能只放内存。
//
// 上游纪律（AGENTS §6）：本包只在用户主动发起登录后才请求上游，且每次轮询都受
// interval 节流；一旦得到**终态**结论（拒绝/过期/其它硬失败）就把错误固化进 flow 文件，
// 后续 Status 直接短路返回，不再重复打上游。
package minimax

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// deviceCodeGrant 是设备码换 token 的 grant_type（RFC 8628 标准值）。
	deviceCodeGrant = "urn:ietf:params:oauth:grant-type:device_code"
	// defaultIntervalSec 是上游未下发 interval 时的缺省轮询间隔（**秒**）。
	defaultIntervalSec = 5
	// slowDownStepSec 是 slow_down 时的退避步长：interval +5s（上游内部是 +5000ms）。
	slowDownStepSec = 5
	// loginTimeout 是一次登录流程的总时限（超过即判过期，core 侧也会按 10 分钟回收）。
	loginTimeout = 10 * time.Minute
)

// ErrPending 表示授权尚未完成（用户还没点确认），调用方应继续轮询。
var ErrPending = errors.New("login pending")

// flow 是一次在途登录流程的状态（落盘）。
//
// 为什么状态要落盘而不是只放内存：auth.begin / auth.status / auth.cancel 是三个
// 独立进程入口，且进程重启后仍要能看清上一轮登录卡在哪一步。
type flow struct {
	ID string `json:"id"`
	// DeviceCode / CodeVerifier 是轮询换 token 的必需项（PKCE public client）。
	DeviceCode   string `json:"deviceCode"`
	CodeVerifier string `json:"codeVerifier"`
	// UserCode 仅诊断用（用户可手输；前端主要用 auth_url）。
	UserCode string `json:"userCode,omitempty"`
	// VerificationURI 是设备码输入页（无 complete 形态时的兜底）。
	VerificationURI string `json:"verificationUri,omitempty"`
	// IntervalSec 是当前有效的轮询间隔（**秒**）。缺省 5，slow_down 时 +5。
	IntervalSec int `json:"intervalSec"`
	// ExpiresAt 是设备码的轮询截止时刻（Unix 秒）= Start 时刻 + expires_in。
	ExpiresAt int64 `json:"expiresAt"`
	// NextPollAt 是下一次**允许**向 /oauth2/token 发请求的时刻（Unix 秒）。
	// core 按 next_poll_ms 驱动，可能比 interval 密，必须本地拦掉多余请求。
	NextPollAt int64 `json:"nextPollAt"`
	// Err 是固化的终态错误：非空时后续 Status 直接返回它，不再触碰上游。
	Err string `json:"err,omitempty"`
	// CreatedAt 用于僵尸流程回收。
	CreatedAt time.Time `json:"createdAt"`
	// Config 是发起登录时的渠道配置快照（代理/基址），后续轮询沿用同一份，
	// 避免 core 两次调用之间改配置导致轮询打到别的主机。
	Config Config `json:"config,omitempty"`
}

// LoginManager 管理在途登录流程（落盘，无常驻）。
type LoginManager struct {
	dir   string
	store *Store
	// account 覆盖账号主机。**仅供测试**指向 httptest（生产恒为空 ⇒ AccountHost）；
	// 本渠道没有"账号主机可配"的需求（设备码/令牌端点固定），所以不进 config schema。
	account string
}

// SetAccountHost 覆盖账号主机（测试专用；传空串恢复默认）。
func (m *LoginManager) SetAccountHost(host string) { m.account = strings.TrimRight(host, "/") }

// NewLoginManager 创建登录流程管理器（dir = <data>/auths/flows）。
func NewLoginManager(store *Store) *LoginManager {
	return &LoginManager{dir: filepath.Join(store.Dir, "flows"), store: store}
}

// Dir 返回流程目录（测试/排障用）。
func (m *LoginManager) Dir() string { return m.dir }

// flowPath 返回某流程的状态文件路径。
func (m *LoginManager) flowPath(id string) string { return filepath.Join(m.dir, id+".json") }

// saveFlow 原子写流程状态（目录 0700，文件 0600）。
func (m *LoginManager) saveFlow(f *flow) error {
	return writeJSON(m.flowPath(f.ID), f)
}

// loadFlow 读流程状态（不存在/损坏返回 ok=false）。
func (m *LoginManager) loadFlow(id string) (*flow, bool) {
	if strings.TrimSpace(id) == "" {
		return nil, false
	}
	var f flow
	if err := readJSON(m.flowPath(id), &f); err != nil {
		return nil, false
	}
	if f.ID == "" {
		f.ID = id
	}
	return &f, true
}

// dropFlow 删除流程状态文件。
func (m *LoginManager) dropFlow(id string) { _ = os.Remove(m.flowPath(id)) }

// gcFlows 清理超时的僵尸流程（begin 时顺手调用，避免目录无限增长）。
func (m *LoginManager) gcFlows() {
	ents, err := os.ReadDir(m.dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		if f, ok := m.loadFlow(id); ok && time.Since(f.CreatedAt) > loginTimeout {
			m.dropFlow(id)
		}
	}
}

// BeginResult 是 Begin 的返回值（auth.begin 直接映射成 authflow.BeginResult）。
type BeginResult struct {
	FlowID          string
	AuthURL         string
	UserCode        string
	VerificationURI string
	ExpiresAt       time.Time
	IntervalSec     int
}

func (m *LoginManager) newClient(cfg Config) *Client {
	c := New(cfg)
	if m.account != "" {
		c.Account = m.account
	}
	return c
}

// Begin 申请设备码并返回用户需要打开的授权链接；流程落盘，**只发起不轮询**。
//
// 注意两点：
//   - code_verifier 必须随 flow 落盘：轮询换 token 时要回传（PKCE public client）；
//   - 返回的是 `verification_uri_complete`；该字段缺失时回退 `verification_uri`。
func (m *LoginManager) Begin(ctx context.Context, cfg Config) (BeginResult, error) {
	verifier, challenge := newPKCE()
	c := m.newClient(cfg)

	form := map[string][]string{
		"client_id":             {OAuthClientID},
		"scope":                 {OAuthScope},
		"audience":              {OAuthAudience},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	status, raw, err := c.postForm(ctx, c.accountHost()+EpDeviceCode, form)
	if err != nil {
		return BeginResult{}, err
	}
	if status >= 400 {
		return BeginResult{}, fmt.Errorf("申请设备码失败 http %d: %s", status, structuredErr(raw, 200))
	}

	var dc struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURL         string `json:"verification_url"` // 别名，缺失上游可能只给这个
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int64  `json:"expires_in"` // 单位：秒，必须是正数
		Interval                int64  `json:"interval"`   // 单位：秒，缺省 5
		Error                   string `json:"error"`
		ErrorDescription        string `json:"error_description"`
	}
	if err := json.Unmarshal(raw, &dc); err != nil {
		return BeginResult{}, fmt.Errorf("申请设备码失败：响应不是 JSON（%v）", err)
	}
	if dc.Error != "" {
		return BeginResult{}, fmt.Errorf("申请设备码失败: %s %s", dc.Error, truncate(dc.ErrorDescription, 200))
	}
	if strings.TrimSpace(dc.DeviceCode) == "" {
		return BeginResult{}, errors.New("申请设备码失败：响应缺 device_code")
	}
	if dc.ExpiresIn <= 0 {
		// 没有正数 expires_in 就算不出轮询截止时间，宁可立即失败也不用零值兜底
		// （零值会让轮询立刻"过期"，用户看到的是莫名其妙的失败）。
		return BeginResult{}, fmt.Errorf("申请设备码失败：expires_in 非正数（%d）", dc.ExpiresIn)
	}
	uri := strings.TrimSpace(dc.VerificationURI)
	if uri == "" {
		uri = strings.TrimSpace(dc.VerificationURL)
	}
	open := strings.TrimSpace(dc.VerificationURIComplete)
	if open == "" {
		open = uri // 缺失回退 verification_uri
	}
	if open == "" {
		return BeginResult{}, errors.New("申请设备码失败：响应缺 verification_uri / verification_uri_complete")
	}
	interval := int(dc.Interval)
	if interval <= 0 {
		interval = defaultIntervalSec
	}

	now := time.Now()
	f := &flow{
		ID:              newFlowID(),
		DeviceCode:      dc.DeviceCode,
		CodeVerifier:    verifier,
		UserCode:        dc.UserCode,
		VerificationURI: uri,
		IntervalSec:     interval,
		ExpiresAt:       now.Add(time.Duration(dc.ExpiresIn) * time.Second).Unix(),
		// 首发也要等一个 interval：RFC 8628 要求两次轮询之间至少间隔 interval，
		// 而"申请设备码"本身算第 0 次请求。
		NextPollAt: now.Add(time.Duration(interval) * time.Second).Unix(),
		CreatedAt:  now,
		Config:     cfg,
	}
	if err := m.saveFlow(f); err != nil {
		return BeginResult{}, err
	}
	m.gcFlows()
	return BeginResult{
		FlowID:          f.ID,
		AuthURL:         open,
		UserCode:        f.UserCode,
		VerificationURI: uri,
		ExpiresAt:       time.Unix(f.ExpiresAt, 0),
		IntervalSec:     interval,
	}, nil
}

// Status 轮询一次授权结果。返回 (state, account, hint, error)：
//
//	state ∈ waiting_user / success / failed / expired / cancelled
//
// 每次调用都是一次独立进程；未到 NextPollAt 时**不触碰上游**，直接返回 waiting_user
// （这是"最小请求数"纪律的唯一落点）。
func (m *LoginManager) Status(ctx context.Context, flowID string) (string, *Auth, string, error) {
	f, ok := m.loadFlow(flowID)
	if !ok {
		return "expired", nil, "登录流程不存在或已过期，请重新发起", nil
	}
	if time.Since(f.CreatedAt) > loginTimeout {
		m.dropFlow(flowID)
		return "expired", nil, "登录超时（10 分钟），请重新发起", nil
	}
	// 终态短路：错误已固化，本轮登录不会再有别的结果（也不该再问上游）。
	if f.Err != "" {
		return "failed", nil, f.Err, errors.New(f.Err)
	}
	if f.DeviceCode == "" || f.CodeVerifier == "" {
		m.dropFlow(flowID)
		return "failed", nil, "登录状态不完整，请重新发起", errors.New("login state 不完整（缺 deviceCode/codeVerifier）")
	}
	now := time.Now()
	if f.ExpiresAt > 0 && now.Unix() >= f.ExpiresAt {
		return m.fail(f, "设备码已过期，请重新发起登录")
	}
	// 本地节流：没到 NextPollAt 就什么都不做（上游 interval 是秒级的）。
	if f.NextPollAt > 0 && now.Unix() < f.NextPollAt {
		return "waiting_user", nil, "请在浏览器中完成授权", nil
	}

	c := m.newClient(f.Config)
	form := map[string][]string{
		"grant_type":    {deviceCodeGrant},
		"device_code":   {f.DeviceCode},
		"client_id":     {OAuthClientID},
		"code_verifier": {f.CodeVerifier},
	}
	status, raw, err := c.postForm(ctx, c.accountHost()+EpToken, form)
	if err != nil {
		// 传输层错误：不改 flow（不是终态），下一跳再试。
		return "waiting_user", nil, "网络异常，正在重试", nil
	}

	var tr tokenResponse
	parseErr := json.Unmarshal(raw, &tr)
	// ⚠️⚠️ 本渠道最大的坑：`pending` 有**两种信封**，必须都认（协议 §3.4）——
	//   ① HTTP 200 + {"status":"pending"}
	//   ② 非 2xx + {"error":"authorization_pending"}
	// 只认一种的后果：把 ① 当"成功"去解析令牌（报"缺 access_token"），或把 ② 当
	// "授权失败"直接终止登录（用户明明还没点确认，却被判失败）。
	// 故这里把 status / error 两个字段一起取，按同一个判别表处理。
	code := strings.ToLower(strings.TrimSpace(firstNonEmpty(tr.Error, tr.Status)))
	switch code {
	case "authorization_pending", "pending":
		return m.backoff(f, now, f.intervalOr(), "请在浏览器中完成授权")
	case "slow_down":
		// slow_down：interval +5s 后继续（上游内部同样 +5000ms）。
		return m.backoff(f, now, f.intervalOr()+slowDownStepSec, "上游要求放慢轮询，正在重试")
	case "access_denied", "denied":
		return m.fail(f, "用户取消了授权")
	case "expired_token", "expired":
		return m.fail(f, "设备码已过期，请重新发起登录")
	}
	if status >= 400 || tr.Error != "" {
		// 其它非 2xx + error：授权失败。零 token 纪律（AGENTS §0.2）：
		// **不**回显响应体原文（2xx 形状的失败体可能带 access/refresh token），
		// 只透出上游自己声明的结构化错误码与描述。
		return m.fail(f, fmt.Sprintf("授权失败 http %d: %s", status, structuredErr(raw, 200)))
	}
	if parseErr != nil {
		// 2xx 但 body 不是 JSON：多半是代理/网关插进来的页面，属可重试的异常，
		// 但仍退避一个 interval，免得高频轮询把上游打满。
		_ = m.backoffFlow(f, now, f.intervalOr())
		return "waiting_user", nil, "令牌响应异常，正在重试", nil
	}
	// 2xx 且 status/error 都不在上述判别表里 ⇒ 按成功解析令牌。
	a, err := parseTokenGrant(tr)
	if err != nil {
		return m.fail(f, err.Error())
	}
	name, serr := m.store.Save(a)
	if serr != nil {
		return "failed", nil, "凭据落盘失败", serr
	}
	a.AuthFile = name
	m.dropFlow(flowID) // 一次性流程用完即删
	return "success", a, "登录成功", nil
}

// Cancel 取消在途流程（删除流程文件；不存在也算取消成功，保持幂等）。
func (m *LoginManager) Cancel(flowID string) bool {
	m.dropFlow(flowID)
	return true
}

// fail 把终态错误固化进 flow 并返回它。
//
// 固化是刻意的：core 对非终态状态是"继续轮询"，不固化就会每隔几秒重复问上游
// 同一个必然失败的请求（AGENTS §6 最小请求数）。
func (m *LoginManager) fail(f *flow, msg string) (string, *Auth, string, error) {
	f.Err = msg
	_ = m.saveFlow(f)
	return "failed", nil, msg, errors.New(msg)
}

// backoff 按给定 interval 退避并落盘，返回 waiting_user。
func (m *LoginManager) backoff(f *flow, now time.Time, intervalSec int, hint string) (string, *Auth, string, error) {
	_ = m.backoffFlow(f, now, intervalSec)
	return "waiting_user", nil, hint, nil
}

// backoffFlow 更新 interval 与 NextPollAt 并落盘。
func (m *LoginManager) backoffFlow(f *flow, now time.Time, intervalSec int) error {
	if intervalSec <= 0 {
		intervalSec = defaultIntervalSec
	}
	f.IntervalSec = intervalSec
	f.NextPollAt = now.Add(time.Duration(intervalSec) * time.Second).Unix()
	return m.saveFlow(f)
}

// intervalOr 返回当前有效 interval（秒），非法值回退缺省。
func (f *flow) intervalOr() int {
	if f.IntervalSec <= 0 {
		return defaultIntervalSec
	}
	return f.IntervalSec
}

// tokenResponse 是 /oauth2/token 的**宽松**解析结果：成功字段与错误字段放在一起，
// 因为本渠道同一个端点既回令牌、也回 pending/slow_down/denied/expired 两种信封。
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"` // 单位：秒
	Scope        string `json:"scope"`
	Status       string `json:"status"` // 200 信封：pending / slow_down / denied / expired
	Error        string `json:"error"`  // 非 200 信封：authorization_pending / slow_down / …
	ErrorDesc    string `json:"error_description"`
	Nickname     string `json:"nickname"` // 上游"可能"下发；缺失就走 SaveAuth 兜底
}

// parseTokenGrant 解析并**硬校验**令牌响应（协议 §3.5，任一条不满足即抛）。
//
// 关于 expires_at 的坑（协议 §3.6，必须照抄）：MiniMax 的 access_token **不是 JWT**
// （实测前缀 mmoat_、60 字符、0 个点；refresh_token 前缀 mmort_ 同样非 JWT），
// 所以 `expiresAt` **只能**由 `now + expires_in` 写入，绝不能去解 JWT `exp`；
// 同理 `account_id`（JWT sub）对真实凭据恒为 undefined，这里也就没有"账号 ID"可读，
// UID 只能由 access_token 派生（见 deriveUID）。
//
// 错误文案刻意**不带响应体原文**：令牌响应里就是 access/refresh token，
// 而这些错误会进日志（AGENTS §0.2 零 token 落盘）。
func parseTokenGrant(tr tokenResponse) (*Auth, error) {
	if !hasScope(tr.Scope, OAuthScope) {
		return nil, fmt.Errorf("令牌响应 scope 不含 %s（scope=%q）", OAuthScope, tr.Scope)
	}
	if strings.TrimSpace(tr.AccessToken) == "" {
		return nil, errors.New("令牌响应缺 access_token")
	}
	// 登录路径没有"上一个 refresh token"可回退（回退分支只适用于续期），故此处必须非空。
	if strings.TrimSpace(tr.RefreshToken) == "" {
		return nil, errors.New("令牌响应缺 refresh_token")
	}
	if !strings.EqualFold(strings.TrimSpace(tr.TokenType), "bearer") {
		return nil, fmt.Errorf("令牌响应 token_type 不是 bearer（got %q）", tr.TokenType)
	}
	if tr.ExpiresIn <= 0 {
		return nil, fmt.Errorf("令牌响应 expires_in 非正数（%d）", tr.ExpiresIn)
	}
	return &Auth{
		AccessToken:  tr.AccessToken,
		RefreshToken: tr.RefreshToken,
		ExpiresAt:    time.Now().Add(time.Duration(tr.ExpiresIn) * time.Second).Unix(),
		Domain:       Domain,
		UID:          deriveUID(tr.AccessToken),
		Nickname:     strings.TrimSpace(tr.Nickname),
		Region:       Region,
	}, nil
}

// deriveUID 由 access_token 派生本工具内的账号短标识（文件名安全）。
//
// 为什么以 access_token 为身份来源：上游账号池的身份标识就是 access_token
// （协议 §8.1「账号池身份标识用的就是它」、§8.2 `identityOf = access_token`），
// 且文档给出的 uid 派生先例就是 `sha256(accessToken)` 的 hex 前 16 字符。
//
// ⚠️ 已知代价（**未解决，如实标注**）：access_token 每次登录都是新签发的，
// 因此"同一账号重复登录"会得到**新的** uid、写成**新文件**，而不是覆盖旧文件。
// 文档中唯一可能的稳定账号标识 `account_id` 来自 JWT `sub`，对真实凭据**恒 undefined**
// （§3.6/§8.1），故当前没有稳定标识可用；是否另有稳定字段**未确认**。
// 多出来的旧文件可由面板「删除账号」清理，不影响正确性（旧 refresh token 轮换后本已失效）。
func deriveUID(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return hex.EncodeToString(sum[:])[:16]
}

// newPKCE 生成 PKCE 对（协议 §3.2）：
//
//	code_verifier  = randomBytes(32) 的 base64url（无填充）
//	code_challenge = sha256(code_verifier) 的 base64url —— **verifier 按 ASCII 编码**
//
// 注意 challenge 的输入是 verifier 字符串本身（不是 32 字节原文）。
func newPKCE() (verifier, challenge string) {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

// newFlowID 生成流程 ID（16 字节 hex，文件名安全）。
func newFlowID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("flow-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// firstNonEmpty 返回第一个非空串（去空白后判断）。
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// structuredErr 从响应体里只取结构化错误字段用于错误文案。
//
// 为什么不直接回显响应体：设备码响应含 device_code，令牌响应含 access/refresh token，
// 而这些错误会进日志与面板（AGENTS §0.2「零 token 落盘」）。取不到结构化字段时
// 就明确说"响应体未记录"，不退回原文。
func structuredErr(raw []byte, maxDesc int) string {
	var e struct {
		Error     string `json:"error"`
		ErrorDesc string `json:"error_description"`
		Status    string `json:"status"`
		StatusMsg string `json:"status_msg"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &e) != nil {
		return "（响应体非 JSON，未记录：避免凭据进入日志）"
	}
	parts := make([]string, 0, 3)
	for _, v := range []string{e.Error, e.Status, e.StatusMsg} {
		if strings.TrimSpace(v) != "" {
			parts = append(parts, strings.TrimSpace(v))
		}
	}
	if desc := truncate(e.ErrorDesc, maxDesc); desc != "" {
		parts = append(parts, desc)
	}
	if len(parts) == 0 {
		return "（上游未给出结构化错误字段，响应体未记录：避免凭据进入日志）"
	}
	return strings.Join(parts, " | ")
}
