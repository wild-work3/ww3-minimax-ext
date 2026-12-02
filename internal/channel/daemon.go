// Package channel 是 minimax-ext（MiniMax Code 中国版）渠道插件的实现：
// 控制面 + 会话面同一份方法表。
//
// 运行形态（与 raccoon-ext / workbuddy-ext 一致）：`call` 一次性
// （stdin 一条 invoke → 事件 + result → 退出）与 `stdio` 常连；core 一律用 call。
package channel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wild-work3/minimax-ext/internal/minimax"
	"github.com/wild-work3/ww3-protocol/authflow"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/cli"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/meta"
	"github.com/wild-work3/ww3-protocol/plugin"
	"github.com/wild-work3/ww3-protocol/stat"
)

// PluginID 是插件 ID（模型命名空间前缀同为 minimax）。
const PluginID = minimax.PluginID

// Log 是插件进程级日志器（main 里初始化；nil 时静默）。
var Log *cli.Logger

// Manifest 返回插件清单。
func Manifest() meta.Manifest {
	return meta.Manifest{
		ID:              PluginID,
		Name:            "MiniMax Code（minimax）",
		DefaultChannels: []meta.DefaultChannel{{ID: PluginID, Name: "MiniMax", Config: map[string]any{}}},
		Version:         "1.0.1",
		Protocol:        meta.ProtocolRng{Min: 1, Max: 1},
		Execution: meta.Execution{
			Control:      plugin.ModeCall,
			Conversation: plugin.ModeCall,
			MaxWorkers:   4,
		},
		Capabilities: meta.Capabilities{
			Control: []string{
				"models.list", "config.schema", "config.get", "config.set",
				"auth.methods", "auth.begin", "auth.status", "auth.finish", "auth.cancel",
				"accounts.list", "accounts.resource_detail", "accounts.refresh", "accounts.checkin",
				"credits.get", "stats.get", "health.check", "ping",
			},
			Conversation: []string{"chat.generate"},
		},
		Icon:  "minimax",
		Color: "#e8392e",
		Description: "MiniMax Code 中国版渠道：OAuth 设备码（device_poll）登录，" +
			"Anthropic Messages 协议（出站 OpenAI→Anthropic 转换、入站 SSE→统一事件），" +
			"模型前缀 minimax。",
	}
}

// Daemon 是控制面状态（凭据仓库 + 登录流程目录 + 统计）。
type Daemon struct {
	dataDir string
	store   *minimax.Store
	login   *minimax.LoginManager
	stat    *stat.Store
}

// NewDaemon 创建控制面（dataDir 由 core 通过 --data 注入）。
func NewDaemon(dataDir string) *Daemon {
	st := minimax.NewStore(dataDir)
	return &Daemon{
		dataDir: dataDir,
		store:   st,
		login:   minimax.NewLoginManager(st),
		stat:    stat.OpenFor(dataDir, PluginID),
	}
}

// Serve 运行插件（唯一形态 call，W3-65）。
func Serve(ctx context.Context, dataDir string, in io.Reader, out io.Writer) error {
	r := registry(NewDaemon(dataDir))
	// W3-59：请求/响应落盘（WW3_TRACE=1 时生效），联调复盘看「core 发了什么 / 我们回了什么」。
	r.SetTrace(cli.Trace(dataDir, PluginID))
	_ = plugin.ModeCall // 唯一形态（W3-65）：conversation/control 都只走 call
	return r.ServeOnce(ctx, in, out)
}

// registry 组装完整方法表（控制面 + 会话面）。
func registry(d *Daemon) *plugin.Registry {
	r := plugin.New()
	r.Lifecycle(Manifest())

	r.Handle("config.schema", func(_ context.Context, _ Raw) (Raw, *Err) {
		return mustJSON(configSchema()), nil
	})
	r.Handle("config.get", func(_ context.Context, p Raw) (Raw, *Err) {
		cfg := d.loadConfig()
		if in := parseConfig(p); in.Proxy != "" || in.BaseURL != "" || in.Auth != "" || in.Timeout != 0 {
			cfg = mergeOne(cfg, in)
		}
		return mustJSON(map[string]any{"config": cfg}), nil
	})
	r.Handle("config.set", func(_ context.Context, p Raw) (Raw, *Err) {
		in := parseConfig(p)
		cfg := mergeOne(d.loadConfig(), in)
		if err := d.saveConfig(cfg); err != nil {
			return nil, errf(errkind.BadParams, errkind.ScopeRequest, "保存配置失败: %v", err)
		}
		return mustJSON(map[string]any{"ok": true}), nil
	})

	r.Handle("auth.methods", func(_ context.Context, p Raw) (Raw, *Err) {
		return mustJSON(d.authMethods(p)), nil
	})
	r.Handle("auth.begin", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.authBegin(ctx, p)
	})
	r.Handle("auth.status", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.authStatus(ctx, p)
	})
	r.Handle("auth.finish", func(_ context.Context, _ Raw) (Raw, *Err) {
		// device_poll 没有回调要提交：令牌由插件自己在轮询里换。
		return nil, errf(errkind.BadParams, errkind.ScopeRequest,
			"device_poll 登录无需回调提交，请使用 auth.status 轮询")
	})
	r.Handle("auth.cancel", func(_ context.Context, p Raw) (Raw, *Err) {
		var req authflow.CancelRequest
		_ = json.Unmarshal(p, &req)
		if strings.TrimSpace(req.FlowID) == "" {
			return nil, errf(errkind.BadParams, errkind.ScopeRequest, "缺少 flow_id")
		}
		d.login.Cancel(req.FlowID)
		return mustJSON(map[string]any{"ok": true}), nil
	})

	r.Handle("accounts.list", func(_ context.Context, _ Raw) (Raw, *Err) {
		return d.accountsList()
	})
	r.Handle("accounts.resource_detail", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.resourceDetail(ctx, p)
	})
	r.Handle("accounts.refresh", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.accountRefresh(ctx, p)
	})
	r.Handle("accounts.checkin", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.accountCheckin(ctx, p)
	})
	r.Handle("models.list", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.modelsList(ctx, p)
	})
	r.Handle("credits.get", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.creditsGet(ctx, p)
	})
	r.Handle("stats.get", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.statsGet(p)
	})
	r.HandleStream("chat.generate", d.generate)
	return r
}

// ---------- 配置 ----------

func (d *Daemon) configPath() string {
	if d.dataDir == "" {
		return ""
	}
	return filepath.Join(d.dataDir, "config.json")
}

func (d *Daemon) loadConfig() minimax.Config {
	p := d.configPath()
	if p == "" {
		return minimax.Config{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return minimax.Config{}
	}
	var cfg minimax.Config
	_ = json.Unmarshal(b, &cfg)
	return cfg
}

func (d *Daemon) saveConfig(cfg minimax.Config) error {
	p := d.configPath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func mergeOne(base, in minimax.Config) minimax.Config {
	if in.Proxy != "" {
		base.Proxy = in.Proxy
	}
	if in.Timeout != 0 {
		base.Timeout = in.Timeout
	}
	if in.BaseURL != "" {
		base.BaseURL = in.BaseURL
	}
	if in.Auth != "" {
		base.Auth = in.Auth
	}
	if in.Region != "" {
		base.Region = in.Region
	}
	return base
}

// parseConfig 解析 core 下发的渠道配置（先试 {"config":…}，再试扁平形）。
func parseConfig(p Raw) minimax.Config {
	var w struct {
		Config minimax.Config `json:"config"`
	}
	if err := json.Unmarshal(p, &w); err == nil &&
		(w.Config.Proxy != "" || w.Config.BaseURL != "" || w.Config.Auth != "" ||
			w.Config.Timeout != 0 || w.Config.Region != "") {
		return w.Config
	}
	var direct minimax.Config
	_ = json.Unmarshal(p, &direct)
	return direct
}

// channelConfig 解析 chat.generate 参数里的 channel_config 字段（陷阱 20）。
func channelConfig(raw Raw) minimax.Config {
	var w struct {
		ChannelConfig json.RawMessage `json:"channel_config"`
	}
	_ = json.Unmarshal(raw, &w)
	if len(w.ChannelConfig) == 0 {
		return minimax.Config{}
	}
	return minimax.ParseConfig(w.ChannelConfig)
}

// mergeConfig 用请求内嵌的渠道配置覆盖外层配置（非空字段优先）。
func mergeConfig(cfg minimax.Config, req chat.GenerateRequest) minimax.Config {
	return mergeOne(cfg, minimax.ParseConfig(req.ChannelConfig))
}

// uidOf 解析 params 里的账号选择。
func uidOf(p Raw) string {
	var w struct {
		UID string `json:"uid"`
	}
	_ = json.Unmarshal(p, &w)
	return strings.TrimSpace(w.UID)
}

// configSchema 手写配置 schema（属性名与 minimax.Config 的 json tag 一一对应）。
func configSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"proxy": map[string]any{
				"type":        "string",
				"title":       "代理",
				"description": "HTTP(S) 代理，例如 http://127.0.0.1:7890",
			},
			"timeout": map[string]any{
				"type":        "integer",
				"title":       "超时（秒）",
				"default":     300,
				"description": "上游业务请求超时（秒）；流式推理另由空闲看门狗兜底",
			},
			"base_url": map[string]any{
				"type":        "string",
				"title":       "上游基址",
				"default":     minimax.APIHost,
				"description": "高级：覆盖 API 主机（联调/自建反代用）；账号主机固定为 " + minimax.AccountHost,
			},
			"auth": map[string]any{
				"type":        "string",
				"title":       "指定凭据",
				"description": "指定使用某个凭据文件名（多账号时用）",
			},
		},
	}
}

// ---------- 登录 ----------

func (d *Daemon) authMethods(p Raw) authflow.MethodsResult {
	cfg := parseConfig(p)
	note := "授权链接仅在点击后的短时间内有效，请尽快在浏览器中完成；令牌落盘在插件私有目录，不经过 IPC。"
	if cfg.Region != "" && cfg.Region != minimax.Region {
		note += "（本渠道固定 region=" + minimax.Region + "，已忽略传入的 " + cfg.Region + "）"
	}
	return authflow.MethodsResult{
		Region: minimax.Region,
		Methods: []authflow.Method{
			{
				ID:    "oauth",
				Type:  authflow.TypeDevicePoll,
				Label: "OAuth 设备码登录",
				Description: "申请 MiniMax 设备码，在浏览器里打开授权页并确认；" +
					"插件按上游 interval 轮询换取令牌（不监听本地端口，支持跨机）。",
				Region:  minimax.Region,
				Default: true,
			},
		},
		Note: note,
	}
}

func (d *Daemon) authBegin(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := mergeOne(d.loadConfig(), parseConfig(p))
	res, err := d.login.Begin(ctx, cfg)
	if err != nil {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "发起登录失败: %v", err)
	}
	nextPoll := res.IntervalSec * 1000
	if nextPoll <= 0 {
		nextPoll = 2000
	}
	return mustJSON(authflow.BeginResult{
		FlowID:          res.FlowID,
		Type:            authflow.TypeDevicePoll,
		Method:          "oauth",
		AuthURL:         res.AuthURL,
		UserCode:        res.UserCode,
		VerificationURI: res.VerificationURI,
		State:           string(authflow.StateWaitingUser),
		Prompt:          "请在浏览器中打开授权链接并确认登录",
		ExpiresAt:       res.ExpiresAt.Format(time.RFC3339),
		NextPollMS:      nextPoll,
	}), nil
}

// authStatus 总是返回 StatusResult（错误以 Error 字段承载，Go error 为 nil）。
func (d *Daemon) authStatus(ctx context.Context, p Raw) (Raw, *Err) {
	var req authflow.StatusRequest
	_ = json.Unmarshal(p, &req)
	if strings.TrimSpace(req.FlowID) == "" {
		return mustJSON(authflow.StatusResult{
			State: authflow.StateFailed,
			Hint:  "缺少 flow_id",
			Error: &authflow.Error{Kind: string(errkind.BadParams), Message: "缺少 flow_id"},
		}), nil
	}
	state, a, hint, err := d.login.Status(ctx, req.FlowID)
	res := authflow.StatusResult{
		State:      authflow.State(state),
		Hint:       hint,
		NextPollMS: 2000,
	}
	if authflow.State(state).Terminal() {
		res.NextPollMS = 0
	}
	if state == "success" && a != nil {
		res.Account = &authflow.Account{
			UID:       a.UID,
			Nickname:  a.Nickname,
			ChannelID: PluginID,
			Region:    a.RegionOf(),
			ExpiresAt: a.ExpiresAtText(),
			LoginKind: string(authflow.TypeDevicePoll),
			AuthFile:  a.AuthFile,
		}
	}
	if err != nil {
		kind := errkind.Auth
		if state == "expired" {
			kind = errkind.SessionDead
		}
		res.Error = &authflow.Error{Kind: string(kind), Message: hint}
	}
	return mustJSON(res), nil
}

// ---------- 账号 ----------

func (d *Daemon) accountsList() (Raw, *Err) {
	list, _ := d.store.List()
	out := make([]meta.AccountInfo, 0, len(list))
	for _, a := range list {
		uid := a.UID
		if uid == "" {
			uid = a.AuthFile
		}
		status := "ok"
		if a.Expired() {
			status = "expired"
		}
		out = append(out, meta.AccountInfo{
			UID:       uid,
			Nickname:  a.Nickname,
			Status:    status,
			LoginKind: string(authflow.TypeDevicePoll),
			ExpiresAt: a.ExpiresAtText(),
			ChannelID: PluginID,
			Region:    a.RegionOf(),
			Prefixes:  []string{minimax.AuthPrefix},
			AuthFile:  a.AuthFile,
		})
	}
	return mustJSON(map[string]any{"accounts": out}), nil
}

func (d *Daemon) resourceDetail(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.account(ctx, cfg, uidOf(p))
	if aerr != nil {
		return nil, errf(aerr.Kind, scopeOfKind(aerr.Kind), "%s", aerr.Msg)
	}
	balance, items, err := d.client(cfg).UserResourceDetail(ctx, a)
	if err != nil {
		e := minimax.AsError(err, errkind.Server)
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "获取资源失败: %s", e.Msg)
	}
	if items == nil {
		items = []meta.ResourceItem{}
	}
	_ = balance
	// 契约（W3-17 / docs/WW3_FRONTEND_API.md §3.4）：额度明细返回**裸数组**，
	// 前端直接 map 渲染；余额由 accounts.list / credits.get 承载。
	return mustJSON(items), nil
}

func (d *Daemon) accountRefresh(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.pickAuth(cfg, uidOf(p))
	if aerr != nil {
		return nil, errf(aerr.Kind, scopeOfKind(aerr.Kind), "%s", aerr.Msg)
	}
	if strings.TrimSpace(a.RefreshToken) == "" {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "凭据缺少 refreshToken，无法刷新")
	}
	c := d.client(cfg)
	if err := c.RefreshToken(ctx, a); err != nil {
		e := minimax.AsError(err, errkind.SessionDead)
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "刷新凭据失败: %s", e.Msg)
	}
	// ⚠️ 刷新后必须**立刻**写回：MiniMax 的 refresh token 会轮换，
	// 不落盘就等于丢掉了唯一有效的那个（旧版不变量 20）。
	if _, err := d.store.Save(a); err != nil {
		return nil, errf(errkind.AccountFault, errkind.ScopeAccount, "写回凭据失败: %v", err)
	}
	msg := "已刷新"
	if bal, _, err := c.UserResourceDetail(ctx, a); err == nil {
		msg = fmt.Sprintf("已刷新，剩余 %d 积分", bal)
	}
	return mustJSON(map[string]any{"ok": true, "message": msg}), nil
}

func (d *Daemon) accountCheckin(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	uid := uidOf(p)
	list, _ := d.store.List()
	var targets []*minimax.Auth
	for _, a := range list {
		if uid != "" && a.AuthFile != uid && a.UID != uid {
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "该渠道尚未登录，请先在面板完成登录")
	}
	var msgs []string
	failed := 0
	for _, a := range targets {
		c := d.client(cfg)
		if a.Expired() && strings.TrimSpace(a.RefreshToken) != "" {
			if err := c.RefreshToken(ctx, a); err == nil {
				if _, serr := d.store.Save(a); serr != nil && Log != nil {
					Log.Errorf("签到前写回凭据失败: %v", serr)
				}
			}
		}
		res, err := c.DailyCheckinReport(ctx, a)
		if err != nil {
			failed++
			if res.Msg != "" {
				msgs = append(msgs, res.Msg)
			} else {
				msgs = append(msgs, err.Error())
			}
			continue
		}
		if res.Msg != "" {
			msgs = append(msgs, res.Msg)
		}
		if res.Status == minimax.CheckinClaimed || res.Status == minimax.CheckinAlreadyClaimed {
			d.appendStat(statRecord{Kind: stat.KindCheckin, OK: true, Account: a.UID, Region: a.RegionOf()}, cfg)
		}
	}
	if failed == len(targets) {
		return nil, errf(errkind.Client, errkind.ScopeAccount, "签到失败: %s", strings.Join(msgs, "; "))
	}
	return mustJSON(map[string]any{"ok": true, "message": strings.Join(msgs, "; ")}), nil
}

// ---------- 模型 / 积分 / 统计 ----------

func (d *Daemon) modelsList(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.account(ctx, cfg, "")
	if aerr != nil {
		return mustJSON(map[string]any{"models": prefixModels(minimax.StaticModels())}), nil
	}
	ms, err := d.client(cfg).FetchModels(ctx, a)
	if err != nil || len(ms) == 0 {
		ms = minimax.StaticModels()
	}
	return mustJSON(map[string]any{"models": prefixModels(ms)}), nil
}

// prefixModels 给模型 ID 加渠道前缀（已带前缀的不重复加）。
func prefixModels(ms []meta.ModelInfo) []meta.ModelInfo {
	out := make([]meta.ModelInfo, 0, len(ms))
	for _, m := range ms {
		m.ID = prefixModel(m.ID)
		out = append(out, m)
	}
	return out
}

// prefixModel 给单个模型 ID 加渠道前缀。
func prefixModel(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	if strings.HasPrefix(id, PluginID+"/") {
		return id
	}
	return PluginID + "/" + id
}

func (d *Daemon) creditsGet(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.account(ctx, cfg, uidOf(p))
	if aerr != nil {
		return mustJSON(map[string]any{"balance": nil, "items": []meta.ResourceItem{}}), nil
	}
	balance, items, err := d.client(cfg).UserResourceDetail(ctx, a)
	if err != nil {
		return mustJSON(map[string]any{"balance": nil, "items": []meta.ResourceItem{}}), nil
	}
	if items == nil {
		items = []meta.ResourceItem{}
	}
	return mustJSON(map[string]any{"balance": balance, "items": items, "unit": "credits"}), nil
}

func (d *Daemon) statsGet(p Raw) (Raw, *Err) {
	var q struct {
		Days int `json:"days"`
	}
	_ = json.Unmarshal(p, &q)
	days := q.Days
	if days <= 0 {
		days = 7
	}
	if d.stat == nil {
		return mustJSON(stat.Summary{Days: []stat.Day{}}), nil
	}
	return mustJSON(stat.Summarize(d.stat.Query(days))), nil
}

// ---------- 账号解析与统计写入 ----------

// account 选取可用账号，必要时用 refreshToken 续期。
func (d *Daemon) account(ctx context.Context, cfg minimax.Config, uid string) (*minimax.Auth, *minimax.Error) {
	a, aerr := d.pickAuth(cfg, uid)
	if aerr != nil {
		return nil, aerr
	}
	if a.Expired() {
		if strings.TrimSpace(a.RefreshToken) == "" {
			return nil, &minimax.Error{Kind: errkind.SessionDead, Msg: "登录态已过期且无 refreshToken，请重新登录"}
		}
		if err := d.client(cfg).RefreshToken(ctx, a); err != nil {
			return nil, minimax.AsError(err, errkind.SessionDead)
		}
		if _, serr := d.store.Save(a); serr != nil && Log != nil {
			Log.Errorf("保存刷新后的凭据失败: %v", serr)
		}
	}
	return a, nil
}

// pickAuth 按 uid / cfg.Auth / 列表顺序选取凭据。
func (d *Daemon) pickAuth(cfg minimax.Config, uid string) (*minimax.Auth, *minimax.Error) {
	if uid == "" {
		uid = cfg.Auth
	}
	if uid != "" {
		if a, err := d.store.Load(uid); err == nil {
			return a, nil
		}
		if a, err := d.store.FindByUID(uid); err == nil {
			return a, nil
		}
		return nil, &minimax.Error{Kind: errkind.Auth, Msg: fmt.Sprintf("未找到账号 %s，请先登录", uid)}
	}
	list, _ := d.store.List()
	var pick *minimax.Auth
	for _, a := range list {
		if !a.Expired() {
			pick = a
			break
		}
	}
	if pick == nil && len(list) > 0 {
		pick = list[0]
	}
	if pick == nil {
		return nil, &minimax.Error{Kind: errkind.Auth, Msg: "该渠道尚未登录，请先在面板完成登录"}
	}
	return pick, nil
}

// client 构造按配置定制的上游客户端。
func (d *Daemon) client(cfg minimax.Config) *minimax.Client {
	return minimax.New(cfg)
}

// statRecord 是待写入统计的一条记录（会话面内部结构）。
type statRecord struct {
	Kind               string
	OK                 bool
	Model              string
	Account            string
	Region             string
	ErrKind            string
	PromptTokens       int
	CompletionTokens   int
	TotalTokens        int
	CachedTokens       int
	CachedReported     bool
	PromptReported     bool
	CompletionReported bool
	TotalReported      bool
	FirstTokenMs       int
	Time               time.Duration
}

// appendStat 把内部记录写入 stat.Store（fail-open；未上报 token 记 -1）。
func (d *Daemon) appendStat(rec statRecord, _ minimax.Config) {
	if d.stat == nil {
		return
	}
	p, cp, t := rec.PromptTokens, rec.CompletionTokens, rec.TotalTokens
	if p == 0 && cp == 0 && t == 0 {
		p, cp, t = -1, -1, -1
	}
	d.stat.Append(stat.Record{
		Kind:               rec.Kind,
		Channel:            PluginID,
		Account:            rec.Account,
		Region:             rec.Region,
		Model:              rec.Model,
		ErrKind:            rec.ErrKind,
		OK:                 rec.OK,
		PromptTokens:       p,
		CompletionTokens:   cp,
		TotalTokens:        t,
		CachedTokens:       rec.CachedTokens,
		CachedReported:     rec.CachedReported,
		PromptReported:     rec.PromptReported,
		CompletionReported: rec.CompletionReported,
		TotalReported:      rec.TotalReported,
		TimeMs:             int(rec.Time.Milliseconds()),
		FirstTokenMs:       rec.FirstTokenMs,
	})
}
