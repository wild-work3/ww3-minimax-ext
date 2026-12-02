package minimax

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// Config 是 channel_config 里与 minimax 相关的配置项。
//
// 字段与 config.schema 一一对应；BaseURL 是联调必需项（指向自建反代/httptest），
// 缺省用 APIHost（account 主机**没有**独立开关：登录与续期恒打 AccountHost，
// 这与旧版一致——协议里没有第二个账号主机）。
type Config struct {
	Proxy   string `json:"proxy,omitempty"`
	Timeout int    `json:"timeout,omitempty"`  // 秒；0 表示默认 300
	BaseURL string `json:"base_url,omitempty"` // 覆盖 API 主机
	Auth    string `json:"auth,omitempty"`     // 指定凭据名（可选）
	// Region 只为兼容 core 下发的通用字段而保留（本渠道固定 cn，见 modelsURL）。
	Region string `json:"region,omitempty"`
}

// ParseConfig 尽力解析渠道配置；空/非法时返回零值（不报错，交由调用方决定）。
func ParseConfig(raw json.RawMessage) Config {
	var c Config
	if len(raw) == 0 {
		return c
	}
	_ = json.Unmarshal(raw, &c)
	return c
}

// Base 返回生效的 API 主机基址。
func (c Config) Base() string {
	if s := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/"); s != "" {
		return s
	}
	return APIHost
}

// TimeoutDur 返回请求超时；<=0 用默认 300s（与 config.schema 的 default 一致）。
func (c Config) TimeoutDur() time.Duration {
	if c.Timeout > 0 {
		return time.Duration(c.Timeout) * time.Second
	}
	return 300 * time.Second
}

// Auth 是落盘的凭据体（内部私有，绝不外泄 token）。
//
// ⚠️ access_token **不是 JWT**（前缀 mmoat_，60 字符，0 个点），因此 ExpiresAt
// 只能由 `now + expires_in` 写入，不能像 trae/qwenwork 那样从 JWT exp 反推（协议 §3.6）。
type Auth struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken,omitempty"`
	ExpiresAt    int64  `json:"expiresAt,omitempty"` // Unix 秒
	Domain       string `json:"domain,omitempty"`
	UID          string `json:"uid,omitempty"`
	Nickname     string `json:"nickname,omitempty"`
	Region       string `json:"region,omitempty"`
	AuthFile     string `json:"-"`
}

// ExpiresAtText 返回 RFC3339 文本（空表示未知）。
func (a *Auth) ExpiresAtText() string {
	if a == nil || a.ExpiresAt <= 0 {
		return ""
	}
	return time.Unix(a.ExpiresAt, 0).Format(time.RFC3339)
}

// RegionOf 返回凭据所属区域（本渠道单区域，固定 cn）。
func (a *Auth) RegionOf() string {
	if a == nil || strings.TrimSpace(a.Region) == "" {
		return Region
	}
	return a.Region
}

// Expired 判断凭据是否已过期（预留 60s 余量）。
// ExpiresAt <= 0 视为「未知」，不阻断（与 raccoon/workbuddy 同语义）。
func (a *Auth) Expired() bool {
	if a == nil || a.ExpiresAt <= 0 {
		return false
	}
	return time.Now().Unix() >= a.ExpiresAt-60
}

// Error 是带分类的渠道错误（旧版 provider.Error 的插件内等价物）。
//
// 上层（channel 包）用 errors.As 取出 Kind 决定协议错误码与作用域；裸 fmt.Errorf
// 会让分类丢失（AGENTS.md 不变式 19）。
type Error struct {
	Kind   errkind.Kind
	Status int
	Msg    string
}

// Error 实现 error。
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Msg
}
