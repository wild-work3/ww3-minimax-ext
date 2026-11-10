package minimax

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 离线登录全链路：本地 httptest 假账号主机，覆盖 device_poll 的
// 申请设备码 → pending（两种信封）→ 成功换令牌 → 落盘。
// 绝不触碰真实上游（AGENTS §6）。
func TestLoginDevicePollOffline(t *testing.T) {
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case EpDeviceCode:
			if err := r.ParseForm(); err != nil {
				t.Errorf("device/code 应为 form: %v", err)
			}
			if r.Form.Get("client_id") != OAuthClientID ||
				r.Form.Get("scope") != OAuthScope ||
				r.Form.Get("audience") != OAuthAudience {
				t.Errorf("device/code 必填字段缺失: %v", r.Form)
			}
			if r.Form.Get("code_challenge_method") != "S256" || r.Form.Get("code_challenge") == "" {
				t.Errorf("缺少 PKCE: %v", r.Form)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"device_code":               "dc_1",
				"user_code":                 "ABCD-EFGH",
				"verification_uri":          "https://example.test/device",
				"verification_uri_complete": "https://example.test/device?code=ABCD-EFGH",
				"expires_in":                600,
				"interval":                  0, // 触发缺省 5s
			})
		case EpToken:
			if err := r.ParseForm(); err != nil {
				t.Errorf("token 应为 form: %v", err)
			}
			if r.Form.Get("grant_type") != deviceCodeGrant || r.Form.Get("code_verifier") == "" {
				t.Errorf("token 必填字段缺失: %v", r.Form)
			}
			polls++
			if polls == 1 {
				// 信封①：HTTP 200 + {"status":"pending"}
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "pending"})
				return
			}
			if polls == 2 {
				// 信封②：非 2xx + {"error":"authorization_pending"}
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "authorization_pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "mmoat_abc",
				"refresh_token": "mmort_def",
				"token_type":    "bearer",
				"expires_in":    3600,
				"scope":         "agent.default",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store := NewStore(t.TempDir())
	m := NewLoginManager(store)
	m.SetAccountHost(srv.URL)

	res, err := m.Begin(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if res.AuthURL != "https://example.test/device?code=ABCD-EFGH" {
		t.Fatalf("auth_url 应取 verification_uri_complete: %q", res.AuthURL)
	}
	if res.IntervalSec != defaultIntervalSec {
		t.Fatalf("interval 缺省应为 %d，得到 %d", defaultIntervalSec, res.IntervalSec)
	}
	// 流程必须落盘（W3-20：begin 与 status 在不同进程）
	if _, err := os.Stat(filepath.Join(m.Dir(), res.FlowID+".json")); err != nil {
		t.Fatalf("flow 未落盘: %v", err)
	}

	// 本地节流：立刻查一次不该触碰上游
	state, _, hint, _ := m.Status(context.Background(), res.FlowID)
	if state != "waiting_user" || polls != 0 {
		t.Fatalf("首查应被 interval 节流，state=%s polls=%d hint=%s", state, polls, hint)
	}

	// 把 NextPollAt 拨到过去，模拟时间推进
	for i := 0; i < 3; i++ {
		f, ok := m.loadFlow(res.FlowID)
		if !ok {
			t.Fatalf("flow 丢失")
		}
		f.NextPollAt = time.Now().Add(-time.Second).Unix()
		if err := m.saveFlow(f); err != nil {
			t.Fatal(err)
		}
		state, a, hint, serr := m.Status(context.Background(), res.FlowID)
		if i < 2 {
			if state != "waiting_user" || serr != nil {
				t.Fatalf("第 %d 次轮询应为 waiting_user，得到 %s (%v) %s", i+1, state, serr, hint)
			}
			continue
		}
		if state != "success" || a == nil {
			t.Fatalf("应登录成功，得到 %s (%v) %s", state, serr, hint)
		}
		if a.UID == "" || a.AccessToken != "mmoat_abc" || a.RefreshToken != "mmort_def" {
			t.Fatalf("凭据不对: %+v", a)
		}
		if a.ExpiresAt <= time.Now().Unix() {
			t.Fatalf("expiresAt 应为未来: %d", a.ExpiresAt)
		}
		if a.AuthFile == "" {
			t.Fatalf("AuthFile 未回填")
		}
	}
	// 成功后 flow 应被删除，且凭据可被 Store 读回
	if _, err := os.Stat(filepath.Join(m.Dir(), res.FlowID+".json")); !os.IsNotExist(err) {
		t.Fatalf("成功后 flow 应删除")
	}
	list, _ := store.List()
	if len(list) != 1 {
		t.Fatalf("应落盘 1 个凭据，得到 %d", len(list))
	}
	if list[0].AccessToken != "mmoat_abc" {
		t.Fatalf("凭据落盘内容不对: %+v", list[0])
	}
}

// 积分/签到解析：余额是 details[].remaining_amount 之和，total_count 不是余额。
func TestCreditAndCheckinParseOffline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case EpCreditDetails:
			fmt.Fprint(w, `{"data":{"total_count":2,"details":[
				{"remaining_amount":"800.00"},{"remaining_amount":"123.9"}]}}`)
		case EpSigninClaim:
			if r.URL.Query().Get("timezone_id") == "" {
				t.Errorf("签到必须带 timezone_id")
			}
			fmt.Fprint(w, `{"data":{"claim_result":1,"points":50}}`)
		case EpSigninStatus:
			fmt.Fprint(w, `{"data":{"claim_result":2}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL})
	a := &Auth{AccessToken: "mmoat_x"}
	bal, items, err := c.UserResourceDetail(context.Background(), a)
	if err != nil {
		t.Fatalf("UserResourceDetail: %v", err)
	}
	if bal != 923 {
		t.Fatalf("余额应为 800+123.9 截断=923，得到 %d", bal)
	}
	if len(items) != 1 || items[0].Name != "积分余额" || items[0].Remain == nil || *items[0].Remain != 923 {
		t.Fatalf("明细形状不对: %+v", items)
	}
	rep, err := c.DailyCheckinReport(context.Background(), a)
	if err != nil {
		t.Fatalf("DailyCheckinReport: %v", err)
	}
	if rep.Status != CheckinClaimed || rep.Amount != 50 {
		t.Fatalf("签到结果不对: %+v", rep)
	}
}
