// util.go 本包共用的小工具：宽松 JSON 取值、业务信封解析、金额解析、日志脱敏。
//
// 之所以把这些放在一起：MiniMax 的响应信封在四个接口上**形态不一致**
// （OAuth 是扁平 error/status，模型目录是 providers[]，签到/积分是 base_resp + data 双层），
// 全部收敛到这里的几个 helper，避免每个接口各写一份"猜信封"的逻辑。
package minimax

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// strOf 宽松取字符串（JSON 里偶发数值/布尔时也给一个稳定文本）。
func strOf(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "true"
		}
		return "false"
	}
	return ""
}

// contains 判定字符串切片是否含某值（大小写敏感：档位名是协议里的字面量）。
func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// cleanEfforts 去重保序清洗档位表（等价旧版 provider.CleanEfforts）：
// 去空白、丢空串、去重；结果为空时返回 nil（**不返回空切片**：nil 才表示"上游未声明"）。
func cleanEfforts(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, e := range in {
		e = strings.TrimSpace(e)
		if e == "" || seen[e] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// CodeMarker 判定响应体里是否出现某个业务错误码标记（旧版 provider.CodeMarker 的等价物）。
//
// 只认三种形态：`"code":<m>`、`"code":"<m>"`、`"code": "<m>"`。不做子串裸匹配——
// 裸匹配 `2013` 会命中任意一个恰好含这四个数字的 id/时间戳，把正常响应误判成参数错误。
func CodeMarker(body, marker string) bool {
	if marker == "" {
		return false
	}
	for _, pat := range []string{
		`"code":` + marker,
		`"code":"` + marker + `"`,
		`"code": "` + marker + `"`,
	} {
		if strings.Contains(body, pat) {
			return true
		}
	}
	return false
}

// snippet 截一段响应体用于错误信息（排障线索；调用方负责保证不含凭据）。
func snippet(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if len(s) > 200 {
		s = s[:200]
	}
	if s == "" {
		return "空响应"
	}
	return s
}

// decodeObject 把响应体解析成"字段 → 原始值"的 map（只用于挑字段，不保留顺序）。
func decodeObject(raw []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// businessObject 取业务体：有 `data` 对象就用它，否则用顶层。
//
// 签到/积分两个接口共用这个双层信封（协议 §7.1/§7.2：业务字段可能在顶层也可能在 data 里，
// 参考实现同样两处都认）。
func businessObject(top map[string]json.RawMessage) map[string]json.RawMessage {
	if raw, ok := top["data"]; ok {
		if m, err := decodeObject(raw); err == nil && len(m) > 0 {
			return m
		}
	}
	return top
}

// baseResp 读 `base_resp.status_code` / `status_msg`（MiniMax 的统一业务码信封）。
//
// ok=false 表示响应里**没有** base_resp（此时不该按业务失败处理：不是所有接口都带它）。
func baseResp(body, top map[string]json.RawMessage) (code int64, msg string, ok bool) {
	raw, has := top["base_resp"]
	if !has {
		raw, has = body["base_resp"]
	}
	if !has {
		return 0, "", false
	}
	m, err := decodeObject(raw)
	if err != nil {
		return 0, "", false
	}
	return intOfRaw(m["status_code"]), strings.TrimSpace(trimJSONString(m["status_msg"])), true
}

// detailsArray 取 `details` 数组（积分明细）。
func detailsArray(body map[string]json.RawMessage) []map[string]json.RawMessage {
	raw, ok := body["details"]
	if !ok {
		return nil
	}
	var list []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil
	}
	return list
}

// amountOf 解析金额字段：兼容数字与字符串（上游给的是 "800.00" 这种字符串），
// 统一**截断取整**（积分面板按整数展示，四舍五入会让"余额 0.5"显示成 1）。
func amountOf(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err == nil {
		return int64(f)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if v, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
			return int64(v)
		}
	}
	return 0
}

// intOfRaw 解析整数字段（兼容数字与字符串）。
func intOfRaw(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return n
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err == nil {
		return int64(f)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			return v
		}
		if v, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
			return int64(v)
		}
	}
	return 0
}

// trimJSONString 解析 JSON 字符串并去空白（非字符串返回空）。
func trimJSONString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

// parseFloat 解析浮点（数字或字符串），失败返回 0。
func parseFloat(s string) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0
	}
	return v
}

// hasScope 按空格切分 scope 字符串判断是否含目标值（协议 §3.5 第 5 条的判据）。
func hasScope(scope, want string) bool {
	for _, f := range strings.Fields(scope) {
		if f == want {
			return true
		}
	}
	return false
}

// hitsTerminal 判定 OAuth 错误串是否表示凭据已死（不可重试）。
//
// 协议 §3.7：refresh 失败时上游用 invalid_grant / expired / revoked 表达"这个 refresh
// token 再也没用了"，其余（5xx / 网络）都可重试。判错方向的代价不对称：
// 把可重试的当终态 = 逼用户重登；把终态当可重试 = 每次请求都打一次必然失败的刷新。
func hitsTerminal(s string) bool {
	l := strings.ToLower(s)
	for _, k := range []string{"invalid_grant", "expired", "revoked"} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

// truncate 按**字符**截断（不是字节），避免把多字节中文切坏。
func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	rs := []rune(s)
	if len(rs) <= n {
		return s
	}
	return string(rs[:n])
}

// writeJSON 原子写入 JSON（目录 0700，文件 0600，tmp + rename）。
//
// 为什么不用 os.WriteFile：凭据与流程状态都是"写一半就被杀"也不能留下损坏文件的场景
// （refresh token 轮换后写坏 = 账号永久失效）。rename 在同一文件系统上是原子的。
func writeJSON(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readJSON 读取 JSON 文件。
func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
