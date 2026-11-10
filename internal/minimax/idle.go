// idle.go 流式空闲看门狗（抄自 raccoon-ext/internal/rx/idle.go）。
//
// 为什么渠道侧需要它：MiniMax 的推理流是 SSE，上游偶发"连接还活着但一个字节都不出"。
// 没有总超时（StreamHTTP 刻意不设 Timeout，否则长思考会被硬掐），所以唯一的兜底
// 就是"多久没数据就判死"。判死后返回 ErrIdleTimeout，由 worker 映射成
// errkind.IdleTimeout（可重试），而不是笼统的 Server。
package minimax

import (
	"errors"
	"io"
	"sync"
	"time"
)

// ErrIdleTimeout 表示上游流长时间无数据。
var ErrIdleTimeout = errors.New("idle timeout: 上游流空闲超时")

// NewIdleReader 包装 io.ReadCloser，超过 idle 无数据即关闭底层并返回 ErrIdleTimeout。
func NewIdleReader(rc io.ReadCloser, idle time.Duration) io.ReadCloser {
	if rc == nil {
		return nil
	}
	if idle <= 0 {
		return rc
	}
	r := &idleReader{rc: rc, idle: idle}
	r.timer = time.AfterFunc(idle, r.fire)
	return r
}

type idleReader struct {
	rc   io.ReadCloser
	idle time.Duration

	mu    sync.Mutex
	timer *time.Timer
	fired bool
}

func (r *idleReader) fire() {
	r.mu.Lock()
	r.fired = true
	r.mu.Unlock()
	_ = r.rc.Close()
}

func (r *idleReader) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	r.mu.Lock()
	if r.fired {
		r.mu.Unlock()
		return n, ErrIdleTimeout
	}
	if n > 0 && r.timer != nil {
		r.timer.Reset(r.idle)
	}
	r.mu.Unlock()
	return n, err
}

func (r *idleReader) Close() error {
	r.mu.Lock()
	if r.timer != nil {
		r.timer.Stop()
	}
	r.mu.Unlock()
	return r.rc.Close()
}
