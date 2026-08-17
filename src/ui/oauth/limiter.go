package oauth

import (
	"sync"
	"time"
)

// loginLimiter is a fixed-window per-IP failure counter guarding the
// public login form against brute force. In-memory on purpose: a restart
// resetting the counters is acceptable for a single-instance deployment.
type loginLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	now    func() time.Time
	fails  map[string]failWindow
}

type failWindow struct {
	count int
	start time.Time
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{max: max, window: window, now: time.Now, fails: map[string]failWindow{}}
}

func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.fails[ip]
	if !ok || l.now().Sub(w.start) > l.window {
		delete(l.fails, ip)
		return true
	}
	return w.count < l.max
}

func (l *loginLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.fails[ip]
	if !ok || l.now().Sub(w.start) > l.window {
		l.fails[ip] = failWindow{count: 1, start: l.now()}
		return
	}
	w.count++
	l.fails[ip] = w
}
