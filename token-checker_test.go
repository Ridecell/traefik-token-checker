package traefik_token_checker

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ridecell/traefik-token-checker/internal/pkg/redistest"
)

type fixture struct {
	handler  *JWT
	srv      *redistest.Server
	dials    *int32
	forwards *int32
}

func newFixture(t *testing.T, mutate func(*Config)) *fixture {
	t.Helper()
	srv := redistest.Start(t)
	cfg := CreateConfig()
	cfg.RedisURL = "rediss://:pw@" + srv.Addr()
	cfg.RedisTimeoutMs = 150
	cfg.RedisConnectTimeoutMs = 300
	cfg.SlowLogMs = 50
	if mutate != nil {
		mutate(cfg)
	}

	var forwards int32
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&forwards, 1)
		w.WriteHeader(http.StatusOK)
	})
	h, err := New(context.Background(), next, cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	jwt := h.(*JWT)

	var dials int32
	jwt.redisPool.SetDialer(func(address, serverName string, deadline time.Time) (net.Conn, error) {
		atomic.AddInt32(&dials, 1)
		return (&net.Dialer{Deadline: deadline}).Dial("tcp", address)
	})
	return &fixture{handler: jwt, srv: srv, dials: &dials, forwards: &forwards}
}

func (f *fixture) do(headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestBlacklistedTokenIsRejected(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.Blacklisted, 0)

	rec := f.do(map[string]string{"Authorization": "JWT abc"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "expired_jwt_token") {
		t.Fatalf("unexpected body %q", rec.Body.String())
	}
	if atomic.LoadInt32(f.forwards) != 0 {
		t.Fatal("blacklisted request must not be forwarded")
	}
}

func TestCleanTokenIsForwardedAndConnectionReused(t *testing.T) {
	f := newFixture(t, nil)

	for i := 0; i < 3; i++ {
		if rec := f.do(map[string]string{"Authorization": "JWT abc"}); rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	}
	if got := atomic.LoadInt32(f.dials); got != 1 {
		t.Fatalf("dialed %d times, want 1 (the pooled connection is reused)", got)
	}
	if f.handler.redisPool.Idle() != 1 {
		t.Fatalf("Idle = %d, want the healthy connection back in the pool", f.handler.redisPool.Idle())
	}
}

func TestDeveloperTokenBlacklistedToo(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.Blacklisted, 0)

	rec := f.do(map[string]string{"Developer-token": "JWT dev"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestNonJWTHeadersNeverTouchRedis(t *testing.T) {
	f := newFixture(t, nil)

	for _, h := range []map[string]string{
		nil,
		{"Authorization": "Basic abc"},
		{"Authorization": "Bearer abc"},
		{"Developer-token": "plain-token"},
	} {
		if rec := f.do(h); rec.Code != http.StatusOK {
			t.Fatalf("headers %v: status = %d, want 200", h, rec.Code)
		}
	}
	if got := atomic.LoadInt32(f.dials); got != 0 {
		t.Fatalf("dialed %d times, want 0", got)
	}
}

func TestHungRedisFailsOpenWithinDeadlineAndDiscardsConnection(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.Hang, 0)

	start := time.Now()
	rec := f.do(map[string]string{"Authorization": "JWT abc"})
	elapsed := time.Since(start)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want the request let through", rec.Code)
	}
	if elapsed > time.Second {
		t.Fatalf("request took %v, want it bounded near the 150ms command deadline", elapsed)
	}
	if f.handler.redisPool.Idle() != 0 {
		t.Fatal("a connection that timed out must not go back into the pool")
	}
}

func TestHungRedisDoesNotPoisonNextRequest(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.Hang, 0)
	f.do(map[string]string{"Authorization": "JWT abc"})

	f.srv.SetExists(redistest.Blacklisted, 0)
	rec := f.do(map[string]string{"Authorization": "JWT abc"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 on a fresh connection", rec.Code)
	}
	if got := atomic.LoadInt32(f.dials); got != 2 {
		t.Fatalf("dialed %d times, want 2 (the stuck connection was dropped)", got)
	}
}

func TestHungAuthFailsOpenWithinConnectDeadline(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetHangAuth(true)

	start := time.Now()
	rec := f.do(map[string]string{"Authorization": "JWT abc"})
	elapsed := time.Since(start)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want the request let through", rec.Code)
	}
	if elapsed > time.Second {
		t.Fatalf("request took %v, want it bounded near the 300ms connect deadline", elapsed)
	}
}

func TestUnexpectedReplyFailsOpenAndDiscardsConnection(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.Unexpected, 0)

	if rec := f.do(map[string]string{"Authorization": "JWT abc"}); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if f.handler.redisPool.Idle() != 0 {
		t.Fatal("a connection that returned an unexpected reply must not be pooled")
	}
}

func TestSlowRedisStepIsLoggedWithoutHeaderValues(t *testing.T) {
	f := newFixture(t, nil)
	// New() points the logger at stdout, so redirect it after building the fixture.
	var buf bytes.Buffer
	old := LoggerERROR.Writer()
	LoggerERROR.SetOutput(&buf)
	defer LoggerERROR.SetOutput(old)
	f.srv.SetExists(redistest.NotBlacklisted, 80*time.Millisecond)
	f.do(map[string]string{"Authorization": "JWT super-secret-token"})

	out := buf.String()
	if !strings.Contains(out, "slow redis step") {
		t.Fatalf("expected a slow-step log line, got %q", out)
	}
	if !strings.Contains(out, "authorization=true") || !strings.Contains(out, "developer_token=false") {
		t.Fatalf("log line should say which headers were present, got %q", out)
	}
	if strings.Contains(out, "super-secret-token") {
		t.Fatalf("log line leaked a token: %q", out)
	}
}

func TestFastRedisStepIsNotLogged(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.SlowLogMs = 1000 })
	var buf bytes.Buffer
	old := LoggerERROR.Writer()
	LoggerERROR.SetOutput(&buf)
	defer LoggerERROR.SetOutput(old)
	f.do(map[string]string{"Authorization": "JWT abc"})

	if strings.Contains(buf.String(), "slow redis step") {
		t.Fatalf("unexpected slow-step log: %q", buf.String())
	}
}

func TestOneDeadlineCoversBothTokens(t *testing.T) {
	// Each EXISTS takes 100ms, which fits in the 150ms budget alone but not
	// twice: the second token must run out of time and the request fail open.
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.NotBlacklisted, 100*time.Millisecond)

	start := time.Now()
	rec := f.do(map[string]string{"Authorization": "JWT a", "Developer-token": "JWT b"})
	elapsed := time.Since(start)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want the request let through", rec.Code)
	}
	if elapsed > 190*time.Millisecond {
		t.Fatalf("request took %v, want it bounded by the single 150ms deadline", elapsed)
	}
	if f.handler.redisPool.Idle() != 0 {
		t.Fatal("a connection that hit the deadline must not be pooled")
	}
}

// captureInfo collects what LoggerINFO writes until the test ends.
func captureInfo(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := LoggerINFO.Writer()
	LoggerINFO.SetOutput(&buf)
	t.Cleanup(func() { LoggerINFO.SetOutput(old) })
	return &buf
}

func fakeJWT(payload string) string {
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".c2lnbmF0dXJl"
}

func TestMicroserviceTokenBlacklistedToo(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.Blacklisted, 0)
	buf := captureInfo(t)

	token := fakeJWT(`{"jti":"j-2","origin_microservice":"svc-jobs"}`)
	rec := f.do(map[string]string{"Authorization-Microservice": "JWT " + token})

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if atomic.LoadInt32(f.forwards) != 0 {
		t.Fatal("blacklisted request must not be forwarded")
	}
	for _, want := range []string{"header=Authorization-Microservice", `jti="j-2"`, `user_id=""`, `origin_microservice="svc-jobs"`} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("log line misses %s: %q", want, buf.String())
		}
	}
}

func TestEveryTokenIsLookedUp(t *testing.T) {
	f := newFixture(t, nil)

	rec := f.do(map[string]string{
		"Authorization":              "JWT a",
		"Developer-token":            "JWT b",
		"Authorization-Microservice": "JWT c",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := f.srv.ExistsCommands(); got != 3 {
		t.Fatalf("looked up %d tokens, want 3", got)
	}
}

func TestHungRedisFailsOpenForMicroserviceToken(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.Hang, 0)

	if rec := f.do(map[string]string{"Authorization-Microservice": "JWT a"}); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want the request let through", rec.Code)
	}
}

func TestBlockedTokenIsLoggedWithoutTheToken(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.Blacklisted, 0)
	buf := captureInfo(t)

	token := fakeJWT(`{"jti":"j-1","user_id":"user_abc","email":"a@example.com"}`)
	f.do(map[string]string{"Authorization": "JWT " + token, "Cf-Connecting-Ip": "203.0.113.7"})

	out := buf.String()
	want := `blocked_token header=Authorization jti="j-1" user_id="user_abc" origin_microservice="" ip="203.0.113.7" host="example.com"`
	if !strings.Contains(out, want) {
		t.Fatalf("log = %q, want it to contain %q", out, want)
	}
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("want exactly one line, got %q", out)
	}
	for _, part := range append(strings.Split(token, "."), "a@example.com") {
		if strings.Contains(out, part) {
			t.Fatalf("log line leaked %q: %q", part, out)
		}
	}
}

func TestBlockedLogUsesPeerAddressWithoutCloudflare(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.Blacklisted, 0)
	buf := captureInfo(t)

	f.do(map[string]string{"Authorization": "JWT abc"})

	// httptest requests come from 192.0.2.1:1234.
	if !strings.Contains(buf.String(), `ip="192.0.2.1"`) {
		t.Fatalf("want the peer address, got %q", buf.String())
	}
}

func TestUnreadableTokenIsStillBlockedAndLogged(t *testing.T) {
	for _, token := range []string{"abc", "a.!!!.c", fakeJWT("not json"), fakeJWT(`{"jti":5}`)} {
		f := newFixture(t, nil)
		f.srv.SetExists(redistest.Blacklisted, 0)
		buf := captureInfo(t)

		if rec := f.do(map[string]string{"Authorization": "JWT " + token}); rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: status = %d, want 401", token, rec.Code)
		}
		if !strings.Contains(buf.String(), `blocked_token header=Authorization jti="" user_id=""`) {
			t.Fatalf("token %q: unexpected log %q", token, buf.String())
		}
	}
}

func TestBlockedLogCannotBeSplitByTheClient(t *testing.T) {
	f := newFixture(t, nil)
	f.srv.SetExists(redistest.Blacklisted, 0)
	buf := captureInfo(t)

	f.do(map[string]string{"Authorization": "JWT abc", "Cf-Connecting-Ip": "1.1.1.1\nfake line"})

	if strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("client value split the log line: %q", buf.String())
	}
}

func TestForwardedRequestIsNotLoggedAsBlocked(t *testing.T) {
	f := newFixture(t, nil)
	buf := captureInfo(t)

	f.do(map[string]string{"Authorization": "JWT abc"})

	if buf.Len() != 0 {
		t.Fatalf("unexpected log %q", buf.String())
	}
}

func TestTokenIsNormalizedBeforeLookup(t *testing.T) {
	// 256 bytes, the length of an RS256 signature with a 2048 bit key.
	raw := bytes.Repeat([]byte{0xfb, 0xef, 0x01, 0xff}, 64)
	sig := base64.RawURLEncoding.EncodeToString(raw)
	head := strings.TrimSuffix(fakeJWT(`{"jti":"j-1"}`), "c2lnbmF0dXJl")
	token := head + sig
	std := strings.NewReplacer("-", "+", "_", "/").Replace(sig)
	// The last character holds unused bits, so its neighbour decodes the same.
	stray := sig[:len(sig)-1] + string(sig[len(sig)-1]+1)

	for name, value := range map[string]string{
		"as issued":          "JWT " + token,
		"two spaces":         "JWT  " + token,
		"tab":                "JWT \t" + token,
		"non-breaking space": "JWT \xa0" + token,
		"trailing space":     "JWT " + token + " ",
		"partial prefix":     "JJWT " + token,
		"double prefix":      "JWTJWT " + token,
		"padding":            "JWT " + token + "==",
		"text after padding": "JWT " + token + "==AAAA",
		"junk in signature":  "JWT " + head + sig[:9] + "!!!!" + sig[9:],
		"stray pad":          "JWT " + head + sig[:8] + "=" + sig[8:],
		"standard alphabet":  "JWT " + head + std,
		"unused bits":        "JWT " + head + stray,
	} {
		f := newFixture(t, nil)
		f.do(map[string]string{"Authorization": value})
		if got := f.srv.LastKey(); got != token {
			t.Errorf("%s: looked up %q, want the token as issued", name, got)
		}
	}
}

func TestDifferentTokensStayDifferent(t *testing.T) {
	a, b := fakeJWT(`{"jti":"a"}`), fakeJWT(`{"jti":"b"}`)
	if normalizeToken("JWT "+a) == normalizeToken("JWT "+b) {
		t.Fatal("two tokens were normalized to the same value")
	}
	other := a[:len(a)-4] + "AAAA"
	if normalizeToken("JWT "+a) == normalizeToken("JWT "+other) {
		t.Fatal("two signatures were normalized to the same value")
	}
}

func TestValueWithoutATokenIsForwardedWithoutLookup(t *testing.T) {
	f := newFixture(t, nil)
	for _, value := range []string{"JWT", "JWT  ", "JWT ==", "jwt abc", "Bearer abc"} {
		if rec := f.do(map[string]string{"Authorization": value}); rec.Code != http.StatusOK {
			t.Fatalf("%q: status = %d, want 200", value, rec.Code)
		}
	}
	if got := f.srv.ExistsCommands(); got != 0 {
		t.Fatalf("looked up %d values, want 0", got)
	}
}
