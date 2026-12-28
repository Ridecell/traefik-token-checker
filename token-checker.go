package traefik_token_checker

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	redispool "github.com/Ridecell/traefik-token-checker/internal/pkg/redis"
)

type Config struct {
	RedisURL          string `json:"redisURL,omitempty"`
	LogLevel          string `json:"logLevel,omitempty"`
	PoolSize          int    `json:"poolSize,omitempty"`
	IdleTimeInSeconds int    `json:"idleTime,omitempty"`
	// RedisTimeoutMs bounds the whole Redis lookup of one request, covering the
	// EXISTS command for each token. On expiry the request is let through and
	// the connection is discarded.
	RedisTimeoutMs int `json:"redisTimeoutMs,omitempty"`
	// RedisConnectTimeoutMs bounds opening a Redis connection: TCP dial, TLS
	// handshake and AUTH together.
	RedisConnectTimeoutMs int `json:"redisConnectTimeoutMs,omitempty"`
	// SlowLogMs logs a line whenever the whole Redis step of a request takes at
	// least this long.
	SlowLogMs int `json:"slowLogMs,omitempty"`
}

func CreateConfig() *Config {
	return &Config{
		LogLevel:              "ERROR",
		PoolSize:              50,
		IdleTimeInSeconds:     60,
		RedisTimeoutMs:        250,
		RedisConnectTimeoutMs: 1000,
		SlowLogMs:             100,
	}
}

// Request headers that can carry a token.
const (
	authHeader         = "Authorization"
	developerHeader    = "Developer-token"
	microserviceHeader = "Authorization-Microservice"
)

type JWT struct {
	next          http.Handler
	name          string
	config        *Config
	redisPool     *redispool.Pool
	redisTimeout  time.Duration
	slowThreshold time.Duration
}

var (
	LoggerDEBUG = log.New(io.Discard, "DEBUG: tokenChecker: ", log.Ldate|log.Ltime|log.Lshortfile)
	// LoggerINFO is written at every log level. It is only for blocked tokens.
	LoggerINFO  = log.New(os.Stdout, "INFO: tokenChecker: ", log.Ldate|log.Ltime|log.Lshortfile)
	LoggerERROR = log.New(io.Discard, "ERROR: tokenChecker: ", log.Ldate|log.Ltime|log.Lshortfile)
)

func SetLogger(level string) {
	switch level {
	case "ERROR":
		LoggerERROR.SetOutput(os.Stdout)
	case "DEBUG":
		LoggerERROR.SetOutput(os.Stdout)
		LoggerDEBUG.SetOutput(os.Stdout)
	default:
		LoggerERROR.SetOutput(os.Stdout)
	}
}

// millis converts a configured number of milliseconds to a duration, falling
// back to def when the value is not positive.
func millis(v int, def int) time.Duration {
	if v <= 0 {
		v = def
	}
	return time.Duration(v) * time.Millisecond
}

func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if config.RedisURL == "" {
		return nil, fmt.Errorf("redisURL is required")
	}
	SetLogger(config.LogLevel)
	IdleTimeout := time.Duration(config.IdleTimeInSeconds) * time.Second
	pool, err := redispool.New(config.RedisURL, config.PoolSize, IdleTimeout, millis(config.RedisConnectTimeoutMs, 1000), LoggerDEBUG)
	if err != nil {
		return nil, err
	}

	return &JWT{
		next:          next,
		name:          name,
		config:        config,
		redisPool:     pool,
		redisTimeout:  millis(config.RedisTimeoutMs, 250),
		slowThreshold: millis(config.SlowLogMs, 100),
	}, nil
}

const (
	tokenPrefix = "JWT "
	// maxHeaderLen is the longest header line gunicorn accepts. Longer values are
	// not normalized, so a client cannot make that step expensive.
	maxHeaderLen = 8190
)

func isTokenChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
		r == '-' || r == '_' || r == '.'
}

func notTokenChar(r rune) bool { return !isTokenChar(r) }

// normalizeToken returns the token of a "JWT <token>" header value exactly as it
// was issued, because Redis is searched for that exact string. Backends parse the
// header less strictly, so the same token can arrive written in several ways.
// It returns "" when the value holds no token.
func normalizeToken(value string) string {
	i := strings.Index(value, tokenPrefix)
	if i < 0 {
		return ""
	}
	token := strings.TrimFunc(value[i+len(tokenPrefix):], notTokenChar)
	if len(value) > maxHeaderLen || strings.Count(token, ".") != 2 {
		return token
	}
	dot := strings.LastIndex(token, ".")
	// The header and payload are signed as text, so only the signature can be
	// written differently and still be valid.
	return token[:dot+1] + normalizeSignature(token[dot+1:])
}

// normalizeSignature rewrites a base64 signature the way it was issued: URL-safe
// alphabet, no padding, no other characters and no stray trailing bits.
func normalizeSignature(sig string) string {
	if _, err := base64.RawURLEncoding.Strict().DecodeString(sig); err == nil {
		return sig
	}
	clean := make([]byte, 0, len(sig))
	pads := 0
	for i := 0; i < len(sig); i++ {
		c := sig[i]
		switch {
		case c == '+':
			c = '-'
		case c == '/':
			c = '_'
		case c == '=':
			// Complete padding ends the data, anything after it is ignored.
			if quad := len(clean) % 4; quad >= 2 {
				pads++
				if quad+pads >= 4 {
					i = len(sig)
				}
			}
			continue
		case c == '.' || !isTokenChar(rune(c)):
			continue
		}
		clean = append(clean, c)
		pads = 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(clean))
	if err != nil {
		return sig
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// headerToken is a normalized token found on a request and the header that
// carried it.
type headerToken struct {
	header string
	value  string
}

// requestTokens returns the tokens to look up in Redis. Only "JWT ..." values
// count: any other value is let through without touching Redis.
func requestTokens(req *http.Request) []headerToken {
	var tokens []headerToken
	for _, header := range []string{authHeader, developerHeader, microserviceHeader} {
		if token := normalizeToken(req.Header.Get(header)); token != "" {
			tokens = append(tokens, headerToken{header: header, value: token})
		}
	}
	return tokens
}

func (jwt *JWT) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	tokens := requestTokens(req)

	// Without a token there is nothing to look up, so do not take a connection.
	if len(tokens) > 0 {
		start := time.Now()
		conn, err := jwt.redisPool.Get()
		getConn := time.Since(start)
		if err != nil {
			LoggerERROR.Printf("Error getting Redis connection: %v", err)
			jwt.logIfSlow(start, getConn, req, "get_conn_error")
			jwt.next.ServeHTTP(rw, req)
			return
		}

		// If any of the tokens is blacklisted, then block the request
		blocked, connErr := jwt.findBlacklisted(conn, tokens)
		if connErr != nil {
			// The connection timed out or broke. Its state is unknown, so never reuse it.
			jwt.redisPool.Discard(conn)
		} else {
			jwt.redisPool.Put(conn)
		}

		outcome := "ok"
		switch {
		case connErr != nil:
			outcome = "io_error"
		case blocked != nil:
			outcome = "blacklisted"
		}
		jwt.logIfSlow(start, getConn, req, outcome)

		if blocked != nil {
			logBlocked(req, *blocked)
			rw.Header().Set("Content-Type", "application/json")
			if req.Header.Get("origin") != "" {
				// To avoid CORS error on browser level (Refer issue CAR-27637), we pass Access-Control-Allow-Origin header with Origin domain.
				rw.Header().Set("Access-Control-Allow-Origin", req.Header.Get("origin"))
			}
			rw.WriteHeader(http.StatusUnauthorized)
			rw.Write([]byte(`{"error_msg":"expired_jwt_token"}`))
			return
		}
	}
	LoggerDEBUG.Println("Blacklisted token not found, forwarding request")
	jwt.next.ServeHTTP(rw, req)
}

// tokenClaims are the claims that say whose token it is. User tokens carry
// user_id, microservice tokens carry origin_microservice.
type tokenClaims struct {
	JTI                string `json:"jti"`
	UserID             string `json:"user_id"`
	OriginMicroservice string `json:"origin_microservice"`
}

// parseClaims reads the claims without verifying the signature, so use them for
// logging only. Claims that cannot be read are left empty.
func parseClaims(token string) tokenClaims {
	var claims tokenClaims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		LoggerDEBUG.Println("Could not read the claims of a blacklisted token")
	}
	return claims
}

// clientIP is the address Cloudflare saw, or the peer address for requests that
// did not come through Cloudflare.
func clientIP(req *http.Request) string {
	if ip := req.Header.Get("Cf-Connecting-Ip"); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return host
}

// logBlocked writes one line per blocked request. Alerts search for
// "blocked_token", so keep that word. It never records the token itself. Values
// are quoted because the client controls some of them.
func logBlocked(req *http.Request, token headerToken) {
	claims := parseClaims(token.value)
	LoggerINFO.Printf("blocked_token header=%s jti=%q user_id=%q origin_microservice=%q ip=%q host=%q",
		token.header, claims.JTI, claims.UserID, claims.OriginMicroservice, clientIP(req), req.Host)
}

// logIfSlow reports a slow Redis step. It records only durations and whether
// each header was present, never the header values.
func (jwt *JWT) logIfSlow(start time.Time, getConn time.Duration, req *http.Request, outcome string) {
	total := time.Since(start)
	if total < jwt.slowThreshold {
		return
	}
	LoggerERROR.Printf("slow redis step: total=%s get_conn=%s authorization=%t developer_token=%t microservice_token=%t outcome=%s",
		total, getConn, req.Header.Get(authHeader) != "", req.Header.Get(developerHeader) != "",
		req.Header.Get(microserviceHeader) != "", outcome)
}

// findBlacklisted returns the first blacklisted token, or nil when the request
// may proceed. A non-nil error means the connection can no longer be trusted;
// the request is then let through (fail open).
func (jwt *JWT) findBlacklisted(conn net.Conn, tokens []headerToken) (*headerToken, error) {
	// One deadline for the whole lookup, however many tokens it covers.
	deadline := time.Now().Add(jwt.redisTimeout)

	for i := range tokens {
		valid, err := jwt.isTokenValid(conn, tokens[i].value, deadline)
		if err != nil {
			return nil, err
		}
		if !valid {
			return &tokens[i], nil
		}
	}
	return nil, nil
}

func (jwt *JWT) isTokenValid(conn net.Conn, token string, deadline time.Time) (bool, error) {
	// Without a deadline a connection that stops answering blocks this request
	// until the operating system gives up.
	if err := conn.SetDeadline(deadline); err != nil {
		LoggerERROR.Printf("redis set deadline failed: %v", err)
		return true, err
	}

	cmd := fmt.Sprintf("*2\r\n$6\r\nEXISTS\r\n$%d\r\n%s\r\n", len(token), token)
	if _, err := conn.Write([]byte(cmd)); err != nil {
		LoggerERROR.Printf("redis EXISTS send failed: %v", err)
		return true, err
	}

	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		LoggerERROR.Printf("redis EXISTS response read failed: %v", err)
		return true, err
	}

	reply = strings.TrimSpace(reply)

	switch reply {
	case ":1":
		// This means token found in redis cache which is Blacklisted.
		return false, nil
	case ":0":
		// This means token not found in redis cache. It is not Blacklisted.
		return true, nil
	default:
		LoggerERROR.Printf("unexpected Redis response: %s", reply)
		return true, fmt.Errorf("unexpected Redis response")
	}
}
