// Session state shared across gateway replicas (design/GATEWAY-FLEET.md §3).
//
// One replica keeps session state in memory, as before. Several replicas behind a load balancer share it
// through a Redis-protocol store (ElastiCache Serverless for Valkey on ECS, any Redis 7-compatible service in
// Kubernetes), so a session's taint, an AgentCore call awaiting its result and a hook's replay answer are the
// same whichever task a request reaches.
//
// The store holds ciphertext only: every value is AES-256-GCM under a key derived from XTROM_SESSION_STORE_KEY,
// bound to its key name, and key names are HMACs, so the store sees no tenant, agent, session or tool names.
// Any store error fails closed: the session's taint counts as lost (everything it sends is untrusted).
package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	storeOpTimeout   = 250 * time.Millisecond // one in-VPC round trip is ~0.5 ms; past this the store is down
	storePingEvery   = 2 * time.Second
	sessionLogMaxLen = 4096 // results recorded per session; past it the session is lost (fail closed)
)

// sessionStore is the shared state's storage. Values are opaque (already sealed by sharedCrypto).
type sessionStore interface {
	// appendLog adds an entry to a list, refreshes its TTL and returns the list's new length.
	appendLog(ctx context.Context, key string, entry []byte, ttl time.Duration) (int64, error)
	// readLog returns the entries from index `from` on, refreshing the TTL, and the list's length.
	readLog(ctx context.Context, key string, from int64, ttl time.Duration) ([][]byte, int64, error)
	// logLen returns the list's length and refreshes its TTL (one round trip).
	logLen(ctx context.Context, key string, ttl time.Duration) (int64, error)
	put(ctx context.Context, key string, val []byte, ttl time.Duration) error
	// get reads a value (nil when absent).
	get(ctx context.Context, key string) ([]byte, error)
	// take reads and deletes a value (nil when absent).
	take(ctx context.Context, key string) ([]byte, error)
	// putIfAbsent stores val unless the key exists; it returns the value in force (val when stored).
	putIfAbsent(ctx context.Context, key string, val []byte, ttl time.Duration) ([]byte, error)
	// allowRate takes one request from two GCRA buckets at once (identity, then tenant; both or neither), on the
	// store's clock. keys must share a hash slot. wait is how long until the refused bucket admits one.
	allowRate(ctx context.Context, keys [2]string, rates [2]float64) (ok bool, wait time.Duration, err error)
	ping(ctx context.Context) error
}

// redisStore implements sessionStore on go-redis (standalone or cluster mode).
type redisStore struct {
	c redis.UniversalClient
}

// newRedisStore connects to rawURL: rediss://[user:password@]host:port[?cluster=1]. TLS is required unless
// XTROM_LOCAL_DEV allows redis:// for a local run.
func newRedisStore(rawURL string, localDev bool) (*redisStore, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("session store URL: %w", err)
	}
	if u.Scheme != "rediss" && !(localDev && u.Scheme == "redis") {
		return nil, errors.New("session store URL must be rediss:// (TLS); redis:// only with XTROM_LOCAL_DEV=1")
	}
	opts := &redis.UniversalOptions{
		Addrs:        []string{u.Host},
		DialTimeout:  2 * time.Second,
		ReadTimeout:  storeOpTimeout,
		WriteTimeout: storeOpTimeout,
		MaxRetries:   -1, // no retries: a failure fails the session closed now, and the breaker skips the store
	}
	if u.User != nil {
		opts.Username = u.User.Username()
		opts.Password, _ = u.User.Password()
	}
	if u.Scheme == "rediss" {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}
	}
	if u.Query().Get("cluster") == "1" {
		opts.IsClusterMode = true
	}
	return &redisStore{c: redis.NewUniversalClient(opts)}, nil
}

func (s *redisStore) appendLog(ctx context.Context, key string, entry []byte, ttl time.Duration) (int64, error) {
	var n *redis.IntCmd
	_, err := s.c.TxPipelined(ctx, func(p redis.Pipeliner) error {
		n = p.RPush(ctx, key, entry)
		p.PExpire(ctx, key, ttl)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n.Val(), nil
}

func (s *redisStore) readLog(ctx context.Context, key string, from int64, ttl time.Duration) ([][]byte, int64, error) {
	var r *redis.StringSliceCmd
	var n *redis.IntCmd
	_, err := s.c.TxPipelined(ctx, func(p redis.Pipeliner) error {
		r = p.LRange(ctx, key, from, -1)
		n = p.LLen(ctx, key)
		p.PExpire(ctx, key, ttl)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	out := make([][]byte, 0, len(r.Val()))
	for _, v := range r.Val() {
		out = append(out, []byte(v))
	}
	return out, n.Val(), nil
}

func (s *redisStore) logLen(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	var n *redis.IntCmd
	_, err := s.c.Pipelined(ctx, func(p redis.Pipeliner) error {
		n = p.LLen(ctx, key)
		p.PExpire(ctx, key, ttl)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n.Val(), nil
}

func (s *redisStore) put(ctx context.Context, key string, val []byte, ttl time.Duration) error {
	return s.c.Set(ctx, key, val, ttl).Err()
}

func (s *redisStore) get(ctx context.Context, key string) ([]byte, error) {
	v, err := s.c.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	return v, err
}

func (s *redisStore) take(ctx context.Context, key string) ([]byte, error) {
	v, err := s.c.GetDel(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	return v, err
}

func (s *redisStore) putIfAbsent(ctx context.Context, key string, val []byte, ttl time.Duration) ([]byte, error) {
	ok, err := s.c.SetNX(ctx, key, val, ttl).Result()
	if err != nil {
		return nil, err
	}
	if ok {
		return val, nil
	}
	v, err := s.c.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) { // expired in between: ours stands next time
		return val, nil
	}
	return v, err
}

func (s *redisStore) ping(ctx context.Context) error { return s.c.Ping(ctx).Err() }

// gcra checks both buckets before taking from either, so a request refused by the tenant bucket costs the
// identity nothing. Burst is two seconds of rate, as in the local Limiter.
var gcra = redis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local function next_tat(key, em)
  local tat = tonumber(redis.call('GET', key) or now)
  if tat < now then tat = now end
  return tat + em
end
local em1, em2 = tonumber(ARGV[1]), tonumber(ARGV[2])
local n1, n2 = next_tat(KEYS[1], em1), next_tat(KEYS[2], em2)
local w1, w2 = n1 - 2000 - now, n2 - 2000 - now
if w1 > 0 then return {0, math.ceil(w1)} end
if w2 > 0 then return {0, math.ceil(w2)} end
redis.call('SET', KEYS[1], n1, 'PX', math.ceil(2000 + em1))
redis.call('SET', KEYS[2], n2, 'PX', math.ceil(2000 + em2))
return {1, 0}
`)

func (s *redisStore) allowRate(ctx context.Context, keys [2]string, rates [2]float64) (bool, time.Duration, error) {
	r, err := gcra.Run(ctx, s.c, keys[:], 1000/rates[0], 1000/rates[1]).Int64Slice()
	if err != nil || len(r) != 2 {
		if err == nil {
			err = errors.New("rate limit script: unexpected reply")
		}
		return false, 0, err
	}
	return r[0] == 1, time.Duration(r[1]) * time.Millisecond, nil
}

// sharedCrypto seals values and names keys. Two keys are derived from the configured one: one for names, one
// for sealing, so neither use weakens the other.
type sharedCrypto struct {
	nameKey []byte
	aead    cipher.AEAD
}

// newSharedCrypto takes XTROM_SESSION_STORE_KEY: 32 random bytes (base64 or hex), or a random secret of at least
// 48 characters (hashed to 32 bytes; what Terraform's random_password generates in the ECS module).
func newSharedCrypto(raw string) (*sharedCrypto, error) {
	raw = strings.TrimSpace(raw)
	var key []byte
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		key = b
	} else if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
		key = b
	} else if len(raw) >= 48 {
		h := sha256.Sum256([]byte("xtrom-session-store-key\x00" + raw))
		key = h[:]
	}
	if key == nil {
		return nil, errors.New("XTROM_SESSION_STORE_KEY must be 32 random bytes (base64 or hex) or a random secret of 48+ characters")
	}
	derive := func(label string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte("xtrom-session-store/" + label))
		return m.Sum(nil)
	}
	block, err := aes.NewCipher(derive("seal"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &sharedCrypto{nameKey: derive("names"), aead: aead}, nil
}

// name is the store key for (kind, id): an HMAC, in a hash tag so a kind's keys for one id share a slot.
func (c *sharedCrypto) name(kind, id string) string {
	m := hmac.New(sha256.New, c.nameKey)
	m.Write([]byte(kind + "\x00" + id))
	return "xtrom:{" + hex.EncodeToString(m.Sum(nil)[:16]) + "}:" + kind
}

// nameIn is a key in tag's hash slot (so one script may touch several of them in cluster mode).
func (c *sharedCrypto) nameIn(tag, kind, id string) string {
	m := hmac.New(sha256.New, c.nameKey)
	m.Write([]byte("slot\x00" + tag))
	slot := hex.EncodeToString(m.Sum(nil)[:16])
	m.Reset()
	m.Write([]byte(kind + "\x00" + tag + "\x00" + id))
	return "xtrom:{" + slot + "}:" + kind + ":" + hex.EncodeToString(m.Sum(nil)[:16])
}

// seal encrypts v bound to its store key (moved to another key, it no longer opens).
func (c *sharedCrypto) seal(storeKey string, v []byte) []byte {
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic("session store: no randomness: " + err.Error())
	}
	return c.aead.Seal(nonce, nonce, v, []byte(storeKey))
}

func (c *sharedCrypto) open(storeKey string, b []byte) ([]byte, error) {
	n := c.aead.NonceSize()
	if len(b) < n {
		return nil, errors.New("sealed value too short")
	}
	return c.aead.Open(nil, b[:n], b[n:], []byte(storeKey))
}

// sharedState is the store plus its crypto and health. nil → this gateway keeps state in memory.
type sharedState struct {
	store   sessionStore
	crypto  *sharedCrypto
	healthy atomic.Bool
}

func newSharedState(store sessionStore, c *sharedCrypto) *sharedState {
	s := &sharedState{store: store, crypto: c}
	s.healthy.Store(store.ping(context.Background()) == nil)
	return s
}

// ctx bounds one store operation.
func (s *sharedState) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), storeOpTimeout)
}

// failed records a store error: the task reports not ready until a ping succeeds again.
func (s *sharedState) failed(err error) {
	if err == nil {
		return
	}
	s.healthy.Store(false)
	if sessionStoreErrors != nil {
		sessionStoreErrors.Inc()
	}
}

// watch pings the store so /readyz reflects it: an unhealthy store drains the task from the load balancer.
func (s *sharedState) watch(stop <-chan struct{}) {
	t := time.NewTicker(storePingEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			ctx, cancel := s.ctx()
			err := s.store.ping(ctx)
			cancel()
			s.healthy.Store(err == nil)
			if err != nil && sessionStoreErrors != nil {
				sessionStoreErrors.Inc()
			}
		}
	}
}

func (s *sharedState) ready() bool { return s == nil || s.healthy.Load() }

// up is the circuit breaker on the hot path: after a store error, calls skip the store (failing closed) until the
// background ping finds it healthy again, so an outage never adds a timeout to every request.
func (s *sharedState) up() bool { return s.healthy.Load() }
