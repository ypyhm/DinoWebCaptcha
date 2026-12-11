package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/embed"
)

type protocol struct {
	Version      int      `json:"version"`
	Modes        []string `json:"modes"`
	Fingerprints []string `json:"fingerprint_fields"`
	Probes       []string `json:"environment_probes"`
}

type server struct {
	root, database, secret                            string
	behaviorRisk, behaviorRecord, behaviorBurst       string
	behaviorClaim, behaviorLearn, behaviorMotionLearn string
	config                                            protocol
	db                                                *sql.DB
}

type apiError struct {
	status int
	code   string
	retry  int64
}

func (e *apiError) Error() string        { return e.code }
func fail(status int, code string) error { return &apiError{status: status, code: code} }

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func readJSON(path string, into any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, into)
}

func openServer() (*server, error) {
	root, err := filepath.Abs(env("DINO_ROOT", "."))
	if err != nil {
		return nil, err
	}
	database, err := filepath.Abs(env("DINO_DB", filepath.Join(root, "var/go.sqlite")))
	if err != nil {
		return nil, err
	}
	s := &server{root: root, database: database, secret: os.Getenv("DINO_SECRET")}
	if len(s.secret) < 32 {
		return nil, errors.New("DINO_SECRET must contain at least 32 bytes")
	}
	if err = readJSON(filepath.Join(root, "shared/protocol.json"), &s.config); err != nil {
		return nil, err
	}
	for name, sql := range map[string]*string{"behavior-risk.sql": &s.behaviorRisk, "behavior-record.sql": &s.behaviorRecord, "behavior-burst.sql": &s.behaviorBurst, "behavior-claim.sql": &s.behaviorClaim, "behavior-learn.sql": &s.behaviorLearn, "behavior-motion-learn.sql": &s.behaviorMotionLearn} {
		source, err := os.ReadFile(filepath.Join(root, "shared", name))
		if err != nil {
			return nil, err
		}
		*sql = string(source)
	}

	schema, err := os.ReadFile(filepath.Join(root, "shared/schema.sql"))
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Dir(database), 0700); err != nil {
		return nil, err
	}
	s.db, err = sql.Open("sqlite3", database)
	if err != nil {
		return nil, err
	}
	s.db.SetMaxOpenConns(1)
	statements, trigger, _ := strings.Cut(string(schema), "CREATE TRIGGER ")
	queries := strings.Split("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; "+statements, ";")
	if trigger != "" {
		queries = append(queries, "CREATE TRIGGER "+trigger)
	}
	for _, query := range queries {
		if strings.TrimSpace(query) == "" {
			continue
		}
		if _, err = s.db.Exec(query); err != nil {
			s.db.Close()
			return nil, err
		}
	}
	return s, nil
}

func sha(text string) [32]byte { return sha256.Sum256([]byte(text)) }
func digest(text string) string {
	hash := sha(text)
	return hex.EncodeToString(hash[:])
}
func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

var idPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var generationPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)
var chunkPath = regexp.MustCompile(`^/widget-chunks/([a-f0-9]{16})/bundle$`)

type payload map[string]json.RawMessage

func (p payload) text(name string) string {
	var value string
	json.Unmarshal(p[name], &value)
	return value
}

func decode64(value string) ([]byte, error) {
	if len(value) > 4096 {
		return nil, errors.New("oversized field")
	}
	out, err := base64.StdEncoding.DecodeString(value)
	if err == nil && base64.StdEncoding.EncodeToString(out) != value {
		return nil, errors.New("non-canonical base64")
	}
	return out, err
}

type envelope struct {
	id, stage, requestIV string
	key                  []byte
}

func aad(stage, direction, id, nonce string) []byte {
	return []byte("dino-v9|" + stage + "|" + direction + "|" + id + "|" + nonce)
}

func messageLayer(key []byte, id string, index int, context, iv, data []byte, decrypt bool) ([]byte, error) {
	profile := uint64(0)
	if id != "" {
		first, _ := strconv.ParseUint(id[:2], 16, 8)
		first &= 7
		other, _ := strconv.ParseUint(id[2:4], 16, 8)
		other %= 7
		if other >= first {
			other++
		}
		profile = first
		if index == 1 {
			profile = other
		}
		config, _ := strconv.ParseUint(id[4+2*index:6+2*index], 16, 8)
		config %= 6
		context = fmt.Appendf(context, "|%d|%d|%d", index, profile, config)
		options := []func() hash.Hash{sha256.New, sha512.New384, sha512.New}
		pre := hmac.New(options[config%3], key)
		fmt.Fprintf(pre, "suite|%d|", profile)
		pre.Write(context)
		key = pre.Sum(nil)
		if config >= 3 {
			pre = hmac.New(options[config%3], key)
			pre.Write([]byte("expand|"))
			pre.Write(context)
			key = pre.Sum(nil)
		}
		var digest func() hash.Hash = sha256.New
		if profile&2 != 0 {
			digest = sha512.New
		}
		mac := hmac.New(digest, key)
		mac.Write(context)
		key = mac.Sum(nil)[:16+16*(profile&1)]
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(iv) != gcm.NonceSize() {
		return nil, errors.New("invalid nonce")
	}
	if decrypt {
		if profile&4 != 0 {
			data = parity(data, true)
		}
		return gcm.Open(nil, iv, data, context)
	}
	sealed := gcm.Seal(nil, iv, data, context)
	if profile&4 != 0 {
		sealed = parity(sealed, false)
	}
	return sealed, nil
}

func parity(data []byte, inverse bool) []byte {
	output := make([]byte, len(data))
	for i := range data {
		j := i/2 + (i%2)*((len(data)+1)/2)
		if inverse {
			output[i] = data[j]
		} else {
			output[j] = data[i]
		}
	}
	return output
}

func bootstrapKey(privateText string, encoded string) ([]byte, error) {
	der, err := decode64(encoded)
	if err != nil || len(der) > 150 {
		return nil, errors.New("invalid client key")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	public, ok := parsed.(*ecdsa.PublicKey)
	if !ok || public.Params().Name != "P-256" {
		return nil, errors.New("invalid client curve")
	}
	block, _ := pem.Decode([]byte(privateText))
	if block == nil {
		return nil, errors.New("missing private key")
	}
	parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	private, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("invalid private key")
	}
	local, err := private.ECDH()
	if err != nil {
		return nil, err
	}
	peer, err := public.ECDH()
	if err != nil {
		return nil, err
	}
	return local.ECDH(peer)
}

func (s *server) protect(r *http.Request, stage string, input payload, now int64) (envelope, payload, error) {
	var key []byte
	var credential string
	id := input.text("id")
	if stage == "init" {
		id = input.text("generation")
		if !generationPattern.MatchString(id) {
			return envelope{}, nil, fail(409, "generation_expired")
		}
		var private string
		err := s.db.QueryRowContext(r.Context(), "SELECT private_key FROM js_transport_keys_v8 WHERE generation=?", id).Scan(&private)
		if errors.Is(err, sql.ErrNoRows) {
			return envelope{}, nil, fail(409, "generation_expired")
		}
		if err != nil {
			return envelope{}, nil, err
		}
		key, err = bootstrapKey(private, input.text("client"))
		if err != nil {
			return envelope{}, nil, fail(400, "invalid_envelope")
		}
	} else if stage == "token" {
		id = ""
		auth := r.Header.Get("Authorization")
		appSecret, ok := strings.CutPrefix(auth, "Bearer dino_app_")
		if !ok || !idPattern.MatchString(appSecret) {
			return envelope{}, nil, fail(401, "unauthorized")
		}
		credential = digest(auth)
		var registered int
		err := s.db.QueryRowContext(r.Context(), "SELECT 1 FROM captcha_app_credentials WHERE auth_hash=?", credential).Scan(&registered)
		if errors.Is(err, sql.ErrNoRows) {
			return envelope{}, nil, fail(401, "unauthorized")
		}
		if err != nil {
			return envelope{}, nil, err
		}
		sum := sha("dino-token-v1|" + strings.TrimPrefix(auth, "Bearer "))
		key = sum[:]
	} else {
		if !idPattern.MatchString(id) {
			return envelope{}, nil, fail(400, "invalid_id")
		}
		err := s.db.QueryRowContext(r.Context(), "SELECT key FROM challenges WHERE id=? AND expires>? AND substr(id,1,16) IN (SELECT generation FROM widget_protocol_v9)", id, now).Scan(&key)
		if errors.Is(err, sql.ErrNoRows) {
			return envelope{}, nil, fail(409, "challenge_unavailable")
		}
		if err != nil {
			return envelope{}, nil, err
		}
	}
	requestIV := input.text("iv")
	iv, ivErr := decode64(requestIV)
	encrypted, dataErr := decode64(input.text("data"))
	if ivErr != nil || dataErr != nil || len(iv) != 12 || len(encrypted) <= 16 {
		return envelope{}, nil, fail(400, "invalid_envelope")
	}
	context := aad(stage, "request", id, "")
	clear, err := messageLayer(key, id, 1, context, iv, encrypted, true)
	if err == nil && id != "" {
		if len(clear) < 12 {
			return envelope{}, nil, fail(400, "invalid_envelope")
		}
		clear, err = messageLayer(key, id, 0, context, clear[:12], clear[12:], true)
	}
	var data payload
	if err != nil || json.Unmarshal(clear, &data) != nil || data == nil {
		return envelope{}, nil, fail(400, "invalid_envelope")
	}
	if stage == "init" {
		data["generation"], _ = json.Marshal(id)
	} else if stage == "token" {
		data["authenticatedApp"], _ = json.Marshal(credential)
	}
	return envelope{id, stage, requestIV, key}, data, nil
}

func (e envelope) wrap(version int, body map[string]any) map[string]any {
	plain, _ := json.Marshal(body)
	iv := randomBytes(12)
	context := aad(e.stage, "response", e.id, e.requestIV)
	if e.id != "" {
		inner := randomBytes(12)
		sealed, err := messageLayer(e.key, e.id, 0, context, inner, plain, false)
		if err != nil {
			return map[string]any{"error": "unavailable"}
		}
		plain = append(inner, sealed...)
	}
	data, err := messageLayer(e.key, e.id, 1, context, iv, plain, false)
	if err != nil {
		return map[string]any{"error": "unavailable"}
	}
	return map[string]any{"v": version, "iv": base64.StdEncoding.EncodeToString(iv), "data": base64.StdEncoding.EncodeToString(data)}
}

func (s *server) limit(ctx context.Context, value string, now, maximum, weight int64) error {
	if weight == 0 {
		return nil
	}
	minute := now / 60
	expiry := (minute + 1) * 60
	bucket := digest(fmt.Sprintf("%s|%s|%d", s.secret, value, minute))
	var hits int64
	err := s.db.QueryRowContext(ctx, "INSERT INTO limits VALUES(?,?,?) ON CONFLICT(bucket) DO UPDATE SET hits=hits+excluded.hits RETURNING hits",
		bucket, expiry, weight).Scan(&hits)
	if err == nil && hits > maximum {
		return &apiError{429, "rate_limited", expiry - now}
	}
	return err
}

type riskPolicy struct {
	ip                     string
	maximum, retiredWeight int64
}

var countryPattern = regexp.MustCompile(`^[A-Z]{2}$`)

func canonicalIP(value string) string {
	ip := net.ParseIP(value)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	groups := make([]string, 8)
	for i := range groups {
		groups[i] = hex.EncodeToString(ip[i*2 : i*2+2])
	}
	return strings.Join(groups, ":")
}

func fingerprintWire(value any) string {
	switch item := value.(type) {
	case nil:
		return "n"
	case []any:
		parts := make([]string, len(item))
		for i, value := range item {
			parts[i] = fingerprintWire(value)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case string:
		return "s" + base64.StdEncoding.EncodeToString([]byte(item))
	case bool:
		if item {
			return "t"
		}
		return "f"
	case float64:
		return fmt.Sprintf("d%016x", math.Float64bits(item+0))
	default:
		panic("invalid fingerprint item")
	}
}

func (s *server) requestAddress(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip = canonicalIP(ip)
	if ip != "" && ip == canonicalIP(os.Getenv("DINO_TRUSTED_PROXY")) && net.ParseIP(r.Header.Get("X-Real-IP")) != nil {
		return canonicalIP(r.Header.Get("X-Real-IP"))
	}
	return ip
}

func (s *server) risk(r *http.Request, now int64, enqueue bool) (riskPolicy, error) {
	ctx := r.Context()
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	country := ""
	ip = canonicalIP(ip)
	if ip != "" && ip == canonicalIP(os.Getenv("DINO_TRUSTED_PROXY")) {
		if forwarded := r.Header.Get("X-Real-IP"); net.ParseIP(forwarded) != nil {
			ip = canonicalIP(forwarded)
		}
		if code := r.Header.Get("X-Dino-Country"); code != "XX" && countryPattern.MatchString(code) {
			country = code
		}
	}
	var general, outside, weight, ipnet int64
	if err := s.db.QueryRowContext(ctx, "SELECT ip_limit,outside_limit,retired_weight,ipnet FROM runtime_policy").Scan(&general, &outside, &weight, &ipnet); err != nil {
		return riskPolicy{}, err
	}
	if country == "" && ipnet != 0 {
		hash := digest(s.secret + "|geo|" + ip)
		var cached sql.NullString
		err := s.db.QueryRowContext(ctx, "SELECT country FROM ip_regions WHERE hash=? AND expires>?", hash, now).Scan(&cached)
		if errors.Is(err, sql.ErrNoRows) {
			if enqueue {
				_, err = s.db.ExecContext(ctx, `INSERT INTO ip_regions(hash,pending_ip,expires) SELECT ?,?,?
				WHERE (SELECT count(*) FROM ip_regions WHERE pending_ip IS NOT NULL AND expires>?)<100
				ON CONFLICT(hash) DO UPDATE SET pending_ip=excluded.pending_ip,country=NULL,expires=excluded.expires WHERE ip_regions.expires<=?`, hash, ip, now+300, now, now)
				if err != nil {
					return riskPolicy{}, err
				}
			}
		} else if err != nil {
			return riskPolicy{}, err
		}
		country = cached.String
	}
	if country != "" && country != "CN" {
		general = outside
	}
	return riskPolicy{ip, general, weight}, nil
}

func (s *server) initialize(ctx context.Context, input payload, now int64, risk riskPolicy, transportKey []byte) (map[string]any, error) {
	generation := input.text("generation")
	selected := make(payload)
	for _, field := range []string{"mode", "site_key", "purpose", "origin", "allowed_modes", "flow", "flow_exp", "flow_proof"} {
		if value, exists := input[field]; exists {
			selected[field] = value
		}
	}
	body, _ := json.Marshal(selected)
	status, bytes, err := requestPow(ctx, "site", url.Values{"context": {string(body)}, "source": {digest(s.secret + "|reputation|source|" + risk.ip)}})
	var scope struct {
		Mode, Purpose, Origin, Audience, Error string
		SiteKey                                string `json:"site_key"`
		Flow                                   string
		Pressure                               int
	}
	if err != nil || json.Unmarshal(bytes, &scope) != nil {
		return nil, fail(503, "unavailable")
	}
	if status != 200 {
		return nil, fail(status, scope.Error)
	}
	mode := scope.Mode
	if !generationPattern.MatchString(generation) {
		return nil, fail(409, "generation_expired")
	}
	var retired sql.NullInt64
	err = s.db.QueryRowContext(ctx, "SELECT retired FROM js_generations WHERE id=? AND id IN (SELECT generation FROM widget_protocol_v9) AND coalesce(retired,created+(SELECT lifetime FROM runtime_policy))>?", generation, now).Scan(&retired)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(409, "generation_expired")
	}
	if err != nil {
		return nil, err
	}
	if retired.Valid {
		if err = s.limit(ctx, "ip|"+risk.ip, now, risk.maximum, risk.retiredWeight); err != nil {
			return nil, err
		}
	}
	id, key := generation+hex.EncodeToString(randomBytes(24)), randomBytes(32)
	_, err = s.db.ExecContext(ctx, "INSERT INTO challenges(id,mode,key,expires) VALUES(?,?,?,?)", id, mode, key, now+180)
	if err != nil {
		return nil, err
	}
	var limit int64
	err = s.db.QueryRowContext(ctx, "SELECT fp_limit FROM runtime_policy").Scan(&limit)
	var result map[string]any
	if err == nil {
		_, err = s.db.ExecContext(ctx, "INSERT INTO challenge_scope_v9 VALUES(?,?,?,?,?,?,?)", id, scope.SiteKey, scope.Purpose, scope.Origin, scope.Audience, scope.Flow, now+180)
	}
	if err == nil {
		result, err = s.issueGate(ctx, input, transportKey, generation, id, now, risk.ip, limit, scope.Pressure)
	}
	if err != nil {
		_, _ = s.db.ExecContext(ctx, "DELETE FROM challenges WHERE id=?", id)
		_, _ = s.db.ExecContext(ctx, "DELETE FROM challenge_scope_v9 WHERE id=?", id)
		return nil, err
	}
	result["id"], result["key"], result["mode"] = id, base64.StdEncoding.EncodeToString(key), mode
	return result, nil
}

type challengeGate struct {
	mark, salt, source, device string
	difficulty                 int
}

var proofNonce = regexp.MustCompile(`^(0|[1-9][0-9]{0,9})$`)
var gateMark = regexp.MustCompile(`^[0-9a-f]{32}$`)

func recordReputation(ctx context.Context, executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, gate challengeGate, amount int, now int64) error {
	_, err := executor.ExecContext(ctx, "INSERT INTO reputation(subject,score,expires) VALUES(?1,max(0,?3),?4+1200),(?2,max(0,?3),?4+1200) ON CONFLICT(subject) DO UPDATE SET score=max(0,min(16,CASE WHEN reputation.expires>?4 THEN reputation.score+?3 ELSE ?3 END)),expires=CASE WHEN ?3>0 THEN excluded.expires ELSE reputation.expires END",
		gate.source, gate.device, amount, now)
	return err
}

func (s *server) readGate(ctx context.Context, id string, now int64) (challengeGate, error) {
	var gate challengeGate
	err := s.db.QueryRowContext(ctx, "SELECT mark,salt,difficulty,source,device FROM hashwx_gates WHERE id=? AND expires>?", id, now).
		Scan(&gate.mark, &gate.salt, &gate.difficulty, &gate.source, &gate.device)
	return gate, err
}

func (s *server) requireGate(ctx context.Context, id string, data payload, now int64) (challengeGate, error) {
	gate, err := s.readGate(ctx, id, now)
	if errors.Is(err, sql.ErrNoRows) {
		return gate, fail(409, "challenge_unavailable")
	}
	if err != nil {
		return gate, err
	}
	mark := data.text("mark")
	if !gateMark.MatchString(mark) || subtle.ConstantTimeCompare([]byte(mark), []byte(gate.mark)) != 1 {
		if err := recordReputation(ctx, s.db, gate, 2, now); err != nil {
			return gate, err
		}
		return gate, fail(400, "invalid_session_proof")
	}
	return gate, nil
}

func (s *server) puzzle(ctx context.Context, data payload, id string, now int64, risk riskPolicy) (map[string]any, error) {
	var mode string
	err := s.db.QueryRowContext(ctx, "SELECT mode FROM challenges WHERE id=? AND expires>? AND answer IS NULL", id, now).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(409, "challenge_unavailable")
	}
	if err != nil {
		return nil, err
	}
	gate, err := s.requireGate(ctx, id, data, now)
	if err != nil {
		return nil, err
	}
	nonce := data.text("nonce")
	passed, err := s.verifyWork(ctx, gate, nonce)
	if err != nil {
		return nil, err
	}
	if !passed {
		if err := recordReputation(ctx, s.db, gate, 3, now); err != nil {
			return nil, err
		}
		return nil, fail(400, "invalid_proof")
	}
	scale := "1"
	if string(data["pixel_ratio"]) == "2" {
		scale = "2"
	}
	status, response, err := requestPow(ctx, "board", url.Values{"mode": {mode}, "challenge": {id}, "scale": {scale}})
	var challenge struct {
		Board  map[string]any
		Answer json.RawMessage
	}
	if err != nil || status != 200 || json.Unmarshal(response, &challenge) != nil {
		return nil, fail(503, "unavailable")
	}
	answer := challenge.Answer
	item, err := s.db.ExecContext(ctx, "UPDATE challenges SET answer=? WHERE id=? AND expires>? AND answer IS NULL", string(answer), id, now)
	if err != nil {
		return nil, err
	}
	changed, err := item.RowsAffected()
	if err == nil && changed != 1 {
		return nil, fail(409, "challenge_unavailable")
	}
	challenge.Board["mode"] = mode
	return challenge.Board, err
}

func (s *server) verifyWork(ctx context.Context, gate challengeGate, nonce string) (bool, error) {
	if !proofNonce.MatchString(nonce) {
		return false, nil
	}
	if _, err := strconv.ParseUint(nonce, 10, 32); err != nil {
		return false, nil
	}
	status, bytes, err := requestPow(ctx, "verify", url.Values{"salt": {gate.salt}, "nonce": {nonce}, "work": {strconv.Itoa(10000 << (gate.difficulty - 10))}})
	var result struct{ Valid *bool }
	if err != nil || status != 200 || json.Unmarshal(bytes, &result) != nil || result.Valid == nil {
		return false, fail(503, "unavailable")
	}
	return *result.Valid, nil
}

var powHTTP = &http.Client{}

func requestPow(ctx context.Context, route string, values url.Values) (int, []byte, error) {
	timeout := 5 * time.Second
	if route == "loader" {
		timeout = 50 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	address := "http://127.0.0.1:" + env("DINO_POW_PORT", "8787") + "/" + route + "?" + values.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0, nil, err
	}
	response, err := powHTTP.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 400000))
	return response.StatusCode, body, err
}

func validFingerprintPart(value any) bool {
	scalar := func(item any) bool {
		switch item.(type) {
		case nil, string, bool, float64:
			return true
		default:
			return false
		}
	}
	if values, ok := value.([]any); ok {
		if len(values) > 8 {
			return false
		}
		for _, item := range values {
			if !scalar(item) {
				return false
			}
		}
		return true
	}
	return scalar(value)
}

func (s *server) issueGate(ctx context.Context, data payload, key []byte, generation, id string, now int64, address string, fpLimit int64, pressure int) (map[string]any, error) {
	if _, err := s.readGate(ctx, id, now); err == nil {
		return nil, fail(409, "challenge_unavailable")
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var items map[string]string
	if json.Unmarshal(data["items"], &items) != nil || len(items) != len(s.config.Probes)+len(s.config.Fingerprints) {
		return nil, fail(400, "invalid_client_data")
	}
	open := func(name string) ([]byte, error) {
		value := items[name]
		packet, err := decode64(value)
		if err != nil || len(value) > 512 || len(packet) <= 28 {
			return nil, fail(400, "invalid_client_data")
		}
		return messageLayer(key, generation, 0, []byte("dino-v9|environment|"+generation+"|"+name), packet[:12], packet[12:], true)
	}
	environment := make(map[string]bool, len(s.config.Probes))
	for _, name := range s.config.Probes {
		clear, err := open(name)
		if err != nil || (string(clear) != "true" && string(clear) != "false") {
			return nil, fail(400, "invalid_client_data")
		}
		environment[name] = string(clear) == "true"
	}
	parts := make([]any, 0, len(s.config.Fingerprints))
	for _, name := range s.config.Fingerprints {
		clear, err := open(name)
		var part any
		if err != nil || json.Unmarshal(clear, &part) != nil || !validFingerprintPart(part) {
			return nil, fail(400, "invalid_client_data")
		}
		parts = append(parts, part)
	}
	if environment["webdriver"] || !environment["canvas"] {
		return nil, fail(403, "browser_environment_rejected")
	}
	fingerprint := digest(fingerprintWire(parts))
	if !environment["wasm"] {
		var enabled int
		if err := s.db.QueryRowContext(ctx, "SELECT sha256_compat FROM pow_compatibility WHERE id=1").Scan(&enabled); err != nil {
			return nil, err
		}
		if enabled == 0 {
			return nil, fail(403, "browser_update_required")
		}
	}
	weight := int64(1)
	if !environment["storage"] && !environment["worker"] {
		weight++
	}
	if err := s.limit(ctx, "fp|"+fingerprint, now, fpLimit, weight); err != nil {
		return nil, err
	}
	gate := challengeGate{source: digest(s.secret + "|reputation|source|" + address), device: digest(s.secret + "|reputation|device|" + fingerprint)}
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT coalesce(sum(score),0) FROM reputation WHERE subject IN (?,?) AND expires>?",
		gate.source, gate.device, now).Scan(&total); err != nil {
		return nil, err
	}
	difficulty := 10 + total/4 + pressure
	gate.difficulty = min(14, difficulty)
	gate.mark = hex.EncodeToString(randomBytes(16))
	gate.salt = hex.EncodeToString(randomBytes(32))
	if !environment["wasm"] {
		gate.salt = "s" + gate.salt
		gate.difficulty = max(12, gate.difficulty)
	}
	result, err := s.db.ExecContext(ctx, "INSERT INTO hashwx_gates SELECT ?,?,?,?,?,?,expires FROM challenges WHERE id=? AND expires>? AND answer IS NULL ON CONFLICT(id) DO NOTHING",
		id, gate.mark, gate.salt, gate.difficulty, gate.source, gate.device, id, now)
	if err != nil {
		return nil, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, fail(409, "challenge_unavailable")
	}
	return map[string]any{"mark": gate.mark, "salt": gate.salt, "work": 10000 << (gate.difficulty - 10)}, nil
}

func (s *server) weighBehavior(ctx context.Context, tx *sql.Tx, signals json.RawMessage, id, mode, ip string, now int64, gate challengeGate) (bool, error) {
	var assessed, score, penalty, retry, fast, train int
	var motionSample string
	source := digest(s.secret + "|reputation|source|" + ip)
	err := tx.QueryRowContext(ctx, s.behaviorRisk, id, string(signals), source, now, mode).Scan(&assessed, &score, &penalty, &retry, &fast, &train, &motionSample)
	if err != nil {
		return false, err
	}
	if fast > 0 {
		if _, err = tx.ExecContext(ctx, s.behaviorBurst, gate.device, (now/20+1)*20); err != nil {
			return false, err
		}
	}
	if assessed > 0 {
		if _, err = tx.ExecContext(ctx, s.behaviorRecord, now/86400, min(score, 1), retry); err != nil {
			return false, err
		}
	}
	if penalty > 0 {
		if err = recordReputation(ctx, tx, gate, penalty, now); err != nil {
			return false, err
		}
	}
	if train > 0 {
		var sample struct {
			Input   string
			Elapsed int
			First   int `json:"first_ms"`
		}
		if err := json.Unmarshal(signals, &sample); err != nil {
			return false, err
		}
		claim, err := tx.ExecContext(ctx, s.behaviorClaim, id, mode, sample.Input, now)
		if err != nil {
			return false, err
		}
		n, err := claim.RowsAffected()
		if err != nil {
			return false, err
		}
		if n > 0 {
			if _, err := tx.ExecContext(ctx, s.behaviorLearn, id, mode, sample.Input, sample.Elapsed, sample.First, now); err != nil {
				return false, err
			}
			if motionSample != "{}" {
				if _, err := tx.ExecContext(ctx, s.behaviorMotionLearn, id, mode, motionSample, now); err != nil {
					return false, err
				}
			}
		}
	}
	return retry == 1, nil
}

func (s *server) verify(ctx context.Context, data payload, id string, now int64, ip string) (map[string]any, error) {
	gate, err := s.requireGate(ctx, id, data, now)
	if err != nil {
		return nil, err
	}
	var mode, expected string
	err = s.db.QueryRowContext(ctx, "DELETE FROM challenges WHERE id=? AND expires>? AND answer IS NOT NULL RETURNING mode,answer",
		id, now).Scan(&mode, &expected)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(409, "challenge_unavailable")
	}
	if err != nil {
		return nil, err
	}
	if !matches(mode, expected, data["answer"]) {
		if err := recordReputation(ctx, s.db, gate, 1, now); err != nil {
			return nil, err
		}
		return nil, fail(400, "incorrect_answer")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	retry, err := s.weighBehavior(ctx, tx, data["behavior"], id, mode, ip, now, gate)
	if err != nil {
		return nil, err
	}
	if retry {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return nil, fail(403, "behavior_retry")
	}
	token := hex.EncodeToString(randomBytes(32))
	if stored, err := tx.ExecContext(ctx, "INSERT INTO scoped_tokens_v9 SELECT ?,site_key,purpose,origin,audience,?,flow,? FROM challenge_scope_v9 WHERE id=? AND expires>? AND EXISTS (SELECT 1 FROM challenge_timing WHERE challenge_timing.id=challenge_scope_v9.id AND CAST((julianday()-2440587.5)*86400000 AS INTEGER)-shown_ms>=180)", digest(token), mode, now+120, id, now); err != nil {
		return nil, err
	} else if count, err := stored.RowsAffected(); err != nil || count != 1 {
		return nil, fail(409, "challenge_unavailable")
	}
	if _, err = tx.ExecContext(ctx, "UPDATE js_generations SET successes=successes+1 WHERE id=?", id[:16]); err != nil {
		return nil, err
	}
	return map[string]any{"token": token}, tx.Commit()
}

func (s *server) redeem(ctx context.Context, data payload, now int64) (map[string]any, error) {
	token := data.text("token")
	if !idPattern.MatchString(token) {
		return nil, fail(400, "invalid_token")
	}
	names := []string{"mode", "origin", "audience", "purpose", "site_key", "flow"}
	args := []any{digest(token), now}
	for _, name := range names {
		value := data.text(name)
		if _, present := data[name]; present && value == "" {
			return nil, fail(400, "invalid_claims")
		}
		args = append(args, value)
	}
	args = append(args, data.text("authenticatedApp"))
	var mode, origin, audience, purpose, siteKey, flow string
	err := s.db.QueryRowContext(ctx, "DELETE FROM scoped_tokens_v9 WHERE hash=? AND expires>? AND mode=coalesce(nullif(?,''),mode) AND origin=coalesce(nullif(?,''),origin) AND audience=coalesce(nullif(?,''),audience) AND purpose=coalesce(nullif(?,''),purpose) AND site_key=coalesce(nullif(?,''),site_key) AND flow=? AND (SELECT auth_hash FROM captcha_app_credentials WHERE site_key=scoped_tokens_v9.site_key)=? RETURNING mode,origin,audience,purpose,site_key,flow", args...).Scan(&mode, &origin, &audience, &purpose, &siteKey, &flow)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail(400, "invalid_token")
	}
	return map[string]any{"valid": true, "mode": mode, "origin": origin, "audience": audience, "purpose": purpose, "site_key": siteKey, "flow": flow}, err
}

func writeJSON(w http.ResponseWriter, status int, data map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func (s *server) process(w http.ResponseWriter, r *http.Request, stage string, secured *envelope) (map[string]any, error) {
	ctx := r.Context()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			return nil, fail(413, "body_too_large")
		}
		return nil, fail(400, "invalid_json")
	}
	var input payload
	if !json.Valid(body) {
		return nil, fail(400, "invalid_json")
	}
	var version int
	if json.Unmarshal(body, &input) != nil || json.Unmarshal(input["v"], &version) != nil || version != s.config.Version {
		return nil, fail(400, "invalid_request")
	}
	now := time.Now().Unix()
	var risk riskPolicy
	if stage != "token" {
		risk, err = s.risk(r, now, stage == "init")
		if err != nil {
			return nil, err
		}
		if err = s.limit(ctx, "ip|"+risk.ip, now, risk.maximum, 1); err != nil {
			return nil, err
		}
		stageLimit := int64(24)
		if stage == "init" {
			stageLimit = (risk.maximum + 1) / 2
		}
		if err = s.limit(ctx, stage+"|"+risk.ip, now, min(risk.maximum, stageLimit), 1); err != nil {
			return nil, err
		}
	}
	for _, table := range []string{"challenges", "tokens", "limits", "hashwx_gates", "reputation", "challenge_scope_v9", "scoped_tokens_v9", "challenge_timing", "behavior_bursts", "behavior_training_claims"} {
		if _, err = s.db.ExecContext(ctx, "DELETE FROM "+table+" WHERE expires<=?", now); err != nil {
			return nil, err
		}
	}
	if _, err = s.db.ExecContext(ctx, "DELETE FROM behavior_motion_models WHERE expires<=coalesce((SELECT frozen_at FROM behavior_model_settings WHERE id=1),?)", now); err != nil {
		return nil, err
	}
	secure, data, err := s.protect(r, stage, input, now)
	if err != nil {
		return nil, err
	}
	*secured = secure
	if stage != "token" {
		if _, err = s.db.ExecContext(ctx, "DELETE FROM request_load WHERE second<=?", now-6); err != nil {
			return nil, err
		}
		if _, err = s.db.ExecContext(ctx, "INSERT INTO request_load VALUES(?,1) ON CONFLICT(second) DO UPDATE SET requests=requests+1", now); err != nil {
			return nil, err
		}
	}
	if stage == "init" {
		origin := r.Header.Get("Origin")
		if origin == "" {
			origin = "http://" + r.Host
		}
		data["origin"], _ = json.Marshal(origin)
	}
	if stage == "puzzle" || stage == "verify" {
		var original string
		err = s.db.QueryRowContext(ctx, "SELECT source FROM hashwx_gates WHERE id=? AND mark=? AND expires>?", secure.id, data.text("mark"), now).Scan(&original)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		weight := int64(1)
		if err == nil && original != digest(s.secret+"|reputation|source|"+risk.ip) {
			weight = 3
		}
		if err = s.limit(ctx, "session|"+secure.id, now, 12, weight); err != nil {
			return nil, err
		}
	}
	switch stage {
	case "init":
		return s.initialize(ctx, data, now, risk, secure.key)
	case "puzzle":
		return s.puzzle(ctx, data, secure.id, now, risk)
	case "verify":
		return s.verify(ctx, data, secure.id, now, risk.ip)
	default:
		return s.redeem(ctx, data, now)
	}
}

var demoTypes = map[string]string{
	"/": "text/html", "/demo.html": "text/html", "/demo.css": "text/css",
	"/demo.js": "application/javascript", "/LICENSE": "text/plain",
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if pageType, ok := demoTypes[r.URL.Path]; ok && r.Method == http.MethodGet {
		status, body, err := requestPow(r.Context(), "public-demo", url.Values{"page": {r.URL.Path}})
		if err != nil {
			writeJSON(w, 503, map[string]any{"error": "unavailable"})
			return
		}
		if status != 200 {
			pageType = "text/plain"
		}
		w.Header().Set("Content-Type", pageType+"; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}
	if r.URL.Path == "/hashwx.wasm" && r.Method == http.MethodGet {
		if wasm, err := os.ReadFile(filepath.Join(s.root, "vendor/hashwx/hashwx.wasm")); err == nil {
			w.Header().Set("Content-Type", "application/wasm")
			w.Header().Set("Cache-Control", "public, max-age=3600")
			_, _ = w.Write(wasm)
		} else {
			writeJSON(w, 503, map[string]any{"error": "unavailable"})
		}
		return
	}
	if part := chunkPath.FindStringSubmatch(r.URL.Path); part != nil && r.Method == http.MethodGet {
		status, bytes, err := requestPow(r.Context(), "bundle", url.Values{
			"generation": {part[1]}, "salt": {r.Header.Get("X-Dino-Salt")},
			"nonce": {r.Header.Get("X-Dino-Nonce")}, "algorithm": {r.Header.Get("X-Dino-Pow")}, "ip": {s.requestAddress(r)},
			"format": {r.Header.Get("X-Dino-Format")},
		})
		if err != nil {
			writeJSON(w, 503, map[string]any{"error": "unavailable"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(bytes)
		return
	}
	if (r.URL.Path == "/load.js") && r.Method == http.MethodGet {
		status, js, err := requestPow(r.Context(), "loader", url.Values{"ip": {s.requestAddress(r)}})
		if err != nil {
			writeJSON(w, 503, map[string]any{"error": "unavailable"})
			return
		}
		if status == 200 {
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_, _ = w.Write(js)
		return
	}
	stage := strings.TrimPrefix(r.URL.Path, "/api/")
	if stage == r.URL.Path || !slices.Contains([]string{"init", "puzzle", "verify", "token"}, stage) {
		writeJSON(w, 404, map[string]any{"error": "not_found"})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, 405, map[string]any{"error": "method_not_allowed"})
		return
	}
	var secured envelope
	data, err := s.process(w, r, stage, &secured)
	status := 200
	if err != nil {
		var api *apiError
		if !errors.As(err, &api) {
			log.Print(err)
			api = &apiError{status: 503, code: "unavailable"}
		}
		status, data = api.status, map[string]any{"error": api.code}
		if api.retry > 0 {
			w.Header().Set("Retry-After", strconv.FormatInt(api.retry, 10))
		}
	}
	if secured.key != nil {
		data = secured.wrap(s.config.Version, data)
	}
	writeJSON(w, status, data)
}

func main() {
	app, err := openServer()
	if err != nil {
		log.Fatal(err)
	}
	defer app.db.Close()
	listener := &http.Server{
		Addr: net.JoinHostPort(env("HOST", "127.0.0.1"), env("PORT", "8084")), Handler: app,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 55 * time.Second, IdleTimeout: 60 * time.Second,
	}
	log.Fatal(listener.ListenAndServe())
}
