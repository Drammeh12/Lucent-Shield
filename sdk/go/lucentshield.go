// Package lucentshield is the Lucent Shield SDK for Go (1.18 or newer).
// One file, standard library only.
//
// It tells Lucent Shield's Detective what your application sees: failed and
// successful sign-ins, refused requests and errors. Every 30 seconds it sends
// a summary: counts, the busiest addresses and a few examples. It never sends
// request bodies, headers, cookies or query strings, and user names are hashed
// with your app key before they leave your server.
//
//	shield := lucentshield.New("https://shield.example.com", os.Getenv("LUCENT_APP_KEY"))
//	defer shield.Close()
//	http.ListenAndServe(":8080", shield.Middleware(mux)) // counts 401, 403 and 5xx answers
//	shield.LoginFailed(user, ip)                          // in your sign-in handler
//	shield.LoginSucceeded(user, ip)
//	shield.AccessDenied(ip, path)
//	shield.Error(err, path)
//
// If Lucent Shield cannot be reached, events are dropped, and your application
// is never slowed down or stopped.
package lucentshield

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
)

// Version of this SDK.
const Version = "1.0.0"

type source struct {
	ip                                        string
	loginFailed, loginSucceeded, accessDenied int
	users                                     map[string]bool
}

type errEntry struct {
	Name    string `json:"name"`
	Message string `json:"message"`
	Count   int    `json:"count"`
	Path    string `json:"path"`
}

type sample struct {
	At     string `json:"at"`
	Kind   string `json:"kind"`
	IP     string `json:"ip"`
	Path   string `json:"path"`
	Status int    `json:"status"`
}

// Shield collects events and sends a summary on a timer. It is safe for
// concurrent use.
type Shield struct {
	url, key string
	client   *http.Client
	mu       sync.Mutex
	enabled  bool
	from     time.Time
	counts   map[string]int
	sources  map[string]*source
	users    map[string]bool
	errors   map[string]*errEntry
	samples  []sample
	stop     chan struct{}
	once     sync.Once
}

// New starts a Shield that sends every 30 seconds.
func New(url, key string) *Shield { return NewWithInterval(url, key, 30*time.Second) }

// NewWithInterval is New with your own interval (5 seconds at least).
func NewWithInterval(url, key string, every time.Duration) *Shield {
	s := &Shield{url: strings.TrimRight(url, "/"), key: key, client: &http.Client{Timeout: 10 * time.Second}, stop: make(chan struct{})}
	s.enabled = s.url != "" && s.key != "" && (strings.HasPrefix(s.url, "https://") || strings.HasPrefix(s.url, "http://127.0.0.1") || strings.HasPrefix(s.url, "http://localhost"))
	s.reset()
	if every < 5*time.Second {
		every = 5 * time.Second
	}
	if s.enabled {
		go func() {
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					s.Flush()
				case <-s.stop:
					return
				}
			}
		}()
	}
	return s
}

func (s *Shield) reset() {
	s.from = time.Now().UTC()
	s.counts = map[string]int{"loginFailed": 0, "loginSucceeded": 0, "accessDenied": 0, "error": 0}
	s.sources = map[string]*source{}
	s.users = map[string]bool{}
	s.errors = map[string]*errEntry{}
	s.samples = nil
}

func clip(v string, n int) string {
	if len(v) > n {
		return v[:n]
	}
	return v
}

func cleanPath(p string) string { return clip(strings.SplitN(p, "?", 2)[0], 160) }

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// HashUser is a short, one-way fingerprint of a user name: Lucent Shield can
// count accounts, never read them.
func (s *Shield) HashUser(user string) string {
	if user == "" {
		return ""
	}
	m := hmac.New(sha256.New, []byte(s.key))
	m.Write([]byte(strings.ToLower(user)))
	return hex.EncodeToString(m.Sum(nil))[:16]
}

func (s *Shield) record(kind, ip, user, path string, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled {
		return
	}
	s.counts[kind]++
	addr := clip(ip, 64)
	h := s.HashUser(user)
	if addr != "" && kind != "error" {
		src, ok := s.sources[addr]
		if !ok && len(s.sources) < 500 {
			src = &source{ip: addr, users: map[string]bool{}}
			s.sources[addr] = src
		}
		if src != nil {
			switch kind {
			case "loginFailed":
				src.loginFailed++
				if h != "" {
					src.users[h] = true
				}
			case "loginSucceeded":
				src.loginSucceeded++
			case "accessDenied":
				src.accessDenied++
			}
		}
	}
	if h != "" && len(s.users) < 5000 {
		s.users[h] = true
	}
	if len(s.samples) < 10 {
		s.samples = append(s.samples, sample{At: stamp(time.Now()), Kind: kind, IP: addr, Path: cleanPath(path), Status: status})
	}
}

func (s *Shield) addError(name, message, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := name + "|" + message
	e, ok := s.errors[k]
	if !ok {
		if len(s.errors) >= 50 {
			return
		}
		e = &errEntry{Name: clip(name, 60), Message: message, Path: cleanPath(path)}
		s.errors[k] = e
	}
	e.Count++
}

// LoginFailed records a sign-in that did not work.
func (s *Shield) LoginFailed(user, ip string) { s.record("loginFailed", ip, user, "", 0) }

// LoginSucceeded records a sign-in that worked.
func (s *Shield) LoginSucceeded(user, ip string) { s.record("loginSucceeded", ip, user, "", 0) }

// AccessDenied records a request your app refused (403 unless you say otherwise).
func (s *Shield) AccessDenied(ip, path string) { s.record("accessDenied", ip, "", path, 403) }

// Error records an error: its type and the first line of its message.
func (s *Shield) Error(err error, path string) {
	if !s.Enabled() {
		return
	}
	s.record("error", "", "", path, 0)
	name, message := "Error", ""
	if err != nil {
		t := reflect.TypeOf(err)
		for t.Kind() == reflect.Ptr {
			t = t.Elem()
		}
		if t.Name() != "" {
			name = t.Name()
		}
		message = clip(strings.SplitN(err.Error(), "\n", 2)[0], 160)
	}
	s.addError(name, message, path)
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// Middleware counts refused (401, 403) and failed (5xx) answers of any
// net/http handler. The address is the connection's; put it behind your own
// handler if you trust a proxy header instead.
func (s *Shield) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &recorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr
		}
		switch {
		case rec.status == 401 || rec.status == 403:
			s.record("accessDenied", ip, "", r.URL.Path, rec.status)
		case rec.status >= 500:
			s.record("error", "", "", r.URL.Path, rec.status)
			s.addError(fmt.Sprintf("HTTP %d", rec.status), "", r.URL.Path)
		}
	})
}

// Enabled reports whether events are being collected and sent.
func (s *Shield) Enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled
}

// Summary is what would be sent now.
func (s *Shield) Summary() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.summaryLocked()
}

func (s *Shield) summaryLocked() map[string]any {
	type src struct {
		IP             string `json:"ip"`
		LoginFailed    int    `json:"loginFailed"`
		LoginSucceeded int    `json:"loginSucceeded"`
		AccessDenied   int    `json:"accessDenied"`
		Users          int    `json:"users"`
	}
	sources := make([]src, 0, len(s.sources))
	for _, v := range s.sources {
		sources = append(sources, src{v.ip, v.loginFailed, v.loginSucceeded, v.accessDenied, len(v.users)})
	}
	sort.SliceStable(sources, func(i, j int) bool {
		return sources[i].LoginFailed+sources[i].AccessDenied > sources[j].LoginFailed+sources[j].AccessDenied
	})
	if len(sources) > 10 {
		sources = sources[:10]
	}
	errs := make([]errEntry, 0, len(s.errors))
	for _, e := range s.errors {
		errs = append(errs, *e)
	}
	sort.SliceStable(errs, func(i, j int) bool { return errs[i].Count > errs[j].Count })
	if len(errs) > 5 {
		errs = errs[:5]
	}
	samples := s.samples
	if samples == nil {
		samples = []sample{}
	}
	counts := map[string]int{}
	for k, v := range s.counts {
		counts[k] = v
	}
	return map[string]any{"sdk": "go/" + Version, "from": stamp(s.from), "to": stamp(time.Now()), "counts": counts, "users": len(s.users), "sources": sources, "errors": errs, "samples": samples}
}

// Flush sends what has been seen since the last send and returns Lucent
// Shield's answer. Nothing is sent when nothing happened (nil, nil).
func (s *Shield) Flush() (map[string]any, error) {
	s.mu.Lock()
	if !s.enabled {
		s.mu.Unlock()
		return nil, nil
	}
	seen := false
	for _, v := range s.counts {
		if v > 0 {
			seen = true
		}
	}
	if !seen {
		s.mu.Unlock()
		return nil, nil
	}
	body, _ := json.Marshal(s.summaryLocked())
	s.reset()
	s.mu.Unlock()

	req, err := http.NewRequest("POST", s.url+"/api/v1/sdk/events", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("authorization", "Bearer "+s.key)
	req.Header.Set("user-agent", "lucent-shield-go/"+Version)
	r, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode == 401 {
		s.Close()
		return nil, fmt.Errorf("lucent-shield: the app key was refused; make a new key in Lucent Shield")
	}
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("lucent-shield: answer %d", r.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// Close stops sending. Call Flush first if you want the last events sent.
func (s *Shield) Close() {
	s.mu.Lock()
	s.enabled = false
	s.mu.Unlock()
	s.once.Do(func() { close(s.stop) })
}
