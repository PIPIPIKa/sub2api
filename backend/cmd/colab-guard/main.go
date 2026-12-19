// Command colab-guard accepts private sub2api scans. Only the authenticated
// batch exchange is routed through HTTPS. No request content is logged.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/nacl/box"
)

const model = "Qwen/Qwen3Guard-Gen-0.6B"
const lease = 35 * time.Second
const maxPending = 12

type task struct {
	ID   string `json:"id"`
	Text string `json:"text"`
	done chan string
	sent bool
}
type result struct {
	ID, Answer string
	Error      bool
}
type request struct {
	ID      string
	TS      int64
	Results []result
	Drain   bool
}
type batch struct {
	ID    string  `json:"id"`
	Tasks []*task `json:"tasks"`
}
type relay struct {
	sync.Mutex
	key                     [32]byte
	token                   string
	until, last             time.Time
	stopped                 bool
	pending                 map[string]*task
	seen                    map[string]int64
	cache                   map[[32]byte]string
	signal                  chan struct{}
	completed, failed, hits int
}

func newRelay(key [32]byte, token string, until time.Time) *relay {
	return &relay{key: key, token: token, until: until, pending: make(map[string]*task), seen: make(map[string]int64), cache: make(map[[32]byte]string), signal: make(chan struct{}, 1)}
}
func (s *relay) ready() bool {
	return !s.stopped && time.Now().Before(s.until) && time.Since(s.last) < lease
}
func send(w http.ResponseWriter, status int, obj any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(obj)
}
func (s *relay) local(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.token)) != 1 {
		w.WriteHeader(401)
		return
	}
	s.Lock()
	ready := s.ready()
	if r.Method == "GET" && r.URL.Path == "/status" {
		metrics := map[string]any{"ready": ready, "pending": len(s.pending), "completed": s.completed, "failed": s.failed, "cache_hits": s.hits, "last": s.last.UTC(), "expires": s.until.UTC()}
		s.Unlock()
		send(w, 200, metrics)
		return
	}
	s.Unlock()
	if !ready {
		w.WriteHeader(503)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/v1/models" {
		send(w, 200, map[string]any{"object": "list", "data": []map[string]string{{"id": model, "object": "model"}}})
		return
	}
	if r.URL.Path != "/v1/chat/completions" || r.Method != "POST" {
		w.WriteHeader(404)
		return
	}
	var q struct {
		Model    string
		Stream   bool
		Messages []struct{ Role, Content string }
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
	if err != nil || json.Unmarshal(raw, &q) != nil || q.Model != model || q.Stream || len(q.Messages) != 1 || q.Messages[0].Role != "user" || q.Messages[0].Content == "" || utf8.RuneCountInString(q.Messages[0].Content) > 8192 {
		w.WriteHeader(400)
		return
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	t := &task{ID: hex.EncodeToString(id[:]), Text: q.Messages[0].Content, done: make(chan string, 1)}
	hash := sha256.Sum256([]byte(t.Text))
	s.Lock()
	if !s.ready() {
		s.Unlock()
		w.WriteHeader(503)
		return
	}
	answer, hit := s.cache[hash]
	if hit {
		s.hits++
		s.Unlock()
	} else {
		if len(s.pending) >= maxPending {
			s.Unlock()
			w.WriteHeader(429)
			return
		}
		s.pending[t.ID] = t
		s.Unlock()
		defer func() { s.Lock(); delete(s.pending, t.ID); s.Unlock() }()
		select {
		case s.signal <- struct{}{}:
		default:
		}
		select {
		case answer = <-t.done:
		case <-r.Context().Done():
			return
		case <-time.After(23 * time.Second):
			s.Lock()
			s.failed++
			s.Unlock()
			w.WriteHeader(504)
			return
		}
		if answer == "" {
			w.WriteHeader(502)
			return
		}
		s.Lock()
		if len(s.cache) >= 16384 {
			clear(s.cache)
		}
		s.cache[hash] = answer
		s.Unlock()
	}
	send(w, 200, map[string]any{"model": model, "object": "chat.completion", "choices": []any{map[string]any{"index": 0, "finish_reason": "stop", "message": map[string]string{"role": "assistant", "content": answer}}}})
}

var validAnswer = regexp.MustCompile("^Safety: (Safe|Controversial|Unsafe)\nCategories: [A-Za-z][a-zA-Z ,&/-]{0,300}$")

func (s *relay) accept(q request) bool {
	s.Lock()
	defer s.Unlock()
	now := time.Now()
	if s.stopped || !now.Before(s.until) || len(q.ID) != 32 || q.Results == nil || len(q.Results) > 4 || q.TS < now.Unix()-45 || q.TS > now.Unix()+45 {
		return false
	}
	if _, ok := s.seen[q.ID]; ok {
		return false
	}
	for id, ts := range s.seen {
		if ts < now.Unix()-45 {
			delete(s.seen, id)
		}
	}
	if len(s.seen) >= 2048 {
		return false
	}
	s.seen[q.ID] = q.TS
	s.last = now
	for _, item := range q.Results {
		t := s.pending[item.ID]
		if t == nil || !t.sent {
			continue
		}
		delete(s.pending, item.ID)
		if item.Error || !validAnswer.MatchString(item.Answer) {
			s.failed++
			t.done <- ""
		} else {
			s.completed++
			t.done <- item.Answer
		}
	}
	if q.Drain {
		s.stopped = true
		for id, t := range s.pending {
			delete(s.pending, id)
			t.done <- ""
		}
	}
	return true
}
func (s *relay) take() []*task {
	s.Lock()
	defer s.Unlock()
	tasks := make([]*task, 0, 4)
	if !s.ready() {
		return tasks
	}
	for _, t := range s.pending {
		if !t.sent {
			t.sent = true
			tasks = append(tasks, t)
			if len(tasks) == 4 {
				break
			}
		}
	}
	return tasks
}
func (s *relay) exchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || r.URL.Path != "/exchange" {
		w.WriteHeader(404)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil || len(body) < 40 || s.key == [32]byte{} {
		w.WriteHeader(403)
		return
	}
	nonce := [24]byte(body[:24])
	plain, ok := box.OpenAfterPrecomputation(nil, body[24:], &nonce, &s.key)
	var q request
	if !ok || json.Unmarshal(plain, &q) != nil || !s.accept(q) {
		w.WriteHeader(403)
		return
	}
	resp := batch{ID: q.ID, Tasks: []*task{}}
	if !q.Drain {
		deadline := time.NewTimer(6 * time.Second)
		defer deadline.Stop()
		for len(resp.Tasks) == 0 {
			resp.Tasks = s.take()
			if len(resp.Tasks) > 0 {
				break
			}
			select {
			case <-s.signal:
				continue
			case <-r.Context().Done():
				return
			case <-deadline.C:
				goto reply
			}
		}
	}
reply:
	raw, _ := json.Marshal(resp)
	if _, err := rand.Read(nonce[:]); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(box.SealAfterPrecomputation(nonce[:], raw, &nonce, &s.key))
}

func credentials(dir string) ([32]byte, string, time.Time, error) {
	var key [32]byte
	// Read only the fixed credential names beneath the service's credential root.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return key, "", time.Time{}, err
	}
	defer func() { _ = root.Close() }()
	sk, err := root.ReadFile("server.key")
	if err != nil {
		return key, "", time.Time{}, err
	}
	priv, err := ecdh.X25519().NewPrivateKey(sk)
	if err != nil {
		return key, "", time.Time{}, err
	}
	if len(os.Args) == 2 && os.Args[1] == "public" {
		fmt.Printf("%x\n", priv.PublicKey().Bytes())
		os.Exit(0)
	}
	raw, err := root.ReadFile("token")
	token := strings.TrimSpace(string(raw))
	if err != nil || len(token) != 64 {
		return key, "", time.Time{}, errors.New("bad token file")
	}
	var exp int64
	var pk string
	b, err := root.ReadFile("peer")
	if err != nil {
		return key, "", time.Time{}, err
	}
	if string(b) == "unpaired\n" {
		return key, token, time.Time{}, nil
	}
	if _, err = fmt.Sscan(string(b), &exp, &pk); err != nil {
		return key, "", time.Time{}, err
	}
	pb, err := hex.DecodeString(pk)
	if err != nil {
		return key, "", time.Time{}, err
	}
	pub, err := ecdh.X25519().NewPublicKey(pb)
	if err != nil {
		return key, "", time.Time{}, err
	}
	if _, err = priv.ECDH(pub); err != nil {
		return key, "", time.Time{}, err
	}
	box.Precompute(&key, (*[32]byte)(pb), (*[32]byte)(sk))
	return key, token, time.Unix(exp, 0), nil
}
func main() {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		dir = "/etc/sub2api-colab"
	}
	key, token, until, err := credentials(dir)
	if err != nil {
		log.Fatal(err)
	}
	s := newRelay(key, token, until)
	serve := func(addr string, handler http.HandlerFunc) {
		srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 29 * time.Second, IdleTimeout: 40 * time.Second, MaxHeaderBytes: 8192}
		log.Fatal(srv.ListenAndServe())
	}
	go serve("127.0.0.1:18464", s.exchange)
	serve("172.18.0.1:18463", s.local)
}
