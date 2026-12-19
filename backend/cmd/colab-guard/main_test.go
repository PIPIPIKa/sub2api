package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

func TestPrivateExchange(t *testing.T) {
	server, secret, _ := box.GenerateKey(rand.Reader)
	client, worker, _ := box.GenerateKey(rand.Reader)
	var key [32]byte
	box.Precompute(&key, client, secret)
	s := newRelay(key, "test", time.Now().Add(time.Hour))
	models := func(auth string) int {
		req := httptest.NewRequest("GET", "/v1/models", nil)
		req.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		s.local(w, req)
		return w.Code
	}
	if models("") != 401 || models("Bearer test") != 503 {
		t.Fatal("unpaired node reported ready")
	}
	encrypt := func(id string, results []result, drain bool) []byte {
		raw, _ := json.Marshal(request{ID: strings.Repeat(id, 32), TS: time.Now().Unix(), Results: results, Drain: drain})
		var n [24]byte
		if _, err := rand.Read(n[:]); err != nil {
			t.Fatal(err)
		}
		return box.Seal(n[:], raw, &n, server, worker)
	}
	exchange := func(data []byte, want int) batch {
		r := httptest.NewRequest("POST", "/exchange", bytes.NewReader(data))
		w := httptest.NewRecorder()
		s.exchange(w, r)
		if w.Code != want {
			t.Fatalf("exchange got %d, want %d", w.Code, want)
		}
		if want != 200 {
			return batch{}
		}
		b := w.Body.Bytes()
		if bytes.Contains(b, []byte("hello")) {
			t.Fatal("plaintext")
		}
		raw, ok := box.Open(nil, b[24:], (*[24]byte)(b), server, worker)
		var out batch
		if !ok || json.Unmarshal(raw, &out) != nil {
			t.Fatal("invalid encrypted response")
		}
		return out
	}
	a := encrypt("a", []result{}, false)
	bad := bytes.Clone(a)
	bad[30] ^= 3
	exchange(bad, 403)
	if !s.accept(request{ID: strings.Repeat("x", 32), TS: time.Now().Unix(), Results: []result{}}) {
		t.Fatal("pair")
	}
	if models("Bearer test") != 200 {
		t.Fatal("paired node")
	}
	do := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader("{\"model\":\""+model+"\",\"messages\":[{\"role\":\"user\",\"content\":\"hello\"}]}"))
		r.Header.Set("Authorization", "Bearer test")
		w := httptest.NewRecorder()
		s.local(w, r)
		return w
	}
	out := make(chan *httptest.ResponseRecorder, 1)
	go func() { out <- do() }()
	b := exchange(a, 200)
	if len(b.Tasks) != 1 || b.Tasks[0].Text != "hello" {
		t.Fatal("unexpected task")
	}
	exchange(a, 403)
	exchange(encrypt("b", []result{{ID: b.Tasks[0].ID, Answer: "Safety: Safe\nCategories: None"}}, true), 200)
	r := <-out
	data, _ := io.ReadAll(r.Body)
	if r.Code != http.StatusOK || !bytes.Contains(data, []byte("Safety: Safe")) {
		t.Fatal("missing result")
	}
	if models("Bearer test") != 503 || do().Code != 503 {
		t.Fatal("drained node returned cached result")
	}
}
func TestExpiredAndInvalid(t *testing.T) {
	s := newRelay([32]byte{1}, "test", time.Now().Add(time.Hour))
	q := request{ID: strings.Repeat("d", 32), TS: time.Now().Unix() - 100, Results: []result{}}
	if s.accept(q) {
		t.Fatal("stale")
	}
	t1 := &task{ID: "x", done: make(chan string, 1), sent: true}
	s.pending["x"] = t1
	q.TS = time.Now().Unix()
	q.Results = []result{{ID: "x", Answer: "bad"}}
	if !s.accept(q) || <-t1.done != "" || s.failed != 1 {
		t.Fatal("invalid response accepted")
	}
	s.last = time.Now().Add(-time.Minute)
	if s.ready() {
		t.Fatal("expired worker")
	}
}
