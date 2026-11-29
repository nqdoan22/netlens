package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/nqdoan22/netlens/internal/capture"
	"github.com/nqdoan22/netlens/internal/engine"
	"github.com/nqdoan22/netlens/internal/pcapgen"
	"github.com/nqdoan22/netlens/internal/store"
)

// newServer returns a dashboard backed by a store holding the sample session.
// "Now" is set just after the session so relative ranges include it.
func newServer(t *testing.T) (*httptest.Server, *Hub, *engine.Engine) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	hub := NewHub()

	eng := engine.New(layers.LinkTypeEthernet, engine.Options{Gateway: capture.HotspotGateway}, func(ev engine.Event) {
		st.Enqueue(ev)
		hub.Publish(ev)
	})
	for _, f := range pcapgen.Sample().Frames {
		eng.Process(f.Data, gopacket.CaptureInfo{Timestamp: f.Time, CaptureLength: len(f.Data), Length: len(f.Data)})
	}
	eng.Close()
	st.Flush()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Config{
		Store: st, Hub: hub, Info: Info{Version: "test", Mode: "replay"},
		Now: func() time.Time { return pcapgen.SampleStart.Add(10 * time.Second) },
	}, ln)
	ts := httptest.NewUnstartedServer(s.Handler())
	ts.Listener.Close()
	ts.Listener = ln
	ts.Start()
	t.Cleanup(ts.Close)
	return ts, hub, eng
}

func get(t *testing.T, ts *httptest.Server, path string, out any) *http.Response {
	t.Helper()
	res, err := http.Get(ts.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if out != nil && res.StatusCode == 200 {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("%s: bad JSON %q: %v", path, body, err)
		}
	}
	return res
}

func TestRESTEndpoints(t *testing.T) {
	ts, _, _ := newServer(t)

	var info struct {
		Mode   string       `json:"mode"`
		Counts store.Counts `json:"counts"`
	}
	get(t, ts, "/api/info", &info)
	if info.Mode != "replay" || info.Counts.Flows != 7 || info.Counts.Devices != 2 {
		t.Errorf("info = %+v", info)
	}

	var devices []store.DeviceRow
	get(t, ts, "/api/devices?range=all", &devices)
	if len(devices) != 2 {
		t.Fatalf("devices = %+v", devices)
	}
	phone := devices[0]
	if phone.Label != "Demo-iPhone" {
		phone = devices[1]
	}

	var top []store.DestRow
	get(t, ts, "/api/top?range=1h&limit=2", &top)
	if len(top) != 2 || top[0].Dest != "www.example.com" {
		t.Errorf("top = %+v", top)
	}
	get(t, ts, "/api/top?device="+devices[0].IP+"&limit=50", &top)
	if len(top) == 0 {
		t.Error("device filter returned nothing")
	}

	var flows []store.FlowRow
	get(t, ts, "/api/flows?host=tracker&device="+phone.IP, &flows)
	if len(flows) != 1 || flows[0].Host != "tracker.example.org" {
		t.Errorf("flows = %+v", flows)
	}
	get(t, ts, "/api/flows?limit=3&offset=3", &flows)
	if len(flows) != 3 {
		t.Errorf("paging returned %d flows, want 3", len(flows))
	}

	var dns []store.DNSRow
	get(t, ts, "/api/dns?name=example.net", &dns)
	if len(dns) != 1 || dns[0].Name != "broken.example.net" {
		t.Errorf("dns = %+v", dns)
	}
}

func TestTimeline(t *testing.T) {
	ts, _, _ := newServer(t)
	var tl timelineResponse
	get(t, ts, "/api/timeline?range=all", &tl)
	if tl.BucketMs != 1000 || len(tl.Points) == 0 || tl.ToMs <= tl.FromMs {
		t.Fatalf("timeline = %+v", tl)
	}
	if tl.FromMs%tl.BucketMs != 0 || tl.ToMs%tl.BucketMs != 0 {
		t.Errorf("window %d–%d is not aligned to %d ms buckets", tl.FromMs, tl.ToMs, tl.BucketMs)
	}
	var in int64
	for _, p := range tl.Points {
		if p.T < tl.FromMs || p.T >= tl.ToMs {
			t.Errorf("point %d outside window", p.T)
		}
		in += p.In
	}
	if in < 70000 {
		t.Errorf("timeline sums %d bytes in", in)
	}

	// A relative range ending "now" with nothing in it is still a valid window.
	get(t, ts, "/api/timeline?range=5m", &tl)
	if len(tl.Points) == 0 {
		t.Error("5m window around the sample should contain data")
	}
}

func TestBadParameters(t *testing.T) {
	ts, _, _ := newServer(t)
	for _, path := range []string{
		"/api/flows?range=forever", "/api/flows?limit=-1", "/api/flows?limit=abc",
		"/api/top?from=yesterday", "/api/timeline?to=-5",
	} {
		res := get(t, ts, path, nil)
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", path, res.StatusCode)
		}
	}
	// Mutating methods are not routed.
	res, err := http.Post(ts.URL+"/api/flows", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /api/flows: status %d, want 405", res.StatusCode)
	}
}

func TestSQLInjectionAttemptIsInert(t *testing.T) {
	ts, _, _ := newServer(t)
	var flows []store.FlowRow
	res := get(t, ts, "/api/flows?host="+`'%3B%20DROP%20TABLE%20flows%3B--`, &flows)
	if res.StatusCode != 200 || len(flows) != 0 {
		t.Errorf("status %d, %d flows", res.StatusCode, len(flows))
	}
	var info struct{ Counts store.Counts }
	get(t, ts, "/api/info", &info)
	if info.Counts.Flows != 7 {
		t.Errorf("flows table damaged: %+v", info.Counts)
	}
}

func TestStaticFilesAndHeaders(t *testing.T) {
	ts, _, _ := newServer(t)
	for _, path := range []string{"/", "/app.js", "/style.css", "/chart.js", "/vendor/preact-htm.js"} {
		res := get(t, ts, path, nil)
		if res.StatusCode != 200 {
			t.Errorf("%s: status %d", path, res.StatusCode)
		}
	}
	res := get(t, ts, "/", nil)
	csp := res.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP = %q", csp)
	}
	if res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing nosniff")
	}
}

// A page on another site can make the browser send requests to 127.0.0.1 by
// pointing its own domain there (DNS rebinding); the Host header then differs.
func TestRejectsForeignHost(t *testing.T) {
	ts, _, _ := newServer(t)
	for host, want := range map[string]int{
		"":                      200, // the test client's own Host (127.0.0.1:port)
		"localhost:8080":        200,
		"[::1]:8080":            200,
		"evil.example.com":      403,
		"evil.example.com:8080": 403,
		"127.0.0.1.evil.com":    403,
		"192.168.1.5:8080":      403,
	} {
		req, _ := http.NewRequest("GET", ts.URL+"/api/info", nil)
		if host != "" {
			req.Host = host
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("Host %q: status %d, want %d", host, res.StatusCode, want)
		}
	}
}

func wsURL(ts *httptest.Server) string { return "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws" }

func readMsg(t *testing.T, c *websocket.Conn) map[string]json.RawMessage {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, b, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("reading from WebSocket: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("bad message %q: %v", b, err)
	}
	return m
}

func TestWebSocketStream(t *testing.T) {
	ts, hub, eng := newServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Browsers connecting before the first tick just wait for it.
	c, _, err := websocket.Dial(ctx, wsURL(ts), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	for hub.Clients() == 0 {
		time.Sleep(5 * time.Millisecond)
	}

	hub.Tick(eng.Snapshot())
	m := readMsg(t, c)
	if string(m["event"]) != `"tick"` || m["devices"] == nil || m["flows"] == nil || m["stats"] == nil {
		t.Fatalf("tick message = %v", m)
	}

	hub.Publish(engine.Event{Kind: engine.KindFlowEnd, Time: time.Now(),
		Flow: &engine.FlowInfo{ID: 99, Device: "Demo-iPhone", Host: "live.example.com", Server: "203.0.113.9:443", Proto: "TCP"}})
	m = readMsg(t, c)
	if string(m["event"]) != `"flow_end"` || !strings.Contains(string(m["flow"]), "live.example.com") {
		t.Fatalf("event message = %v", m)
	}

	// Local chatter is never forwarded.
	hub.Publish(engine.Event{Kind: engine.KindFlowEnd, Time: time.Now(),
		Flow: &engine.FlowInfo{ID: 100, App: "mdns", Server: "224.0.0.251:5353"}})
	hub.Publish(engine.Event{Kind: engine.KindFlowEnd, Time: time.Now(),
		Flow: &engine.FlowInfo{ID: 101, Host: "after.example.com", Server: "203.0.113.9:443"}})
	m = readMsg(t, c)
	if !strings.Contains(string(m["flow"]), "after.example.com") {
		t.Errorf("chatter reached the browser: %v", m)
	}
}

func TestWebSocketLateJoinerGetsLastTick(t *testing.T) {
	ts, hub, eng := newServer(t)
	hub.Tick(eng.Snapshot())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, wsURL(ts), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if m := readMsg(t, c); string(m["event"]) != `"tick"` {
		t.Errorf("first message = %v, want the stored tick", m)
	}
}

func TestWebSocketRejectsCrossOrigin(t *testing.T) {
	ts, _, _ := newServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, res, err := websocket.Dial(ctx, wsURL(ts), &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": {"https://evil.example.com"}},
	})
	if err == nil {
		t.Fatal("cross-origin WebSocket was accepted")
	}
	if res != nil && res.StatusCode != http.StatusForbidden {
		t.Errorf("status %d, want 403", res.StatusCode)
	}
}

func TestSlowSubscriberIsDropped(t *testing.T) {
	hub := NewHub()
	sub, _ := hub.Subscribe()
	for i := 0; i < subBuffer+10; i++ { // nobody reads sub.C
		hub.Publish(engine.Event{Kind: engine.KindDNS, Time: time.Now(), DNS: &engine.DNSInfo{Name: "a.example.com"}})
	}
	if hub.Clients() != 0 {
		t.Errorf("%d clients still subscribed", hub.Clients())
	}
	n := 0
	for range sub.C { // channel is closed once dropped
		n++
	}
	if n != subBuffer {
		t.Errorf("subscriber had %d buffered messages, want %d", n, subBuffer)
	}
}

func TestBucketFor(t *testing.T) {
	for span, want := range map[time.Duration]time.Duration{
		time.Minute:          time.Second,
		5 * time.Minute:      5 * time.Second,
		time.Hour:            time.Minute,
		24 * time.Hour:       30 * time.Minute,
		7 * 24 * time.Hour:   3 * time.Hour,
		400 * 24 * time.Hour: 24 * time.Hour,
	} {
		if got := bucketFor(span); got != want {
			t.Errorf("bucketFor(%v) = %v, want %v", span, got, want)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for h, want := range map[string]bool{
		"localhost": true, "LOCALHOST:8080": true, "127.0.0.1": true, "127.0.0.1:80": true, "[::1]:80": true,
		"::1": true, "0.0.0.0:80": false, "example.com": false, "localhost.evil.com": false, "10.0.0.1": false, "": false,
	} {
		if got := isLoopbackHost(h); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", h, got, want)
		}
	}
}
