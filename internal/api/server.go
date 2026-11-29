package api

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/nqdoan22/netlens/internal/store"
)

//go:embed web
var webFS embed.FS

// maxClients bounds concurrent dashboard WebSockets.
const maxClients = 20

// Info describes this NetLens run to the dashboard.
type Info struct {
	Version   string    `json:"version"`
	Mode      string    `json:"mode"`      // "live" or "replay"
	Interface string    `json:"interface"` // what is being captured
	Storage   string    `json:"storage"`   // "file" or "memory"
	Started   time.Time `json:"started"`
}

// Config configures a Server.
type Config struct {
	Store *store.Store
	Hub   *Hub
	Info  Info
	Log   *log.Logger
	// Now returns the current time; tests override it. Defaults to time.Now.
	Now func() time.Time
}

// Server is the dashboard HTTP server.
type Server struct {
	cfg      Config
	handler  http.Handler
	loopback bool // bound to a loopback address: enforce the Host check
}

// Listen opens the TCP listener for addr. Doing this before Serve lets the
// caller report "port already in use" immediately.
func Listen(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dashboard cannot listen on %s: %w (use -web to pick another address)", addr, err)
	}
	return ln, nil
}

// New builds a Server. ln is the listener it will serve on.
func New(cfg Config, ln net.Listener) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = log.Default()
	}
	s := &Server{cfg: cfg}
	if ap, err := netip.ParseAddrPort(ln.Addr().String()); err == nil {
		s.loopback = ap.Addr().IsLoopback()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/info", s.handleInfo)
	mux.HandleFunc("GET /api/devices", s.handleDevices)
	mux.HandleFunc("GET /api/top", s.handleTop)
	mux.HandleFunc("GET /api/flows", s.handleFlows)
	mux.HandleFunc("GET /api/timeline", s.handleTimeline)
	mux.HandleFunc("GET /api/dns", s.handleDNS)
	mux.HandleFunc("GET /ws", s.handleWS)
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(err) // the embedded tree is fixed at build time
	}
	mux.Handle("GET /", http.FileServerFS(sub))

	s.handler = secure(s.hostCheck(mux))
	return s
}

// Handler returns the HTTP handler (for tests).
func (s *Server) Handler() http.Handler { return s.handler }

// Serve serves until ctx is cancelled, then shuts down gracefully.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          s.cfg.Log,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if srv.Shutdown(sctx) != nil {
			srv.Close() // WebSockets do not drain: cut them
		}
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// secure sets headers that keep the dashboard from being framed or from
// running anything but its own files. Host names come off the network and are
// attacker-influenced, so the UI never renders them as HTML; the CSP is the
// second line of defence.
func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "+
			"img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// hostCheck defeats DNS rebinding: a web page on another site could point its
// own domain at 127.0.0.1 and read the API through the browser. The Host header
// then names that domain, so loopback-only servers accept only loopback names.
func (s *Server) hostCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.loopback && !isLoopbackHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// ---- REST ----

func (s *Server) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		s.cfg.Log.Printf("api: writing response: %v", err)
	}
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	var bad badRequest
	if errors.As(err, &bad) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": bad.Error()})
		return
	}
	s.cfg.Log.Printf("api: %v", err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusInternalServerError)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "internal error"})
}

type badRequest string

func (e badRequest) Error() string { return string(e) }

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	counts, err := s.cfg.Store.Counts(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, struct {
		Info
		NowMs   int64        `json:"now_ms"`
		Counts  store.Counts `json:"counts"`
		Clients int          `json:"clients"`
	}{s.cfg.Info, s.cfg.Now().UnixMilli(), counts, s.cfg.Hub.Clients()})
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	rng, err := s.parseRange(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	out, err := s.cfg.Store.Devices(r.Context(), rng.Range)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, out)
}

func (s *Server) handleTop(w http.ResponseWriter, r *http.Request) {
	rng, err := s.parseRange(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	limit, err := intParam(r, "limit", 20)
	if err != nil {
		s.fail(w, err)
		return
	}
	out, err := s.cfg.Store.TopDests(r.Context(), rng.Range, r.URL.Query().Get("device"), limit)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, out)
}

func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	rng, err := s.parseRange(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	limit, err1 := intParam(r, "limit", 100)
	offset, err2 := intParam(r, "offset", 0)
	if err := errors.Join(err1, err2); err != nil {
		s.fail(w, badRequest(err.Error()))
		return
	}
	q := r.URL.Query()
	out, err := s.cfg.Store.Flows(r.Context(), store.FlowQuery{
		Range: rng.Range, DeviceIP: q.Get("device"), Host: q.Get("host"), Limit: limit, Offset: offset,
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, out)
}

func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	rng, err := s.parseRange(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	limit, err := intParam(r, "limit", 100)
	if err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	out, err := s.cfg.Store.DNS(r.Context(), rng.Range, q.Get("device"), q.Get("name"), limit)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, out)
}

// timelineResponse tells the chart which window to draw, so empty buckets at
// either end still take up space.
type timelineResponse struct {
	FromMs   int64         `json:"from_ms"`
	ToMs     int64         `json:"to_ms"`
	BucketMs int64         `json:"bucket_ms"`
	Points   []store.Point `json:"points"`
}

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	rng, err := s.parseRange(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	device := r.URL.Query().Get("device")
	ctx := r.Context()

	from, to := rng.From, rng.To
	if from.IsZero() || (to.IsZero() && !rng.Relative) {
		first, last, ok, err := s.cfg.Store.Bounds(ctx, device)
		if err != nil {
			s.fail(w, err)
			return
		}
		if !ok { // nothing stored yet
			s.writeJSON(w, timelineResponse{Points: []store.Point{}})
			return
		}
		if from.IsZero() {
			from = time.UnixMilli(first)
		}
		if to.IsZero() {
			to = time.UnixMilli(last + 1)
		}
	}
	if to.IsZero() { // relative window: it ends now
		to = s.cfg.Now()
	}
	bucket := bucketFor(to.Sub(from))
	// Align the window to bucket boundaries so bars line up with the axis.
	bms := bucket.Milliseconds()
	fromMs := from.UnixMilli() / bms * bms
	toMs := (to.UnixMilli() + bms - 1) / bms * bms

	pts, err := s.cfg.Store.Timeline(ctx, store.Range{From: time.UnixMilli(fromMs), To: time.UnixMilli(toMs)}, device, bucket)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.writeJSON(w, timelineResponse{FromMs: fromMs, ToMs: toMs, BucketMs: bms, Points: pts})
}

// bucketFor picks a bucket size giving roughly 40–80 bars for a window.
func bucketFor(span time.Duration) time.Duration {
	steps := []time.Duration{
		time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second,
		time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute,
		time.Hour, 3 * time.Hour, 6 * time.Hour, 24 * time.Hour,
	}
	for _, s := range steps {
		if span/s <= 60 {
			return s
		}
	}
	return steps[len(steps)-1]
}

// ---- parameters ----

type parsedRange struct {
	store.Range
	Relative bool // From is "now minus a duration": the window ends now
}

var relativeRanges = map[string]time.Duration{
	"5m": 5 * time.Minute, "15m": 15 * time.Minute, "1h": time.Hour, "6h": 6 * time.Hour,
	"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour,
}

// parseRange reads ?range=1h|24h|…|all, or explicit ?from=&to= in Unix milliseconds.
func (s *Server) parseRange(r *http.Request) (parsedRange, error) {
	q := r.URL.Query()
	var p parsedRange
	if v := q.Get("range"); v != "" && v != "all" {
		d, ok := relativeRanges[v]
		if !ok {
			return p, badRequest("range must be one of 5m, 15m, 1h, 6h, 24h, 7d, 30d, all")
		}
		p.From, p.Relative = s.cfg.Now().Add(-d), true
	}
	for name, dst := range map[string]*time.Time{"from": &p.From, "to": &p.To} {
		if v := q.Get(name); v != "" {
			ms, err := strconv.ParseInt(v, 10, 64)
			if err != nil || ms < 0 {
				return p, badRequest(name + " must be a Unix time in milliseconds")
			}
			*dst, p.Relative = time.UnixMilli(ms), false
		}
	}
	return p, nil
}

func intParam(r *http.Request, name string, def int) (int, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, badRequest(name + " must be a non-negative integer")
	}
	return n, nil
}

// ---- WebSocket ----

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Hub.Clients() >= maxClients {
		http.Error(w, "too many dashboard connections", http.StatusServiceUnavailable)
		return
	}
	// Accept rejects cross-origin handshakes by default (Origin must match Host).
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	ctx := c.CloseRead(r.Context()) // we never read; this notices the client leaving

	sub, last := s.cfg.Hub.Subscribe()
	defer s.cfg.Hub.Unsubscribe(sub)

	write := func(b []byte) error {
		wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return c.Write(wctx, websocket.MessageText, b)
	}
	if last != nil && write(last) != nil {
		return
	}
	for {
		select {
		case b, ok := <-sub.C:
			if !ok {
				c.Close(websocket.StatusPolicyViolation, "too slow")
				return
			}
			if write(b) != nil {
				return
			}
		case <-ctx.Done():
			return
		}
	}
}
