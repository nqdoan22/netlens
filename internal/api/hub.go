// Package api serves the dashboard: a read-only REST API over the SQLite store,
// a WebSocket that streams live events, and the embedded web UI.
package api

import (
	"encoding/json"
	"sync"

	"github.com/nqdoan22/netlens/internal/engine"
)

// subBuffer is how many messages a browser may fall behind before it is cut
// off. It reconnects and receives a fresh snapshot, so nothing is lost for good.
const subBuffer = 512

// Subscriber receives encoded messages from a Hub.
type Subscriber struct {
	C chan []byte
}

// Hub fans engine events out to connected browsers. All methods are safe for
// concurrent use; Publish and Tick never block on a slow browser.
type Hub struct {
	mu   sync.Mutex
	subs map[*Subscriber]struct{}
	last []byte // most recent "tick" message, sent first to new subscribers
}

// NewHub returns an empty hub.
func NewHub() *Hub { return &Hub{subs: make(map[*Subscriber]struct{})} }

// Subscribe registers a browser. It returns the subscriber and the latest tick
// (nil before the first one). Call Unsubscribe when done.
func (h *Hub) Subscribe() (*Subscriber, []byte) {
	s := &Subscriber{C: make(chan []byte, subBuffer)}
	h.mu.Lock()
	h.subs[s] = struct{}{}
	last := h.last
	h.mu.Unlock()
	return s, last
}

// Unsubscribe removes s.
func (h *Hub) Unsubscribe(s *Subscriber) {
	h.mu.Lock()
	delete(h.subs, s)
	h.mu.Unlock()
}

// Clients returns the number of connected browsers.
func (h *Hub) Clients() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

// Publish forwards one engine event to the browsers. Local chatter is not
// forwarded: the dashboard is about destinations, not the hotspot's own DNS.
func (h *Hub) Publish(ev engine.Event) {
	if ev.Flow != nil && ev.Flow.IsLocalChatter() {
		return
	}
	h.mu.Lock()
	n := len(h.subs)
	h.mu.Unlock()
	if n == 0 {
		return
	}
	h.broadcast(ev, false)
}

// tick is the periodic state message: everything that is open right now.
type tick struct {
	Kind string `json:"event"`
	engine.Snapshot
}

// Tick publishes the engine's current state, replacing what new subscribers
// see first. Call it about once a second from the goroutine that owns the engine.
func (h *Hub) Tick(s engine.Snapshot) {
	h.broadcast(tick{Kind: "tick", Snapshot: s}, true)
}

func (h *Hub) broadcast(v any, remember bool) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if remember {
		h.last = b
	}
	for s := range h.subs {
		select {
		case s.C <- b:
		default:
			// Too slow: drop the subscriber. Closing C tells its writer to hang up.
			delete(h.subs, s)
			close(s.C)
		}
	}
}
