package output

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/nqdoan22/netlens/internal/engine"
)

func TestBytes(t *testing.T) {
	for n, want := range map[uint64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KB", 46648: "45.6 KB", 5 << 20: "5.0 MB"} {
		if got := Bytes(n); got != want {
			t.Errorf("Bytes(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestTextHidesLocalChatterUnlessVerbose(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mdns := &engine.FlowInfo{ID: 1, Device: "Demo-iPhone", Proto: "UDP", App: "mdns", Server: "224.0.0.251:5353"}
	web := &engine.FlowInfo{ID: 2, Device: "Demo-iPhone", Proto: "TCP", App: "tls", Host: "www.example.com", Server: "203.0.113.10:443"}
	events := []engine.Event{
		{Kind: engine.KindFlowStart, Time: at, Flow: mdns},
		{Kind: engine.KindFlowStart, Time: at, Flow: web},
		{Kind: engine.KindFlowUpdate, Time: at, Flow: web},
		{Kind: engine.KindFlowEnd, Time: at, Flow: web},
	}

	for _, verbose := range []bool{false, true} {
		var buf bytes.Buffer
		p := NewText(&buf, Options{Verbose: verbose})
		for _, ev := range events {
			p.Write(ev)
		}
		out := buf.String()
		if strings.Contains(out, "224.0.0.251") != verbose {
			t.Errorf("verbose=%v: mDNS shown = %v\n%s", verbose, !verbose, out)
		}
		if strings.Count(out, "OPEN") != 1+boolInt(verbose) || !strings.Contains(out, "CLOSE  Demo-iPhone      -> www.example.com") {
			t.Errorf("verbose=%v: unexpected output:\n%s", verbose, out)
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func flowEvents(id uint64, host string, in, out uint64) []engine.Event {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f := &engine.FlowInfo{ID: id, Device: "Demo-iPhone", Proto: "TCP", App: "tls", Host: host,
		Server: "203.0.113.10:443", BytesIn: in, BytesOut: out, Reason: "fin"}
	return []engine.Event{
		{Kind: engine.KindFlowUpdate, Time: at, Flow: f},
		{Kind: engine.KindFlowEnd, Time: at, Flow: f},
	}
}

func TestCompactAnnouncesEachDestinationOnce(t *testing.T) {
	var events []engine.Event
	for id := uint64(1); id <= 5; id++ { // five connections to the same host
		events = append(events, flowEvents(id, "api.example.com", 500, 100)...)
	}
	events = append(events, flowEvents(6, "big.example.com", 5<<20, 1<<10)...)
	events = append(events, engine.Event{Kind: engine.KindDNS, Time: time.Now(),
		DNS: &engine.DNSInfo{Device: "Demo-iPhone", Name: "api.example.com", Type: "A"}})

	var buf bytes.Buffer
	p := NewText(&buf, Options{Compact: true, MinBytes: 10 << 10})
	for _, ev := range events {
		p.Write(ev)
	}
	out := buf.String()
	if n := strings.Count(out, "OPEN   Demo-iPhone      -> api.example.com"); n != 1 {
		t.Errorf("api.example.com announced %d times, want 1:\n%s", n, out)
	}
	if strings.Contains(out, "DNS ") {
		t.Errorf("DNS line printed in compact mode:\n%s", out)
	}
	if strings.Contains(out, "CLOSE  Demo-iPhone      -> api.example.com") {
		t.Errorf("small flow was closed loudly:\n%s", out)
	}
	if !strings.Contains(out, "CLOSE  Demo-iPhone      -> big.example.com") {
		t.Errorf("large flow has no CLOSE line:\n%s", out)
	}

	buf.Reset()
	p.PrintTop(10)
	top := buf.String()
	if i, j := strings.Index(top, "big.example.com"), strings.Index(top, "api.example.com"); i < 0 || j < 0 || i > j {
		t.Errorf("top list should rank big.example.com first:\n%s", top)
	}
	if !strings.Contains(top, "5 flows") {
		t.Errorf("top list should count 5 flows to api.example.com:\n%s", top)
	}
}

func TestFilter(t *testing.T) {
	flow := engine.Event{Kind: engine.KindFlowEnd, Flow: &engine.FlowInfo{
		Device: "Demo-iPhone", Client: "192.168.137.45:50001", Host: "graph.Instagram.com", Server: "157.240.1.1:443"}}
	dns := engine.Event{Kind: engine.KindDNS, DNS: &engine.DNSInfo{Device: "Demo-Laptop", Client: "192.168.137.60", Name: "updates.example.com"}}
	dev := engine.Event{Kind: engine.KindDevice, Device: &engine.DeviceInfo{Label: "Demo-iPhone", IP: "192.168.137.45", MAC: "02:00:00:00:00:45"}}

	tests := []struct {
		f    Filter
		ev   engine.Event
		want bool
	}{
		{Filter{}, flow, true},
		{Filter{Device: "iphone"}, flow, true},
		{Filter{Device: "137.45"}, flow, true},
		{Filter{Device: "laptop"}, flow, false},
		{Filter{Host: "INSTAGRAM"}, flow, true},
		{Filter{Host: "157.240"}, flow, true},
		{Filter{Host: "tiktok"}, flow, false},
		{Filter{Device: "laptop", Host: "updates"}, dns, true},
		{Filter{Device: "iphone", Host: "updates"}, dns, false},
		{Filter{Device: "iphone", Host: "tiktok"}, dev, true}, // Host never hides a device
		{Filter{Device: "laptop"}, dev, false},
	}
	for i, tt := range tests {
		if got := tt.f.Match(tt.ev); got != tt.want {
			t.Errorf("case %d: %+v on %s = %v, want %v", i, tt.f, tt.ev.Kind, got, tt.want)
		}
	}
}
