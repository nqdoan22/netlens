package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"github.com/nqdoan22/netlens/internal/capture"
	"github.com/nqdoan22/netlens/internal/engine"
	"github.com/nqdoan22/netlens/internal/pcapgen"
)

// loadSample runs the synthetic session through the engine into s.
func loadSample(t testing.TB, s *Store) {
	t.Helper()
	e := engine.New(layers.LinkTypeEthernet, engine.Options{Gateway: capture.HotspotGateway}, s.Enqueue)
	for _, f := range pcapgen.Sample().Frames {
		e.Process(f.Data, gopacket.CaptureInfo{Timestamp: f.Time, CaptureLength: len(f.Data), Length: len(f.Data)})
	}
	e.Close()
	s.Flush()
}

func open(t testing.TB, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSampleSessionQueries(t *testing.T) {
	s := open(t, ":memory:")
	loadSample(t, s)
	ctx := context.Background()

	c, err := s.Counts(ctx)
	if err != nil || c.Devices != 2 || c.Flows != 7 || c.DNS != 6 || c.Dropped != 0 {
		t.Fatalf("counts = %+v, %v; want 2 devices, 7 flows, 6 DNS", c, err)
	}

	devs, err := s.Devices(ctx, Range{})
	if err != nil || len(devs) != 2 {
		t.Fatalf("devices = %+v, %v", devs, err)
	}
	byLabel := map[string]DeviceRow{}
	for _, d := range devs {
		byLabel[d.Label] = d
	}
	phone, laptop := byLabel["Demo-iPhone"], byLabel["Demo-Laptop"]
	if phone.Flows != 6 || laptop.Flows != 1 || phone.MAC == "" {
		t.Errorf("phone = %+v, laptop = %+v", phone, laptop)
	}
	if phone.BytesIn < 70000 {
		t.Errorf("phone downloaded %d bytes, want > 70000", phone.BytesIn)
	}

	top, err := s.TopDests(ctx, Range{}, "", 3)
	if err != nil || len(top) != 3 {
		t.Fatalf("top = %+v, %v", top, err)
	}
	if top[0].Dest != "www.example.com" || top[1].Dest != "video.example.com" {
		t.Errorf("top order = %s, %s", top[0].Dest, top[1].Dest)
	}
	laptopTop, _ := s.TopDests(ctx, Range{}, laptop.IP, 10)
	if len(laptopTop) != 1 || laptopTop[0].Dest != "updates.example.com" {
		t.Errorf("laptop top = %+v", laptopTop)
	}

	flows, err := s.Flows(ctx, FlowQuery{Host: "EXAMPLE.org", Limit: 10})
	if err != nil || len(flows) != 1 || flows[0].Host != "tracker.example.org" {
		t.Fatalf("flows = %+v, %v", flows, err)
	}
	if f := flows[0]; f.App != "tls" || f.HostSource != "sni" || len(f.ALPN) != 1 || f.ALPN[0] != "http/1.1" || f.BytesOut <= f.BytesIn {
		t.Errorf("flow = %+v", f)
	}

	dns, err := s.DNS(ctx, Range{}, phone.IP, "video", 10)
	if err != nil || len(dns) != 1 || dns[0].Answers[0] != "198.51.100.30" {
		t.Errorf("dns = %+v, %v", dns, err)
	}

	pts, err := s.Timeline(ctx, Range{}, "", time.Second)
	if err != nil || len(pts) < 2 {
		t.Fatalf("timeline = %+v, %v", pts, err)
	}
	var in int64
	for _, p := range pts {
		in += p.In
	}
	if want := phone.BytesIn + laptop.BytesIn; in != want {
		t.Errorf("timeline sums %d bytes in, devices sum %d", in, want)
	}
}

func TestRangeAndPurge(t *testing.T) {
	s := open(t, ":memory:")
	loadSample(t, s)
	ctx := context.Background()

	// The session spans ~4 s from SampleStart: restrict to its first two seconds.
	r := Range{From: pcapgen.SampleStart, To: pcapgen.SampleStart.Add(2500 * time.Millisecond)}
	flows, _ := s.Flows(ctx, FlowQuery{Range: r, Limit: 100})
	if len(flows) == 0 || len(flows) >= 7 {
		t.Errorf("%d flows in the first 2.5 s, want some but not all", len(flows))
	}

	n, err := s.Purge(ctx, pcapgen.SampleStart.Add(time.Hour))
	if err != nil || n != 13 { // 7 flows + 6 DNS
		t.Errorf("Purge removed %d rows, %v; want 13", n, err)
	}
	if c, _ := s.Counts(ctx); c.Flows != 0 || c.DNS != 0 || c.Devices != 2 {
		t.Errorf("after purge: %+v (devices are kept)", c)
	}
}

func TestPersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub dir", "netlens.db")
	// SQLite does not create directories; the caller (main) does.
	if _, err := Open(path); err == nil {
		t.Fatal("opening a database in a missing directory should fail")
	}
	path = filepath.Join(t.TempDir(), "netlens.db")

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	loadSample(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2 := open(t, path)
	if c, err := s2.Counts(context.Background()); err != nil || c.Flows != 7 {
		t.Errorf("after reopen: %+v, %v", c, err)
	}
}

func TestLikeWildcardsAreLiteral(t *testing.T) {
	s := open(t, ":memory:")
	loadSample(t, s)
	for _, q := range []string{"%", "_", `\`} {
		flows, err := s.Flows(context.Background(), FlowQuery{Host: q, Limit: 10})
		if err != nil || len(flows) != 0 {
			t.Errorf("Host %q matched %d flows (%v), want none", q, len(flows), err)
		}
	}
}

func TestEnqueueDropsWhenFull(t *testing.T) {
	defer func(n int) { queueSize = n }(queueSize)
	queueSize = 8
	s := open(t, ":memory:")
	// Enqueue far faster than the writer can commit, so the queue overflows.
	const total = 5000
	ev := engine.Event{Kind: engine.KindDNS, Time: time.Now(), DNS: &engine.DNSInfo{Client: "192.168.137.2", Device: "x", Name: "a.example.com", Type: "A"}}
	for i := 0; i < total; i++ {
		s.Enqueue(ev)
	}
	s.Flush()
	c, _ := s.Counts(context.Background())
	if c.DNS+c.Dropped != total {
		t.Errorf("stored %d + dropped %d != %d enqueued", c.DNS, c.Dropped, total)
	}
	if c.DNS == 0 || c.Dropped == 0 {
		t.Errorf("stored %d, dropped %d: want both non-zero with a queue of 8", c.DNS, c.Dropped)
	}
}

func TestEnqueueAfterCloseIsSafe(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s.Enqueue(engine.Event{Kind: engine.KindDNS, DNS: &engine.DNSInfo{}})
	s.Flush()
	if err := s.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}
