// Package output renders engine events for a terminal (human-readable lines)
// or for other programs (JSON Lines).
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/nqdoan22/netlens/internal/engine"
)

// JSON writes one JSON object per event.
type JSON struct {
	enc *json.Encoder
}

// NewJSON returns a JSON Lines writer.
func NewJSON(w io.Writer) *JSON { return &JSON{enc: json.NewEncoder(w)} }

// Write emits ev as one line of JSON.
func (j *JSON) Write(ev engine.Event) { _ = j.enc.Encode(ev) }

// Options controls how much Text prints.
type Options struct {
	// Verbose shows everything, including local service chatter (DNS flows,
	// mDNS, DHCP, SSDP, multicast/broadcast).
	Verbose bool
	// Compact reduces repetition for interactive use: an OPEN line is printed
	// only the first time a device connects to a destination, DNS lookups are
	// hidden unless ShowDNS is set, and CLOSE lines are printed only for flows
	// that moved at least MinBytes.
	Compact  bool
	ShowDNS  bool
	MinBytes uint64
}

// Text prints events as aligned, human-readable lines:
//
//	14:02:11.532  DNS    Demo-iPhone       www.example.com A -> 203.0.113.10
//	14:02:11.540  OPEN   Demo-iPhone    -> www.example.com  [203.0.113.10:443 TCP tls h2]
//	14:02:13.910  CLOSE  Demo-iPhone    -> www.example.com  2.4s  out 1.9 KB  in 48.3 KB  (fin)
//
// Unless Options.Verbose is set, local service chatter is hidden.
type Text struct {
	w    io.Writer
	opts Options

	opened  map[uint64]string // flow ID -> host used in its OPEN line (printed or not)
	printed map[uint64]bool   // flows whose OPEN line was printed
	seen    map[string]bool   // "device|destination" pairs already announced (Compact)
	totals  map[string]*total // per device and destination, for PrintTop
}

type total struct {
	device, dest string
	flows        int
	out, in      uint64
}

// NewText returns a text printer.
func NewText(w io.Writer, opts Options) *Text {
	return &Text{
		w: w, opts: opts,
		opened:  make(map[uint64]string),
		printed: make(map[uint64]bool),
		seen:    make(map[string]bool),
		totals:  make(map[string]*total),
	}
}

// Write prints ev.
func (t *Text) Write(ev engine.Event) {
	ts := ev.Time.Local().Format("15:04:05.000")
	switch ev.Kind {
	case engine.KindDevice:
		d := ev.Device
		fmt.Fprintf(t.w, "%s  DEVICE %-16s %s %s\n", ts, d.Label, d.IP, d.MAC)

	case engine.KindDNS:
		if t.opts.Compact && !t.opts.ShowDNS {
			return
		}
		d := ev.DNS
		answers := strings.Join(d.Answers, ", ")
		if answers == "" {
			answers = d.RCode
		}
		fmt.Fprintf(t.w, "%s  DNS    %-16s    %s %s -> %s\n", ts, d.Device, d.Name, d.Type, answers)

	case engine.KindFlowStart:
		f := ev.Flow
		// TCP flows wait for classification (TLS/HTTP) so the line can say more.
		if f.Proto != "TCP" && t.visible(f) {
			t.open(ts, f)
		}

	case engine.KindFlowUpdate:
		f := ev.Flow
		if !t.visible(f) {
			return
		}
		shown, ok := t.opened[f.ID]
		switch {
		case !ok:
			t.open(ts, f)
		case f.Host != "" && f.Host != shown:
			t.opened[f.ID] = f.Host
			if t.printed[f.ID] {
				fmt.Fprintf(t.w, "%s  HOST   %-16s -> %s (from %s)\n", ts, f.Device, f.Host, f.HostSource)
			}
		}

	case engine.KindFlowEnd:
		f := ev.Flow
		if !t.visible(f) {
			return
		}
		if _, ok := t.opened[f.ID]; !ok {
			t.open(ts, f)
		}
		delete(t.opened, f.ID)
		delete(t.printed, f.ID)
		t.account(f)
		if t.opts.Compact && f.BytesOut+f.BytesIn < t.opts.MinBytes {
			return
		}
		fmt.Fprintf(t.w, "%s  CLOSE  %-16s -> %s  %s  out %s  in %s  (%s)\n",
			ts, f.Device, dest(f), dur(f.DurationMs), Bytes(f.BytesOut), Bytes(f.BytesIn), f.Reason)
	}
}

func (t *Text) open(ts string, f *engine.FlowInfo) {
	t.opened[f.ID] = f.Host
	if t.opts.Compact {
		key := f.Device + "|" + dest(f)
		if t.seen[key] {
			return
		}
		t.seen[key] = true
	}
	t.printed[f.ID] = true
	detail := []string{f.Server, f.Proto}
	if f.App != "" {
		detail = append(detail, f.App)
	}
	detail = append(detail, f.ALPN...)
	if f.ECH {
		detail = append(detail, "ECH")
	}
	fmt.Fprintf(t.w, "%s  OPEN   %-16s -> %s  [%s]\n", ts, f.Device, dest(f), strings.Join(detail, " "))
}

func (t *Text) account(f *engine.FlowInfo) {
	key := f.Device + "|" + dest(f)
	tot := t.totals[key]
	if tot == nil {
		tot = &total{device: f.Device, dest: dest(f)}
		t.totals[key] = tot
	}
	tot.flows++
	tot.out += f.BytesOut
	tot.in += f.BytesIn
}

// PrintTop prints the n destinations that moved the most data, per device.
// Call it after the capture ended, so all flows have been accounted.
func (t *Text) PrintTop(n int) {
	if len(t.totals) == 0 {
		return
	}
	all := make([]*total, 0, len(t.totals))
	for _, tot := range t.totals {
		all = append(all, tot)
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i].out+all[i].in, all[j].out+all[j].in
		if a != b {
			return a > b
		}
		return all[i].dest < all[j].dest
	})
	if len(all) > n {
		all = all[:n]
	}
	fmt.Fprintf(t.w, "\nTop destinations by traffic:\n")
	for _, tot := range all {
		fmt.Fprintf(t.w, "  %-16s %-40s %4d flows  out %-10s in %s\n",
			tot.device, tot.dest, tot.flows, Bytes(tot.out), Bytes(tot.in))
	}
}

func (t *Text) visible(f *engine.FlowInfo) bool {
	if t.opts.Verbose {
		return true
	}
	switch f.App {
	case "dns", "mdns", "dhcp", "ssdp", "llmnr", "netbios":
		return false
	}
	srv := f.ServerAddr()
	if srv.IsMulticast() || srv.IsUnspecified() || srv == broadcast {
		return false
	}
	return true
}

func dest(f *engine.FlowInfo) string {
	if f.Host != "" {
		return f.Host
	}
	return f.ServerAddr().String()
}

func dur(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.1fs", float64(ms)/1000)
}

// Bytes formats a byte count with binary units.
func Bytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}
