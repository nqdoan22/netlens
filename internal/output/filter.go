package output

import (
	"strings"

	"github.com/nqdoan22/netlens/internal/engine"
)

// Filter selects the events about one device and/or hosts matching a substring.
// Matching is case-insensitive. The zero Filter matches everything.
type Filter struct {
	Device string // matches the device name, IP address or MAC
	Host   string // matches the destination host name or IP address
}

// Active reports whether the filter restricts anything.
func (f Filter) Active() bool { return f.Device != "" || f.Host != "" }

// Match reports whether ev passes the filter. Device events are not restricted
// by Host, and a Device filter applies to every event kind.
func (f Filter) Match(ev engine.Event) bool {
	switch ev.Kind {
	case engine.KindDevice:
		d := ev.Device
		return contains(f.Device, d.Label, d.IP, d.MAC)
	case engine.KindDNS:
		d := ev.DNS
		return contains(f.Device, d.Device, d.Client) && contains(f.Host, d.Name)
	default:
		fl := ev.Flow
		return contains(f.Device, fl.Device, fl.Client) && contains(f.Host, fl.Host, fl.Server)
	}
}

// contains reports whether want is empty or a substring of any candidate.
func contains(want string, candidates ...string) bool {
	if want == "" {
		return true
	}
	want = strings.ToLower(want)
	for _, c := range candidates {
		if strings.Contains(strings.ToLower(c), want) {
			return true
		}
	}
	return false
}
