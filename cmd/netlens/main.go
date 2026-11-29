// Command netlens watches the traffic of devices connected to a monitored
// network (typically a Windows Mobile Hotspot) and reports, per device, which
// hosts they talk to, over which protocol, and how much data they exchange.
//
// It prints to the terminal and, unless disabled, stores history in SQLite and
// serves a live dashboard on http://localhost:8080.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gopacket/gopacket"

	"github.com/nqdoan22/netlens/internal/api"
	"github.com/nqdoan22/netlens/internal/capture"
	"github.com/nqdoan22/netlens/internal/engine"
	"github.com/nqdoan22/netlens/internal/output"
	"github.com/nqdoan22/netlens/internal/store"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "netlens:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		iface    = flag.String("i", "auto", `interface to capture from: a name or description from -list, or "auto" for the Windows Mobile Hotspot adapter`)
		file     = flag.String("r", "", "read packets from a pcap/pcapng file instead of capturing live")
		list     = flag.Bool("list", false, "list capturable interfaces and exit")
		web      = flag.String("web", "127.0.0.1:8080", `dashboard address; "" turns the dashboard off. With -r the dashboard starts only if -web is given`)
		dbPath   = flag.String("db", "", "history database file (default: NetLens/netlens.db in your user config folder; in memory with -r)")
		retain   = flag.Int("retain-days", 30, "delete stored history older than this many days (0 keeps everything)")
		quiet    = flag.Bool("q", false, "no terminal output (use with the dashboard)")
		jsonOut  = flag.Bool("json", false, "print events as JSON Lines")
		verbose  = flag.Bool("v", false, "show everything: every connection, DNS lookups and local service traffic (mDNS, DHCP, multicast)")
		device   = flag.String("device", "", "only print this device (substring of its name, IP or MAC)")
		host     = flag.String("host", "", "only print destinations whose host name or IP contains this text")
		showDNS  = flag.Bool("dns", false, "also print DNS lookups (hidden by default)")
		minBytes = flag.Uint64("min-bytes", 10240, "hide the CLOSE line of connections that moved fewer bytes than this (0 shows all)")
		gateway  = flag.String("gateway", "", "address of this machine on the monitored network, not reported as a device (default: the capture interface's IPv4 address, or 192.168.137.1 for files)")
		showVers = flag.Bool("version", false, "print the version and exit")
	)
	flag.Usage = usage
	flag.Parse()

	switch {
	case *showVers:
		fmt.Println("netlens", version)
		return nil
	case *list:
		return listInterfaces()
	}
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	replay := *file != ""
	src, gw, desc, err := openSource(*file, *iface)
	if err != nil {
		return err
	}
	defer src.Close()
	switch {
	case *gateway != "":
		if gw, err = netip.ParseAddr(*gateway); err != nil {
			return fmt.Errorf("-gateway: %w", err)
		}
	case !gw.IsValid():
		gw = capture.HotspotGateway // capture files are usually recorded on the hotspot
	}

	// ---- storage and dashboard ----
	webOn := *web != "" && (!replay || set["web"])
	var (
		st  *store.Store
		hub *api.Hub
		srv *api.Server
		ln  net.Listener
	)
	if webOn || set["db"] {
		path := *dbPath
		switch {
		case path == "" && replay:
			path = ":memory:"
		case path == "":
			if path, err = defaultDBPath(); err != nil {
				return err
			}
		}
		if path != ":memory:" {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return fmt.Errorf("creating the database folder: %w", err)
			}
		}
		if st, err = store.Open(path); err != nil {
			return err
		}
		defer st.Close()
		if path == ":memory:" {
			fmt.Fprintln(os.Stderr, "History is kept in memory only (it is lost when netlens exits).")
		} else {
			fmt.Fprintf(os.Stderr, "History: %s\n", path)
			if *retain > 0 {
				go purgeLoop(ctx, st, time.Duration(*retain)*24*time.Hour)
			}
		}
	}
	if webOn {
		if ln, err = api.Listen(*web); err != nil {
			return err
		}
		hub = api.NewHub()
		mode, storage := "live", "file"
		if replay {
			mode = "replay"
		}
		if st != nil && *dbPath == "" && replay {
			storage = "memory"
		}
		srv = api.New(api.Config{
			Store: st, Hub: hub,
			Info: api.Info{Version: version, Mode: mode, Interface: desc, Storage: storage, Started: time.Now()},
		}, ln)
		announceDashboard(ln.Addr())
	}

	// ---- event sinks ----
	var out io.Writer = os.Stdout
	flush := func() error { return nil }
	if replay { // reading a file: buffer output, nobody is watching it live
		bw := bufio.NewWriterSize(os.Stdout, 64<<10)
		out, flush = bw, bw.Flush
	}
	var (
		terminal func(engine.Event)
		text     *output.Text
	)
	switch {
	case *quiet:
	case *jsonOut:
		terminal = output.NewJSON(out).Write
	default:
		text = output.NewText(out, output.Options{
			Verbose: *verbose, Compact: !*verbose, ShowDNS: *showDNS, MinBytes: *minBytes,
		})
		terminal = text.Write
	}
	// The filters narrow what is printed; the dashboard and database always see everything.
	if filter := (output.Filter{Device: *device, Host: *host}); filter.Active() && terminal != nil {
		printTo := terminal
		terminal = func(ev engine.Event) {
			if filter.Match(ev) {
				printTo(ev)
			}
		}
	}
	emit := func(ev engine.Event) {
		if terminal != nil {
			terminal(ev)
		}
		if st != nil {
			st.Enqueue(ev)
		}
		if hub != nil {
			hub.Publish(ev)
		}
	}

	eng := engine.New(src.LinkType(), engine.Options{Gateway: gw}, emit)
	var serverDone sync.WaitGroup
	if srv != nil {
		serverDone.Add(1)
		go func() {
			defer serverDone.Done()
			if err := srv.Serve(ctx, ln); err != nil {
				fmt.Fprintln(os.Stderr, "netlens: dashboard stopped:", err)
			}
		}()
	}

	start := time.Now()
	err = pump(ctx, src, eng, !replay, func(now time.Time) {
		eng.Tick(now)
		if hub != nil {
			hub.Tick(eng.Snapshot())
		}
	})
	eng.Close()
	if text != nil {
		text.PrintTop(10)
	}
	if ferr := flush(); err == nil {
		err = ferr
	}
	printSummary(eng.Stats(), src, time.Since(start))

	if replay && srv != nil && err == nil && ctx.Err() == nil {
		st.Flush()
		hub.Tick(eng.Snapshot())
		fmt.Fprintln(os.Stderr, "Replay finished. The dashboard keeps running; press Ctrl+C to quit.")
		<-ctx.Done()
	}
	stop()
	serverDone.Wait()
	return err
}

func usage() {
	fmt.Fprint(os.Stderr, `NetLens: see which hosts the devices on your network talk to.

Usage:
  netlens                                      capture on the Windows hotspot; dashboard at http://localhost:8080
  netlens -q                                   same, without terminal output
  netlens -web ""                              terminal only, no dashboard or history
  netlens -device iphone -host instagram       only print one device and/or destination
  netlens -r capture.pcapng                    analyze a capture file in the terminal
  netlens -r capture.pcapng -web 127.0.0.1:8080   ...and explore it in the dashboard
  netlens -list                                list interfaces

Flags:
`)
	flag.PrintDefaults()
}

func listInterfaces() error {
	ifaces, err := capture.ListInterfaces()
	if err != nil {
		return err
	}
	hotspot, hasHotspot := capture.FindHotspot(ifaces)
	for _, i := range ifaces {
		mark := "  "
		if hasHotspot && i.Name == hotspot.Name {
			mark = "* "
		}
		addrs := make([]string, len(i.Addrs))
		for k, a := range i.Addrs {
			addrs[k] = a.String()
		}
		fmt.Printf("%s%s\n    %s\n    %s\n", mark, i.Name, i.Description, strings.Join(addrs, ", "))
	}
	if hasHotspot {
		fmt.Println("\n* Windows Mobile Hotspot adapter: used by -i auto")
	} else {
		fmt.Println("\nNo Windows Mobile Hotspot adapter found (turn on Mobile hotspot to use -i auto).")
	}
	return nil
}

// openSource opens the capture file or live interface. It returns the address of
// this machine on the captured network (if known) and a description of the source.
func openSource(file, iface string) (capture.Source, netip.Addr, string, error) {
	if file != "" {
		src, err := capture.OpenFile(file)
		return src, netip.Addr{}, filepath.Base(file), err
	}
	ifaces, err := capture.ListInterfaces()
	if err != nil {
		return nil, netip.Addr{}, "", err
	}
	var target capture.Interface
	if iface == "auto" {
		var ok bool
		if target, ok = capture.FindHotspot(ifaces); !ok {
			return nil, netip.Addr{}, "", errors.New("no Windows Mobile Hotspot adapter found: turn on Settings > Network & internet > Mobile hotspot, or pick an interface with -i (see -list)")
		}
	} else if target, err = capture.Find(ifaces, iface); err != nil {
		return nil, netip.Addr{}, "", err
	}
	src, err := capture.OpenLive(target.Name)
	if err != nil {
		return nil, netip.Addr{}, "", err
	}
	gw, _ := target.IPv4()
	desc := target.Description
	if desc == "" {
		desc = target.Name
	}
	fmt.Fprintf(os.Stderr, "Capturing on %s (%s). Press Ctrl+C to stop.\n", desc, target.Name)
	return src, gw, desc, nil
}

func defaultDBPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("finding a place for the history database (%w): pass -db <file>", err)
	}
	return filepath.Join(dir, "NetLens", "netlens.db"), nil
}

// announceDashboard prints the dashboard URL, and warns when it is reachable
// from other machines: the dashboard has no login.
func announceDashboard(addr net.Addr) {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "Dashboard: http://%s\n", addr)
		return
	}
	if ap.Addr().IsLoopback() {
		fmt.Fprintf(os.Stderr, "Dashboard: http://localhost:%d\n", ap.Port())
		return
	}
	fmt.Fprintf(os.Stderr, "Dashboard: http://%s\n", ap)
	fmt.Fprintln(os.Stderr, "WARNING: the dashboard has no login. Anyone who can reach that address can see your devices' traffic.")
}

// purgeLoop deletes history older than keep, now and then hourly.
func purgeLoop(ctx context.Context, st *store.Store, keep time.Duration) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if _, err := st.Purge(ctx, time.Now().Add(-keep)); err != nil && ctx.Err() == nil {
			fmt.Fprintln(os.Stderr, "netlens: purging old history:", err)
		}
		select {
		case <-t.C:
		case <-ctx.Done():
			return
		}
	}
}

type frame struct {
	data []byte
	ci   gopacket.CaptureInfo
}

// pump reads frames on one goroutine and analyzes them on the caller's, so a
// slow consumer (e.g. a terminal) does not stall the capture driver's buffer.
// For live captures onTick runs once a second on the analysis goroutine.
func pump(ctx context.Context, src capture.Source, eng *engine.Engine, live bool, onTick func(time.Time)) error {
	frames := make(chan frame, 8192)
	readErr := make(chan error, 1)
	go func() {
		var err error
		defer func() {
			readErr <- err // sent before close so the consumer always receives it
			close(frames)
		}()
		for ctx.Err() == nil {
			var fr frame
			fr.data, fr.ci, err = src.ReadPacket()
			switch {
			case errors.Is(err, capture.ErrTimeout):
				err = nil
				continue
			case errors.Is(err, io.EOF):
				err = nil
				return
			case err != nil:
				return
			}
			select {
			case frames <- fr:
			case <-ctx.Done():
				return
			}
		}
	}()

	var tick <-chan time.Time
	if live {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case fr, ok := <-frames:
			if !ok {
				return <-readErr
			}
			eng.Process(fr.data, fr.ci)
		case now := <-tick:
			onTick(now)
		}
	}
}

func printSummary(s engine.Stats, src capture.Source, elapsed time.Duration) {
	fmt.Fprintf(os.Stderr, "\n%d packets (%s), %d flows, %d DNS responses, %d devices in %s",
		s.Packets, output.Bytes(s.Bytes), s.Flows, s.DNSResponses, s.Devices, elapsed.Round(time.Millisecond))
	if dropped, ok := src.Dropped(); ok {
		fmt.Fprintf(os.Stderr, ", %d dropped by capture", dropped)
	}
	if s.DecodeErrors > 0 {
		fmt.Fprintf(os.Stderr, ", %d undecodable", s.DecodeErrors)
	}
	fmt.Fprintln(os.Stderr)
}
