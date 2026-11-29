package store

import (
	"context"
	"strings"
	"time"
)

// Range restricts queries to a time window. Zero values mean unbounded.
type Range struct {
	From, To time.Time
}

// where returns SQL conditions on the column col and their arguments.
func (r Range) where(col string) (conds []string, args []any) {
	if !r.From.IsZero() {
		conds, args = append(conds, col+" >= ?"), append(args, r.From.UnixMilli())
	}
	if !r.To.IsZero() {
		conds, args = append(conds, col+" < ?"), append(args, r.To.UnixMilli())
	}
	return
}

// DeviceRow is a device with its traffic totals in the queried range.
type DeviceRow struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Hostname  string `json:"hostname"`
	Label     string `json:"label"`
	FirstSeen int64  `json:"first_seen_ms"`
	LastSeen  int64  `json:"last_seen_ms"`
	Flows     int64  `json:"flows"`
	BytesOut  int64  `json:"bytes_out"`
	BytesIn   int64  `json:"bytes_in"`
}

// Devices lists devices, most recently seen first, with traffic totals for r.
func (s *Store) Devices(ctx context.Context, r Range) ([]DeviceRow, error) {
	conds, args := r.where("f.end_ms")
	on := "f.device_ip = d.ip"
	if len(conds) > 0 {
		on += " AND " + strings.Join(conds, " AND ")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.ip, d.mac, d.hostname, d.first_seen_ms, d.last_seen_ms,
		       COUNT(f.id), COALESCE(SUM(f.bytes_out), 0), COALESCE(SUM(f.bytes_in), 0)
		FROM devices d LEFT JOIN flows f ON `+on+`
		GROUP BY d.ip ORDER BY d.last_seen_ms DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DeviceRow{}
	for rows.Next() {
		var d DeviceRow
		if err := rows.Scan(&d.IP, &d.MAC, &d.Hostname, &d.FirstSeen, &d.LastSeen, &d.Flows, &d.BytesOut, &d.BytesIn); err != nil {
			return nil, err
		}
		d.Label = d.Hostname
		if d.Label == "" {
			d.Label = d.IP
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DestRow is the traffic a device (or all devices) exchanged with one destination.
type DestRow struct {
	Dest     string `json:"dest"` // host name, or IP when no name is known
	Flows    int64  `json:"flows"`
	BytesOut int64  `json:"bytes_out"`
	BytesIn  int64  `json:"bytes_in"`
	LastSeen int64  `json:"last_seen_ms"`
	Apps     string `json:"apps"` // comma-separated protocols seen, e.g. "tls,quic"
}

// TopDests returns the destinations with the most traffic. An empty deviceIP
// means all devices.
func (s *Store) TopDests(ctx context.Context, r Range, deviceIP string, limit int) ([]DestRow, error) {
	conds, args := r.where("end_ms")
	if deviceIP != "" {
		conds, args = append(conds, "device_ip = ?"), append(args, deviceIP)
	}
	q := `SELECT dest, COUNT(*), SUM(bytes_out), SUM(bytes_in), MAX(end_ms),
	             COALESCE(group_concat(DISTINCT NULLIF(app, '')), '')
	      FROM flows` + whereClause(conds) + `
	      GROUP BY dest ORDER BY SUM(bytes_out) + SUM(bytes_in) DESC, dest LIMIT ?`
	rows, err := s.db.QueryContext(ctx, q, append(args, clamp(limit, 1, 1000))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DestRow{}
	for rows.Next() {
		var d DestRow
		if err := rows.Scan(&d.Dest, &d.Flows, &d.BytesOut, &d.BytesIn, &d.LastSeen, &d.Apps); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// FlowRow is one finished connection.
type FlowRow struct {
	ID         int64    `json:"id"`
	Start      int64    `json:"start_ms"`
	End        int64    `json:"end_ms"`
	DeviceIP   string   `json:"device_ip"`
	Device     string   `json:"device"`
	Proto      string   `json:"proto"`
	App        string   `json:"app"`
	Host       string   `json:"host"`
	HostSource string   `json:"host_source"`
	Dest       string   `json:"dest"`
	Server     string   `json:"server"`
	ALPN       []string `json:"alpn"`
	ECH        bool     `json:"ech"`
	PktsOut    int64    `json:"pkts_out"`
	PktsIn     int64    `json:"pkts_in"`
	BytesOut   int64    `json:"bytes_out"`
	BytesIn    int64    `json:"bytes_in"`
	Reason     string   `json:"reason"`
}

// FlowQuery filters Flows.
type FlowQuery struct {
	Range    Range
	DeviceIP string
	Host     string // substring of the destination (host name or IP)
	Limit    int
	Offset   int
}

// Flows returns finished connections, newest first.
func (s *Store) Flows(ctx context.Context, q FlowQuery) ([]FlowRow, error) {
	conds, args := q.Range.where("end_ms")
	if q.DeviceIP != "" {
		conds, args = append(conds, "device_ip = ?"), append(args, q.DeviceIP)
	}
	if q.Host != "" {
		conds, args = append(conds, `dest LIKE ? ESCAPE '\'`), append(args, "%"+escapeLike(q.Host)+"%")
	}
	args = append(args, clamp(q.Limit, 1, 1000), max(q.Offset, 0))
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, start_ms, end_ms, device_ip, device, proto, app, host, host_source, dest, server,
		       alpn, ech, pkts_out, pkts_in, bytes_out, bytes_in, reason
		FROM flows`+whereClause(conds)+` ORDER BY end_ms DESC, id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FlowRow{}
	for rows.Next() {
		var f FlowRow
		var alpn string
		var ech int
		if err := rows.Scan(&f.ID, &f.Start, &f.End, &f.DeviceIP, &f.Device, &f.Proto, &f.App, &f.Host, &f.HostSource,
			&f.Dest, &f.Server, &alpn, &ech, &f.PktsOut, &f.PktsIn, &f.BytesOut, &f.BytesIn, &f.Reason); err != nil {
			return nil, err
		}
		f.ALPN = []string{}
		if alpn != "" {
			f.ALPN = strings.Split(alpn, ",")
		}
		f.ECH = ech != 0
		out = append(out, f)
	}
	return out, rows.Err()
}

// Point is the traffic of one time bucket.
type Point struct {
	T   int64 `json:"t_ms"` // start of the bucket
	Out int64 `json:"bytes_out"`
	In  int64 `json:"bytes_in"`
}

// Timeline sums traffic into buckets of the given size. Each connection's bytes
// are attributed to the bucket in which it ended; long-lived connections
// therefore show up when they finish.
func (s *Store) Timeline(ctx context.Context, r Range, deviceIP string, bucket time.Duration) ([]Point, error) {
	conds, args := r.where("end_ms")
	if deviceIP != "" {
		conds, args = append(conds, "device_ip = ?"), append(args, deviceIP)
	}
	ms := max(bucket.Milliseconds(), 1000)
	rows, err := s.db.QueryContext(ctx, `
		SELECT (end_ms / ?) * ? AS t, SUM(bytes_out), SUM(bytes_in)
		FROM flows`+whereClause(conds)+` GROUP BY t ORDER BY t`, append([]any{ms, ms}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Point{}
	for rows.Next() {
		var p Point
		if err := rows.Scan(&p.T, &p.Out, &p.In); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DNSRow is one DNS lookup.
type DNSRow struct {
	Time     int64    `json:"ts_ms"`
	DeviceIP string   `json:"device_ip"`
	Device   string   `json:"device"`
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	RCode    string   `json:"rcode"`
	Answers  []string `json:"answers"`
}

// DNS returns DNS lookups, newest first.
func (s *Store) DNS(ctx context.Context, r Range, deviceIP, name string, limit int) ([]DNSRow, error) {
	conds, args := r.where("ts_ms")
	if deviceIP != "" {
		conds, args = append(conds, "device_ip = ?"), append(args, deviceIP)
	}
	if name != "" {
		conds, args = append(conds, `name LIKE ? ESCAPE '\'`), append(args, "%"+escapeLike(name)+"%")
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT ts_ms, device_ip, device, name, qtype, rcode, answers
		FROM dns_queries`+whereClause(conds)+` ORDER BY ts_ms DESC, id DESC LIMIT ?`,
		append(args, clamp(limit, 1, 1000))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DNSRow{}
	for rows.Next() {
		var d DNSRow
		var answers string
		if err := rows.Scan(&d.Time, &d.DeviceIP, &d.Device, &d.Name, &d.Type, &d.RCode, &answers); err != nil {
			return nil, err
		}
		d.Answers = []string{}
		if answers != "" {
			d.Answers = strings.Split(answers, ",")
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Counts are the number of stored rows.
type Counts struct {
	Devices int64 `json:"devices"`
	Flows   int64 `json:"flows"`
	DNS     int64 `json:"dns_queries"`
	Dropped int64 `json:"dropped_events"`
}

// Counts returns the table sizes.
func (s *Store) Counts(ctx context.Context) (Counts, error) {
	c := Counts{Dropped: int64(s.Dropped())}
	err := s.db.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM devices), (SELECT COUNT(*) FROM flows), (SELECT COUNT(*) FROM dns_queries)`).
		Scan(&c.Devices, &c.Flows, &c.DNS)
	return c, err
}

func whereClause(conds []string) string {
	if len(conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(conds, " AND ")
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func clamp(v, lo, hi int) int { return min(max(v, lo), hi) }

// Bounds returns the end times of the oldest and newest stored connection.
// ok is false when nothing matches.
func (s *Store) Bounds(ctx context.Context, deviceIP string) (first, last int64, ok bool, err error) {
	q, args := `SELECT MIN(end_ms), MAX(end_ms) FROM flows`, []any(nil)
	if deviceIP != "" {
		q, args = q+` WHERE device_ip = ?`, append(args, deviceIP)
	}
	var lo, hi *int64
	if err = s.db.QueryRowContext(ctx, q, args...).Scan(&lo, &hi); err != nil || lo == nil || hi == nil {
		return 0, 0, false, err
	}
	return *lo, *hi, true, nil
}
