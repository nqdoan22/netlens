// Package store persists NetLens observations in SQLite and answers the
// queries behind the dashboard.
//
// Writes go through one background goroutine that batches events into
// transactions, so a slow disk never stalls packet analysis: Enqueue never
// blocks, and counts what it had to drop if the queue is full. Reads use the
// connection pool directly (WAL mode lets them run while writing).
//
// The driver is modernc.org/sqlite, a pure-Go port: no cgo, so Windows binaries
// still cross-compile from any OS.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"github.com/nqdoan22/netlens/internal/engine"
)

// queueSize is how many events may wait for the writer. A variable so tests can shrink it.
var queueSize = 16384

const (
	batchSize    = 500
	flushEvery   = 250 * time.Millisecond
	schemaVerKey = "schema_version"
	schemaVer    = 1
)

const schema = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS devices (
	ip            TEXT PRIMARY KEY,
	mac           TEXT NOT NULL DEFAULT '',
	hostname      TEXT NOT NULL DEFAULT '',
	first_seen_ms INTEGER NOT NULL,
	last_seen_ms  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS flows (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	start_ms    INTEGER NOT NULL,
	end_ms      INTEGER NOT NULL,
	device_ip   TEXT NOT NULL,
	device      TEXT NOT NULL,          -- display name when the flow ended
	proto       TEXT NOT NULL,
	app         TEXT NOT NULL DEFAULT '',
	host        TEXT NOT NULL DEFAULT '',
	host_source TEXT NOT NULL DEFAULT '',
	dest        TEXT NOT NULL,          -- host, or the server IP when no name is known
	server      TEXT NOT NULL,          -- ip:port
	alpn        TEXT NOT NULL DEFAULT '',
	ech         INTEGER NOT NULL DEFAULT 0,
	pkts_out    INTEGER NOT NULL,
	pkts_in     INTEGER NOT NULL,
	bytes_out   INTEGER NOT NULL,
	bytes_in    INTEGER NOT NULL,
	reason      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS flows_end    ON flows (end_ms);
CREATE INDEX IF NOT EXISTS flows_device ON flows (device_ip, end_ms);
CREATE INDEX IF NOT EXISTS flows_dest   ON flows (dest, end_ms);

CREATE TABLE IF NOT EXISTS dns_queries (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	ts_ms     INTEGER NOT NULL,
	device_ip TEXT NOT NULL,
	device    TEXT NOT NULL,
	name      TEXT NOT NULL,
	qtype     TEXT NOT NULL,
	rcode     TEXT NOT NULL,
	answers   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS dns_ts ON dns_queries (ts_ms);
`

// Store is a SQLite database plus its background writer.
type Store struct {
	db      *sql.DB
	queue   chan op
	done    chan struct{}
	dropped atomic.Uint64
	closed  atomic.Bool
}

// op is a unit of work for the writer goroutine.
type op struct {
	ev   *engine.Event // an event to persist, or
	sync chan struct{} // a barrier: closed once everything queued before it is written
}

// Open opens (creating if needed) the database at path. Use ":memory:" for a
// throwaway in-memory database, e.g. when replaying a capture file.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, err
	}
	if path == ":memory:" {
		// Every new connection would get its own empty database.
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(4)
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("creating schema: %w", err)
	}
	var ver string
	switch err := db.QueryRow(`SELECT value FROM meta WHERE key = ?`, schemaVerKey).Scan(&ver); {
	case errors.Is(err, sql.ErrNoRows):
		_, err = db.Exec(`INSERT INTO meta (key, value) VALUES (?, ?)`, schemaVerKey, fmt.Sprint(schemaVer))
		if err != nil {
			db.Close()
			return nil, err
		}
	case err != nil:
		db.Close()
		return nil, err
	case ver != fmt.Sprint(schemaVer):
		db.Close()
		return nil, fmt.Errorf("%s was written by a different NetLens version (schema %s, expected %d)", path, ver, schemaVer)
	}

	s := &Store{db: db, queue: make(chan op, queueSize), done: make(chan struct{})}
	go s.writer()
	return s, nil
}

func dsn(path string) string {
	if path == ":memory:" {
		return "file::memory:?_pragma=busy_timeout(5000)"
	}
	q := url.Values{}
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "busy_timeout(5000)")
	return "file:" + strings.ReplaceAll(url.PathEscape(path), "%2F", "/") + "?" + q.Encode()
}

// Enqueue schedules ev to be stored. It never blocks: when the queue is full
// the event is dropped and counted (see Dropped).
func (s *Store) Enqueue(ev engine.Event) {
	switch ev.Kind {
	case engine.KindDevice, engine.KindDNS, engine.KindFlowEnd:
	default:
		return // starts and updates are live-only; flows are stored when they end
	}
	if s.closed.Load() {
		return
	}
	select {
	case s.queue <- op{ev: &ev}:
	default:
		s.dropped.Add(1)
	}
}

// Dropped returns how many events were discarded because the queue was full.
func (s *Store) Dropped() uint64 { return s.dropped.Load() }

// Flush blocks until every event enqueued before the call has been written.
func (s *Store) Flush() {
	if s.closed.Load() {
		return
	}
	b := make(chan struct{})
	s.queue <- op{sync: b}
	<-b
}

// Close writes the remaining events and closes the database.
func (s *Store) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(s.queue)
	<-s.done
	return s.db.Close()
}

func (s *Store) writer() {
	defer close(s.done)
	tick := time.NewTicker(flushEvery)
	defer tick.Stop()

	var batch []*engine.Event
	var barriers []chan struct{}
	commit := func() {
		if len(batch) > 0 {
			if err := s.writeBatch(batch); err != nil {
				fmt.Printf("netlens: storing %d events failed: %v\n", len(batch), err)
			}
			batch = batch[:0]
		}
		for _, b := range barriers {
			close(b)
		}
		barriers = barriers[:0]
	}
	for {
		select {
		case o, ok := <-s.queue:
			if !ok {
				commit()
				return
			}
			if o.sync != nil {
				barriers = append(barriers, o.sync)
				commit()
				continue
			}
			batch = append(batch, o.ev)
			if len(batch) >= batchSize {
				commit()
			}
		case <-tick.C:
			commit()
		}
	}
}

func (s *Store) writeBatch(events []*engine.Event) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, ev := range events {
		switch ev.Kind {
		case engine.KindDevice:
			d := ev.Device
			_, err = tx.Exec(`
				INSERT INTO devices (ip, mac, hostname, first_seen_ms, last_seen_ms) VALUES (?, ?, ?, ?, ?)
				ON CONFLICT (ip) DO UPDATE SET
					mac = CASE WHEN excluded.mac != '' THEN excluded.mac ELSE mac END,
					hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE hostname END,
					last_seen_ms = MAX(last_seen_ms, excluded.last_seen_ms)`,
				d.IP, d.MAC, d.Hostname, ev.Time.UnixMilli(), ev.Time.UnixMilli())

		case engine.KindDNS:
			d := ev.DNS
			_, err = tx.Exec(`
				INSERT INTO dns_queries (ts_ms, device_ip, device, name, qtype, rcode, answers) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				ev.Time.UnixMilli(), d.Client, d.Device, d.Name, d.Type, d.RCode, strings.Join(d.Answers, ","))

		case engine.KindFlowEnd:
			f := ev.Flow
			if f.IsLocalChatter() {
				continue
			}
			ip := hostOf(f.Client)
			dest := f.Host
			if dest == "" {
				dest = f.ServerAddr().String()
			}
			end := ev.Time.UnixMilli()
			_, err = tx.Exec(`
				INSERT INTO flows (start_ms, end_ms, device_ip, device, proto, app, host, host_source, dest, server,
					alpn, ech, pkts_out, pkts_in, bytes_out, bytes_in, reason)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				f.Start.UnixMilli(), end, ip, f.Device, f.Proto, f.App, f.Host, f.HostSource, dest, f.Server,
				strings.Join(f.ALPN, ","), boolInt(f.ECH), f.PktsOut, f.PktsIn, f.BytesOut, f.BytesIn, f.Reason)
			if err == nil {
				_, err = tx.Exec(`UPDATE devices SET last_seen_ms = MAX(last_seen_ms, ?) WHERE ip = ?`, end, ip)
			}
		}
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Purge deletes flows and DNS records older than before, returning how many rows went.
func (s *Store) Purge(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	for _, q := range []string{
		`DELETE FROM flows WHERE end_ms < ?`,
		`DELETE FROM dns_queries WHERE ts_ms < ?`,
	} {
		res, err := s.db.ExecContext(ctx, q, before.UnixMilli())
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

func hostOf(hostport string) string {
	if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
		return strings.Trim(hostport[:i], "[]")
	}
	return hostport
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
