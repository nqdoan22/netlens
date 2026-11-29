// NetLens dashboard. Preact + htm, no build step: the files in this folder are
// embedded into the netlens binary as they are.
//
// Everything that came from the network (host names, device names) is rendered
// as text by Preact, never as HTML.
import { html, render, useState, useEffect, useRef, useMemo, useCallback } from './vendor/preact-htm.js';
import { bytes, duration, clock, dateTime, ago, count } from './format.js';
import { TimelineChart } from './chart.js';

const RANGES = [['5m', '5 min'], ['15m', '15 min'], ['1h', '1 hour'], ['6h', '6 hours'], ['24h', '24 hours'], ['7d', '7 days'], ['all', 'All']];
const VIEWS = [['overview', 'Overview'], ['live', 'Live'], ['destinations', 'Destinations'], ['history', 'History'], ['dns', 'DNS']];
const REFRESH_MS = 4000;
const PAGE = 50;

// ---------- small helpers ----------

const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* private mode */ } },
};

function query(params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== '' && v != null) q.set(k, v);
  return q.toString();
}

/** Fetch JSON and refetch on an interval. Keeps the previous data while reloading. */
function useApi(path, params, interval = 0) {
  const [state, setState] = useState({ data: null, loading: true, error: null });
  const key = path + '?' + query(params);
  useEffect(() => {
    let dead = false, timer;
    const ctl = new AbortController();
    async function load() {
      try {
        const r = await fetch(key, { signal: ctl.signal });
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
        const data = await r.json();
        if (!dead) setState({ data, loading: false, error: null });
      } catch (e) {
        if (!dead && e.name !== 'AbortError') setState((s) => ({ ...s, loading: false, error: e.message }));
      }
      if (!dead && interval) timer = setTimeout(load, interval);
    }
    setState((s) => ({ ...s, loading: true }));
    load();
    return () => { dead = true; ctl.abort(); clearTimeout(timer); };
  }, [key, interval]);
  return state;
}

/** The live WebSocket: the latest tick (open connections) and recently ended ones. */
function useLive() {
  const [conn, setConn] = useState('connecting');
  const [tick, setTick] = useState(null);
  const [recent, setRecent] = useState([]);
  useEffect(() => {
    let ws, retry = 1000, timer, dead = false;
    function open() {
      ws = new WebSocket((location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws');
      ws.onopen = () => { retry = 1000; setConn('open'); };
      ws.onmessage = (m) => {
        let ev;
        try { ev = JSON.parse(m.data); } catch { return; }
        if (ev.event === 'tick') setTick({ ...ev, at: Date.now() });
        else if (ev.event === 'flow_end') setRecent((r) => [ev, ...r].slice(0, 100));
      };
      ws.onclose = () => {
        if (dead) return;
        setConn('closed');
        timer = setTimeout(open, retry);
        retry = Math.min(retry * 2, 10000);
      };
    }
    open();
    return () => { dead = true; clearTimeout(timer); ws && ws.close(); };
  }, []);
  return { conn, tick, recent };
}

function useHashView() {
  const read = () => { const v = location.hash.slice(1); return VIEWS.some(([id]) => id === v) ? v : 'overview'; };
  const [view, setView] = useState(read);
  useEffect(() => {
    const on = () => setView(read());
    addEventListener('hashchange', on);
    return () => removeEventListener('hashchange', on);
  }, []);
  return [view, (v) => { location.hash = v; }];
}

// ---------- shared pieces ----------

const Empty = ({ title, children }) => html`<div class="empty"><strong>${title}</strong>${children}</div>`;

function Tile({ label, value, note }) {
  return html`<div class="card tile"><div class="label">${label}</div><div class="value num">${value}</div>${note && html`<div class="note">${note}</div>`}</div>`;
}

function Proto({ f }) {
  const alpn = (f.alpn || []).filter((a) => a !== 'http/1.1');
  return html`<span class="tag">${f.proto}</span>${f.app && html`<span class="tag">${f.app}</span>`}${alpn.map((a) => html`<span class="tag">${a}</span>`)}${f.ech && html`<span class="tag" title="Encrypted Client Hello: the real host name is hidden">ECH</span>`}`;
}

function DestBars({ rows, onPick }) {
  const max = Math.max(1, ...rows.map((r) => r.bytes_in + r.bytes_out));
  return html`<ul class="dest-list">${rows.map((r) => {
    const total = r.bytes_in + r.bytes_out;
    const width = (total / max) * 100;
    return html`
      <li>
        <div class="dest-row">
          <button class="linkbtn dest-name" title=${r.dest} onClick=${() => onPick(r.dest)}>${r.dest}</button>
          <span class="num muted">${bytes(total)}</span>
        </div>
        <div class="dest-bar" style=${{ width: Math.max(width, 1.5) + '%' }}
             title=${`${bytes(r.bytes_in)} down, ${bytes(r.bytes_out)} up`}>
          <i class="in" style=${{ flex: r.bytes_in }}></i><i class="out" style=${{ flex: r.bytes_out }}></i>
        </div>
      </li>`;
  })}</ul>`;
}

// ---------- views ----------

function Overview({ range, device, onDest, setView, live, replay }) {
  const devices = useApi('/api/devices', { range }, REFRESH_MS);
  const timeline = useApi('/api/timeline', { range, device }, REFRESH_MS);
  const top = useApi('/api/top', { range, device, limit: 8 }, REFRESH_MS);

  const rows = (devices.data || []).filter((d) => !device || d.ip === device);
  const totals = rows.reduce((a, d) => ({ flows: a.flows + d.flows, in: a.in + d.bytes_in, out: a.out + d.bytes_out }), { flows: 0, in: 0, out: 0 });
  const online = live.tick ? live.tick.devices.filter((d) => Date.now() - Date.parse(d.last_seen) < 60000).length : null;
  const none = devices.data && devices.data.length === 0;

  if (none) {
    return html`<${Empty} title="No devices yet">
      Turn on the Windows Mobile hotspot and connect a phone to it. Devices appear here as soon as they open a connection.<//>`;
  }
  return html`
    <div class="grid tiles">
      <${Tile} label="Devices" value=${count(rows.length)} note=${online != null && !replay ? `${online} active now` : ''} />
      <${Tile} label="Connections" value=${count(totals.flows)} />
      <${Tile} label="Downloaded" value=${bytes(totals.in)} />
      <${Tile} label="Uploaded" value=${bytes(totals.out)} />
    </div>
    <div class="grid" style="grid-template-columns:1fr">
      <section class="card">
        <h2>Traffic over time</h2>
        <p class="sub">Bytes per interval, counted when each connection ends.</p>
        <${TimelineChart} data=${timeline.data} loading=${timeline.loading} />
      </section>
    </div>
    <div class="grid two">
      <section class="card">
        <h2>Top destinations</h2>
        <p class="sub">By total traffic. <button class="linkbtn" onClick=${() => setView('destinations')}>See all</button></p>
        ${top.data && top.data.length ? html`<${DestBars} rows=${top.data} onPick=${onDest} />` : html`<${Empty} title="Nothing yet" />`}
      </section>
      <section class="card">
        <h2>Devices</h2>
        <p class="sub">Traffic in the selected period.</p>
        <div class="devices">${rows.map((d) => html`
          <div class="device">
            <div class="name">${d.label}</div>
            <div class="muted mono">${d.ip}${d.mac ? ' · ' + d.mac : ''}</div>
            <dl>
              <dt>Connections</dt><dd class="num">${count(d.flows)}</dd>
              <dt>Download</dt><dd class="num">${bytes(d.bytes_in)}</dd>
              <dt>Upload</dt><dd class="num">${bytes(d.bytes_out)}</dd>
              <dt>Last seen</dt><dd>${ago(d.last_seen_ms)}</dd>
            </dl>
          </div>`)}
        </div>
      </section>
    </div>`;
}

function LiveView({ live, device }) {
  const [filter, setFilter] = useState('');
  const match = (f) => (!device || f.client.startsWith(device + ':')) && (!filter || (f.host || f.server).toLowerCase().includes(filter.toLowerCase()));
  const open = useMemo(
    () => (live.tick ? live.tick.flows.filter(match).sort((a, b) => b.bytes_in + b.bytes_out - (a.bytes_in + a.bytes_out)) : []),
    [live.tick, device, filter]);
  const recent = live.recent.filter((e) => match(e.flow)).slice(0, 30);

  return html`
    <div class="filters" style="padding-top:8px">
      <label class="field">Search <input type="search" placeholder="host or IP" value=${filter} onInput=${(e) => setFilter(e.target.value)} /></label>
    </div>
    <section class="card" style="margin-top:12px">
      <h2>Open connections <span class="muted num">${open.length}</span></h2>
      <p class="sub">Updated every second, largest first.</p>
      ${!live.tick ? html`<${Empty} title=${live.conn === 'open' ? 'Waiting for data…' : 'Not connected'}>The dashboard reconnects automatically.<//>`
        : !open.length ? html`<${Empty} title="No open connections" />`
        : html`<div class="tablewrap"><table>
            <thead><tr><th>Device</th><th>Destination</th><th>Protocol</th><th class="r">Down</th><th class="r">Up</th><th class="r">Open for</th></tr></thead>
            <tbody>${open.slice(0, 200).map((f) => html`
              <tr key=${f.id}>
                <td>${f.device}</td>
                <td class="wrap" title=${f.server}>${f.host || f.server}</td>
                <td><${Proto} f=${f} /></td>
                <td class="r num">${bytes(f.bytes_in)}</td>
                <td class="r num">${bytes(f.bytes_out)}</td>
                <td class="r num">${duration(f.duration_ms)}</td>
              </tr>`)}</tbody></table></div>`}
    </section>
    <section class="card" style="margin-top:16px">
      <h2>Just closed</h2>
      <p class="sub">Connections that ended while this page was open.</p>
      ${recent.length ? html`<div class="tablewrap"><table>
          <thead><tr><th>Time</th><th>Device</th><th>Destination</th><th class="r">Down</th><th class="r">Up</th><th>Ended</th></tr></thead>
          <tbody>${recent.map((e) => html`
            <tr><td class="num">${clock(Date.parse(e.time))}</td><td>${e.flow.device}</td>
              <td class="wrap">${e.flow.host || e.flow.server}</td>
              <td class="r num">${bytes(e.flow.bytes_in)}</td><td class="r num">${bytes(e.flow.bytes_out)}</td>
              <td>${e.flow.reason}</td></tr>`)}</tbody></table></div>`
        : html`<${Empty} title="Nothing yet" />`}
    </section>`;
}

function Destinations({ range, device, onDest }) {
  const [filter, setFilter] = useState('');
  const top = useApi('/api/top', { range, device, limit: 200 }, REFRESH_MS);
  const rows = (top.data || []).filter((r) => r.dest.toLowerCase().includes(filter.toLowerCase()));
  return html`
    <div class="filters" style="padding-top:8px">
      <label class="field">Search <input type="search" placeholder="host or IP" value=${filter} onInput=${(e) => setFilter(e.target.value)} /></label>
    </div>
    <section class="card" style="margin-top:12px">
      <h2>Destinations</h2>
      <p class="sub">Where traffic went, largest first. Select one to see its connections.</p>
      ${!rows.length ? html`<${Empty} title="No destinations" />` : html`
        <div class="tablewrap"><table>
          <thead><tr><th>Destination</th><th>Protocols</th><th class="r">Connections</th><th class="r">Down</th><th class="r">Up</th><th class="r">Last seen</th></tr></thead>
          <tbody>${rows.map((r) => html`
            <tr class="click" onClick=${() => onDest(r.dest)}>
              <td class="wrap">${r.dest}</td>
              <td>${r.apps.split(',').filter(Boolean).map((a) => html`<span class="tag">${a}</span>`)}</td>
              <td class="r num">${count(r.flows)}</td>
              <td class="r num">${bytes(r.bytes_in)}</td>
              <td class="r num">${bytes(r.bytes_out)}</td>
              <td class="r">${ago(r.last_seen_ms)}</td>
            </tr>`)}</tbody></table></div>`}
    </section>`;
}

function History({ range, device, host, setHost }) {
  const [page, setPage] = useState(0);
  useEffect(() => setPage(0), [range, device, host]);
  const res = useApi('/api/flows', { range, device, host, limit: PAGE + 1, offset: page * PAGE }, REFRESH_MS);
  const rows = (res.data || []).slice(0, PAGE);
  const more = res.data && res.data.length > PAGE;
  return html`
    <div class="filters" style="padding-top:8px">
      <label class="field">Destination <input type="search" placeholder="host or IP" value=${host} onInput=${(e) => setHost(e.target.value)} /></label>
    </div>
    <section class="card" style="margin-top:12px">
      <h2>Connection history</h2>
      <p class="sub">Finished connections, newest first.</p>
      ${res.error ? html`<div class="error">${res.error}</div>` : null}
      ${res.data && !rows.length ? html`<${Empty} title="No connections match" />` : html`
        <div class="tablewrap"><table>
          <thead><tr><th>Ended</th><th>Device</th><th>Destination</th><th>Protocol</th><th class="r">Down</th><th class="r">Up</th><th class="r">Lasted</th><th>Result</th></tr></thead>
          <tbody>${rows.map((f) => html`
            <tr key=${f.id}>
              <td class="num">${dateTime(f.end_ms)}</td><td>${f.device}</td>
              <td class="wrap" title=${f.server}>${f.dest}${f.host && f.host_source ? html` <span class="muted">(${f.host_source})</span>` : ''}</td>
              <td><${Proto} f=${f} /></td>
              <td class="r num">${bytes(f.bytes_in)}</td><td class="r num">${bytes(f.bytes_out)}</td>
              <td class="r num">${duration(f.end_ms - f.start_ms)}</td><td>${f.reason}</td>
            </tr>`)}</tbody></table></div>`}
      <div class="pager">
        <span class="num">Page ${page + 1}</span>
        <button disabled=${page === 0} onClick=${() => setPage(page - 1)}>Previous</button>
        <button disabled=${!more} onClick=${() => setPage(page + 1)}>Next</button>
      </div>
    </section>`;
}

function DnsView({ range, device }) {
  const [name, setName] = useState('');
  const res = useApi('/api/dns', { range, device, name, limit: 200 }, REFRESH_MS);
  const rows = res.data || [];
  return html`
    <div class="filters" style="padding-top:8px">
      <label class="field">Name <input type="search" placeholder="domain" value=${name} onInput=${(e) => setName(e.target.value)} /></label>
    </div>
    <section class="card" style="margin-top:12px">
      <h2>DNS lookups</h2>
      <p class="sub">What each device asked the hotspot's resolver to look up.</p>
      ${res.data && !rows.length ? html`<${Empty} title="No lookups" />` : html`
        <div class="tablewrap"><table>
          <thead><tr><th>Time</th><th>Device</th><th>Name</th><th>Type</th><th>Result</th></tr></thead>
          <tbody>${rows.map((d, i) => html`
            <tr key=${i}><td class="num">${dateTime(d.ts_ms)}</td><td>${d.device}</td><td class="wrap">${d.name}</td><td>${d.type}</td>
              <td class="wrap mono">${d.answers.length ? d.answers.join(', ') : d.rcode}</td></tr>`)}</tbody></table></div>`}
    </section>`;
}

// ---------- app shell ----------

function ThemeButton() {
  const [theme, setTheme] = useState(store.get('theme') || 'auto');
  useEffect(() => {
    if (theme === 'auto') document.documentElement.removeAttribute('data-theme');
    else document.documentElement.setAttribute('data-theme', theme);
    store.set('theme', theme);
  }, [theme]);
  const next = { auto: 'light', light: 'dark', dark: 'auto' }[theme];
  return html`<button class="icon-btn" onClick=${() => setTheme(next)} title="Switch theme">Theme: ${theme}</button>`;
}

function App() {
  const [view, setView] = useHashView();
  const info = useApi('/api/info', {}, 30000);
  const live = useLive();
  const devices = useApi('/api/devices', { range: 'all' }, REFRESH_MS * 2);
  const replay = info.data && info.data.mode === 'replay';
  const [range, setRange] = useState(store.get('range') || '');
  const [device, setDevice] = useState('');
  const [host, setHost] = useState('');

  // First visit: a replayed capture is old data, so default to everything.
  const effectiveRange = range || (info.data ? (replay ? 'all' : '1h') : 'all');
  const pickRange = (r) => { setRange(r); store.set('range', r); };
  const onDest = useCallback((dest) => { setHost(dest); setView('history'); }, []);
  const scoped = view !== 'live';

  const liveClass = live.conn === 'open' ? 'on' : 'off';
  return html`
    <div class="shell">
      <header class="top">
        <span class="brand">NetLens</span>
        <nav class="nav" aria-label="Views">${VIEWS.map(([id, label]) => html`
          <button aria-current=${view === id ? 'page' : null} onClick=${() => setView(id)}>${label}</button>`)}
        </nav>
        <div class="status" role="status">
          <span><span class=${'dot ' + liveClass}></span>${live.conn === 'open' ? (replay ? 'Replay' : 'Live') : live.conn === 'connecting' ? 'Connecting…' : 'Disconnected'}</span>
          <${ThemeButton} />
        </div>
      </header>
      ${replay && html`<div class="banner">Replaying a capture file${info.data.interface ? ': ' + info.data.interface : ''}. Showing stored data only.</div>`}
      ${info.error && html`<div class="banner error">Cannot reach NetLens: ${info.error}</div>`}

      <div class="filters">
        ${scoped && html`
          <div class="seg" role="group" aria-label="Time range">${RANGES.map(([id, label]) => html`
            <button aria-pressed=${effectiveRange === id} onClick=${() => pickRange(id)}>${label}</button>`)}
          </div>`}
        <label class="field">Device
          <select value=${device} onChange=${(e) => setDevice(e.target.value)}>
            <option value="">All devices</option>
            ${(devices.data || []).map((d) => html`<option value=${d.ip}>${d.label}</option>`)}
          </select>
        </label>
      </div>

      <main>
        ${view === 'overview' && html`<${Overview} range=${effectiveRange} device=${device} onDest=${onDest} setView=${setView} live=${live} replay=${replay} />`}
        ${view === 'live' && html`<${LiveView} live=${live} device=${device} />`}
        ${view === 'destinations' && html`<${Destinations} range=${effectiveRange} device=${device} onDest=${onDest} />`}
        ${view === 'history' && html`<${History} range=${effectiveRange} device=${device} host=${host} setHost=${setHost} />`}
        ${view === 'dns' && html`<${DnsView} range=${effectiveRange} device=${device} />`}
      </main>
    </div>`;
}

const root = document.getElementById('app');
root.textContent = ''; // drop the "Loading…" placeholder: render() does not clear existing children
render(html`<${App} />`, root);
