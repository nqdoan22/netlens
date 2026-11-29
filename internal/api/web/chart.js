// Timeline chart: download and upload bytes per time bucket, as stacked columns.
//
// Marks follow the dashboard's chart spec: columns at most 24px wide, rounded 4px
// at the data end and square at the baseline, a 2px surface gap between the two
// stacked segments, hairline gridlines. The legend carries identity (never color
// alone) and the "Show as table" view reaches every value without hovering.
import { html, useState, useRef, useEffect, useMemo } from './vendor/preact-htm.js';
import { bytes, bytesShort, clock, dateTime, niceMax } from './format.js';

const H = 220;
const M = { top: 14, right: 8, bottom: 26, left: 46 };
const MAX_BAR = 24;
const GAP = 2;
const R = 4;

/** A "nice" axis maximum in binary units, so tick labels are exact (512 KB, not 488 KB). */
function niceBytesMax(v) {
  if (v <= 0) return 1024;
  const k = Math.min(4, Math.floor(Math.log(v) / Math.log(1024)));
  const unit = Math.pow(1024, Math.max(k, 0));
  return niceMax(v / unit) * unit;
}

/** Column with a rounded top (r) and a square bottom. */
function column(x, y, w, h, r) {
  r = Math.min(r, h, w / 2);
  if (r <= 0) return `M${x} ${y + h}V${y}H${x + w}V${y + h}Z`;
  return `M${x} ${y + h}V${y + r}Q${x} ${y} ${x + r} ${y}H${x + w - r}Q${x + w} ${y} ${x + w} ${y + r}V${y + h}Z`;
}

export function TimelineChart({ data, loading }) {
  const wrap = useRef(null);
  const [width, setWidth] = useState(640);
  const [active, setActive] = useState(-1);
  const [asTable, setAsTable] = useState(false);

  const model = useMemo(() => {
    if (!data || !data.bucket_ms || !data.points.length) return null;
    const n = Math.max(1, Math.round((data.to_ms - data.from_ms) / data.bucket_ms));
    const cols = Array.from({ length: n }, (_, i) => ({ t: data.from_ms + i * data.bucket_ms, in: 0, out: 0 }));
    let totalIn = 0, totalOut = 0, peak = 0, peakIdx = -1;
    for (const p of data.points) {
      const i = Math.floor((p.t_ms - data.from_ms) / data.bucket_ms);
      if (i < 0 || i >= n) continue;
      cols[i].in += p.bytes_in; cols[i].out += p.bytes_out;
    }
    cols.forEach((c, i) => {
      totalIn += c.in; totalOut += c.out;
      if (c.in + c.out > peak) { peak = c.in + c.out; peakIdx = i; }
    });
    return { cols, totalIn, totalOut, peak, peakIdx, max: niceBytesMax(peak), bucket: data.bucket_ms };
  }, [data]);

  // The chart element only exists when there is data and the chart (not the table) is shown.
  const hasChart = model !== null && !asTable;
  useEffect(() => {
    if (!hasChart || !wrap.current) return;
    const ro = new ResizeObserver(([e]) => setWidth(Math.max(280, Math.floor(e.contentRect.width))));
    ro.observe(wrap.current);
    return () => ro.disconnect();
  }, [hasChart]);

  if (!model) {
    return html`<div class="empty"><strong>No traffic in this period</strong>Connections appear here once they finish.</div>`;
  }

  const { cols, max, bucket } = model;
  const iw = width - M.left - M.right;
  const ih = H - M.top - M.bottom;
  const slot = iw / cols.length;
  const bw = Math.max(1.5, Math.min(MAX_BAR, slot - GAP));
  const y = (v) => M.top + ih - (v / max) * ih;
  const label = (t) => (bucket >= 86400000 ? new Date(t).toLocaleDateString() : clock(t, bucket < 60000));
  const ticks = [0, max / 2, max];
  const xEvery = Math.max(1, Math.ceil(cols.length / Math.max(2, Math.floor(iw / 90))));

  const tip = active >= 0 ? cols[active] : null;
  const tipLeft = tip ? Math.min(Math.max(M.left + (active + 0.5) * slot - 75, 0), width - 160) : 0;

  const peak = cols[model.peakIdx];
  const peakX = M.left + (model.peakIdx + 0.5) * slot;

  return html`
    <div>
      <div class="card-head">
        <div class="legend" aria-label="Legend">
          <span><i class="in"></i>Download <b class="num">${bytes(model.totalIn)}</b></span>
          <span><i class="out"></i>Upload <b class="num">${bytes(model.totalOut)}</b></span>
        </div>
        <button class="linkbtn" onClick=${() => setAsTable(!asTable)}>${asTable ? 'Show chart' : 'Show as table'}</button>
      </div>
      ${asTable
        ? html`<div class="tablewrap" style="max-height:260px;overflow:auto">
            <table>
              <thead><tr><th>Time</th><th class="r">Download</th><th class="r">Upload</th></tr></thead>
              <tbody>${cols.filter((c) => c.in || c.out).map((c) => html`
                <tr><td class="num">${dateTime(c.t)}</td><td class="r num">${bytes(c.in)}</td><td class="r num">${bytes(c.out)}</td></tr>`)}
              </tbody>
            </table>
          </div>`
        : html`
          <div class="chart" ref=${wrap} style=${{ opacity: loading ? 0.6 : 1 }}>
            <svg viewBox="0 0 ${width} ${H}" role="img"
                 aria-label=${`Traffic per ${Math.round(bucket / 1000)} s: ${bytes(model.totalIn)} downloaded, ${bytes(model.totalOut)} uploaded`}
                 onPointerLeave=${() => setActive(-1)}>
              ${ticks.map((v) => html`
                <g>
                  <line class=${v === 0 ? 'baseline' : 'grid-line'} x1=${M.left} x2=${width - M.right} y1=${y(v)} y2=${y(v)} />
                  <text x=${M.left - 8} y=${y(v) + 4} text-anchor="end" class="num">${bytesShort(v)}</text>
                </g>`)}
              ${cols.map((c, i) => {
                if (i % xEvery) return null;
                return html`<text x=${M.left + (i + 0.5) * slot} y=${H - 8} text-anchor="middle" class="num">${label(c.t)}</text>`;
              })}
              ${cols.map((c, i) => {
                const x = M.left + (i + 0.5) * slot - bw / 2;
                const hIn = (c.in / max) * ih;
                const hOut = (c.out / max) * ih;
                // Segments are separated by a surface-colored gap, not a stroke.
                const inH = hIn > 0 && hOut > 0 ? Math.max(hIn - GAP / 2, 0.5) : hIn;
                const outH = hIn > 0 && hOut > 0 ? Math.max(hOut - GAP / 2, 0.5) : hOut;
                const outY = M.top + ih - hIn - outH - (hIn > 0 && hOut > 0 ? GAP / 2 : 0);
                return html`
                  <g class=${'col' + (i === active ? ' active' : '')}>
                    ${c.in > 0 && html`<path class="seg-in" d=${column(x, M.top + ih - inH, bw, inH, c.out > 0 ? 0 : R)} />`}
                    ${c.out > 0 && html`<path class="seg-out" d=${column(x, outY, bw, outH, R)} />`}
                    <rect class="hit" x=${M.left + i * slot} y=${M.top} width=${slot} height=${ih}
                          tabindex=${c.in + c.out > 0 ? 0 : -1}
                          aria-label=${`${dateTime(c.t)}: ${bytes(c.in)} down, ${bytes(c.out)} up`}
                          onPointerEnter=${() => setActive(i)} onFocus=${() => setActive(i)} onBlur=${() => setActive(-1)} />
                  </g>`;
              })}
              ${peak && html`<text x=${Math.min(Math.max(peakX, M.left + 40), width - 40)} y=${y(model.peak) - 5} text-anchor="middle" class="num">${bytes(model.peak)}</text>`}
            </svg>
            ${tip && html`
              <div class="tip" style=${{ left: tipLeft + 'px', top: '18px' }}>
                <div class="when num">${dateTime(tip.t)}</div>
                <div class="row"><span><i class="key in"></i>Download</span><b class="num">${bytes(tip.in)}</b></div>
                <div class="row"><span><i class="key out"></i>Upload</span><b class="num">${bytes(tip.out)}</b></div>
              </div>`}
          </div>`}
    </div>`;
}
