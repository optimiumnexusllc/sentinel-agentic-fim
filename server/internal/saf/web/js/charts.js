/* SENTINEL-AGENTIC-FIM — dependency-free SVG charts. © Optimium Nexus LLC. */
"use strict";
(function () {
  const esc = SAF.esc;

  SAF.countUp = function (el, to, ms = 900) {
    const from = 0, t0 = performance.now();
    const step = (t) => {
      const k = Math.min(1, (t - t0) / ms), e = 1 - Math.pow(1 - k, 3);
      el.textContent = SAF.fmtN(Math.round(from + (to - from) * e));
      if (k < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  };

  /* radial gauge 0..100 */
  SAF.gauge = function (v, label, size = 170) {
    const r = size / 2 - 14, c = 2 * Math.PI * r, arc = c * 0.75;
    const col = v >= 80 ? "var(--ok)" : v >= 60 ? "var(--pri)" : v >= 40 ? "var(--warn)" : "var(--crit)";
    const id = "g" + Math.random().toString(36).slice(2, 8);
    return `<svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" style="overflow:visible">
      <defs><linearGradient id="${id}" x1="0" y1="1" x2="1" y2="0"><stop offset="0" stop-color="var(--sec)"/><stop offset="1" stop-color="${col}"/></linearGradient>
      <filter id="${id}f"><feGaussianBlur stdDeviation="3"/></filter></defs>
      <g transform="rotate(135 ${size / 2} ${size / 2})">
        <circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="rgba(var(--line-rgb),.12)" stroke-width="10" stroke-dasharray="${arc} ${c}" stroke-linecap="round"/>
        <circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="url(#${id})" stroke-width="10" stroke-linecap="round" stroke-dasharray="${(arc * v) / 100} ${c}" filter="url(#${id}f)" opacity=".6">
          <animate attributeName="stroke-dasharray" from="0 ${c}" to="${(arc * v) / 100} ${c}" dur="1.2s" fill="freeze" calcMode="spline" keySplines=".2 .8 .2 1"/></circle>
        <circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="url(#${id})" stroke-width="10" stroke-linecap="round" stroke-dasharray="${(arc * v) / 100} ${c}">
          <animate attributeName="stroke-dasharray" from="0 ${c}" to="${(arc * v) / 100} ${c}" dur="1.2s" fill="freeze" calcMode="spline" keySplines=".2 .8 .2 1"/></circle>
        ${Array.from({ length: 31 }, (_, i) => {
          const a = (i / 30) * 270 * (Math.PI / 180), r1 = r - 14, r2 = r - (i % 5 ? 17 : 21);
          return `<line x1="${size / 2 + r1 * Math.cos(a)}" y1="${size / 2 + r1 * Math.sin(a)}" x2="${size / 2 + r2 * Math.cos(a)}" y2="${size / 2 + r2 * Math.sin(a)}" stroke="rgba(var(--line-rgb),.25)" stroke-width="1"/>`;
        }).join("")}
      </g>
      <text x="50%" y="50%" text-anchor="middle" dy=".1em" fill="var(--tx-strong)" style="fill:var(--tx-strong)" font-size="${size / 4.2}" font-weight="800" font-family="var(--sans)">${v}</text>
      <text x="50%" y="50%" text-anchor="middle" dy="2.3em" fill="var(--tx3)" font-size="10" letter-spacing="2" font-weight="700">${esc(label)}</text></svg>`;
  };

  /* stacked area chart with hover */
  SAF.area = function (el, points, series, opt = {}) {
    const W = el.clientWidth || 640, H = opt.h || 230, P = { l: 36, r: 10, t: 12, b: 26 };
    const n = points.length;
    const tot = points.map((p) => series.reduce((s, k) => s + (p[k.key] || 0), 0));
    const max = Math.max(4, ...tot) * 1.15;
    const x = (i) => P.l + (i * (W - P.l - P.r)) / Math.max(1, n - 1);
    const y = (v) => H - P.b - (v * (H - P.t - P.b)) / max;
    let acc = points.map(() => 0);
    const layers = series.map((s) => {
      const lo = acc.slice();
      acc = acc.map((a, i) => a + (points[i][s.key] || 0));
      const hi = acc.slice();
      const curve = (arr) => arr.map((v, i) => [x(i), y(v)]);
      const top = curve(hi), bot = curve(lo).reverse();
      const smooth = (pts) => pts.map((p, i) => (i ? `L${p[0].toFixed(1)},${p[1].toFixed(1)}` : `M${p[0].toFixed(1)},${p[1].toFixed(1)}`)).join("");
      return { s, d: smooth(top) + smooth(bot).replace(/^M/, "L") + "Z", line: smooth(top) };
    });
    const gid = "a" + Math.random().toString(36).slice(2, 8);
    const ticks = [0, 0.25, 0.5, 0.75, 1].map((k) => Math.round(max * k));
    el.innerHTML = `<svg width="${W}" height="${H}" style="display:block">
      <defs>${series.map((s, i) => `<linearGradient id="${gid}${i}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${s.color}" stop-opacity=".55"/><stop offset="1" stop-color="${s.color}" stop-opacity=".03"/></linearGradient>`).join("")}</defs>
      ${ticks.map((t) => `<line x1="${P.l}" x2="${W - P.r}" y1="${y(t)}" y2="${y(t)}" stroke="rgba(var(--line-rgb),.08)"/><text x="${P.l - 8}" y="${y(t) + 4}" text-anchor="end" fill="var(--tx3)" font-size="10" font-family="var(--mono)">${t}</text>`).join("")}
      ${points.map((p, i) => (i % 3 === 0 ? `<text x="${x(i)}" y="${H - 8}" text-anchor="middle" fill="var(--tx3)" font-size="10" font-family="var(--mono)">${String(new Date(p.t).getHours()).padStart(2, "0")}h</text>` : "")).join("")}
      ${layers.map((l, i) => `<path d="${l.d}" fill="url(#${gid}${i})"><animate attributeName="opacity" from="0" to="1" dur=".8s"/></path><path d="${l.line}" fill="none" stroke="${l.s.color}" stroke-width="2" style="filter:drop-shadow(0 0 6px ${l.s.color})"/>`).join("")}
      <line id="${gid}h" y1="${P.t}" y2="${H - P.b}" stroke="rgba(255,255,255,.35)" stroke-dasharray="3 3" opacity="0"/>
      <rect x="${P.l}" y="0" width="${W - P.l - P.r}" height="${H}" fill="transparent" id="${gid}r"/></svg>
      <div class="chart-tip" style="position:absolute;pointer-events:none;opacity:0;background:var(--panel-solid);border:1px solid var(--line-hi);border-radius:9px;padding:7px 10px;font-size:12px;transition:opacity .15s;white-space:nowrap"></div>`;
    el.style.position = "relative";
    const tip = el.querySelector(".chart-tip"), hl = el.querySelector(`#${gid}h`);
    el.querySelector(`#${gid}r`).addEventListener("mousemove", (e) => {
      const bx = el.getBoundingClientRect();
      const i = Math.max(0, Math.min(n - 1, Math.round(((e.clientX - bx.left - P.l) / (W - P.l - P.r)) * (n - 1))));
      hl.setAttribute("x1", x(i)); hl.setAttribute("x2", x(i)); hl.setAttribute("opacity", 1);
      const d = new Date(points[i].t);
      tip.innerHTML = `<b>${String(d.getHours()).padStart(2, "0")}:00</b><br>` + series.map((s) => `<span style="color:${s.color}">●</span> ${esc(s.label)} : <b>${points[i][s.key] || 0}</b>`).join("<br>");
      tip.style.opacity = 1;
      tip.style.left = Math.min(W - 170, x(i) + 12) + "px";
      tip.style.top = "8px";
    });
    el.querySelector(`#${gid}r`).addEventListener("mouseleave", () => { tip.style.opacity = 0; hl.setAttribute("opacity", 0); });
  };

  SAF.spark = function (vals, color = "var(--pri)") {
    const W = 200, H = 34, max = Math.max(1, ...vals);
    const pts = vals.map((v, i) => `${((i / Math.max(1, vals.length - 1)) * W).toFixed(1)},${(H - (v / max) * (H - 4) - 2).toFixed(1)}`).join(" ");
    return `<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none"><polyline points="0,${H} ${pts} ${W},${H}" fill="${color}" opacity=".12"/><polyline points="${pts}" fill="none" stroke="${color}" stroke-width="1.6"/></svg>`;
  };

  SAF.bars = function (list, fmt = (k) => k, cls = "") {
    if (!list || !list.length) return `<div class="empty" style="padding:20px">Aucune donnée</div>`;
    const max = Math.max(...list.map((x) => x.count));
    return `<div class="bar-list ${cls}">${list.map((x) => `<div class="r"><span class="trunc" title="${esc(x.key)}">${fmt(x.key)}</span><b class="mono">${SAF.fmtN(x.count)}</b><div class="b"><i style="width:${(x.count / max) * 100}%"></i></div></div>`).join("")}</div>`;
  };

  SAF.sevStack = function (o) {
    const tot = (o.critical || 0) + (o.high || 0) + (o.medium || 0) + (o.low || 0);
    const seg = (k, c) => (o[k] ? `<i title="${SAF.SEV_FR[k]} : ${o[k]}" style="width:${(o[k] / tot) * 100}%;background:${c};box-shadow:0 0 12px ${c}"></i>` : "");
    return `<div style="display:flex;height:10px;border-radius:10px;overflow:hidden;background:rgba(var(--line-rgb),.1);gap:2px">${tot ? seg("critical", "var(--crit)") + seg("high", "var(--hi)") + seg("medium", "var(--warn)") + seg("low", "var(--low)") : ""}</div>
      <div class="legend mt" style="flex-wrap:wrap">${["critical", "high", "medium", "low"].map((k) => `<span><i style="background:${{ critical: "var(--crit)", high: "var(--hi)", medium: "var(--warn)", low: "var(--low)" }[k]}"></i>${SAF.SEV_FR[k]} <b>${o[k] || 0}</b></span>`).join("")}</div>`;
  };

  SAF.heatmap = function (h) {
    const cats = Object.keys(h || {}).sort();
    if (!cats.length) return `<div class="empty" style="padding:20px">Aucune donnée sur 24 h</div>`;
    let max = 1;
    cats.forEach((c) => [1, 2, 3, 4].forEach((k) => (max = Math.max(max, h[c][k] || 0))));
    return `<div class="heat" style="grid-template-columns:minmax(120px,1fr) repeat(4,56px)"><span></span>${[1, 2, 3, 4].map((k) => `<span class="muted" style="text-align:center">C${k}</span>`).join("")}
      ${cats.map((c) => `<span class="trunc dim" title="${esc(c)}" style="align-self:center">${esc(c)}</span>${[1, 2, 3, 4].map((k) => {
        const v = h[c][k] || 0, a = v ? 0.15 + (0.85 * v) / max : 0.04;
        const col = k >= 4 ? "var(--crit-rgb)" : k === 3 ? "var(--hi-rgb)" : k === 2 ? "var(--pri-rgb)" : "var(--low-rgb)";
        return `<div class="c" style="background:rgba(${col},${a.toFixed(2)});${v ? `box-shadow:0 0 ${Math.round(a * 14)}px rgba(${col},.4)` : ""}">${v || ""}</div>`;
      }).join("")}`).join("")}</div>`;
  };
})();
