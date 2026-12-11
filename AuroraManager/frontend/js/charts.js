(function () {
  function renderBarChart(container, series, valueKey = 'keys_count', valueFormatter = (v) => String(v)) {
    if (!container) return;
    if (!series || series.length === 0) {
      container.innerHTML = `<div class="am-empty">${window.AuroraI18n.t('no_data')}</div>`;
      return;
    }

    const width = 680;
    const height = 220;
    const padL = 42;
    const padR = 14;
    const padT = 18;
    const padB = 34;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;
    const maxVal = Math.max(1, ...series.map((d) => Number(d[valueKey] || 0)));
    const barSlot = plotW / series.length;
    const barW = Math.max(6, Math.min(34, barSlot * 0.62));

    const gridLines = [0, 0.25, 0.5, 0.75, 1]
      .map((ratio) => {
        const y = padT + plotH - ratio * plotH;
        const val = Math.round(maxVal * ratio * 100) / 100;
        return `
          <line x1="${padL}" y1="${y}" x2="${width - padR}" y2="${y}" stroke="rgba(255,255,255,0.08)" stroke-width="1"/>
          <text x="${padL - 8}" y="${y + 4}" text-anchor="end" fill="#737373" font-size="10" font-family="Geist Mono, monospace">${val}</text>
        `;
      })
      .join('');

    const stepLabel = series.length > 10 ? 2 : 1;
    const bars = series
      .map((item, idx) => {
        const val = Number(item[valueKey] || 0);
        const h = (val / maxVal) * plotH;
        const x = padL + idx * barSlot + (barSlot - barW) / 2;
        const y = padT + plotH - h;
        const label = idx % stepLabel === 0 ? String(item.label).slice(-5) : '';
        return `
          <g>
            <rect x="${x}" y="${y}" width="${barW}" height="${Math.max(2, h)}" rx="4" fill="${val > 0 ? '#e5e5e5' : '#262626'}">
              <title>${item.label}: ${valueFormatter(val)}</title>
            </rect>
            ${
              label
                ? `<text x="${x + barW / 2}" y="${height - 10}" text-anchor="middle" fill="#a1a1a1" font-size="10" font-family="Geist Mono, monospace">${label}</text>`
                : ''
            }
          </g>
        `;
      })
      .join('');

    container.innerHTML = `
      <svg viewBox="0 0 ${width} ${height}" style="width:100%;height:auto;display:block">
        ${gridLines}
        ${bars}
      </svg>
    `;
  }

  window.AuroraCharts = { renderBarChart };
})();
