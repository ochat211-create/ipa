(function () {
  const { esc, formatDate, statusBadge, planLabel } = window.AuroraUI;

  async function renderDashboard(root, app) {
    const t = window.AuroraI18n.t;
    root.innerHTML = `<div class="am-empty"><span class="am-spinner"></span></div>`;

    const [statsRes, actRes, chartRes] = await Promise.all([
      window.AuroraApi.get('/api/v1/dashboard/stats'),
      window.AuroraApi.get('/api/v1/dashboard/activity'),
      window.AuroraApi.get('/api/v1/dashboard/charts?range=daily'),
    ]);

    const s = statsRes.data;
    const a = actRes.data;
    const role = app.user.role;

    const cards = [
      { label: t('available_credit'), val: s.available_credit_unlimited ? t('unlimited') : `$${s.available_credit_usd}`, sub: 'USD' },
      { label: t('total_keys'), val: s.total_keys, sub: `${s.hwid_bound_keys} ${t('hwid_bound')}` },
      { label: t('active_keys'), val: s.active_keys, badge: 'active' },
      { label: t('unused_keys'), val: s.unused_keys, badge: 'unused' },
      { label: t('expired_keys'), val: s.expired_keys, badge: 'expired' },
      { label: t('banned_keys'), val: s.banned_keys, badge: 'banned' },
      { label: t('paused_keys'), val: s.paused_keys, badge: 'paused' },
      { label: t('keys_today'), val: s.keys_generated_today, sub: `$${s.revenue_today_usd}` },
      { label: t('credit_spent_today'), val: `$${s.credit_spent_today_usd}` },
      { label: t('total_consumption'), val: `$${s.total_credit_consumption_usd}` },
    ];

    if (role === 'developer') {
      cards.push({ label: t('total_admins'), val: s.total_admins });
    }
    if (role === 'developer' || role === 'admin') {
      cards.push({ label: t('total_resellers'), val: s.total_resellers });
    }
    cards.push(
      { label: t('website_status'), val: s.website_status === 'online' ? t('online') : t('maintenance'), badge: s.website_status },
      { label: t('api_status'), val: s.api_status === 'online' ? t('online') : t('maintenance'), badge: s.api_status }
    );

    const annHtml = (a.announcements || [])
      .map(
        (ann) => `
          <div class="am-banner am-banner-${ann.severity === 'critical' ? 'danger' : ann.severity === 'warning' ? 'warning' : 'info'}">
            <div>
              <strong>${esc(ann.title)}</strong>
              <div class="text-xs opacity-90 mt-1">${esc(ann.content)}</div>
            </div>
            <span class="text-xs font-mono opacity-75">${esc(formatDate(ann.created_at))}</span>
          </div>
        `
      )
      .join('');

    root.innerHTML = `
      ${annHtml}
      <div class="am-stats-grid mb-5">
        ${cards
          .map(
            (c) => `
          <div class="am-stat-card">
            <div class="am-stat-label">
              <span>${esc(c.label)}</span>
              ${c.badge ? `<span class="am-badge am-badge-${esc(c.badge)}" style="padding:1px 7px;font-size:10px">${esc(c.badge)}</span>` : ''}
            </div>
            <div class="am-stat-value">${esc(c.val)}</div>
            ${c.sub ? `<div class="am-stat-sub">${esc(c.sub)}</div>` : ''}
          </div>
        `
          )
          .join('')}
      </div>

      <div class="am-card mb-5">
        <div class="am-flex-between mb-4">
          <div>
            <h2 class="am-card-title">${esc(t('sales_chart'))}</h2>
            <p class="am-card-desc">${esc(t('total_keys'))} & USD</p>
          </div>
          <div class="am-flex-gap">
            <button class="am-btn am-btn-primary am-btn-sm" data-chart-range="daily">${esc(t('daily'))}</button>
            <button class="am-btn am-btn-secondary am-btn-sm" data-chart-range="weekly">${esc(t('weekly'))}</button>
            <button class="am-btn am-btn-secondary am-btn-sm" data-chart-range="monthly">${esc(t('monthly'))}</button>
          </div>
        </div>
        <div id="dash-sales-chart"></div>
      </div>

      <div class="am-grid-2 mb-5">
        <div class="am-card">
          <h3 class="am-card-title mb-3">${esc(t('recent_keys'))}</h3>
          <div class="am-table-wrap">
            <table class="am-table">
              <thead>
                <tr>
                  <th>${esc(t('plan'))}</th>
                  <th>${esc(t('status'))}</th>
                  <th>${esc(t('creator'))}</th>
                  <th>${esc(t('created_at'))}</th>
                </tr>
              </thead>
              <tbody>
                ${
                  a.recent_keys.length === 0
                    ? `<tr><td colspan="4" class="am-empty">${esc(t('no_data'))}</td></tr>`
                    : a.recent_keys
                        .map(
                          (k) => `
                    <tr>
                      <td>${esc(planLabel(k.plan, k.duration_seconds))}</td>
                      <td>${statusBadge(k.status)}</td>
                      <td>${esc(k.creator_username || '—')}</td>
                      <td class="font-mono text-xs">${esc(formatDate(k.created_at))}</td>
                    </tr>`
                        )
                        .join('')
                }
              </tbody>
            </table>
          </div>
        </div>

        <div class="am-card">
          <h3 class="am-card-title mb-3">${esc(t('recent_transactions'))}</h3>
          <div class="am-table-wrap">
            <table class="am-table">
              <thead>
                <tr>
                  <th>${esc(t('username'))}</th>
                  <th>Type</th>
                  <th>USD</th>
                  <th>${esc(t('created_at'))}</th>
                </tr>
              </thead>
              <tbody>
                ${
                  a.recent_transactions.length === 0
                    ? `<tr><td colspan="4" class="am-empty">${esc(t('no_data'))}</td></tr>`
                    : a.recent_transactions
                        .map(
                          (tx) => `
                    <tr>
                      <td>${esc(tx.account_username)}</td>
                      <td><span class="am-badge">${esc(tx.type)}</span></td>
                      <td class="font-mono">${tx.amount_cents >= 0 ? '+' : ''}$${esc(tx.amount_usd)}</td>
                      <td class="font-mono text-xs">${esc(formatDate(tx.created_at))}</td>
                    </tr>`
                        )
                        .join('')
                }
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div class="am-card">
        <h3 class="am-card-title mb-3">${esc(t('recent_activity'))}</h3>
        <div class="am-table-wrap">
          <table class="am-table">
            <thead>
              <tr>
                <th>${esc(t('username'))}</th>
                <th>Action</th>
                <th>Target</th>
                <th>Result</th>
                <th>${esc(t('created_at'))}</th>
              </tr>
            </thead>
            <tbody>
              ${
                a.recent_activity.length === 0
                  ? `<tr><td colspan="5" class="am-empty">${esc(t('no_data'))}</td></tr>`
                  : a.recent_activity
                      .map(
                        (ev) => `
                  <tr>
                    <td>${esc(ev.actor_username || 'system')}</td>
                    <td class="font-mono text-xs">${esc(ev.action)}</td>
                    <td class="font-mono text-xs">${esc(ev.target_resource || '—')}</td>
                    <td><span class="am-badge ${ev.result === 'success' ? 'am-badge-success' : 'am-badge-danger'}">${esc(ev.result)}</span></td>
                    <td class="font-mono text-xs">${esc(formatDate(ev.created_at))}</td>
                  </tr>`
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    const chartEl = document.getElementById('dash-sales-chart');
    window.AuroraCharts.renderBarChart(chartEl, chartRes.data.sales_series, 'keys_count', (v) => `${v} keys`);

    root.querySelectorAll('[data-chart-range]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const range = btn.getAttribute('data-chart-range');
        root.querySelectorAll('[data-chart-range]').forEach((b) => {
          b.className = b === btn ? 'am-btn am-btn-primary am-btn-sm' : 'am-btn am-btn-secondary am-btn-sm';
        });
        const next = await window.AuroraApi.get(`/api/v1/dashboard/charts?range=${range}`);
        window.AuroraCharts.renderBarChart(chartEl, next.data.sales_series, 'keys_count', (v) => `${v} keys`);
      });
    });
  }

  async function renderStatistics(root) {
    const t = window.AuroraI18n.t;
    root.innerHTML = `<div class="am-empty"><span class="am-spinner"></span></div>`;
    let currentRange = 'daily';

    async function load() {
      const [statsRes, chartRes] = await Promise.all([
        window.AuroraApi.get('/api/v1/dashboard/stats'),
        window.AuroraApi.get(`/api/v1/dashboard/charts?range=${currentRange}`),
      ]);
      const s = statsRes.data;
      const c = chartRes.data;

      root.innerHTML = `
        <div class="am-stats-grid mb-5">
          <div class="am-stat-card"><div class="am-stat-label">${esc(t('total_keys'))}</div><div class="am-stat-value">${s.total_keys}</div></div>
          <div class="am-stat-card"><div class="am-stat-label">${esc(t('active_keys'))}</div><div class="am-stat-value">${s.active_keys}</div></div>
          <div class="am-stat-card"><div class="am-stat-label">${esc(t('keys_today'))}</div><div class="am-stat-value">${s.keys_generated_today}</div></div>
          <div class="am-stat-card"><div class="am-stat-label">Total Revenue</div><div class="am-stat-value">$${esc(s.total_revenue_usd)}</div></div>
          <div class="am-stat-card"><div class="am-stat-label">${esc(t('total_consumption'))}</div><div class="am-stat-value">$${esc(s.total_credit_consumption_usd)}</div></div>
        </div>

        <div class="am-card mb-5">
          <div class="am-flex-between mb-4">
            <h2 class="am-card-title">${esc(t('sales_chart'))} (${esc(currentRange)})</h2>
            <div class="am-flex-gap">
              ${['daily', 'weekly', 'monthly']
                .map(
                  (r) =>
                    `<button class="am-btn ${r === currentRange ? 'am-btn-primary' : 'am-btn-secondary'} am-btn-sm" data-stat-range="${r}">${esc(t(r))}</button>`
                )
                .join('')}
            </div>
          </div>
          <div id="stat-keys-chart" class="mb-4"></div>
          <h3 class="am-card-title mb-2">USD Volume</h3>
          <div id="stat-rev-chart"></div>
        </div>

        <div class="am-grid-2">
          <div class="am-card">
            <h3 class="am-card-title mb-3">Plan Breakdown</h3>
            <div class="am-table-wrap">
              <table class="am-table">
                <thead><tr><th>${esc(t('plan'))}</th><th>Keys</th><th>USD</th></tr></thead>
                <tbody>
                  ${
                    c.plan_breakdown.length === 0
                      ? `<tr><td colspan="3" class="am-empty">${esc(t('no_data'))}</td></tr>`
                      : c.plan_breakdown
                          .map((p) => `<tr><td>${esc(planLabel(p.plan))}</td><td class="font-mono">${p.count}</td><td class="font-mono">$${esc(p.revenue_usd)}</td></tr>`)
                          .join('')
                  }
                </tbody>
              </table>
            </div>
          </div>

          <div class="am-card">
            <h3 class="am-card-title mb-3">Status Breakdown</h3>
            <div class="am-table-wrap">
              <table class="am-table">
                <thead><tr><th>${esc(t('status'))}</th><th>Count</th></tr></thead>
                <tbody>
                  ${['unused', 'active', 'paused', 'expired', 'banned']
                    .map((st) => `<tr><td>${statusBadge(st)}</td><td class="font-mono">${c.status_breakdown[st] || 0}</td></tr>`)
                    .join('')}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `;

      window.AuroraCharts.renderBarChart(document.getElementById('stat-keys-chart'), c.sales_series, 'keys_count', (v) => `${v} keys`);
      window.AuroraCharts.renderBarChart(document.getElementById('stat-rev-chart'), c.sales_series, 'revenue_usd', (v) => `$${v.toFixed(2)}`);

      root.querySelectorAll('[data-stat-range]').forEach((b) => {
        b.onclick = () => {
          currentRange = b.getAttribute('data-stat-range');
          load();
        };
      });
    }

    await load();
  }

  window.AuroraPages = window.AuroraPages || {};
  window.AuroraPages.dashboard = renderDashboard;
  window.AuroraPages.statistics = renderStatistics;
})();
