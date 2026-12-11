(function () {
  const { esc, toast, openModal, closeModal, confirmDialog, formatDate, planLabel, copyText } = window.AuroraUI;

  async function renderPricing(root, app) {
    const t = window.AuroraI18n.t;
    const isDev = app.user.role === 'developer';
    const [pRes, rRes] = await Promise.all([
      window.AuroraApi.get('/api/v1/pricing'),
      isDev ? window.AuroraApi.get('/api/v1/accounts?role=reseller&limit=100') : Promise.resolve({ data: { items: [] } }),
    ]);

    const { plans, reseller_overrides = [], history = [] } = pRes.data;
    const resellers = rRes.data.items || [];

    root.innerHTML = `
      <div class="am-grid-5 mb-5">
        ${plans
          .map(
            (p) => `
          <div class="am-card">
            <div class="text-xs text-muted-foreground">${
              p.id === 'hour'
                ? '1–24 hours (hour)'
                : p.id === 'custom'
                  ? '1–30 days (custom)'
                  : `${p.duration_hours} hours (${p.id})`
            }</div>
            <h3 class="text-lg font-bold mt-1">${esc(planLabel(p.id))}</h3>
            <div class="text-2xl font-bold font-mono mt-3">$${esc(p.effective_price_usd)} <span class="text-xs font-normal text-muted-foreground">USD${
              p.id === 'hour' ? ` ${esc(t('per_hour_unit'))}` : p.id === 'custom' ? ` ${esc(t('per_day_unit'))}` : ''
            }</span></div>
            ${p.is_custom_price ? `<div class="am-badge am-badge-info mt-2">Custom Reseller Rate</div>` : ''}
            ${
              isDev
                ? `<div class="mt-4 am-flex-gap">
                    <input id="pr-${esc(p.id)}" class="am-input font-mono" style="max-width:110px" value="${esc(p.global_price_usd)}">
                    <button class="am-btn am-btn-primary am-btn-sm" data-save-plan="${esc(p.id)}">${esc(t('save'))}</button>
                  </div>`
                : ''
            }
          </div>
        `
          )
          .join('')}
      </div>

      ${
        isDev
          ? `
        <div class="am-grid-2">
          <div class="am-card">
            <h3 class="am-card-title mb-3">Individual Reseller Pricing</h3>
            <form id="rp-form" class="am-toolbar">
              <select id="rp-reseller" class="am-select" style="max-width:180px" required>
                ${resellers.map((r) => `<option value="${esc(r.id)}">${esc(r.username)}</option>`).join('')}
              </select>
              <select id="rp-plan" class="am-select" style="max-width:130px">
                <option value="hour">hour</option>
                <option value="1day">1day</option>
                <option value="7day">7day</option>
                <option value="31day">31day</option>
                <option value="custom">custom</option>
              </select>
              <input id="rp-price" class="am-input font-mono" style="max-width:100px" placeholder="1.50" required>
              <button type="submit" class="am-btn am-btn-primary am-btn-sm">${esc(t('save'))}</button>
            </form>
            <div class="am-table-wrap">
              <table class="am-table">
                <thead><tr><th>Reseller</th><th>Plan</th><th>USD</th><th></th></tr></thead>
                <tbody>
                  ${
                    reseller_overrides.length === 0
                      ? `<tr><td colspan="4" class="am-empty">${esc(t('no_data'))}</td></tr>`
                      : reseller_overrides
                          .map(
                            (o) => `
                      <tr>
                        <td>${esc(o.reseller_username)}</td>
                        <td>${esc(o.plan_id)}</td>
                        <td class="font-mono">$${esc(o.price_usd)}</td>
                        <td><button class="am-btn am-btn-danger am-btn-sm" data-del-rp="${esc(o.reseller_account_id)}:${esc(o.plan_id)}">${esc(t('delete'))}</button></td>
                      </tr>`
                          )
                          .join('')
                  }
                </tbody>
              </table>
            </div>
          </div>

          <div class="am-card">
            <h3 class="am-card-title mb-3">Historical Pricing</h3>
            <div class="am-table-wrap">
              <table class="am-table">
                <thead><tr><th>Scope</th><th>Plan</th><th>Old</th><th>New</th><th>Date</th></tr></thead>
                <tbody>
                  ${
                    history.length === 0
                      ? `<tr><td colspan="5" class="am-empty">${esc(t('no_data'))}</td></tr>`
                      : history
                          .map(
                            (h) => `
                      <tr>
                        <td>${esc(h.scope)}${h.reseller_username ? ` (${esc(h.reseller_username)})` : ''}</td>
                        <td>${esc(h.plan_id)}</td>
                        <td class="font-mono">${h.previous_price_usd !== null ? '$' + esc(h.previous_price_usd) : '—'}</td>
                        <td class="font-mono">$${esc(h.new_price_usd)}</td>
                        <td class="font-mono text-xs">${esc(formatDate(h.created_at))}</td>
                      </tr>`
                          )
                          .join('')
                  }
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `
          : ''
      }
    `;

    root.querySelectorAll('[data-save-plan]').forEach((btn) => {
      btn.onclick = async () => {
        const plan = btn.getAttribute('data-save-plan');
        const price = document.getElementById(`pr-${plan}`).value.trim();
        try {
          await window.AuroraApi.patch(`/api/v1/pricing/${plan}`, { price });
          toast(`Updated ${plan} price to $${price}`, 'success');
          renderPricing(root, app);
        } catch (err) { toast(err.message, 'error'); }
      };
    });

    const rpForm = document.getElementById('rp-form');
    if (rpForm) {
      rpForm.onsubmit = async (e) => {
        e.preventDefault();
        try {
          await window.AuroraApi.post('/api/v1/pricing/reseller', {
            reseller_account_id: document.getElementById('rp-reseller').value,
            plan: document.getElementById('rp-plan').value,
            price: document.getElementById('rp-price').value.trim(),
          });
          toast('Reseller custom price saved', 'success');
          renderPricing(root, app);
        } catch (err) { toast(err.message, 'error'); }
      };
    }

    root.querySelectorAll('[data-del-rp]').forEach((btn) => {
      btn.onclick = async () => {
        const [rid, pl] = btn.getAttribute('data-del-rp').split(':');
        try {
          await window.AuroraApi.del(`/api/v1/pricing/reseller/${rid}/${pl}`);
          toast('Override removed', 'success');
          renderPricing(root, app);
        } catch (err) { toast(err.message, 'error'); }
      };
    });
  }

  async function renderAnnouncements(root, app) {
    const t = window.AuroraI18n.t;
    const isDev = app.user.role === 'developer';
    const res = await window.AuroraApi.get(`/api/v1/announcements${isDev ? '?all=true' : ''}`);
    const items = res.data.items || [];

    root.innerHTML = `
      ${
        isDev
          ? `<div class="am-card mb-5">
              <h3 class="am-card-title mb-3">Publish Announcement</h3>
              <form id="ann-form">
                <div class="am-grid-2">
                  <div class="am-field-group"><label class="am-label">Title</label><input id="ann-title" class="am-input" required></div>
                  <div class="am-field-group">
                    <label class="am-label">Severity</label>
                    <select id="ann-sev" class="am-select">
                      <option value="info">info</option>
                      <option value="success">success</option>
                      <option value="warning">warning</option>
                      <option value="critical">critical</option>
                    </select>
                  </div>
                </div>
                <div class="am-field-group"><label class="am-label">Content</label><textarea id="ann-body" rows="3" class="am-textarea" required></textarea></div>
                <button type="submit" class="am-btn am-btn-primary">${esc(t('create'))}</button>
              </form>
            </div>`
          : ''
      }
      <div class="space-y-3">
        ${
          items.length === 0
            ? `<div class="am-card am-empty">${esc(t('no_data'))}</div>`
            : items
                .map(
                  (a) => `
            <div class="am-card">
              <div class="am-flex-between mb-2">
                <div class="am-flex-gap">
                  <span class="am-badge am-badge-${esc(a.severity)}">${esc(a.severity)}</span>
                  <strong>${esc(a.title)}</strong>
                  ${!a.is_active ? `<span class="am-badge am-badge-deleted">Inactive</span>` : ''}
                </div>
                <span class="text-xs font-mono text-muted-foreground">${esc(formatDate(a.created_at))}</span>
              </div>
              <p class="text-sm text-muted-foreground">${esc(a.content)}</p>
              ${
                isDev
                  ? `<div class="am-flex-gap mt-3">
                      <button class="am-btn am-btn-secondary am-btn-sm" data-ann-toggle="${esc(a.id)}" data-active="${a.is_active ? '1' : '0'}">${a.is_active ? esc(t('disable')) : esc(t('enable'))}</button>
                      <button class="am-btn am-btn-danger am-btn-sm" data-ann-del="${esc(a.id)}">${esc(t('delete'))}</button>
                    </div>`
                  : ''
              }
            </div>`
                )
                .join('')
        }
      </div>
    `;

    const form = document.getElementById('ann-form');
    if (form) {
      form.onsubmit = async (e) => {
        e.preventDefault();
        try {
          await window.AuroraApi.post('/api/v1/announcements', {
            title: document.getElementById('ann-title').value.trim(),
            content: document.getElementById('ann-body').value.trim(),
            severity: document.getElementById('ann-sev').value,
          });
          toast('Announcement published', 'success');
          renderAnnouncements(root, app);
        } catch (err) { toast(err.message, 'error'); }
      };
    }

    root.querySelectorAll('[data-ann-toggle]').forEach((b) => {
      b.onclick = async () => {
        await window.AuroraApi.patch(`/api/v1/announcements/${b.getAttribute('data-ann-toggle')}`, {
          is_active: b.getAttribute('data-active') !== '1',
        });
        renderAnnouncements(root, app);
      };
    });
    root.querySelectorAll('[data-ann-del]').forEach((b) => {
      b.onclick = () =>
        confirmDialog({
          title: 'Delete Announcement',
          onConfirm: async () => {
            await window.AuroraApi.del(`/api/v1/announcements/${b.getAttribute('data-ann-del')}`);
            renderAnnouncements(root, app);
          },
        });
    });
  }

  async function renderMaintenanceControl(root) {
    const t = window.AuroraI18n.t;
    const res = await window.AuroraApi.get('/api/v1/maintenance');
    const m = res.data;

    root.innerHTML = `
      <div class="am-grid-2 mb-5">
        <div class="am-card">
          <div class="am-flex-between mb-3">
            <h3 class="am-card-title">${esc(t('website_maintenance'))}</h3>
            <span class="am-badge ${m.website_enabled ? 'am-badge-maintenance' : 'am-badge-online'}">${m.website_enabled ? esc(t('maintenance')) : esc(t('online'))}</span>
          </div>
          <p class="text-xs text-muted-foreground mb-4">Blocks Admin & Reseller panel access while Developer keeps full access.</p>
          <div class="am-field-group"><label class="am-label">Message</label><textarea id="mw-msg" rows="3" class="am-textarea">${esc(m.website_message || '')}</textarea></div>
          <div class="am-field-group"><label class="am-label">Expires At (ISO-8601 UTC, optional)</label><input id="mw-exp" class="am-input font-mono" value="${esc(m.website_expires_at || '')}" placeholder="2026-12-01T12:00:00Z"></div>
          <div class="am-flex-gap">
            <button id="mw-on" class="am-btn am-btn-warning">${esc(t('enable'))}</button>
            <button id="mw-off" class="am-btn am-btn-success">${esc(t('disable'))}</button>
          </div>
        </div>

        <div class="am-card">
          <div class="am-flex-between mb-3">
            <h3 class="am-card-title">${esc(t('api_maintenance'))}</h3>
            <span class="am-badge ${m.api_enabled ? 'am-badge-maintenance' : 'am-badge-online'}">${m.api_enabled ? esc(t('maintenance')) : esc(t('online'))}</span>
          </div>
          <p class="text-xs text-muted-foreground mb-4">Returns MAINTENANCE (503) on /api/v1/license/* while keeping website and keys intact. Active license countdown continues unless you trigger compensation below.</p>
          <div class="am-field-group"><label class="am-label">Message</label><textarea id="ma-msg" rows="3" class="am-textarea">${esc(m.api_message || '')}</textarea></div>
          <div class="am-field-group"><label class="am-label">Expires At (ISO-8601 UTC, optional)</label><input id="ma-exp" class="am-input font-mono" value="${esc(m.api_expires_at || '')}" placeholder="2026-12-01T12:00:00Z"></div>
          <div class="am-flex-gap">
            <button id="ma-on" class="am-btn am-btn-warning">${esc(t('enable'))}</button>
            <button id="ma-off" class="am-btn am-btn-success">${esc(t('disable'))}</button>
          </div>
        </div>
      </div>

      <div class="am-card">
        <h3 class="am-card-title mb-2">Downtime Compensation (Extend Active Licenses)</h3>
        <p class="am-card-desc mb-4">Optionally extend all currently active licenses by a number of hours after maintenance.</p>
        <div class="am-toolbar">
          <input id="mc-hours" type="number" min="1" max="720" value="2" class="am-input font-mono" style="max-width:120px">
          <input id="mc-reason" class="am-input" style="max-width:300px" value="Maintenance downtime compensation">
          <button id="mc-run" class="am-btn am-btn-primary">Extend Active Licenses</button>
        </div>
      </div>
    `;

    async function saveWeb(enabled) {
      try {
        await window.AuroraApi.post('/api/v1/maintenance/website', {
          enabled,
          message: document.getElementById('mw-msg').value.trim(),
          expires_at: document.getElementById('mw-exp').value.trim() || null,
        });
        toast(`Website maintenance ${enabled ? 'enabled' : 'disabled'}`, 'success');
        renderMaintenanceControl(root);
      } catch (err) { toast(err.message, 'error'); }
    }
    async function saveApi(enabled) {
      try {
        await window.AuroraApi.post('/api/v1/maintenance/license-api', {
          enabled,
          message: document.getElementById('ma-msg').value.trim(),
          expires_at: document.getElementById('ma-exp').value.trim() || null,
        });
        toast(`License API maintenance ${enabled ? 'enabled' : 'disabled'}`, 'success');
        renderMaintenanceControl(root);
      } catch (err) { toast(err.message, 'error'); }
    }

    document.getElementById('mw-on').onclick = () => saveWeb(true);
    document.getElementById('mw-off').onclick = () => saveWeb(false);
    document.getElementById('ma-on').onclick = () => saveApi(true);
    document.getElementById('ma-off').onclick = () => saveApi(false);
    document.getElementById('mc-run').onclick = () => {
      const hours = parseInt(document.getElementById('mc-hours').value, 10);
      confirmDialog({
        title: 'Compensate Active Licenses',
        message: `Extend ALL currently active licenses by ${hours} hour(s)?`,
        danger: false,
        onConfirm: async () => {
          const r = await window.AuroraApi.post('/api/v1/maintenance/compensate', {
            hours,
            reason: document.getElementById('mc-reason').value.trim(),
            confirm: true,
          });
          toast(`Extended ${r.data.affected_count} active license(s)`, 'success');
        },
      });
    };
  }

  async function renderSystemSettings(root) {
    const t = window.AuroraI18n.t;
    const [setRes, healthRes, logRes] = await Promise.all([
      window.AuroraApi.get('/api/v1/system/settings'),
      window.AuroraApi.get('/api/v1/system/health'),
      window.AuroraApi.get('/api/v1/system/logs'),
    ]);
    const st = setRes.data;
    const h = healthRes.data;
    const lg = logRes.data;

    root.innerHTML = `
      <div class="am-grid-2 mb-5">
        <div class="am-card">
          <h3 class="am-card-title mb-3">${esc(t('nav_system_settings'))}</h3>
          <form id="sys-form">
            <div class="am-field-group"><label class="am-label">Max Bulk Generate Quantity</label><input id="s-maxqty" type="number" class="am-input font-mono" value="${esc(st.max_bulk_generate_quantity)}"></div>
            <div class="am-field-group"><label class="am-label">Reseller HWID Reset Limit</label><input id="s-hwidlim" type="number" class="am-input font-mono" value="${esc(st.hwid_reset_limit_reseller)}"></div>
            <div class="am-field-group"><label class="am-label">HWID Reset Cooldown (minutes)</label><input id="s-hwidcd" type="number" class="am-input font-mono" value="${esc(st.hwid_reset_cooldown_minutes)}"></div>
            <div class="am-field-group"><label class="am-label">License API Rate Limit (/min)</label><input id="s-apirl" type="number" class="am-input font-mono" value="${esc(st.api_rate_limit_per_minute)}"></div>
            <div class="am-field-group"><label class="am-label">Login Rate Limit (/15min)</label><input id="s-loginrl" type="number" class="am-input font-mono" value="${esc(st.login_rate_limit_per_15min)}"></div>
            <div class="am-field-group"><label class="am-label">Minimum App Version (semver)</label><input id="s-minver" class="am-input font-mono" value="${esc(st.min_app_version)}"></div>
            <button type="submit" class="am-btn am-btn-primary">${esc(t('save'))}</button>
          </form>
        </div>

        <div class="am-card">
          <h3 class="am-card-title mb-3">${esc(t('server_health'))}</h3>
          <div class="space-y-2 text-sm mb-4">
            <div class="am-flex-between"><span class="text-muted-foreground">Node.js</span><span class="font-mono">${esc(h.server.node_version)}</span></div>
            <div class="am-flex-between"><span class="text-muted-foreground">Uptime</span><span class="font-mono">${h.server.uptime_seconds}s</span></div>
            <div class="am-flex-between"><span class="text-muted-foreground">Memory RSS / OS Free</span><span class="font-mono">${h.server.rss_mb} MB / ${h.server.os_free_mem_mb} MB</span></div>
            <div class="am-flex-between"><span class="text-muted-foreground">PostgreSQL Latency</span><span class="font-mono">${h.database.latency_ms} ms</span></div>
            <div class="am-flex-between"><span class="text-muted-foreground">DB Size</span><span class="font-mono">${Math.round(h.database.size_bytes / 1024)} KB</span></div>
            <div class="am-flex-between"><span class="text-muted-foreground">Active Web / API Sessions</span><span class="font-mono">${h.database.active_web_sessions} / ${h.database.active_api_sessions}</span></div>
          </div>

          <div class="am-flex-gap mb-4">
            <button id="sys-backup" class="am-btn am-btn-primary am-btn-sm">${esc(t('create_backup'))}</button>
            <button id="sys-revoke-all" class="am-btn am-btn-danger am-btn-sm">${esc(t('revoke_all_sessions'))}</button>
          </div>

          <h4 class="text-xs uppercase text-muted-foreground mb-2">Recent Backups</h4>
          <div class="am-code-block" style="max-height:140px">${
            lg.backups.length === 0
              ? 'No backups yet.'
              : lg.backups.map((b) => `${b.name} (${Math.round(b.size_bytes / 1024)} KB)`).join('\n')
          }</div>
        </div>
      </div>

      <div class="am-card">
        <h3 class="am-card-title mb-2">System Logs</h3>
        <div class="am-code-block" style="max-height:260px">${
          lg.log_files.length === 0
            ? 'No PM2 log files written yet.'
            : esc(lg.log_files.map((f) => `=== ${f.file} ===\n${f.lines.slice(-40).join('\n')}`).join('\n\n'))
        }</div>
      </div>
    `;

    document.getElementById('sys-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        await window.AuroraApi.post('/api/v1/system/settings', {
          max_bulk_generate_quantity: parseInt(document.getElementById('s-maxqty').value, 10),
          hwid_reset_limit_reseller: parseInt(document.getElementById('s-hwidlim').value, 10),
          hwid_reset_cooldown_minutes: parseInt(document.getElementById('s-hwidcd').value, 10),
          api_rate_limit_per_minute: parseInt(document.getElementById('s-apirl').value, 10),
          login_rate_limit_per_15min: parseInt(document.getElementById('s-loginrl').value, 10),
          min_app_version: document.getElementById('s-minver').value.trim(),
        });
        toast('System settings saved', 'success');
      } catch (err) { toast(err.message, 'error'); }
    };

    document.getElementById('sys-backup').onclick = async () => {
      try {
        const b = await window.AuroraApi.post('/api/v1/system/backup', {});
        toast(`Backup created: ${b.data.filename}`, 'success');
        renderSystemSettings(root);
      } catch (err) { toast(err.message, 'error'); }
    };

    document.getElementById('sys-revoke-all').onclick = () => {
      confirmDialog({
        title: t('revoke_all_sessions'),
        message: 'Force logout all other active website users?',
        onConfirm: async () => {
          const r = await window.AuroraApi.post('/api/v1/system/revoke-all-sessions', { include_self: false });
          toast(`Revoked ${r.data.revoked_count} session(s)`, 'success');
          renderSystemSettings(root);
        },
      });
    };
  }

  async function renderAuditLogs(root) {
    const t = window.AuroraI18n.t;
    let page = 1;
    let action = '';
    let actor = '';

    root.innerHTML = `
      <div class="am-card">
        <div class="am-toolbar">
          <input id="au-action" class="am-input" style="max-width:200px" placeholder="Filter action (e.g. license.)">
          <input id="au-actor" class="am-input" style="max-width:180px" placeholder="Filter actor username">
          <button id="au-ref" class="am-btn am-btn-secondary am-btn-sm">${esc(t('refresh'))}</button>
        </div>
        <div class="am-table-wrap">
          <table class="am-table">
            <thead><tr><th>Time</th><th>Actor</th><th>Role</th><th>Action</th><th>Target</th><th>Result</th><th>Details</th></tr></thead>
            <tbody id="au-tbody"></tbody>
          </table>
        </div>
        <div id="au-pag" class="am-pagination"></div>
      </div>
    `;

    async function load() {
      const q = new URLSearchParams({ page: String(page), limit: '25' });
      if (action) q.set('action', action);
      if (actor) q.set('actor', actor);
      const res = await window.AuroraApi.get(`/api/v1/system/audit?${q.toString()}`);
      const { items, pagination } = res.data;
      document.getElementById('au-tbody').innerHTML =
        items.length === 0
          ? `<tr><td colspan="7" class="am-empty">${esc(t('no_data'))}</td></tr>`
          : items
              .map(
                (r) => `
          <tr>
            <td class="font-mono text-xs">${esc(formatDate(r.created_at))}</td>
            <td>${esc(r.actor_username || 'system')}</td>
            <td>${esc(r.actor_role || '—')}</td>
            <td class="font-mono text-xs">${esc(r.action)}</td>
            <td class="font-mono text-xs">${esc(r.target_resource || '—')}</td>
            <td><span class="am-badge ${r.result === 'success' ? 'am-badge-success' : 'am-badge-danger'}">${esc(r.result)}</span></td>
            <td class="font-mono text-xs" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(JSON.stringify(r.new_value || {}))}</td>
          </tr>`
              )
              .join('');

      document.getElementById('au-pag').innerHTML = `
        <span>Page ${pagination.page} / ${pagination.totalPages} (${pagination.total})</span>
        <div class="am-flex-gap">
          <button id="au-p" class="am-btn am-btn-secondary am-btn-sm" ${pagination.page <= 1 ? 'disabled' : ''}>${esc(t('prev'))}</button>
          <button id="au-n" class="am-btn am-btn-secondary am-btn-sm" ${pagination.page >= pagination.totalPages ? 'disabled' : ''}>${esc(t('next'))}</button>
        </div>
      `;
      document.getElementById('au-p').onclick = () => { page -= 1; load(); };
      document.getElementById('au-n').onclick = () => { page += 1; load(); };
    }

    document.getElementById('au-action').oninput = (e) => { action = e.target.value.trim(); page = 1; load(); };
    document.getElementById('au-actor').oninput = (e) => { actor = e.target.value.trim(); page = 1; load(); };
    document.getElementById('au-ref').onclick = load;
    await load();
  }

  async function renderApiManagement(root, app) {
    const t = window.AuroraI18n.t;
    const base = `${location.origin}/api/v1/partner`;

    const keysRes = await window.AuroraApi.get('/api/v1/partner-keys');
    const apiKeys = keysRes.data.items || [];

    root.innerHTML = `
      <div class="am-grid-2 mb-5">
        <div class="am-card">
          <h2 class="am-card-title mb-1">${esc(t('nav_api_management'))}</h2>
          <p class="am-card-desc mb-4">Create an API token for your Discord/Telegram bot or website to create and manage keys.</p>

          <div class="am-field-group">
            <label class="am-label">Base URL</label>
            <div class="am-flex-gap">
              <input id="pm-base-url" class="am-input font-mono" value="${esc(base)}" readonly style="flex:1">
              <button id="copy-base" type="button" class="am-btn am-btn-secondary">${esc(t('copy'))}</button>
            </div>
          </div>

          <form id="pk-form" class="mt-4">
            <div class="am-field-group">
              <label class="am-label" for="pk-name">API Label</label>
              <input id="pk-name" class="am-input" placeholder="e.g. Discord Bot, Store Website" minlength="2" maxlength="80" required>
            </div>
            <button type="submit" class="am-btn am-btn-primary w-full">Create API</button>
          </form>
        </div>

        <div class="am-card flex flex-col justify-between">
          <div>
            <h2 class="am-card-title mb-1">API Credentials</h2>
            <p class="am-card-desc mb-4">Your generated API token and Base URL appear here immediately after creation.</p>

            <div id="pk-empty-creds" class="am-card-sm text-sm text-muted-foreground">
              Click <strong>Create API</strong> to generate a new token and Base URL for your bot or website.
            </div>

            <div id="pk-new-box" class="am-card-sm space-y-3" style="display:none;border-color:rgba(226,144,0,0.45);background:rgba(226,144,0,0.06)">
              <div class="text-xs font-semibold" style="color:#fde68a">Save this token now — it will only be shown once.</div>
              <div>
                <div class="text-xs text-muted-foreground mb-1">Base URL</div>
                <div class="am-flex-gap">
                  <code id="pk-new-base" class="font-mono text-xs" style="flex:1;word-break:break-all">${esc(base)}</code>
                  <button id="pk-copy-base" type="button" class="am-btn am-btn-secondary am-btn-sm">${esc(t('copy'))}</button>
                </div>
              </div>
              <div>
                <div class="text-xs text-muted-foreground mb-1">API Token (Header: <code class="font-mono">X-API-Key</code>)</div>
                <div class="am-flex-gap">
                  <code id="pk-new-val" class="font-mono text-xs" style="flex:1;word-break:break-all"></code>
                  <button id="pk-copy-new" type="button" class="am-btn am-btn-primary am-btn-sm">${esc(t('copy'))}</button>
                </div>
              </div>
              <div>
                <button id="pk-copy-json" type="button" class="am-btn am-btn-secondary am-btn-sm w-full">Copy Config JSON (Base URL + Token)</button>
              </div>
            </div>
          </div>

          <div class="mt-4 pt-3 border-t border-border text-xs text-muted-foreground font-mono">
            Header: X-API-Key: &lt;TOKEN&gt; &nbsp;|&nbsp; POST /keys/generate • GET /keys • POST /keys/:id/reset-hwid • POST /keys/:id/ban • DELETE /keys/:id • GET /balance
          </div>
        </div>
      </div>

      <div class="am-card">
        <h3 class="am-card-title mb-3">Active API Tokens</h3>
        <div class="am-table-wrap">
          <table class="am-table">
            <thead><tr><th>Name</th><th>Token Prefix</th><th>Last Used</th><th>Created</th><th>${esc(t('actions'))}</th></tr></thead>
            <tbody id="pk-tbody">
              ${
                apiKeys.length === 0
                  ? `<tr><td colspan="5" class="am-empty">No API tokens created yet.</td></tr>`
                  : apiKeys
                      .map(
                        (k) => `
                  <tr>
                    <td class="font-semibold">${esc(k.name)}</td>
                    <td class="font-mono text-xs">${esc(k.key_prefix)}</td>
                    <td class="font-mono text-xs">${esc(formatDate(k.last_used_at))}</td>
                    <td class="font-mono text-xs">${esc(formatDate(k.created_at))}</td>
                    <td><button class="am-btn am-btn-danger am-btn-sm" data-pk-rev="${esc(k.id)}">Revoke</button></td>
                  </tr>`
                      )
                      .join('')
              }
            </tbody>
          </table>
        </div>
      </div>
    `;

    document.getElementById('copy-base').onclick = () => copyText(base);

    document.getElementById('pk-form').onsubmit = async (e) => {
      e.preventDefault();
      try {
        const res = await window.AuroraApi.post('/api/v1/partner-keys', {
          name: document.getElementById('pk-name').value.trim(),
        });
        const raw = res.data.api_key;
        document.getElementById('pk-name').value = '';
        document.getElementById('pk-empty-creds').style.display = 'none';
        document.getElementById('pk-new-val').textContent = raw;
        document.getElementById('pk-new-box').style.display = 'block';
        document.getElementById('pk-copy-base').onclick = () => copyText(base);
        document.getElementById('pk-copy-new').onclick = () => copyText(raw);
        document.getElementById('pk-copy-json').onclick = () =>
          copyText(JSON.stringify({ base_url: base, api_key: raw, header: 'X-API-Key' }, null, 2));
        toast('API token created — copy it now!', 'success');

        const list = await window.AuroraApi.get('/api/v1/partner-keys');
        const tbody = document.getElementById('pk-tbody');
        tbody.innerHTML = list.data.items
          .map(
            (k) => `
          <tr>
            <td class="font-semibold">${esc(k.name)}</td>
            <td class="font-mono text-xs">${esc(k.key_prefix)}</td>
            <td class="font-mono text-xs">${esc(formatDate(k.last_used_at))}</td>
            <td class="font-mono text-xs">${esc(formatDate(k.created_at))}</td>
            <td><button class="am-btn am-btn-danger am-btn-sm" data-pk-rev="${esc(k.id)}">Revoke</button></td>
          </tr>`
          )
          .join('');
        bindRevokeButtons();
      } catch (err) {
        toast(err.message, 'error');
      }
    };

    function bindRevokeButtons() {
      root.querySelectorAll('[data-pk-rev]').forEach((btn) => {
        btn.onclick = () =>
          confirmDialog({
            title: 'Revoke API Token',
            message: 'Any bot or website using this token will stop working immediately.',
            onConfirm: async () => {
              await window.AuroraApi.del(`/api/v1/partner-keys/${btn.getAttribute('data-pk-rev')}`);
              toast('API token revoked', 'success');
              renderApiManagement(root, app);
            },
          });
      });
    }
    bindRevokeButtons();
  }

  window.AuroraPages = window.AuroraPages || {};
  window.AuroraPages.pricing = renderPricing;
  window.AuroraPages.announcements = renderAnnouncements;
  window.AuroraPages['maintenance-control'] = renderMaintenanceControl;
  window.AuroraPages['system-settings'] = renderSystemSettings;
  window.AuroraPages['audit-logs'] = renderAuditLogs;
  window.AuroraPages['api-management'] = renderApiManagement;
})();
