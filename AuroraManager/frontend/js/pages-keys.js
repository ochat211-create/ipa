(function () {
  const { esc, toast, openModal, closeModal, confirmDialog, formatDate, formatDuration, statusBadge, planLabel, copyText, downloadFile } = window.AuroraUI;

  async function renderGenerateKey(root, app) {
    const t = window.AuroraI18n.t;
    root.innerHTML = `<div class="am-empty"><span class="am-spinner"></span></div>`;

    const [pricingRes, balRes] = await Promise.all([
      window.AuroraApi.get('/api/v1/pricing'),
      window.AuroraApi.get('/api/v1/credit/balance'),
    ]);

    const plans = pricingRes.data.plans;
    let balance = balRes.data;
    let selectedPlan = plans[0]?.id || '1day';
    let lastGeneratedKeys = [];
    let isSubmitting = false;

    function getPlanObj() {
      return plans.find((p) => p.id === selectedPlan) || plans[0];
    }

    function fmtCents(c) {
      const sign = c < 0 ? '-' : '';
      const a = Math.abs(c);
      return `${sign}${Math.floor(a / 100)}.${String(a % 100).padStart(2, '0')}`;
    }

    function getDurationState() {
      const p = getPlanObj();
      if (selectedPlan === 'hour') {
        const el = document.getElementById('gen-duration');
        const val = el ? parseInt(el.value, 10) : 1;
        const valid = Number.isInteger(val) && val >= 1 && val <= 24;
        return { isVariable: true, unit: 'hour', value: valid ? val : 0, valid, min: 1, max: 24, multiplier: valid ? val : 0 };
      }
      if (selectedPlan === 'custom') {
        const el = document.getElementById('gen-duration');
        const val = el ? parseInt(el.value, 10) : 3;
        const valid = Number.isInteger(val) && val >= 1 && val <= 30;
        return { isVariable: true, unit: 'day', value: valid ? val : 0, valid, min: 1, max: 30, multiplier: valid ? val : 0 };
      }
      return { isVariable: false, unit: 'fixed', value: p ? p.duration_hours : 24, valid: true, min: 1, max: 1, multiplier: 1 };
    }

    function cardRangeLabel(p) {
      if (p.id === 'hour') return '1–24h';
      if (p.id === 'custom') return '1–30d';
      return `${p.duration_hours}h`;
    }

    function cardPriceLabel(p) {
      if (balance.unlimited_credit) return esc(t('unlimited'));
      if (p.id === 'hour') return `$${esc(p.effective_price_usd)}<span class="text-xs text-muted-foreground">${esc(t('per_hour_unit'))}</span>`;
      if (p.id === 'custom') return `$${esc(p.effective_price_usd)}<span class="text-xs text-muted-foreground">${esc(t('per_day_unit'))}</span>`;
      return `$${esc(p.effective_price_usd)}`;
    }

    root.innerHTML = `
      <div class="am-grid-2">
        <div class="am-card">
          <h2 class="am-card-title mb-1">${esc(t('nav_generate_key'))}</h2>
          <p class="am-card-desc mb-4">17-character uppercase alphanumeric keys (A-Z, 0-9)</p>

          <div class="am-plan-grid mb-4" id="plan-cards">
            ${plans
              .map(
                (p) => `
              <button type="button" class="am-plan-card ${p.id === selectedPlan ? 'selected' : ''}" data-plan="${esc(p.id)}">
                <div class="text-xs text-muted-foreground">${esc(cardRangeLabel(p))}</div>
                <div class="text-sm font-bold mt-1">${esc(planLabel(p.id).split(' (')[0])}</div>
                <div class="font-mono text-sm mt-2 text-primary">${cardPriceLabel(p)}</div>
              </button>
            `
              )
              .join('')}
          </div>

          <form id="gen-form">
            <div class="am-field-group" id="gen-duration-wrap" style="display:none">
              <label class="am-label" for="gen-duration" id="gen-duration-label"></label>
              <div class="am-flex-gap">
                <input id="gen-duration" type="number" min="1" max="24" value="1" class="am-input font-mono" style="max-width:140px">
                <div class="am-flex-gap" id="gen-duration-presets"></div>
              </div>
            </div>
            <div class="am-field-group">
              <label class="am-label" for="gen-qty">${esc(t('quantity'))}</label>
              <input id="gen-qty" type="number" min="1" max="100" value="1" class="am-input font-mono" required>
            </div>
            <div class="am-field-group">
              <label class="am-label" for="gen-notes">${esc(t('notes'))} (optional)</label>
              <input id="gen-notes" type="text" maxlength="200" class="am-input" placeholder="Customer or batch note">
            </div>

            <div class="am-card-sm mb-4 space-y-2 text-sm" id="gen-summary"></div>

            <button id="gen-submit" type="submit" class="am-btn am-btn-primary am-btn-lg w-full">${esc(t('generate_btn'))}</button>
          </form>
        </div>

        <div class="am-card flex flex-col">
          <div class="am-flex-between mb-3">
            <div>
              <h2 class="am-card-title">Generated Output</h2>
              <p id="gen-result-meta" class="am-card-desc">Keys appear one per line.</p>
            </div>
            <div class="am-flex-gap">
              <button id="btn-copy-one" class="am-btn am-btn-secondary am-btn-sm" disabled>${esc(t('copy'))}</button>
              <button id="btn-copy-all" class="am-btn am-btn-secondary am-btn-sm" disabled>${esc(t('copy_all'))}</button>
              <button id="btn-export-txt" class="am-btn am-btn-secondary am-btn-sm" disabled>${esc(t('export_txt'))}</button>
            </div>
          </div>
          <div id="gen-output" class="am-key-output flex-1">${esc(t('no_data'))}</div>
        </div>
      </div>
    `;

    function renderDurationControls(resetValue = true) {
      const wrap = document.getElementById('gen-duration-wrap');
      const lbl = document.getElementById('gen-duration-label');
      const inp = document.getElementById('gen-duration');
      const presetsEl = document.getElementById('gen-duration-presets');
      if (selectedPlan === 'hour') {
        wrap.style.display = 'block';
        lbl.textContent = t('hours_range_label');
        inp.min = '1';
        inp.max = '24';
        if (resetValue) inp.value = '1';
        const presets = [1, 3, 6, 12, 24];
        presetsEl.innerHTML = presets.map((h) => `<button type="button" class="am-btn am-btn-secondary am-btn-sm" data-preset="${h}">${h}h</button>`).join('');
      } else if (selectedPlan === 'custom') {
        wrap.style.display = 'block';
        lbl.textContent = t('days_range_label');
        inp.min = '1';
        inp.max = '30';
        if (resetValue) inp.value = '3';
        const presets = [3, 5, 10, 15, 30];
        presetsEl.innerHTML = presets.map((d) => `<button type="button" class="am-btn am-btn-secondary am-btn-sm" data-preset="${d}">${d}d</button>`).join('');
      } else {
        wrap.style.display = 'none';
        presetsEl.innerHTML = '';
      }
      presetsEl.querySelectorAll('[data-preset]').forEach((b) => {
        b.onclick = () => {
          inp.value = b.getAttribute('data-preset');
          updateSummary();
        };
      });
    }

    function updateSummary() {
      const p = getPlanObj();
      const dur = getDurationState();
      const qty = Math.max(1, parseInt(document.getElementById('gen-qty').value, 10) || 1);
      const unitRateCents = balance.unlimited_credit ? 0 : p.effective_price_cents;
      const unitCents = dur.valid ? unitRateCents * dur.multiplier : 0;
      const totalCents = unitCents * qty;
      const remCents = balance.credit_cents - totalCents;
      const insufficient = !balance.unlimited_credit && remCents < 0;
      const durText = !dur.valid
        ? `<span style="color:#ff6568">${dur.min}–${dur.max}${dur.unit === 'hour' ? 'h' : 'd'}</span>`
        : selectedPlan === 'hour'
          ? `${dur.value}h`
          : selectedPlan === 'custom'
            ? `${dur.value}d (${dur.value * 24}h)`
            : `${p.duration_hours}h`;

      document.getElementById('gen-summary').innerHTML = `
        <div class="am-flex-between"><span class="text-muted-foreground">${esc(t('duration_label'))}</span><span class="font-mono">${durText}</span></div>
        <div class="am-flex-between"><span class="text-muted-foreground">${esc(t('price_per_key'))}</span><span class="font-mono">$${fmtCents(unitCents)}</span></div>
        <div class="am-flex-between"><span class="text-muted-foreground">${esc(t('total_price'))}</span><strong class="font-mono">$${fmtCents(totalCents)}</strong></div>
        <div class="am-flex-between"><span class="text-muted-foreground">${esc(t('available_credit'))}</span><span class="font-mono">${balance.unlimited_credit ? esc(t('unlimited')) : '$' + esc(balance.credit_usd)}</span></div>
        <div class="am-flex-between"><span class="text-muted-foreground">${esc(t('remaining_after'))}</span><strong class="font-mono" style="color:${insufficient ? '#ff6568' : '#4ade80'}">${balance.unlimited_credit ? esc(t('unlimited')) : '$' + fmtCents(remCents)}</strong></div>
      `;
      document.getElementById('gen-submit').disabled = isSubmitting || !dur.valid || insufficient;
    }

    root.querySelectorAll('[data-plan]').forEach((card) => {
      card.onclick = () => {
        selectedPlan = card.getAttribute('data-plan');
        root.querySelectorAll('[data-plan]').forEach((c) => c.classList.toggle('selected', c === card));
        renderDurationControls(true);
        updateSummary();
      };
    });
    document.getElementById('gen-duration').addEventListener('input', updateSummary);
    document.getElementById('gen-qty').addEventListener('input', updateSummary);
    renderDurationControls(true);
    updateSummary();

    document.getElementById('gen-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      if (isSubmitting) return;
      const dur = getDurationState();
      if (!dur.valid) return;
      isSubmitting = true;
      const btn = document.getElementById('gen-submit');
      btn.disabled = true;
      btn.textContent = t('generating');

      const idemKey = `gen-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      try {
        const qty = parseInt(document.getElementById('gen-qty').value, 10);
        const notes = document.getElementById('gen-notes').value.trim();
        const payload = { plan: selectedPlan, quantity: qty, notes };
        if (selectedPlan === 'hour') payload.duration_hours = dur.value;
        if (selectedPlan === 'custom') payload.duration_days = dur.value;
        const res = await window.AuroraApi.post(
          '/api/v1/keys/generate',
          payload,
          { 'Idempotency-Key': idemKey }
        );
        const data = res.data;
        lastGeneratedKeys = data.keys.map((k) => k.license_key);

        balance = {
          ...balance,
          credit_cents: data.remaining_credit_cents,
          credit_usd: data.remaining_credit_usd,
        };
        app.refreshTopbarCredit(balance);

        document.getElementById('gen-result-meta').textContent = `Successfully generated ${lastGeneratedKeys.length} license key(s).`;
        document.getElementById('gen-output').textContent = lastGeneratedKeys.join('\n');
        document.getElementById('btn-copy-one').disabled = false;
        document.getElementById('btn-copy-all').disabled = false;
        document.getElementById('btn-export-txt').disabled = false;
        toast(`Generated ${lastGeneratedKeys.length} license key(s)`, 'success');
      } catch (err) {
        toast(err.message, 'error');
      } finally {
        isSubmitting = false;
        btn.textContent = t('generate_btn');
        updateSummary();
      }
    });

    document.getElementById('btn-copy-one').onclick = () => {
      if (lastGeneratedKeys[0]) copyText(lastGeneratedKeys[0]);
    };
    document.getElementById('btn-copy-all').onclick = () => {
      if (lastGeneratedKeys.length) copyText(lastGeneratedKeys.join('\n'));
    };
    document.getElementById('btn-export-txt').onclick = () => {
      if (lastGeneratedKeys.length) downloadFile(`aurora-keys-${selectedPlan}.txt`, lastGeneratedKeys.join('\n') + '\n');
    };
  }

  async function renderManageKeys(root, app) {
    const t = window.AuroraI18n.t;
    const role = app.user.role;
    const isDev = role === 'developer';
    const isAdmin = role === 'admin';
    const canBulk = isDev || isAdmin;

    let state = {
      page: 1,
      limit: 20,
      search: '',
      status: '',
      plan: '',
      hwid_status: '',
      reseller_id: '',
      sort_by: 'created_at',
      sort_dir: 'desc',
      selected: new Set(),
    };

    let resellers = [];
    if (canBulk) {
      try {
        const r = await window.AuroraApi.get('/api/v1/accounts?role=reseller&limit=100');
        resellers = r.data.items || [];
      } catch {}
    }

    root.innerHTML = `
      <div class="am-card mb-4">
        <div class="am-toolbar">
          <input id="k-search" class="am-input" style="max-width:250px" placeholder="${esc(t('search'))} (17-char key, creator, note)">
          <select id="k-status" class="am-select" style="max-width:145px">
            <option value="">${esc(t('status'))}: ${esc(t('all'))}</option>
            <option value="unused">${esc(t('status_unused'))}</option>
            <option value="active">${esc(t('status_active'))}</option>
            <option value="paused">${esc(t('status_paused'))}</option>
            <option value="expired">${esc(t('status_expired'))}</option>
            <option value="banned">${esc(t('status_banned'))}</option>
            <option value="deleted">${esc(t('status_deleted'))}</option>
          </select>
          <select id="k-plan" class="am-select" style="max-width:165px">
            <option value="">${esc(t('plan'))}: ${esc(t('all'))}</option>
            <option value="hour">${esc(t('plan_hour'))}</option>
            <option value="1day">${esc(t('plan_1day'))}</option>
            <option value="7day">${esc(t('plan_7day'))}</option>
            <option value="31day">${esc(t('plan_31day'))}</option>
            <option value="custom">${esc(t('plan_custom'))}</option>
          </select>
          <select id="k-hwid" class="am-select" style="max-width:145px">
            <option value="">HWID: ${esc(t('all'))}</option>
            <option value="bound">${esc(t('hwid_bound'))}</option>
            <option value="unbound">${esc(t('hwid_unbound'))}</option>
          </select>
          ${
            canBulk
              ? `<select id="k-reseller" class="am-select" style="max-width:170px">
                  <option value="">Reseller: ${esc(t('all'))}</option>
                  ${resellers.map((r) => `<option value="${esc(r.id)}">${esc(r.username)}</option>`).join('')}
                </select>`
              : ''
          }
          <button id="k-refresh" class="am-btn am-btn-secondary am-btn-sm">${esc(t('refresh'))}</button>
          <button id="k-exp-txt" class="am-btn am-btn-secondary am-btn-sm">${esc(t('export_txt'))}</button>
          <button id="k-exp-csv" class="am-btn am-btn-secondary am-btn-sm">${esc(t('export_csv'))}</button>
        </div>

        ${
          canBulk
            ? `<div id="k-bulk-bar" class="am-toolbar" style="padding:10px 12px;border-radius:14px;background:#101010;border:1px solid var(--am-border)">
                <span id="k-sel-count" class="text-xs text-muted-foreground">0 selected</span>
                <button class="am-btn am-btn-secondary am-btn-sm" data-bulk="reset-hwid">${esc(t('reset_hwid'))}</button>
                <button class="am-btn am-btn-warning am-btn-sm" data-bulk="pause">${esc(t('pause'))}</button>
                <button class="am-btn am-btn-success am-btn-sm" data-bulk="resume">${esc(t('resume'))}</button>
                <button class="am-btn am-btn-secondary am-btn-sm" data-bulk="extend">${esc(t('extend'))}</button>
                <button class="am-btn am-btn-danger am-btn-sm" data-bulk="ban">${esc(t('ban'))}</button>
                <button class="am-btn am-btn-success am-btn-sm" data-bulk="unban">${esc(t('unban'))}</button>
                <button class="am-btn am-btn-danger am-btn-sm" data-bulk="delete">${esc(t('delete'))}</button>
                ${
                  isDev
                    ? `<button id="k-global-reset-hwid" class="am-btn am-btn-danger am-btn-sm" style="margin-inline-start:auto">Global Reset All HWIDs</button>`
                    : ''
                }
              </div>`
            : ''
        }

        <div class="am-table-wrap">
          <table class="am-table">
            <thead>
              <tr>
                ${canBulk ? `<th><input type="checkbox" id="k-check-all"></th>` : ''}
                <th>${esc(t('license_key'))}</th>
                <th>${esc(t('plan'))}</th>
                <th>${esc(t('status'))}</th>
                <th>${esc(t('creator'))}</th>
                <th>${esc(t('created_at'))}</th>
                <th>${esc(t('activated_at'))}</th>
                <th>${esc(t('expiration'))}</th>
                <th>${esc(t('remaining_time'))}</th>
                <th>${esc(t('hwid_status'))}</th>
                <th>${esc(t('actions'))}</th>
              </tr>
            </thead>
            <tbody id="k-tbody">
              <tr><td colspan="11" class="am-empty"><span class="am-spinner"></span></td></tr>
            </tbody>
          </table>
        </div>
        <div id="k-pagination" class="am-pagination"></div>
      </div>
    `;

    function buildQuery() {
      const q = new URLSearchParams({
        page: String(state.page),
        limit: String(state.limit),
        sort_by: state.sort_by,
        sort_dir: state.sort_dir,
      });
      if (state.search) q.set('search', state.search);
      if (state.status) q.set('status', state.status);
      if (state.plan) q.set('plan', state.plan);
      if (state.hwid_status) q.set('hwid_status', state.hwid_status);
      if (state.reseller_id) q.set('reseller_id', state.reseller_id);
      return q.toString();
    }

    function updateSelCount() {
      const el = document.getElementById('k-sel-count');
      if (el) el.textContent = `${state.selected.size} selected`;
    }

    async function loadTable() {
      const tbody = document.getElementById('k-tbody');
      tbody.innerHTML = `<tr><td colspan="11" class="am-empty"><span class="am-spinner"></span></td></tr>`;
      try {
        const res = await window.AuroraApi.get(`/api/v1/keys?${buildQuery()}`);
        const { items, pagination } = res.data;

        if (items.length === 0) {
          tbody.innerHTML = `<tr><td colspan="11" class="am-empty">${esc(t('no_data'))}</td></tr>`;
        } else {
          tbody.innerHTML = items
            .map(
              (k) => `
            <tr>
              ${canBulk ? `<td><input type="checkbox" class="k-row-chk" value="${esc(k.id)}" ${state.selected.has(k.id) ? 'checked' : ''}></td>` : ''}
              <td class="font-mono text-xs" style="white-space:nowrap">
                <span>${esc(k.license_key || '—')}</span>
                <button class="am-btn am-btn-ghost am-btn-sm" data-copy-key="${esc(k.license_key || '')}" title="${esc(t('copy'))}">⧉</button>
              </td>
              <td>${esc(planLabel(k.plan, k.duration_seconds))}</td>
              <td>${statusBadge(k.status)}</td>
              <td>${esc(k.creator_username || '—')}</td>
              <td class="font-mono text-xs">${esc(formatDate(k.created_at))}</td>
              <td class="font-mono text-xs">${esc(formatDate(k.activated_at))}</td>
              <td class="font-mono text-xs">${esc(formatDate(k.expires_at))}</td>
              <td class="font-mono text-xs">${esc(formatDuration(k.remaining_seconds))}</td>
              <td>
                <span class="am-badge ${k.hwid_bound ? 'am-badge-active' : 'am-badge-unused'}">${esc(k.hwid_bound ? t('hwid_bound') : t('hwid_unbound'))}</span>
                ${k.hwid_reset_count > 0 ? `<span class="text-xs text-muted-foreground ml-1">(${k.hwid_reset_count})</span>` : ''}
              </td>
              <td>
                <div class="am-flex-gap">
                  <button class="am-btn am-btn-secondary am-btn-sm" data-act="details" data-id="${esc(k.id)}">${esc(t('details'))}</button>
                  <button class="am-btn am-btn-secondary am-btn-sm" data-act="reset-hwid" data-id="${esc(k.id)}">${esc(t('reset_hwid'))}</button>
                  ${
                    canBulk && k.status === 'active'
                      ? `<button class="am-btn am-btn-warning am-btn-sm" data-act="pause" data-id="${esc(k.id)}">${esc(t('pause'))}</button>`
                      : ''
                  }
                  ${
                    canBulk && k.status === 'paused'
                      ? `<button class="am-btn am-btn-success am-btn-sm" data-act="resume" data-id="${esc(k.id)}">${esc(t('resume'))}</button>`
                      : ''
                  }
                  ${
                    canBulk && k.status !== 'deleted'
                      ? `<button class="am-btn am-btn-secondary am-btn-sm" data-act="extend" data-id="${esc(k.id)}">+${esc(t('extend'))}</button>`
                      : ''
                  }
                  ${
                    isDev && k.status !== 'deleted'
                      ? `<button class="am-btn am-btn-secondary am-btn-sm" data-act="reduce" data-id="${esc(k.id)}">-${esc(t('reduce'))}</button>`
                      : ''
                  }
                  ${
                    k.status !== 'banned' && k.status !== 'deleted'
                      ? `<button class="am-btn am-btn-danger am-btn-sm" data-act="ban" data-id="${esc(k.id)}">${esc(t('ban'))}</button>`
                      : ''
                  }
                  ${
                    canBulk && k.status === 'banned'
                      ? `<button class="am-btn am-btn-success am-btn-sm" data-act="unban" data-id="${esc(k.id)}">${esc(t('unban'))}</button>`
                      : ''
                  }
                  ${
                    k.status !== 'deleted'
                      ? `<button class="am-btn am-btn-danger am-btn-sm" data-act="delete" data-id="${esc(k.id)}">${esc(t('delete'))}</button>`
                      : ''
                  }
                </div>
              </td>
            </tr>
          `
            )
            .join('');
        }

        document.getElementById('k-pagination').innerHTML = `
          <span>Page ${pagination.page} / ${pagination.totalPages} (${pagination.total} total)</span>
          <div class="am-flex-gap">
            <button id="k-prev" class="am-btn am-btn-secondary am-btn-sm" ${pagination.page <= 1 ? 'disabled' : ''}>${esc(t('prev'))}</button>
            <button id="k-next" class="am-btn am-btn-secondary am-btn-sm" ${pagination.page >= pagination.totalPages ? 'disabled' : ''}>${esc(t('next'))}</button>
          </div>
        `;
        document.getElementById('k-prev').onclick = () => { state.page -= 1; loadTable(); };
        document.getElementById('k-next').onclick = () => { state.page += 1; loadTable(); };

        tbody.querySelectorAll('[data-copy-key]').forEach((b) => {
          b.onclick = () => copyText(b.getAttribute('data-copy-key'));
        });

        tbody.querySelectorAll('.k-row-chk').forEach((chk) => {
          chk.onchange = () => {
            if (chk.checked) state.selected.add(chk.value);
            else state.selected.delete(chk.value);
            updateSelCount();
          };
        });

        tbody.querySelectorAll('[data-act]').forEach((btn) => {
          btn.onclick = () => handleKeyAction(btn.getAttribute('data-act'), btn.getAttribute('data-id'));
        });
      } catch (err) {
        toast(err.message, 'error');
      }
    }

    async function handleKeyAction(act, id) {
      if (act === 'details') {
        const res = await window.AuroraApi.get(`/api/v1/keys/${id}`);
        const k = res.data;
        openModal({
          title: `License ${k.license_key}`,
          large: true,
          bodyHtml: `
            <div class="am-grid-2 mb-4 text-sm">
              <div><span class="text-muted-foreground">Plan:</span> <strong>${esc(planLabel(k.plan, k.duration_seconds))}</strong></div>
              <div><span class="text-muted-foreground">Status:</span> ${statusBadge(k.status)}</div>
              <div><span class="text-muted-foreground">Creator:</span> ${esc(k.creator_username || '—')}</div>
              <div><span class="text-muted-foreground">Owner:</span> ${esc(k.owner_username || '—')}</div>
              <div><span class="text-muted-foreground">Purchase Price:</span> $${esc(k.purchase_price_usd)}</div>
              <div><span class="text-muted-foreground">HWID Resets:</span> ${k.hwid_reset_count}</div>
              <div><span class="text-muted-foreground">Expires:</span> ${esc(formatDate(k.expires_at))}</div>
              <div><span class="text-muted-foreground">Last Validated:</span> ${esc(formatDate(k.last_validated_at))}</div>
            </div>
            <h4 class="text-sm font-semibold mb-2">Activation & Validation History</h4>
            <div class="am-table-wrap mb-4">
              <table class="am-table">
                <thead><tr><th>Event</th><th>Code</th><th>Platform</th><th>Version</th><th>Time</th></tr></thead>
                <tbody>
                  ${
                    (k.activation_history || []).length === 0
                      ? `<tr><td colspan="5" class="am-empty">${esc(t('no_data'))}</td></tr>`
                      : k.activation_history
                          .map((h) => `<tr><td>${esc(h.event_type)}</td><td class="font-mono text-xs">${esc(h.result_code)}</td><td>${esc(h.platform || '—')}</td><td>${esc(h.app_version || '—')}</td><td class="font-mono text-xs">${esc(formatDate(h.created_at))}</td></tr>`)
                          .join('')
                  }
                </tbody>
              </table>
            </div>
            <h4 class="text-sm font-semibold mb-2">HWID Reset History</h4>
            <div class="am-table-wrap">
              <table class="am-table">
                <thead><tr><th>Actor</th><th>Scope</th><th>Reason</th><th>Time</th></tr></thead>
                <tbody>
                  ${
                    (k.hwid_reset_history || []).length === 0
                      ? `<tr><td colspan="4" class="am-empty">${esc(t('no_data'))}</td></tr>`
                      : k.hwid_reset_history
                          .map((h) => `<tr><td>${esc(h.actor_username || '—')}</td><td>${esc(h.scope)}</td><td>${esc(h.reason)}</td><td class="font-mono text-xs">${esc(formatDate(h.created_at))}</td></tr>`)
                          .join('')
                  }
                </tbody>
              </table>
            </div>
          `,
          footerHtml: `<button class="am-btn am-btn-secondary" id="m-close-d">${esc(t('close'))}</button>`,
          onBind: () => { document.getElementById('m-close-d').onclick = closeModal; },
        });
        return;
      }

      if (act === 'extend' || act === 'reduce') {
        openModal({
          title: act === 'extend' ? t('extend') : t('reduce'),
          bodyHtml: `
            <div class="am-field-group">
              <label class="am-label">Hours</label>
              <input id="m-hours" type="number" min="1" max="8760" value="24" class="am-input font-mono">
            </div>
          `,
          footerHtml: `
            <button class="am-btn am-btn-secondary" id="m-cancel">${esc(t('cancel'))}</button>
            <button class="am-btn am-btn-primary" id="m-go">${esc(t('confirm'))}</button>
          `,
          onBind: () => {
            document.getElementById('m-cancel').onclick = closeModal;
            document.getElementById('m-go').onclick = async () => {
              const hours = parseInt(document.getElementById('m-hours').value, 10);
              try {
                await window.AuroraApi.post(`/api/v1/keys/${id}/${act}`, { hours });
                toast(`License time ${act}ed by ${hours}h`, 'success');
                closeModal();
                loadTable();
              } catch (err) {
                toast(err.message, 'error');
              }
            };
          },
        });
        return;
      }

      if (act === 'ban') {
        openModal({
          title: t('ban'),
          bodyHtml: `
            <div class="am-field-group">
              <label class="am-label">Ban Reason</label>
              <input id="m-reason" type="text" class="am-input" value="Policy violation">
            </div>
          `,
          footerHtml: `
            <button class="am-btn am-btn-secondary" id="m-cancel">${esc(t('cancel'))}</button>
            <button class="am-btn am-btn-danger" id="m-go">${esc(t('ban'))}</button>
          `,
          onBind: () => {
            document.getElementById('m-cancel').onclick = closeModal;
            document.getElementById('m-go').onclick = async () => {
              try {
                await window.AuroraApi.post(`/api/v1/keys/${id}/ban`, { reason: document.getElementById('m-reason').value });
                toast('License banned', 'success');
                closeModal();
                loadTable();
              } catch (err) { toast(err.message, 'error'); }
            };
          },
        });
        return;
      }

      confirmDialog({
        title: `${t('confirm_action')}: ${act}`,
        danger: ['delete', 'ban', 'reset-hwid'].includes(act),
        onConfirm: async () => {
          if (act === 'delete') await window.AuroraApi.del(`/api/v1/keys/${id}`);
          else await window.AuroraApi.post(`/api/v1/keys/${id}/${act}`, {});
          toast(`Action "${act}" completed`, 'success');
          loadTable();
        },
      });
    }

    // Bind filters
    let searchTimer = null;
    document.getElementById('k-search').oninput = (e) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => { state.search = e.target.value.trim(); state.page = 1; loadTable(); }, 250);
    };
    document.getElementById('k-status').onchange = (e) => { state.status = e.target.value; state.page = 1; loadTable(); };
    document.getElementById('k-plan').onchange = (e) => { state.plan = e.target.value; state.page = 1; loadTable(); };
    document.getElementById('k-hwid').onchange = (e) => { state.hwid_status = e.target.value; state.page = 1; loadTable(); };
    const rSel = document.getElementById('k-reseller');
    if (rSel) rSel.onchange = (e) => { state.reseller_id = e.target.value; state.page = 1; loadTable(); };
    document.getElementById('k-refresh').onclick = loadTable;
    document.getElementById('k-exp-txt').onclick = () => { location.href = `/api/v1/keys/export?format=txt&${buildQuery()}`; };
    document.getElementById('k-exp-csv').onclick = () => { location.href = `/api/v1/keys/export?format=csv&${buildQuery()}`; };

    const chkAll = document.getElementById('k-check-all');
    if (chkAll) {
      chkAll.onchange = () => {
        document.querySelectorAll('.k-row-chk').forEach((c) => {
          c.checked = chkAll.checked;
          if (chkAll.checked) state.selected.add(c.value);
          else state.selected.delete(c.value);
        });
        updateSelCount();
      };
    }

    root.querySelectorAll('[data-bulk]').forEach((btn) => {
      btn.onclick = () => {
        const bulkAct = btn.getAttribute('data-bulk');
        const ids = Array.from(state.selected);
        const resellerId = state.reseller_id || null;
        if (ids.length === 0 && !resellerId) {
          toast('Select keys or filter by a Reseller first', 'warning');
          return;
        }
        const scopeDesc = ids.length > 0 ? `${ids.length} selected key(s)` : 'all keys belonging to the selected Reseller';
        if (bulkAct === 'extend') {
          openModal({
            title: `Bulk Extend (${scopeDesc})`,
            bodyHtml: `<div class="am-field-group"><label class="am-label">Hours to add</label><input id="b-hours" type="number" min="1" max="8760" value="24" class="am-input font-mono"></div>`,
            footerHtml: `<button class="am-btn am-btn-secondary" id="b-cancel">${esc(t('cancel'))}</button><button class="am-btn am-btn-primary" id="b-go">${esc(t('confirm'))}</button>`,
            onBind: () => {
              document.getElementById('b-cancel').onclick = closeModal;
              document.getElementById('b-go').onclick = async () => {
                try {
                  const res = await window.AuroraApi.post('/api/v1/keys/bulk/extend', {
                    ids: ids.length ? ids : undefined,
                    reseller_id: ids.length ? undefined : resellerId,
                    hours: parseInt(document.getElementById('b-hours').value, 10),
                    confirm: true,
                  });
                  toast(`Extended ${res.data.affected_count} key(s)`, 'success');
                  state.selected.clear();
                  updateSelCount();
                  closeModal();
                  loadTable();
                } catch (err) { toast(err.message, 'error'); }
              };
            },
          });
          return;
        }
        confirmDialog({
          title: `Bulk ${bulkAct}`,
          message: `Apply "${bulkAct}" to ${scopeDesc}?`,
          danger: ['ban', 'delete', 'reset-hwid'].includes(bulkAct),
          onConfirm: async () => {
            const res = await window.AuroraApi.post(`/api/v1/keys/bulk/${bulkAct}`, {
              ids: ids.length ? ids : undefined,
              reseller_id: ids.length ? undefined : resellerId,
              confirm: true,
            });
            toast(`Bulk ${bulkAct}: ${res.data.affected_count} key(s) updated`, 'success');
            state.selected.clear();
            updateSelCount();
            loadTable();
          },
        });
      };
    });

    const globalResetBtn = document.getElementById('k-global-reset-hwid');
    if (globalResetBtn) {
      globalResetBtn.onclick = () => {
        confirmDialog({
          title: 'Global HWID Reset',
          message: 'Reset HWID bindings for ALL active bound keys globally across the entire platform?',
          confirmLabel: 'Reset All HWIDs',
          danger: true,
          onConfirm: async () => {
            const res = await window.AuroraApi.post('/api/v1/keys/bulk/reset-hwid', { global: true, confirm: true });
            toast(`Global HWID reset affected ${res.data.affected_count} key(s)`, 'success');
            loadTable();
          },
        });
      };
    }

    await loadTable();
  }

  window.AuroraPages = window.AuroraPages || {};
  window.AuroraPages['generate-key'] = renderGenerateKey;
  window.AuroraPages['manage-keys'] = renderManageKeys;
})();
