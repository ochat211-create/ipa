(function () {
  const { esc, toast, openModal, closeModal, confirmDialog, formatDate, statusBadge } = window.AuroraUI;

  async function renderAccountsPage(root, app, targetRole) {
    const t = window.AuroraI18n.t;
    const isDev = app.user.role === 'developer';
    let search = '';
    let statusFilter = '';
    let adminsList = [];

    if (isDev && targetRole === 'reseller') {
      try {
        const ar = await window.AuroraApi.get('/api/v1/accounts?role=admin&limit=100');
        adminsList = ar.data.items || [];
      } catch {}
    }

    root.innerHTML = `
      <div class="am-card">
        <div class="am-flex-between mb-4">
          <div class="am-toolbar" style="margin-bottom:0">
            <input id="acc-search" class="am-input" style="max-width:240px" placeholder="${esc(t('search'))}">
            <select id="acc-status" class="am-select" style="max-width:150px">
              <option value="">${esc(t('status'))}: ${esc(t('all'))}</option>
              <option value="active">${esc(t('status_active'))}</option>
              <option value="suspended">${esc(t('status_suspended'))}</option>
              <option value="banned">${esc(t('status_banned'))}</option>
            </select>
            <button id="acc-refresh" class="am-btn am-btn-secondary am-btn-sm">${esc(t('refresh'))}</button>
          </div>
          <button id="acc-create" class="am-btn am-btn-primary">${esc(targetRole === 'admin' ? t('create_admin') : t('create_reseller'))}</button>
        </div>

        <div class="am-table-wrap">
          <table class="am-table">
            <thead>
              <tr>
                <th>${esc(t('username'))}</th>
                <th>Role</th>
                <th>${esc(t('available_credit'))}</th>
                <th>${esc(t('owner'))}</th>
                <th>${esc(t('status'))}</th>
                <th>${esc(t('total_keys'))}</th>
                <th>${esc(t('active_keys'))}</th>
                <th>${esc(t('created_at'))}</th>
                <th>Last Login</th>
                <th>${esc(t('actions'))}</th>
              </tr>
            </thead>
            <tbody id="acc-tbody">
              <tr><td colspan="10" class="am-empty"><span class="am-spinner"></span></td></tr>
            </tbody>
          </table>
        </div>
      </div>
    `;

    async function load() {
      const q = new URLSearchParams({ role: targetRole, limit: '100' });
      if (search) q.set('search', search);
      if (statusFilter) q.set('status', statusFilter);
      const tbody = document.getElementById('acc-tbody');
      try {
        const res = await window.AuroraApi.get(`/api/v1/accounts?${q.toString()}`);
        const items = res.data.items || [];
        if (items.length === 0) {
          tbody.innerHTML = `<tr><td colspan="10" class="am-empty">${esc(t('no_data'))}</td></tr>`;
          return;
        }
        tbody.innerHTML = items
          .map(
            (a) => `
          <tr>
            <td class="font-semibold">${esc(a.username)}</td>
            <td><span class="am-badge">${esc(a.role)}</span></td>
            <td class="font-mono">${a.unlimited_credit ? esc(t('unlimited')) : '$' + esc(a.credit_usd)}</td>
            <td>${esc(a.owner_username || 'Developer')}</td>
            <td>${statusBadge(a.status)}</td>
            <td class="font-mono">${a.total_keys}</td>
            <td class="font-mono">${a.active_keys}</td>
            <td class="font-mono text-xs">${esc(formatDate(a.created_at))}</td>
            <td class="font-mono text-xs">${esc(formatDate(a.last_login_at))}</td>
            <td>
              <div class="am-flex-gap">
                ${
                  targetRole === 'reseller'
                    ? `<button class="am-btn am-btn-success am-btn-sm" data-acc-act="add-credit" data-id="${esc(a.id)}" data-name="${esc(a.username)}">+$</button>
                       <button class="am-btn am-btn-warning am-btn-sm" data-acc-act="remove-credit" data-id="${esc(a.id)}" data-name="${esc(a.username)}">-$</button>`
                    : ''
                }
                <button class="am-btn am-btn-secondary am-btn-sm" data-acc-act="edit" data-id="${esc(a.id)}">${esc(t('edit'))}</button>
                <button class="am-btn am-btn-secondary am-btn-sm" data-acc-act="reset-pw" data-id="${esc(a.id)}" data-name="${esc(a.username)}">${esc(t('reset_password'))}</button>
                ${
                  a.status === 'active'
                    ? `<button class="am-btn am-btn-warning am-btn-sm" data-acc-act="suspend" data-id="${esc(a.id)}">${esc(t('suspend'))}</button>`
                    : `<button class="am-btn am-btn-success am-btn-sm" data-acc-act="unsuspend" data-id="${esc(a.id)}">${esc(t('unsuspend'))}</button>`
                }
                ${
                  isDev && a.status !== 'banned'
                    ? `<button class="am-btn am-btn-danger am-btn-sm" data-acc-act="ban" data-id="${esc(a.id)}">${esc(t('ban'))}</button>`
                    : ''
                }
                <button class="am-btn am-btn-secondary am-btn-sm" data-acc-act="revoke" data-id="${esc(a.id)}">${esc(t('revoke_sessions'))}</button>
                <button class="am-btn am-btn-danger am-btn-sm" data-acc-act="delete" data-id="${esc(a.id)}" data-name="${esc(a.username)}">${esc(t('delete'))}</button>
              </div>
            </td>
          </tr>
        `
          )
          .join('');

        tbody.querySelectorAll('[data-acc-act]').forEach((btn) => {
          btn.onclick = () =>
            handleAccountAction(btn.getAttribute('data-acc-act'), btn.getAttribute('data-id'), btn.getAttribute('data-name'));
        });
      } catch (err) {
        toast(err.message, 'error');
      }
    }

    async function handleAccountAction(act, id, username) {
      if (act === 'add-credit' || act === 'remove-credit') {
        const mode = act === 'add-credit' ? 'add' : 'remove';
        openModal({
          title: `${mode === 'add' ? t('add_credit') : t('remove_credit')} — ${username}`,
          bodyHtml: `
            <div class="am-field-group"><label class="am-label">Amount (USD)</label><input id="cr-amt" type="text" class="am-input font-mono" placeholder="10.00"></div>
            <div class="am-field-group"><label class="am-label">${esc(t('notes'))}</label><input id="cr-note" type="text" class="am-input"></div>
          `,
          footerHtml: `<button class="am-btn am-btn-secondary" id="cr-c">${esc(t('cancel'))}</button><button class="am-btn am-btn-primary" id="cr-ok">${esc(t('confirm'))}</button>`,
          onBind: () => {
            document.getElementById('cr-c').onclick = closeModal;
            document.getElementById('cr-ok').onclick = async () => {
              try {
                await window.AuroraApi.post(`/api/v1/credit/${mode}`, {
                  account_id: id,
                  amount: document.getElementById('cr-amt').value.trim(),
                  note: document.getElementById('cr-note').value.trim(),
                });
                toast('Credit updated', 'success');
                closeModal();
                load();
              } catch (err) { toast(err.message, 'error'); }
            };
          },
        });
        return;
      }

      if (act === 'edit') {
        const accRes = await window.AuroraApi.get(`/api/v1/accounts/${id}`);
        const acc = accRes.data;
        openModal({
          title: `${t('edit')} — ${acc.username}`,
          bodyHtml: `
            ${
              isDev
                ? `<div class="am-field-group"><label class="am-label">${esc(t('username'))}</label><input id="ed-user" class="am-input" value="${esc(acc.username)}"></div>`
                : ''
            }
            ${
              isDev && acc.role === 'reseller'
                ? `<div class="am-field-group"><label class="am-label">Transfer Owner</label>
                    <select id="ed-owner" class="am-select">
                      <option value="${esc(app.user.id)}" ${acc.owner_account_id === app.user.id ? 'selected' : ''}>Developer (Independent)</option>
                      ${adminsList.map((ad) => `<option value="${esc(ad.id)}" ${acc.owner_account_id === ad.id ? 'selected' : ''}>Admin: ${esc(ad.username)}</option>`).join('')}
                    </select>
                  </div>`
                : ''
            }
            <div class="am-field-group"><label class="am-label">${esc(t('notes'))}</label><input id="ed-notes" class="am-input" value="${esc(acc.notes || '')}"></div>
          `,
          footerHtml: `<button class="am-btn am-btn-secondary" id="ed-c">${esc(t('cancel'))}</button><button class="am-btn am-btn-primary" id="ed-s">${esc(t('save'))}</button>`,
          onBind: () => {
            document.getElementById('ed-c').onclick = closeModal;
            document.getElementById('ed-s').onclick = async () => {
              const payload = { notes: document.getElementById('ed-notes').value };
              if (document.getElementById('ed-user')) payload.username = document.getElementById('ed-user').value.trim();
              if (document.getElementById('ed-owner')) payload.owner_account_id = document.getElementById('ed-owner').value;
              try {
                await window.AuroraApi.patch(`/api/v1/accounts/${id}`, payload);
                toast('Account updated', 'success');
                closeModal();
                load();
              } catch (err) { toast(err.message, 'error'); }
            };
          },
        });
        return;
      }

      if (act === 'reset-pw') {
        openModal({
          title: `${t('reset_password')} — ${username}`,
          bodyHtml: `<div class="am-field-group"><label class="am-label">${esc(t('new_password'))}</label><input id="rp-pw" type="password" class="am-input" minlength="6"></div>`,
          footerHtml: `<button class="am-btn am-btn-secondary" id="rp-c">${esc(t('cancel'))}</button><button class="am-btn am-btn-primary" id="rp-ok">${esc(t('confirm'))}</button>`,
          onBind: () => {
            document.getElementById('rp-c').onclick = closeModal;
            document.getElementById('rp-ok').onclick = async () => {
              try {
                await window.AuroraApi.post(`/api/v1/accounts/${id}/reset-password`, {
                  new_password: document.getElementById('rp-pw').value,
                });
                toast('Password reset and sessions revoked', 'success');
                closeModal();
              } catch (err) { toast(err.message, 'error'); }
            };
          },
        });
        return;
      }

      if (act === 'delete') {
        openModal({
          title: `Delete Account — ${username}`,
          bodyHtml: `
            <p class="text-sm text-muted-foreground mb-4">Deleting an account preserves audit & credit history. Choose how to handle existing license keys owned by this account:</p>
            <div class="am-field-group">
              <label class="am-label">Existing License Keys Action</label>
              <select id="del-lic-act" class="am-select">
                <option value="keep">Keep licenses active as-is</option>
                <option value="transfer">Transfer ownership to my account</option>
                <option value="pause">Pause active licenses</option>
                <option value="ban">Ban licenses owned by this account</option>
              </select>
            </div>
          `,
          footerHtml: `<button class="am-btn am-btn-secondary" id="del-c">${esc(t('cancel'))}</button><button class="am-btn am-btn-danger" id="del-ok">${esc(t('delete'))}</button>`,
          onBind: () => {
            document.getElementById('del-c').onclick = closeModal;
            document.getElementById('del-ok').onclick = async () => {
              try {
                await window.AuroraApi.del(`/api/v1/accounts/${id}`, {
                  license_action: document.getElementById('del-lic-act').value,
                });
                toast('Account deleted', 'success');
                closeModal();
                load();
              } catch (err) { toast(err.message, 'error'); }
            };
          },
        });
        return;
      }

      const map = {
        suspend: `/api/v1/accounts/${id}/suspend`,
        unsuspend: `/api/v1/accounts/${id}/unsuspend`,
        ban: `/api/v1/accounts/${id}/ban`,
        revoke: `/api/v1/accounts/${id}/revoke-sessions`,
      };
      confirmDialog({
        title: `${t('confirm_action')}: ${act}`,
        danger: ['suspend', 'ban'].includes(act),
        onConfirm: async () => {
          await window.AuroraApi.post(map[act], {});
          toast(`Account ${act} completed`, 'success');
          load();
        },
      });
    }

    document.getElementById('acc-create').onclick = () => {
      openModal({
        title: targetRole === 'admin' ? t('create_admin') : t('create_reseller'),
        bodyHtml: `
          <div class="am-field-group"><label class="am-label">${esc(t('username'))}</label><input id="na-user" class="am-input" required></div>
          <div class="am-field-group"><label class="am-label">${esc(t('password'))}</label><input id="na-pw" type="password" class="am-input" required></div>
          ${
            targetRole === 'reseller'
              ? `<div class="am-field-group"><label class="am-label">Initial Credit (USD)</label><input id="na-cr" class="am-input font-mono" value="0.00"></div>`
              : ''
          }
          ${
            isDev && targetRole === 'reseller'
              ? `<div class="am-field-group"><label class="am-label">Owner</label>
                  <select id="na-owner" class="am-select">
                    <option value="">Independent (Developer)</option>
                    ${adminsList.map((ad) => `<option value="${esc(ad.id)}">Admin: ${esc(ad.username)}</option>`).join('')}
                  </select></div>`
              : ''
          }
          <div class="am-field-group"><label class="am-label">${esc(t('notes'))}</label><input id="na-notes" class="am-input"></div>
        `,
        footerHtml: `<button class="am-btn am-btn-secondary" id="na-c">${esc(t('cancel'))}</button><button class="am-btn am-btn-primary" id="na-ok">${esc(t('create'))}</button>`,
        onBind: () => {
          document.getElementById('na-c').onclick = closeModal;
          document.getElementById('na-ok').onclick = async () => {
            const payload = {
              username: document.getElementById('na-user').value.trim(),
              password: document.getElementById('na-pw').value,
              role: targetRole,
              notes: document.getElementById('na-notes').value.trim(),
            };
            if (document.getElementById('na-cr')) payload.initial_credit = document.getElementById('na-cr').value.trim();
            if (document.getElementById('na-owner') && document.getElementById('na-owner').value) {
              payload.owner_account_id = document.getElementById('na-owner').value;
            }
            try {
              await window.AuroraApi.post('/api/v1/accounts', payload);
              toast(`${targetRole} created`, 'success');
              closeModal();
              load();
            } catch (err) { toast(err.message, 'error'); }
          };
        },
      });
    };

    document.getElementById('acc-search').oninput = (e) => { search = e.target.value.trim(); load(); };
    document.getElementById('acc-status').onchange = (e) => { statusFilter = e.target.value; load(); };
    document.getElementById('acc-refresh').onclick = load;

    await load();
  }

  async function renderCreditManagement(root, app) {
    const t = window.AuroraI18n.t;
    const isDev = app.user.role === 'developer';
    const res = await window.AuroraApi.get('/api/v1/accounts?role=reseller&limit=100');
    const resellers = res.data.items || [];

    root.innerHTML = `
      <div class="am-grid-2">
        <div class="am-card">
          <h2 class="am-card-title mb-3">${esc(t('nav_credit'))}</h2>
          <form id="cm-form">
            <div class="am-field-group">
              <label class="am-label">Reseller</label>
              <select id="cm-acc" class="am-select" required>
                ${resellers.map((r) => `<option value="${esc(r.id)}">${esc(r.username)} — $${esc(r.credit_usd)}</option>`).join('')}
              </select>
            </div>
            <div class="am-field-group">
              <label class="am-label">Operation</label>
              <select id="cm-op" class="am-select">
                <option value="add">${esc(t('add_credit'))}</option>
                <option value="remove">${esc(t('remove_credit'))}</option>
                ${isDev ? `<option value="set">${esc(t('set_credit'))}</option><option value="refund">${esc(t('refund_credit'))}</option>` : ''}
              </select>
            </div>
            <div class="am-field-group">
              <label class="am-label">Amount (USD)</label>
              <input id="cm-amt" class="am-input font-mono" placeholder="25.00" required>
            </div>
            <div class="am-field-group">
              <label class="am-label">${esc(t('notes'))}</label>
              <input id="cm-note" class="am-input" placeholder="Deposit / adjustment note">
            </div>
            <button type="submit" class="am-btn am-btn-primary w-full">${esc(t('confirm'))}</button>
          </form>
        </div>

        <div class="am-card">
          <h2 class="am-card-title mb-3">Reseller Balances</h2>
          <div class="am-table-wrap">
            <table class="am-table">
              <thead><tr><th>${esc(t('username'))}</th><th>${esc(t('owner'))}</th><th>USD</th><th>${esc(t('status'))}</th></tr></thead>
              <tbody>
                ${
                  resellers.length === 0
                    ? `<tr><td colspan="4" class="am-empty">${esc(t('no_data'))}</td></tr>`
                    : resellers
                        .map((r) => `<tr><td>${esc(r.username)}</td><td>${esc(r.owner_username || 'Developer')}</td><td class="font-mono">$${esc(r.credit_usd)}</td><td>${statusBadge(r.status)}</td></tr>`)
                        .join('')
                }
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    document.getElementById('cm-form').onsubmit = async (e) => {
      e.preventDefault();
      const op = document.getElementById('cm-op').value;
      try {
        await window.AuroraApi.post(`/api/v1/credit/${op}`, {
          account_id: document.getElementById('cm-acc').value,
          amount: document.getElementById('cm-amt').value.trim(),
          note: document.getElementById('cm-note').value.trim(),
        });
        toast('Credit operation completed', 'success');
        renderCreditManagement(root, app);
      } catch (err) {
        toast(err.message, 'error');
      }
    };
  }

  async function renderCreditHistory(root) {
    const t = window.AuroraI18n.t;
    let page = 1;
    let type = '';

    root.innerHTML = `
      <div class="am-card">
        <div class="am-toolbar">
          <select id="ch-type" class="am-select" style="max-width:170px">
            <option value="">Type: ${esc(t('all'))}</option>
            <option value="add">add</option>
            <option value="remove">remove</option>
            <option value="deduct">deduct</option>
            <option value="refund">refund</option>
            <option value="set">set</option>
          </select>
          <button id="ch-refresh" class="am-btn am-btn-secondary am-btn-sm">${esc(t('refresh'))}</button>
        </div>
        <div class="am-table-wrap">
          <table class="am-table">
            <thead>
              <tr>
                <th>${esc(t('username'))}</th>
                <th>Actor</th>
                <th>Type</th>
                <th>Amount</th>
                <th>Before</th>
                <th>After</th>
                <th>Note</th>
                <th>${esc(t('created_at'))}</th>
              </tr>
            </thead>
            <tbody id="ch-tbody"></tbody>
          </table>
        </div>
        <div id="ch-pag" class="am-pagination"></div>
      </div>
    `;

    async function load() {
      const q = new URLSearchParams({ page: String(page), limit: '25' });
      if (type) q.set('type', type);
      const res = await window.AuroraApi.get(`/api/v1/credit/transactions?${q.toString()}`);
      const { items, pagination } = res.data;
      const tbody = document.getElementById('ch-tbody');
      tbody.innerHTML =
        items.length === 0
          ? `<tr><td colspan="8" class="am-empty">${esc(t('no_data'))}</td></tr>`
          : items
              .map(
                (tx) => `
          <tr>
            <td>${esc(tx.account_username)}</td>
            <td>${esc(tx.actor_username || '—')}</td>
            <td><span class="am-badge">${esc(tx.type)}</span></td>
            <td class="font-mono">${tx.amount_cents >= 0 ? '+' : ''}$${esc(tx.amount_usd)}</td>
            <td class="font-mono">$${esc(tx.balance_before_usd)}</td>
            <td class="font-mono">$${esc(tx.balance_after_usd)}</td>
            <td class="text-xs">${esc(tx.note || '—')}</td>
            <td class="font-mono text-xs">${esc(formatDate(tx.created_at))}</td>
          </tr>`
              )
              .join('');

      document.getElementById('ch-pag').innerHTML = `
        <span>Page ${pagination.page} / ${pagination.totalPages} (${pagination.total})</span>
        <div class="am-flex-gap">
          <button id="ch-p" class="am-btn am-btn-secondary am-btn-sm" ${pagination.page <= 1 ? 'disabled' : ''}>${esc(t('prev'))}</button>
          <button id="ch-n" class="am-btn am-btn-secondary am-btn-sm" ${pagination.page >= pagination.totalPages ? 'disabled' : ''}>${esc(t('next'))}</button>
        </div>
      `;
      document.getElementById('ch-p').onclick = () => { page -= 1; load(); };
      document.getElementById('ch-n').onclick = () => { page += 1; load(); };
    }

    document.getElementById('ch-type').onchange = (e) => { type = e.target.value; page = 1; load(); };
    document.getElementById('ch-refresh').onclick = load;
    await load();
  }

  window.AuroraPages = window.AuroraPages || {};
  window.AuroraPages['manage-admins'] = (root, app) => renderAccountsPage(root, app, 'admin');
  window.AuroraPages['manage-resellers'] = (root, app) => renderAccountsPage(root, app, 'reseller');
  window.AuroraPages.credit = renderCreditManagement;
  window.AuroraPages['credit-history'] = renderCreditHistory;
})();
