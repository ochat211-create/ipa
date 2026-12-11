(function () {
  const { esc, toast, formatDate, confirmDialog, copyText } = window.AuroraUI;

  async function renderAccountSettings(root, app) {
    const t = window.AuroraI18n.t;
    const u = app.user;

    root.innerHTML = `
      <div class="am-grid-2">
        <div class="am-card">
          <h3 class="am-card-title mb-3">${esc(t('nav_account_settings'))}</h3>
          <div class="space-y-2 text-sm mb-4">
            <div class="am-flex-between"><span class="text-muted-foreground">${esc(t('username'))}</span><strong>${esc(u.username)}</strong></div>
            <div class="am-flex-between"><span class="text-muted-foreground">Role</span><span class="am-badge">${esc(u.role)}</span></div>
            <div class="am-flex-between"><span class="text-muted-foreground">${esc(t('available_credit'))}</span><span class="font-mono">${u.unlimited_credit ? esc(t('unlimited')) : '$' + (u.credit_cents / 100).toFixed(2)}</span></div>
            <div class="am-flex-between"><span class="text-muted-foreground">${esc(t('created_at'))}</span><span class="font-mono text-xs">${esc(formatDate(u.created_at))}</span></div>
          </div>

          <div class="am-field-group">
            <label class="am-label">${esc(t('language'))}</label>
            <select id="as-lang" class="am-select"></select>
          </div>
        </div>

        <div class="am-card">
          <h3 class="am-card-title mb-2">${esc(t('two_factor'))}</h3>
          <p class="am-card-desc mb-4">Optional RFC-6238 TOTP protection (Google Authenticator / Authy / Apple Passwords).</p>
          <div class="mb-4">Status: <span class="am-badge ${u.totp_enabled ? 'am-badge-active' : 'am-badge-unused'}">${u.totp_enabled ? 'Enabled' : 'Disabled'}</span></div>
          <div id="as-2fa-area">
            ${
              u.totp_enabled
                ? `<div class="am-field-group"><label class="am-label">${esc(t('password'))}</label><input id="dis-pw" type="password" class="am-input"></div>
                   <button id="btn-dis-2fa" class="am-btn am-btn-danger">${esc(t('disable_2fa'))}</button>`
                : `<button id="btn-setup-2fa" class="am-btn am-btn-primary">${esc(t('enable_2fa'))}</button>`
            }
          </div>
        </div>
      </div>
    `;

    window.AuroraI18n.populateSelect(document.getElementById('as-lang'), () => {
      app.renderShell();
    });

    const setupBtn = document.getElementById('btn-setup-2fa');
    if (setupBtn) {
      setupBtn.onclick = async () => {
        try {
          const r = await window.AuroraApi.post('/api/v1/auth/2fa/setup', {});
          const area = document.getElementById('as-2fa-area');
          area.innerHTML = `
            <p class="text-xs text-muted-foreground mb-2">Add this Base32 secret to your authenticator app:</p>
            <div class="am-code-block mb-3 font-mono">${esc(r.data.secret)}</div>
            <button id="copy-totp" class="am-btn am-btn-secondary am-btn-sm mb-3">${esc(t('copy'))}</button>
            <div class="am-field-group"><label class="am-label">Enter 6-digit code</label><input id="en-code" maxlength="6" class="am-input font-mono"></div>
            <button id="btn-en-2fa" class="am-btn am-btn-primary">Verify & Enable</button>
          `;
          document.getElementById('copy-totp').onclick = () => copyText(r.data.secret);
          document.getElementById('btn-en-2fa').onclick = async () => {
            try {
              await window.AuroraApi.post('/api/v1/auth/2fa/enable', { code: document.getElementById('en-code').value.trim() });
              app.user.totp_enabled = true;
              toast('2FA enabled', 'success');
              renderAccountSettings(root, app);
            } catch (err) { toast(err.message, 'error'); }
          };
        } catch (err) { toast(err.message, 'error'); }
      };
    }

    const disBtn = document.getElementById('btn-dis-2fa');
    if (disBtn) {
      disBtn.onclick = async () => {
        try {
          await window.AuroraApi.post('/api/v1/auth/2fa/disable', { password: document.getElementById('dis-pw').value });
          app.user.totp_enabled = false;
          toast('2FA disabled', 'success');
          renderAccountSettings(root, app);
        } catch (err) { toast(err.message, 'error'); }
      };
    }
  }

  async function renderChangePassword(root, app) {
    const t = window.AuroraI18n.t;
    root.innerHTML = `
      <div class="max-w-lg">
        ${
          app.user.must_change_password
            ? `<div class="am-banner am-banner-warning">${esc(t('password_change_banner'))}</div>`
            : ''
        }
        <div class="am-card">
          <h2 class="am-card-title mb-4">${esc(t('nav_change_password'))}</h2>
          <form id="cp-form">
            <div class="am-field-group"><label class="am-label">${esc(t('current_password'))}</label><input id="cp-cur" type="password" class="am-input" required></div>
            <div class="am-field-group"><label class="am-label">${esc(t('new_password'))}</label><input id="cp-new" type="password" minlength="6" class="am-input" required></div>
            <div class="am-field-group"><label class="am-label">${esc(t('confirm_password'))}</label><input id="cp-con" type="password" minlength="6" class="am-input" required></div>
            <button type="submit" class="am-btn am-btn-primary">${esc(t('update_password'))}</button>
          </form>
        </div>
      </div>
    `;

    document.getElementById('cp-form').onsubmit = async (e) => {
      e.preventDefault();
      const nw = document.getElementById('cp-new').value;
      const cn = document.getElementById('cp-con').value;
      if (nw !== cn) {
        toast('New passwords do not match', 'error');
        return;
      }
      try {
        await window.AuroraApi.post('/api/v1/auth/change-password', {
          current_password: document.getElementById('cp-cur').value,
          new_password: nw,
        });
        app.user.must_change_password = false;
        toast('Password updated successfully', 'success');
        app.renderShell();
        app.navigate('/dashboard');
      } catch (err) { toast(err.message, 'error'); }
    };
  }

  async function renderSessions(root) {
    const t = window.AuroraI18n.t;
    const res = await window.AuroraApi.get('/api/v1/auth/sessions');
    const items = res.data.items || [];

    root.innerHTML = `
      <div class="am-card">
        <h2 class="am-card-title mb-3">${esc(t('nav_sessions'))}</h2>
        <div class="am-table-wrap">
          <table class="am-table">
            <thead><tr><th>IP</th><th>User Agent</th><th>Created</th><th>Last Seen</th><th>Expires</th><th></th></tr></thead>
            <tbody>
              ${items
                .map(
                  (s) => `
                <tr>
                  <td class="font-mono text-xs">${esc(s.ip_address || '—')} ${s.is_current ? '<span class="am-badge am-badge-active">Current</span>' : ''}</td>
                  <td class="text-xs" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(s.user_agent || '—')}</td>
                  <td class="font-mono text-xs">${esc(formatDate(s.created_at))}</td>
                  <td class="font-mono text-xs">${esc(formatDate(s.last_seen_at))}</td>
                  <td class="font-mono text-xs">${esc(formatDate(s.expires_at))}</td>
                  <td>
                    ${
                      s.is_current
                        ? ''
                        : `<button class="am-btn am-btn-danger am-btn-sm" data-rev-sess="${esc(s.id)}">Revoke</button>`
                    }
                  </td>
                </tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </div>
    `;

    root.querySelectorAll('[data-rev-sess]').forEach((b) => {
      b.onclick = () =>
        confirmDialog({
          title: 'Revoke Session',
          onConfirm: async () => {
            await window.AuroraApi.del(`/api/v1/auth/sessions/${b.getAttribute('data-rev-sess')}`);
            toast('Session revoked', 'success');
            renderSessions(root);
          },
        });
    });
  }

  window.AuroraPages = window.AuroraPages || {};
  window.AuroraPages['account-settings'] = renderAccountSettings;
  window.AuroraPages['change-password'] = renderChangePassword;
  window.AuroraPages.sessions = renderSessions;
})();
