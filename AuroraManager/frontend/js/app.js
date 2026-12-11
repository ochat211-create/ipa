(async function () {
  const { esc, toast } = window.AuroraUI;

  const NAV_SECTIONS = [
    {
      group: 'group_core',
      items: [
        { path: '/dashboard', key: 'dashboard', label: 'nav_dashboard', roles: ['developer', 'admin', 'reseller'] },
        { path: '/statistics', key: 'statistics', label: 'nav_statistics', roles: ['developer', 'admin', 'reseller'] },
        { path: '/announcements', key: 'announcements', label: 'nav_announcements', roles: ['developer', 'admin', 'reseller'] },
      ],
    },
    {
      group: 'group_licenses',
      items: [
        { path: '/generate-key', key: 'generate-key', label: 'nav_generate_key', roles: ['developer', 'admin', 'reseller'] },
        { path: '/manage-keys', key: 'manage-keys', label: 'nav_manage_keys', roles: ['developer', 'admin', 'reseller'] },
        { path: '/pricing', key: 'pricing', label: 'nav_pricing', roles: ['developer', 'admin', 'reseller'] },
        { path: '/api-management', key: 'api-management', label: 'nav_api_management', roles: ['developer', 'admin', 'reseller'] },
      ],
    },
    {
      group: 'group_accounts',
      items: [
        { path: '/manage-admins', key: 'manage-admins', label: 'nav_manage_admins', roles: ['developer'] },
        { path: '/manage-resellers', key: 'manage-resellers', label: 'nav_manage_resellers', roles: ['developer', 'admin'] },
        { path: '/credit', key: 'credit', label: 'nav_credit', roles: ['developer', 'admin'] },
        { path: '/credit-history', key: 'credit-history', label: 'nav_credit_history', roles: ['developer', 'admin', 'reseller'] },
      ],
    },
    {
      group: 'group_system',
      items: [
        { path: '/maintenance-control', key: 'maintenance-control', label: 'nav_maintenance', roles: ['developer'] },
        { path: '/ipa-manage', key: 'ipa-manage', label: 'nav_ipa_manage', roles: ['developer'] },
        { path: '/system-settings', key: 'system-settings', label: 'nav_system_settings', roles: ['developer'] },
        { path: '/audit-logs', key: 'audit-logs', label: 'nav_audit_logs', roles: ['developer'] },
      ],
    },
    {
      group: 'group_account',
      items: [
        { path: '/account-settings', key: 'account-settings', label: 'nav_account_settings', roles: ['developer', 'admin', 'reseller'] },
        { path: '/change-password', key: 'change-password', label: 'nav_change_password', roles: ['developer', 'admin', 'reseller'] },
        { path: '/sessions', key: 'sessions', label: 'nav_sessions', roles: ['developer', 'admin', 'reseller'] },
      ],
    },
  ];

  const app = {
    user: null,
    currentPath: location.pathname,

    refreshTopbarCredit(bal) {
      const el = document.getElementById('topbar-credit');
      if (!el) return;
      const t = window.AuroraI18n.t;
      if (bal.unlimited_credit) {
        el.textContent = `${t('available_credit')}: ${t('unlimited')}`;
      } else {
        el.textContent = `${t('available_credit')}: $${bal.credit_usd ?? (bal.credit_cents / 100).toFixed(2)}`;
      }
    },

    renderShell() {
      const t = window.AuroraI18n.t;
      const role = this.user.role;
      const navEl = document.getElementById('sidebar-nav');

      navEl.innerHTML = NAV_SECTIONS.map((sec) => {
        const visible = sec.items.filter((it) => it.roles.includes(role));
        if (visible.length === 0) return '';
        return `
          <div class="am-nav-group-label">${esc(t(sec.group))}</div>
          ${visible
            .map(
              (it) => `
            <button type="button" class="am-nav-item ${this.currentPath === it.path ? 'active' : ''}" data-nav="${it.path}">
              <span>${esc(t(it.label))}</span>
            </button>`
            )
            .join('')}
        `;
      }).join('');

      navEl.querySelectorAll('[data-nav]').forEach((btn) => {
        btn.onclick = () => {
          this.closeMobileSidebar();
          this.navigate(btn.getAttribute('data-nav'));
        };
      });

      document.getElementById('sidebar-footer').innerHTML = `
        <div class="text-sm font-semibold">${esc(this.user.username)}</div>
        <div class="text-xs text-muted-foreground mt-1">${esc(t('role_' + role, role))}</div>
      `;

      this.refreshTopbarCredit(this.user);
      window.AuroraI18n.populateSelect(document.getElementById('app-lang'), () => {
        this.renderShell();
        this.renderCurrentPage();
      });
      document.getElementById('btn-logout').textContent = t('nav_logout');
    },

    closeMobileSidebar() {
      document.getElementById('sidebar').classList.remove('open');
      document.getElementById('sidebar-backdrop').classList.remove('open');
    },

    navigate(path, push = true) {
      if (this.user.must_change_password && path !== '/change-password') {
        path = '/change-password';
      }
      this.currentPath = path;
      if (push && location.pathname !== path) {
        history.pushState({}, '', path);
      }
      this.renderShell();
      this.renderCurrentPage();
    },

    async renderCurrentPage() {
      const t = window.AuroraI18n.t;
      const allItems = NAV_SECTIONS.flatMap((s) => s.items);
      let item = allItems.find((i) => i.path === this.currentPath);
      if (!item || !item.roles.includes(this.user.role)) {
        item = allItems[0];
        this.currentPath = item.path;
        history.replaceState({}, '', item.path);
      }
      if (this.user.must_change_password) {
        item = allItems.find((i) => i.key === 'change-password');
        this.currentPath = item.path;
      }

      document.getElementById('page-title').textContent = t(item.label);
      document.title = `${t(item.label)} — AURORA IOS Manager`;

      const root = document.getElementById('page-root');
      const renderer = window.AuroraPages && window.AuroraPages[item.key];
      if (!renderer) {
        root.innerHTML = `<div class="am-card am-empty">Page handler missing</div>`;
        return;
      }
      try {
        await renderer(root, this);
      } catch (err) {
        toast(err.message, 'error');
        root.innerHTML = `<div class="am-card am-banner am-banner-danger">${esc(err.message)}</div>`;
      }
    },
  };

  try {
    const me = await window.AuroraApi.get('/api/v1/auth/me');
    app.user = me.data.user;
    window.AuroraApi.csrfToken = me.data.csrf_token;
    await window.AuroraI18n.init(app.user.preferred_language || localStorage.getItem('aurora_manager_lang') || 'en');
  } catch {
    location.href = '/login';
    return;
  }

  document.getElementById('app-boot').style.display = 'none';
  document.getElementById('app-shell').style.display = 'flex';

  document.getElementById('sidebar-open').onclick = () => {
    document.getElementById('sidebar').classList.add('open');
    document.getElementById('sidebar-backdrop').classList.add('open');
  };
  document.getElementById('sidebar-close').onclick = () => app.closeMobileSidebar();
  document.getElementById('sidebar-backdrop').onclick = () => app.closeMobileSidebar();

  document.getElementById('btn-logout').onclick = async () => {
    try {
      await window.AuroraApi.post('/api/v1/auth/logout', {});
    } catch {}
    location.href = '/login';
  };

  window.addEventListener('popstate', () => {
    app.currentPath = location.pathname;
    app.renderShell();
    app.renderCurrentPage();
  });

  app.renderShell();
  await app.renderCurrentPage();
})();
