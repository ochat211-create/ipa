(function () {
  const { esc, toast } = window.AuroraUI;
  async function render(root, app) {
    if (app.user.role !== 'developer') throw new Error('Developer access required');
    const [result, status] = await Promise.all([
      window.AuroraApi.get('/api/v1/ipa/releases'),
      window.AuroraApi.get('/api/v1/maintenance'),
    ]);
    const releases = result.data.releases;
    const maintenance = status.data;
    root.innerHTML = `
      <div class="am-card mb-5">
        <h2 class="am-card-title">Ipa Manage</h2>
        <p class="text-sm text-muted-foreground mt-2">Disabled releases must update before login, injection or VPN access. Existing sessions are checked again within 30 seconds while running.</p>
        <div class="am-flex-gap mt-4">
          <button class="am-btn am-btn-outline" data-page="/announcements">Announcements</button>
          <button class="am-btn am-btn-outline" data-page="/maintenance-control">Maintenance control</button>
          <button class="am-btn am-btn-outline" id="ipa-refresh">Refresh</button>
        </div>
        <p class="text-xs text-muted-foreground mt-3">The IPA shares active announcements and both website / API maintenance settings. Website: ${maintenance.website_enabled ? 'maintenance' : 'online'} · API: ${maintenance.api_enabled ? 'maintenance' : 'online'}</p>
      </div>
      <div class="am-card mb-5">
        <div class="am-table-wrap"><table class="am-table">
          <thead><tr><th>Version / build</th><th>Status</th><th>Update URL</th><th>Release identity</th><th>Actions</th></tr></thead>
          <tbody>${releases.map((release) => `
            <tr>
              <td><strong>${esc(release.version)}</strong><div class="text-xs text-muted-foreground">Build ${esc(release.build_number)}</div></td>
              <td><span class="am-badge ${release.enabled ? 'am-badge-success' : 'am-badge-danger'}">${release.enabled ? 'Enabled' : 'Update required'}</span></td>
              <td><input class="am-input" type="url" placeholder="https://" maxlength="2048" aria-label="Update URL for ${esc(release.version)}" data-url="${esc(release.id)}" value="${esc(release.update_url || '')}"></td>
              <td><code class="text-xs">${esc(release.id)}</code></td>
              <td><div class="am-flex-gap"><button class="am-btn am-btn-outline am-btn-sm" data-save="${esc(release.id)}">Save URL</button><button class="am-btn ${release.enabled ? 'am-btn-danger' : 'am-btn-primary'} am-btn-sm" data-toggle="${esc(release.id)}">${release.enabled ? 'Disable' : 'Enable'}</button></div></td>
            </tr>`).join('')}
          </tbody></table></div>
      </div>
      <div class="am-card">
        <h3 class="am-card-title mb-3">Register next release</h3>
        <form id="ipa-create" class="am-toolbar">
          <input class="am-input" name="version" placeholder="Version, e.g. 1.2" pattern="[0-9]{1,4}\\.[0-9]{1,4}(\\.[0-9]{1,4})?" maxlength="32" aria-label="Version" required>
          <input class="am-input" name="build" type="number" min="1" max="2147483647" placeholder="Build number" aria-label="Build number" required>
          <input class="am-input" name="url" type="url" placeholder="Update URL (HTTPS, optional)" maxlength="2048" aria-label="Update URL">
          <button class="am-btn am-btn-primary" type="submit">Register disabled release</button>
        </form>
        <p class="text-xs text-muted-foreground mt-3">A new build must compile its registered release identity and version. Changing Info.plist alone does not change the session binding.</p>
      </div>`;
    root.querySelectorAll('[data-page]').forEach((button) => { button.onclick = () => app.navigate(button.dataset.page); });
    root.querySelector('#ipa-refresh').onclick = () => render(root, app).catch((error) => toast(error.message, 'error'));
    async function save(button, id, body) {
      button.disabled = true;
      try {
        await window.AuroraApi.patch(`/api/v1/ipa/releases/${id}`, body);
        toast('IPA release updated', 'success');
        await render(root, app);
      } catch (error) { toast(error.message, 'error'); button.disabled = false; }
    }
    root.querySelectorAll('[data-toggle]').forEach((button) => {
      button.onclick = () => {
        const release = releases.find((item) => item.id === button.dataset.toggle);
        return save(button, release.id, { enabled: !release.enabled });
      };
    });
    root.querySelectorAll('[data-save]').forEach((button) => {
      button.onclick = () => save(button, button.dataset.save, { update_url: root.querySelector(`[data-url="${button.dataset.save}"]`).value.trim() || null });
    });
    root.querySelector('#ipa-create').onsubmit = async (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const button = form.querySelector('button');
      button.disabled = true;
      try {
        await window.AuroraApi.post('/api/v1/ipa/releases', { version: form.elements.version.value.trim(), build_number: Number(form.elements.build.value), update_url: form.elements.url.value.trim() || null, enabled: false });
        toast('Release registered. Compile its identity into the next IPA.', 'success');
        await render(root, app);
      } catch (error) { toast(error.message, 'error'); button.disabled = false; }
    };
  }
  window.AuroraPages = window.AuroraPages || {};
  window.AuroraPages['ipa-manage'] = render;
})();
