(async function () {
  await window.AuroraI18n.init();
  window.AuroraI18n.populateSelect(document.getElementById('maint-lang'));

  try {
    const res = await fetch('/api/v1/maintenance');
    const json = await res.json();
    if (json && json.data) {
      if (!json.data.website_enabled) {
        location.href = '/login';
        return;
      }
      if (json.data.website_message) {
        document.getElementById('maint-message').textContent = json.data.website_message;
      }
      if (json.data.website_expires_at) {
        document.getElementById('maint-reopen').textContent =
          new Date(json.data.website_expires_at).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
        document.getElementById('maint-reopen-wrap').style.display = 'block';
      }
    }
  } catch {
    // Keep fallback text
  }
})();
