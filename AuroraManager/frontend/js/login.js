(async function () {
  await window.AuroraI18n.init();
  window.AuroraI18n.populateSelect(document.getElementById('login-lang'));

  // If already logged in, redirect to dashboard
  try {
    const me = await window.AuroraApi.get('/api/v1/auth/me');
    if (me && me.success) {
      location.href = me.data.user.must_change_password ? '/change-password' : '/dashboard';
      return;
    }
  } catch {
    // Not logged in
  }

  // Show maintenance notice if active
  try {
    const m = await window.AuroraApi.get('/api/v1/maintenance');
    if (m && m.data && m.data.website_enabled) {
      const banner = document.getElementById('login-maint-banner');
      banner.textContent = m.data.website_message || window.AuroraI18n.t('maintenance_default');
      banner.style.display = 'flex';
    }
  } catch {
    // Ignore
  }

  const form = document.getElementById('login-form');
  const errBox = document.getElementById('login-error');
  const submitBtn = document.getElementById('login-submit');
  const totpGroup = document.getElementById('totp-group');

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    errBox.style.display = 'none';
    submitBtn.disabled = true;
    submitBtn.textContent = window.AuroraI18n.t('signing_in');

    try {
      const payload = {
        username: document.getElementById('username').value.trim(),
        password: document.getElementById('password').value,
      };
      const totp = document.getElementById('totp_code').value.trim();
      if (totp) payload.totp_code = totp;

      const res = await window.AuroraApi.post('/api/v1/auth/login', payload);
      if (res.data && res.data.requires_2fa) {
        totpGroup.style.display = 'block';
        document.getElementById('totp_code').focus();
        submitBtn.disabled = false;
        submitBtn.textContent = window.AuroraI18n.t('sign_in');
        return;
      }

      if (res.data?.user?.preferred_language) {
        localStorage.setItem('aurora_manager_lang', res.data.user.preferred_language);
      }
      location.href = res.data?.user?.must_change_password ? '/change-password' : '/dashboard';
    } catch (err) {
      errBox.textContent = err.message;
      errBox.style.display = 'flex';
      submitBtn.disabled = false;
      submitBtn.textContent = window.AuroraI18n.t('sign_in');
    }
  });
})();
