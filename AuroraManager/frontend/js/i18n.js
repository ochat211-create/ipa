(function () {
  const LANGUAGES = [
    { code: 'en', name: 'English', dir: 'ltr' },
    { code: 'id', name: 'Indonesia', dir: 'ltr' },
    { code: 'vi', name: 'Tiếng Việt', dir: 'ltr' },
    { code: 'th', name: 'ไทย', dir: 'ltr' },
    { code: 'tr', name: 'Türkçe', dir: 'ltr' },
    { code: 'ar', name: 'العربية', dir: 'rtl' },
    { code: 'zh', name: '中文', dir: 'ltr' },
    { code: 'pt', name: 'Português', dir: 'ltr' },
  ];

  const STORAGE_KEY = 'aurora_manager_lang';
  const cache = {};
  let currentCode = 'en';
  let fallbackDict = {};
  let currentDict = {};

  async function loadDict(code) {
    if (cache[code]) return cache[code];
    const res = await fetch(`/locales/${code}.json?v=2`, { credentials: 'same-origin', cache: 'no-cache' });
    if (!res.ok) throw new Error(`Failed loading locale ${code}`);
    const data = await res.json();
    cache[code] = data;
    return data;
  }

  async function init(preferredCode) {
    fallbackDict = await loadDict('en');
    const saved = preferredCode || localStorage.getItem(STORAGE_KEY) || 'en';
    const valid = LANGUAGES.some((l) => l.code === saved) ? saved : 'en';
    await setLanguage(valid, false);
  }

  async function setLanguage(code, persistRemote = false) {
    const langObj = LANGUAGES.find((l) => l.code === code) || LANGUAGES[0];
    currentCode = langObj.code;
    currentDict = currentCode === 'en' ? fallbackDict : await loadDict(currentCode);
    localStorage.setItem(STORAGE_KEY, currentCode);
    document.documentElement.lang = currentCode;
    document.documentElement.dir = langObj.dir;
    applyDomTranslations();

    if (persistRemote && window.AuroraApi && window.AuroraApi.csrfToken) {
      window.AuroraApi.patch('/api/v1/auth/preferences', { preferred_language: currentCode }).catch(() => {});
    }
    window.dispatchEvent(new CustomEvent('aurora:langchange', { detail: { code: currentCode } }));
  }

  function t(key, fallback) {
    if (currentDict && Object.prototype.hasOwnProperty.call(currentDict, key)) {
      return currentDict[key];
    }
    if (fallbackDict && Object.prototype.hasOwnProperty.call(fallbackDict, key)) {
      return fallbackDict[key];
    }
    return fallback || key;
  }

  function applyDomTranslations(root = document) {
    root.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      if (key) el.textContent = t(key);
    });
    root.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      const key = el.getAttribute('data-i18n-placeholder');
      if (key) el.setAttribute('placeholder', t(key));
    });
  }

  function populateSelect(selectEl, onChange) {
    if (!selectEl) return;
    selectEl.innerHTML = LANGUAGES.map(
      (l) => `<option value="${l.code}" ${l.code === currentCode ? 'selected' : ''}>${l.name}</option>`
    ).join('');
    selectEl.value = currentCode;
    selectEl.onchange = async () => {
      await setLanguage(selectEl.value, true);
      if (onChange) onChange(selectEl.value);
    };
  }

  window.AuroraI18n = {
    LANGUAGES,
    init,
    setLanguage,
    t,
    getLanguage: () => currentCode,
    applyDomTranslations,
    populateSelect,
  };
})();
