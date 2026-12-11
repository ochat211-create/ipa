(function () {
  const api = {
    csrfToken: null,

    async request(method, url, body = null, extraHeaders = {}) {
      const headers = { ...extraHeaders };
      if (body !== null && !(body instanceof FormData)) {
        headers['Content-Type'] = 'application/json';
      }
      if (!['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase()) && this.csrfToken) {
        headers['X-CSRF-Token'] = this.csrfToken;
      }

      const res = await fetch(url, {
        method,
        credentials: 'same-origin',
        headers,
        body: body !== null ? JSON.stringify(body) : undefined,
      });

      const contentType = res.headers.get('content-type') || '';
      const payload = contentType.includes('application/json') ? await res.json() : await res.text();

      if (!res.ok) {
        if (payload && payload.code === 'WEBSITE_MAINTENANCE' && !location.pathname.startsWith('/maintenance')) {
          location.href = '/maintenance';
        }
        const err = new Error((payload && payload.message) || `Request failed (${res.status})`);
        err.status = res.status;
        err.code = payload && payload.code;
        err.details = payload && payload.details;
        throw err;
      }
      return payload;
    },

    get(url) { return this.request('GET', url); },
    post(url, body, headers) { return this.request('POST', url, body || {}, headers); },
    patch(url, body, headers) { return this.request('PATCH', url, body || {}, headers); },
    del(url, body, headers) { return this.request('DELETE', url, body || {}, headers); },
  };

  window.AuroraApi = api;
})();
