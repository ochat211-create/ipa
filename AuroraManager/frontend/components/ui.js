(function () {
  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(message, type = 'info') {
    const root = document.getElementById('toast-root');
    if (!root) return;
    const el = document.createElement('div');
    el.className = `am-toast am-toast-${type}`;
    el.innerHTML = `<div style="flex:1">${esc(message)}</div>`;
    root.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.25s';
      setTimeout(() => el.remove(), 260);
    }, 3600);
  }

  function closeModal() {
    const root = document.getElementById('modal-root');
    if (root) root.innerHTML = '';
  }

  function openModal({ title, bodyHtml, footerHtml = '', large = false, onBind = null }) {
    const root = document.getElementById('modal-root');
    if (!root) return;
    root.innerHTML = `
      <div class="am-modal-overlay" id="am-active-modal">
        <div class="am-modal ${large ? 'am-modal-lg' : ''}" role="dialog" aria-modal="true">
          <div class="am-modal-header">
            <h2 class="am-modal-title">${esc(title)}</h2>
            <button type="button" class="am-btn am-btn-ghost am-btn-sm" id="am-modal-close">✕</button>
          </div>
          <div class="am-modal-body">${bodyHtml}</div>
          ${footerHtml ? `<div class="am-modal-footer">${footerHtml}</div>` : ''}
        </div>
      </div>
    `;
    const overlay = document.getElementById('am-active-modal');
    document.getElementById('am-modal-close').onclick = closeModal;
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) closeModal();
    });
    if (onBind) onBind(overlay);
  }

  function confirmDialog({ title, message, confirmLabel, danger = true, onConfirm }) {
    const t = window.AuroraI18n.t;
    openModal({
      title: title || t('confirm_action'),
      bodyHtml: `<p class="text-sm text-muted-foreground">${esc(message || t('confirm_destructive'))}</p>`,
      footerHtml: `
        <button type="button" class="am-btn am-btn-secondary" id="am-cancel-btn">${esc(t('cancel'))}</button>
        <button type="button" class="am-btn ${danger ? 'am-btn-danger' : 'am-btn-primary'}" id="am-confirm-btn">${esc(confirmLabel || t('confirm'))}</button>
      `,
      onBind: () => {
        document.getElementById('am-cancel-btn').onclick = closeModal;
        document.getElementById('am-confirm-btn').onclick = async (e) => {
          e.target.disabled = true;
          try {
            await onConfirm();
            closeModal();
          } catch (err) {
            toast(err.message, 'error');
            e.target.disabled = false;
          }
        };
      },
    });
  }

  function formatDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  }

  function formatDuration(sec) {
    const s = Math.max(0, Number(sec || 0));
    if (s === 0) return '0m';
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const parts = [];
    if (d > 0) parts.push(`${d}d`);
    if (h > 0) parts.push(`${h}h`);
    if (d === 0 && m > 0) parts.push(`${m}m`);
    return parts.join(' ') || '<1m';
  }

  function statusBadge(status) {
    const t = window.AuroraI18n.t;
    const key = `status_${status}`;
    const label = t(key, status);
    return `<span class="am-badge am-badge-${esc(status)}">${esc(label)}</span>`;
  }

  function planLabel(plan, durationSeconds = null) {
    const t = window.AuroraI18n.t;
    const base = t(`plan_${plan}`, plan);
    const sec = Number(durationSeconds || 0);
    if (sec > 0) {
      if (plan === 'hour') {
        const hrs = Math.max(1, Math.round(sec / 3600));
        return `${base.split(' (')[0]} (${hrs}h)`;
      }
      if (plan === 'custom') {
        const days = Math.max(1, Math.round(sec / 86400));
        return `${base.split(' (')[0]} (${days}d)`;
      }
    }
    return base;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast(window.AuroraI18n.t('copied'), 'success');
  }

  function downloadFile(filename, content, mime = 'text/plain;charset=utf-8') {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  window.AuroraUI = {
    esc,
    toast,
    openModal,
    closeModal,
    confirmDialog,
    formatDate,
    formatDuration,
    statusBadge,
    planLabel,
    copyText,
    downloadFile,
  };
})();
