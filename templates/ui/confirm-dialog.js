/* 破壊的操作などの共通確認ダイアログ（<dialog>、フォーカス閉じ込め・復帰、既定フォーカスは「やめる」）。 */
(function (global) {
  'use strict';

  let activeClose = null;
  function closeActive() {
    const fn = activeClose;
    activeClose = null;
    if (fn) fn(false, false);
  }

  function confirm(options = {}) {
    const doc = options.document || global.document;
    if (!doc || typeof doc.createElement !== 'function' || !doc.body) return Promise.resolve(false);
    closeActive();
    const opener = options.triggerEl || doc.activeElement || null;
    const mk = (tag, text, cls) => {
      const el = doc.createElement(tag);
      if (text) el.textContent = String(text);
      if (cls) el.className = cls;
      return el;
    };
    const bodyLines = Array.isArray(options.body) ? options.body : (options.body ? [options.body] : []);
    const items = Array.isArray(options.items) ? options.items.filter((x) => x != null && String(x) !== '') : [];

    return new Promise((resolve) => {
      const dialog = mk('dialog', '', 'ui-dialog confirm-dialog');
      dialog.setAttribute('role', 'dialog');
      dialog.setAttribute('aria-modal', 'true');
      dialog.setAttribute('aria-labelledby', 'confirmDialogTitle');

      const header = mk('div', '', 'ui-dialog-header');
      const heading = mk('h2', options.title || '操作を確認してください');
      heading.id = 'confirmDialogTitle';
      header.appendChild(heading);

      const body = mk('div', '', 'ui-dialog-body');
      bodyLines.filter((x) => x != null && String(x) !== '').forEach((line) => body.appendChild(mk('p', line)));
      if (items.length) {
        const ul = mk('ul', '', 'confirm-dialog-list');
        items.forEach((item) => {
          const li = mk('li', '');
          if (item.strong) li.appendChild(mk('strong', item.text));
          else li.textContent = String(item.text ?? item);
          ul.appendChild(li);
        });
        body.appendChild(ul);
      }
      // checkbox を指定した呼び出しは、確定で {checked}、取り消しで false を受け取る。
      let checkbox = null;
      if (options.checkbox) {
        const label = mk('label', '', 'confirm-dialog-check');
        checkbox = mk('input');
        checkbox.type = 'checkbox';
        label.append(checkbox, mk('span', options.checkbox));
        body.appendChild(label);
      }
      if (options.note) body.appendChild(mk('p', options.note, 'confirm-dialog-note'));

      const footer = mk('div', '', 'ui-dialog-footer');
      const cancelBtn = mk('button', options.cancelLabel || 'やめる', 'history-btn');
      cancelBtn.type = 'button';
      cancelBtn.dataset.confirmAction = 'cancel';
      const okBtn = mk('button', options.confirmLabel || '実行する', options.danger ? 'history-btn history-btn-danger' : 'history-btn primary');
      okBtn.type = 'button';
      okBtn.dataset.confirmAction = 'confirm';
      footer.append(cancelBtn, okBtn);
      dialog.append(header, body, footer);

      let settled = false;
      const isFocusable = (node) => Boolean(
        node && node.isConnected !== false && !node.disabled && !node.hidden && typeof node.focus === 'function'
      );
      const focusFallback = (node) => {
        if (!node || node.isConnected === false || node.hidden || typeof node.focus !== 'function') return;
        if (typeof node.setAttribute === 'function' && (node.tabIndex === undefined || node.tabIndex < 0)) {
          node.setAttribute('tabindex', '-1');
        }
        node.focus();
      };
      const finish = (accepted, restoreFocus = true) => {
        if (settled) return;
        settled = true;
        if (activeClose === finish) activeClose = null;
        if (typeof dialog.close === 'function' && dialog.open) { try { dialog.close(); } catch (_) {} }
        if (typeof dialog.remove === 'function') dialog.remove();
        else if (dialog.parentNode && typeof dialog.parentNode.removeChild === 'function') dialog.parentNode.removeChild(dialog);
        if (restoreFocus) {
          if (isFocusable(opener)) opener.focus();
          else focusFallback(options.fallbackFocusEl);
        }
        resolve(checkbox && accepted ? {checked: checkbox.checked} : Boolean(accepted));
      };
      activeClose = finish;

      cancelBtn.addEventListener('click', () => finish(false, true));
      okBtn.addEventListener('click', () => finish(true, true));
      dialog.addEventListener('cancel', (evt) => { evt?.preventDefault?.(); finish(false, true); });
      dialog.addEventListener('keydown', (evt) => {
        if (!evt) return;
        if (evt.key === 'Escape') { evt.preventDefault?.(); finish(false, true); return; }
        if (evt.key === 'Tab') {
          const focusables = [checkbox, cancelBtn, okBtn].filter(Boolean);
          const idx = focusables.indexOf(doc.activeElement);
          evt.preventDefault?.();
          const step = evt.shiftKey ? -1 : 1;
          const from = idx < 0 ? (evt.shiftKey ? 0 : -1) : idx;
          focusables[(from + step + focusables.length) % focusables.length].focus?.();
        }
      });
      dialog.addEventListener('click', (evt) => {
        if (!evt || evt.target !== dialog || typeof dialog.getBoundingClientRect !== 'function') return;
        const r = dialog.getBoundingClientRect();
        if (evt.clientX < r.left || evt.clientX > r.right || evt.clientY < r.top || evt.clientY > r.bottom) finish(false, true);
      });

      doc.body.appendChild(dialog);
      if (typeof dialog.showModal === 'function') { try { dialog.showModal(); } catch (_) {} }
      // 誤操作を防ぐため、既定のフォーカスは「やめる」に置く。
      cancelBtn.focus?.();
    });
  }

  const exported = Object.freeze({ confirm, closeActive });
  global.VulixConfirmDialog = exported;
  if (typeof module !== 'undefined' && module.exports) module.exports = exported;
})(typeof window !== 'undefined' ? window : globalThis);
