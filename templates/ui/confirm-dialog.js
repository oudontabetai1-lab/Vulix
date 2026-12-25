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
    if (!doc || typeof doc.createElement !== 'function' || !doc.body) {
      return Promise.resolve(false);
    }
    closeActive();

    const opener = options.triggerEl || doc.activeElement || null;
    const titleText = String(options.title || '操作を確認してください');
    const bodyLines = Array.isArray(options.body)
      ? options.body.filter((line) => line != null && String(line) !== '')
      : (options.body ? [String(options.body)] : []);
    const items = Array.isArray(options.items)
      ? options.items.filter((item) => item != null && String(item) !== '')
      : [];
    const noteText = options.note ? String(options.note) : '';
    const confirmLabel = String(options.confirmLabel || '実行する');
    const cancelLabel = String(options.cancelLabel || 'やめる');
    const danger = Boolean(options.danger);

    return new Promise((resolve) => {
      const dialog = doc.createElement('dialog');
      dialog.className = 'ui-dialog confirm-dialog';
      dialog.setAttribute('role', 'dialog');
      dialog.setAttribute('aria-modal', 'true');
      const titleId = 'confirmDialogTitle';
      dialog.setAttribute('aria-labelledby', titleId);

      const header = doc.createElement('div');
      header.className = 'ui-dialog-header';
      const heading = doc.createElement('h2');
      heading.id = titleId;
      heading.textContent = titleText;
      header.appendChild(heading);

      const body = doc.createElement('div');
      body.className = 'ui-dialog-body';
      bodyLines.forEach((line) => {
        const p = doc.createElement('p');
        p.textContent = String(line);
        body.appendChild(p);
      });
      if (items.length) {
        const ul = doc.createElement('ul');
        ul.className = 'confirm-dialog-list';
        items.forEach((item) => {
          const li = doc.createElement('li');
          li.textContent = String(item);
          ul.appendChild(li);
        });
        body.appendChild(ul);
      }
      if (noteText) {
        const note = doc.createElement('p');
        note.className = 'confirm-dialog-note';
        note.textContent = noteText;
        body.appendChild(note);
      }

      const footer = doc.createElement('div');
      footer.className = 'ui-dialog-footer';
      const cancelBtn = doc.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'history-btn';
      cancelBtn.dataset.confirmAction = 'cancel';
      cancelBtn.textContent = cancelLabel;

      const okBtn = doc.createElement('button');
      okBtn.type = 'button';
      okBtn.className = danger ? 'history-btn history-btn-danger' : 'history-btn primary';
      okBtn.dataset.confirmAction = 'confirm';
      okBtn.textContent = confirmLabel;

      footer.appendChild(cancelBtn);
      footer.appendChild(okBtn);
      dialog.appendChild(header);
      dialog.appendChild(body);
      dialog.appendChild(footer);

      let settled = false;
      const finish = (accepted, restoreFocus = true) => {
        if (settled) return;
        settled = true;
        if (activeClose === finish) activeClose = null;
        if (typeof dialog.close === 'function' && dialog.open) {
          try { dialog.close(); } catch (_) {}
        }
        if (typeof dialog.remove === 'function') dialog.remove();
        else if (dialog.parentNode && typeof dialog.parentNode.removeChild === 'function') {
          dialog.parentNode.removeChild(dialog);
        }
        if (restoreFocus && opener && opener.isConnected !== false && typeof opener.focus === 'function') {
          opener.focus();
        }
        resolve(Boolean(accepted));
      };
      activeClose = finish;

      cancelBtn.addEventListener('click', () => finish(false, true));
      okBtn.addEventListener('click', () => finish(true, true));
      dialog.addEventListener('cancel', (evt) => {
        if (evt && typeof evt.preventDefault === 'function') evt.preventDefault();
        finish(false, true);
      });
      dialog.addEventListener('keydown', (evt) => {
        if (!evt) return;
        if (evt.key === 'Escape') {
          if (typeof evt.preventDefault === 'function') evt.preventDefault();
          finish(false, true);
          return;
        }
        if (evt.key === 'Tab') {
          const focusables = [cancelBtn, okBtn];
          const idx = focusables.indexOf(doc.activeElement);
          if (typeof evt.preventDefault === 'function') evt.preventDefault();
          const next = evt.shiftKey
            ? (idx <= 0 ? focusables.length - 1 : idx - 1)
            : (idx < 0 || idx >= focusables.length - 1 ? 0 : idx + 1);
          if (typeof focusables[next].focus === 'function') focusables[next].focus();
        }
      });
      dialog.addEventListener('click', (evt) => {
        if (!evt || evt.target !== dialog || typeof dialog.getBoundingClientRect !== 'function') return;
        const rect = dialog.getBoundingClientRect();
        const outside = evt.clientX < rect.left || evt.clientX > rect.right
          || evt.clientY < rect.top || evt.clientY > rect.bottom;
        if (outside) finish(false, true);
      });

      doc.body.appendChild(dialog);
      if (typeof dialog.showModal === 'function') {
        try { dialog.showModal(); } catch (_) {}
      }
      // 誤操作を防ぐため、既定のフォーカスは「やめる」に置く。
      if (typeof cancelBtn.focus === 'function') cancelBtn.focus();
    });
  }

  const exported = Object.freeze({ confirm, closeActive });
  global.VulixConfirmDialog = exported;
  if (typeof module !== 'undefined' && module.exports) module.exports = exported;
})(typeof window !== 'undefined' ? window : globalThis);
