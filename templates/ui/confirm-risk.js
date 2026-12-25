/* 危険な側へ変える操作の確認。判定はサーバーが持つ（ここは問い合わせて尋ねるだけ）。 */
(function (global) {
  'use strict';

  let checking = false;

  // 確認が要らなければ []、承認されれば確認済みのキー、取り消しなら null。
  // notices はサーバーの設定値を使わない項目の知らせ（確認済みのキーには入れない）。
  function ask(warnings, notices = []) {
    if (!warnings.length && !notices.length) return [];
    const section = (title, items) => (items.length
      ? [title, '', ...items.map((w) => `・${w.reason}（${w.key}）`), ''] : []);
    const text = [...section('サーバーの基準より危険な設定になります。', warnings),
      ...section('次の項目は使わずに実行します。', notices), 'このまま実行しますか？'].join('\n');
    return global.confirm(text) ? warnings.map((w) => w.key) : null;
  }

  // url に body を問い合わせ、送ってよいときだけ onSend(確認済みのキー)、それ以外は onCancel()。
  // 開始できたら true、別の確認が問い合わせ中で始められなければ false を返す。
  function check(url, body, onSend, onCancel = () => {}) {
    if (checking) return false; // 問い合わせ中の連打は送らない
    checking = true;
    global.fetch(url, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(body),
      cache: 'no-store',
    }).then(async (response) => {
      const data = await response.json().catch(() => ({}));
      // サーバーが理由を返す拒否（固定された項目など）は、その理由を見せる。
      if (!response.ok) throw new Error(data.error || '');
      return data;
    })
      .then((data) => {
        if (!Array.isArray(data.warnings)) throw new Error('');
        return ask(data.warnings, data.notices);
      })
      .then((confirmed) => {
        checking = false;
        if (!confirmed) return onCancel();
        return onSend(confirmed);
      }).catch((error) => {
        checking = false;
        global.alert((error && error.message) || '危険な設定かを確認できないため、送信しませんでした。');
        onCancel();
      });
    return true;
  }

  // 検査の要求を送る前に呼ぶ。送ってよいときだけ onSend(config)。
  function checkScan(config, onSend, onCancel) {
    return check('/api/v1/scan/check', {config},
      (keys) => onSend(keys.length ? Object.assign({}, config, {confirm: keys}) : config), onCancel);
  }

  // 設定の保存。サーバーは check 指定では保存せずに確認事項だけを返す。
  function checkSave(url, payload, onSend, onCancel) {
    return check(url, Object.assign({}, payload, {check: true}),
      (keys) => onSend(keys.length ? Object.assign({}, payload, {confirm: keys}) : payload), onCancel);
  }

  global.VulixConfirmRisk = Object.freeze({ask, checkScan, checkSave});
})(typeof window !== 'undefined' ? window : globalThis);
