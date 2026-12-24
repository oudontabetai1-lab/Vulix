/* 危険な側へ変える操作の確認。判定はサーバーが持つ（ここは問い合わせて尋ねるだけ）。 */
(function (global) {
  'use strict';

  let checking = false;

  // 確認が要らなければ []、承認されれば確認済みのキー、取り消しなら null。
  function ask(warnings) {
    if (!warnings || !warnings.length) return [];
    const lines = warnings.map((w) => `・${w.reason}（${w.key}）`);
    const text = ['サーバーの基準より危険な設定になります。', '', ...lines, '', 'このまま実行しますか？'].join('\n');
    return global.confirm(text) ? warnings.map((w) => w.key) : null;
  }

  // 検査の要求を送る前に呼ぶ。送ってよいときだけ onSend(config)、それ以外は onCancel()。
  function checkScan(config, onSend, onCancel = () => {}) {
    if (checking) return; // 問い合わせ中の連打は送らない
    checking = true;
    global.fetch('/api/v1/scan/check', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({config}),
      cache: 'no-store',
    }).then((response) => (response.ok ? response.json() : Promise.reject(new Error('check failed'))))
      .then((data) => {
        if (!Array.isArray(data.warnings)) throw new Error('check failed');
        return ask(data.warnings);
      })
      .then((confirmed) => {
        checking = false;
        if (!confirmed) return onCancel();
        return onSend(confirmed.length ? Object.assign({}, config, {confirm: confirmed}) : config);
      }, () => {
        checking = false;
        global.alert('危険な設定かを確認できないため、送信しませんでした。');
        onCancel();
      });
  }

  global.VulixConfirmRisk = Object.freeze({ask, checkScan});
})(typeof window !== 'undefined' ? window : globalThis);
