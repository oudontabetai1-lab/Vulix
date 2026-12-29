/**
 * settings-module.js — Settings view module for Vulix /app shell
 *
 * Provides notification settings management (Slack/Webhook) and read-only
 * system settings schema & effective configuration reference table.
 *
 * INVARIANTS:
 * - Credentials and webhook secrets stay masked exactly as backend returns them.
 * - Raw secrets or masked hints are never re-sent to backend unless entered by user.
 * - Saving and testing are explicit user actions only (no autosave).
 * - Read-only schema and effective config display explicit unavailable states on error;
 *   never synthesizes or fabricates fake settings values.
 */
(function (global) {
  'use strict';

  function escapeHtml(value) {
    if (value == null) return '';
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatValue(value) {
    if (value === null) return 'null';
    if (typeof value === 'object') {
      try {
        return JSON.stringify(value);
      } catch (_) {
        return String(value);
      }
    }
    return String(value);
  }

  /**
   * Builds the DOM layout for the Settings view.
   * @param {HTMLElement} container
   * @returns {Object} References to key interactive DOM nodes
   */
  function buildSettingsDOM(container) {
    container.replaceChildren();

    const root = document.createElement('div');
    root.className = 'ui-settings-container';

    // ── 1. Notification Settings Card ──
    const notifyCard = document.createElement('div');
    notifyCard.className = 'ui-card';
    notifyCard.id = 'notificationCard';

    const notifyTitle = document.createElement('h3');
    notifyTitle.className = 'ui-card-title';
    notifyTitle.textContent = '通知設定 (Slack / Webhook)';
    notifyCard.appendChild(notifyTitle);

    const notifyLoading = document.createElement('div');
    notifyLoading.className = 'ui-status loading';
    notifyLoading.id = 'notifyLoading';
    notifyLoading.setAttribute('role', 'status');
    notifyLoading.textContent = '通知設定を読み込み中…';
    notifyCard.appendChild(notifyLoading);

    const notifyError = document.createElement('div');
    notifyError.className = 'ui-status error';
    notifyError.id = 'notifyError';
    notifyError.setAttribute('role', 'status');
    notifyError.hidden = true;
    notifyCard.appendChild(notifyError);

    const notifyForm = document.createElement('form');
    notifyForm.className = 'ui-form';
    notifyForm.id = 'notifyForm';
    notifyForm.hidden = true;
    notifyForm.setAttribute('onsubmit', 'return false;');

    // Webhook URL input group
    const urlGroup = document.createElement('div');
    urlGroup.className = 'ui-form-group';
    const urlLabel = document.createElement('label');
    urlLabel.className = 'ui-label';
    urlLabel.htmlFor = 'webhookUrlInput';
    urlLabel.textContent = 'Webhook URL';
    const hintSpan = document.createElement('span');
    hintSpan.className = 'ui-hint';
    hintSpan.id = 'webhookHint';
    urlLabel.appendChild(hintSpan);
    urlGroup.appendChild(urlLabel);

    const urlInput = document.createElement('input');
    urlInput.type = 'url';
    urlInput.id = 'webhookUrlInput';
    urlInput.className = 'ui-input';
    urlInput.placeholder = 'https://hooks.slack.com/services/…';
    urlInput.autocomplete = 'off';
    urlInput.spellcheck = false;
    urlGroup.appendChild(urlInput);
    notifyForm.appendChild(urlGroup);

    // Enabled checkbox
    const enabledRow = document.createElement('div');
    enabledRow.className = 'ui-form-row';
    const enabledLabel = document.createElement('label');
    enabledLabel.className = 'ui-checkbox-label';
    const enabledInput = document.createElement('input');
    enabledInput.type = 'checkbox';
    enabledInput.id = 'notifyEnabled';
    enabledLabel.appendChild(enabledInput);
    enabledLabel.appendChild(document.createTextNode(' 通知を有効にする'));
    enabledRow.appendChild(enabledLabel);
    notifyForm.appendChild(enabledRow);

    // Complete notification checkbox
    const completeRow = document.createElement('div');
    completeRow.className = 'ui-form-row';
    const completeLabel = document.createElement('label');
    completeLabel.className = 'ui-checkbox-label';
    const completeInput = document.createElement('input');
    completeInput.type = 'checkbox';
    completeInput.id = 'notifyComplete';
    completeLabel.appendChild(completeInput);
    completeLabel.appendChild(document.createTextNode(' スキャン完了時にサマリーを送信'));
    completeRow.appendChild(completeLabel);
    notifyForm.appendChild(completeRow);

    // Min severity select
    const sevGroup = document.createElement('div');
    sevGroup.className = 'ui-form-group';
    const sevLabel = document.createElement('label');
    sevLabel.className = 'ui-label';
    sevLabel.htmlFor = 'notifyMinSeverity';
    sevLabel.textContent = '最小重大度（通知閾値）';
    sevGroup.appendChild(sevLabel);

    const sevSelect = document.createElement('select');
    sevSelect.id = 'notifyMinSeverity';
    sevSelect.className = 'ui-select';
    ['critical', 'high', 'medium', 'low'].forEach(function (sev) {
      const opt = document.createElement('option');
      opt.value = sev;
      opt.textContent = sev;
      sevSelect.appendChild(opt);
    });
    sevGroup.appendChild(sevSelect);
    notifyForm.appendChild(sevGroup);

    // Action buttons & status
    const actionRow = document.createElement('div');
    actionRow.className = 'ui-actions';

    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.id = 'saveSettingsBtn';
    saveBtn.className = 'history-btn primary';
    saveBtn.textContent = '保存';
    actionRow.appendChild(saveBtn);

    const deleteWebhookBtn = document.createElement('button');
    deleteWebhookBtn.type = 'button';
    deleteWebhookBtn.id = 'deleteWebhookBtn';
    deleteWebhookBtn.className = 'history-btn';
    deleteWebhookBtn.textContent = 'URL を削除';
    deleteWebhookBtn.hidden = true;
    actionRow.appendChild(deleteWebhookBtn);

    const testBtn = document.createElement('button');
    testBtn.type = 'button';
    testBtn.id = 'testNotificationBtn';
    testBtn.className = 'history-btn';
    testBtn.textContent = 'テスト送信';
    actionRow.appendChild(testBtn);

    const statusSpan = document.createElement('span');
    statusSpan.id = 'notifyStatus';
    statusSpan.className = 'ui-status-text';
    statusSpan.setAttribute('aria-live', 'polite');
    actionRow.appendChild(statusSpan);
    notifyForm.appendChild(actionRow);

    const notifyNote = document.createElement('p');
    notifyNote.className = 'ui-note';
    notifyNote.textContent = '完了通知は各スキャン終了時に送信されます。Webhook URL はサーバー側で安全に保持され、UI は入力された資格情報を保持・再送信しません。';
    notifyForm.appendChild(notifyNote);

    notifyCard.appendChild(notifyForm);
    root.appendChild(notifyCard);

    // ── 2. OOB Email Settings Card ──
    const oobCard = document.createElement('div');
    oobCard.className = 'ui-card';
    oobCard.id = 'oobCard';

    const oobTitle = document.createElement('h3');
    oobTitle.className = 'ui-card-title';
    oobTitle.textContent = 'OOB（帯域外）メール受信設定 (IMAP / POP3)';
    oobCard.appendChild(oobTitle);

    const oobLoading = document.createElement('div');
    oobLoading.className = 'ui-status loading';
    oobLoading.id = 'oobLoading';
    oobLoading.setAttribute('role', 'status');
    oobLoading.textContent = 'OOB 設定を読み込み中…';
    oobCard.appendChild(oobLoading);

    const oobError = document.createElement('div');
    oobError.className = 'ui-status error';
    oobError.id = 'oobError';
    oobError.setAttribute('role', 'status');
    oobError.hidden = true;
    oobCard.appendChild(oobError);

    const oobEnvNotice = document.createElement('div');
    oobEnvNotice.className = 'ui-status info';
    oobEnvNotice.id = 'oobEnvNotice';
    oobEnvNotice.setAttribute('role', 'status');
    oobEnvNotice.hidden = true;
    oobEnvNotice.textContent = '環境変数 (WSCAN_OOB_*) が設定されているため、設定は読み取り専用です。ダッシュボードからの変更・削除は無効化されています。';
    oobCard.appendChild(oobEnvNotice);

    const oobForm = document.createElement('form');
    oobForm.className = 'ui-form';
    oobForm.id = 'oobForm';
    oobForm.hidden = true;
    oobForm.setAttribute('onsubmit', 'return false;');

    // Protocol select
    const protoGroup = document.createElement('div');
    protoGroup.className = 'ui-form-group';
    const protoLabel = document.createElement('label');
    protoLabel.className = 'ui-label';
    protoLabel.htmlFor = 'oobProtocol';
    protoLabel.textContent = '受信プロトコル (Protocol)';
    protoGroup.appendChild(protoLabel);
    const protoSelect = document.createElement('select');
    protoSelect.id = 'oobProtocol';
    protoSelect.className = 'ui-select';
    [
      { id: 'imap', label: 'IMAP (推奨 / サーバ側検索・フォルダ対応)' },
      { id: 'pop3', label: 'POP3' },
    ].forEach(function (p) {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = p.label;
      protoSelect.appendChild(opt);
    });
    protoGroup.appendChild(protoSelect);
    oobForm.appendChild(protoGroup);

    // Host input
    const hostGroup = document.createElement('div');
    hostGroup.className = 'ui-form-group';
    const hostLabel = document.createElement('label');
    hostLabel.className = 'ui-label';
    hostLabel.htmlFor = 'oobHost';
    hostLabel.textContent = '受信サーバーホスト (Host)';
    hostGroup.appendChild(hostLabel);
    const hostInput = document.createElement('input');
    hostInput.type = 'text';
    hostInput.id = 'oobHost';
    hostInput.className = 'ui-input';
    hostInput.placeholder = 'imap.example.com';
    hostInput.autocomplete = 'off';
    hostInput.spellcheck = false;
    hostGroup.appendChild(hostInput);
    oobForm.appendChild(hostGroup);

    // Port input
    const portGroup = document.createElement('div');
    portGroup.className = 'ui-form-group';
    const portLabel = document.createElement('label');
    portLabel.className = 'ui-label';
    portLabel.htmlFor = 'oobPort';
    portLabel.textContent = 'ポート (Port)';
    const portHint = document.createElement('span');
    portHint.className = 'ui-hint';
    portHint.textContent = '0 でプロトコル既定 (IMAPS 993 / POP3S 995)';
    portLabel.appendChild(portHint);
    portGroup.appendChild(portLabel);
    const portInput = document.createElement('input');
    portInput.type = 'number';
    portInput.id = 'oobPort';
    portInput.className = 'ui-input';
    portInput.placeholder = '0';
    portInput.min = '0';
    portInput.max = '65535';
    portGroup.appendChild(portInput);
    oobForm.appendChild(portGroup);

    // SSL checkbox
    const sslRow = document.createElement('div');
    sslRow.className = 'ui-form-row';
    const sslLabel = document.createElement('label');
    sslLabel.className = 'ui-checkbox-label';
    const sslInput = document.createElement('input');
    sslInput.type = 'checkbox';
    sslInput.id = 'oobSsl';
    sslInput.checked = true;
    sslLabel.appendChild(sslInput);
    sslLabel.appendChild(document.createTextNode(' SSL / TLS 暗号化を使用する'));
    sslRow.appendChild(sslLabel);
    oobForm.appendChild(sslRow);

    // Username input
    const userGroup = document.createElement('div');
    userGroup.className = 'ui-form-group';
    const userLabel = document.createElement('label');
    userLabel.className = 'ui-label';
    userLabel.htmlFor = 'oobUsername';
    userLabel.textContent = 'ユーザー名 (Username)';
    userGroup.appendChild(userLabel);
    const userInput = document.createElement('input');
    userInput.type = 'text';
    userInput.id = 'oobUsername';
    userInput.className = 'ui-input';
    userInput.placeholder = 'oob@example.com';
    userInput.autocomplete = 'off';
    userInput.spellcheck = false;
    userGroup.appendChild(userInput);
    oobForm.appendChild(userGroup);

    // Password input
    const passGroup = document.createElement('div');
    passGroup.className = 'ui-form-group';
    const passLabel = document.createElement('label');
    passLabel.className = 'ui-label';
    passLabel.htmlFor = 'oobPassword';
    passLabel.textContent = 'パスワード / アプリパスワード';
    const passHint = document.createElement('span');
    passHint.className = 'ui-hint';
    passHint.id = 'oobPasswordHint';
    passLabel.appendChild(passHint);
    passGroup.appendChild(passLabel);
    const passInput = document.createElement('input');
    passInput.type = 'password';
    passInput.id = 'oobPassword';
    passInput.className = 'ui-input';
    passInput.placeholder = 'パスワード';
    passInput.autocomplete = 'new-password';
    passInput.spellcheck = false;
    passGroup.appendChild(passInput);
    oobForm.appendChild(passGroup);

    // Mailbox input (IMAP)
    const mboxGroup = document.createElement('div');
    mboxGroup.className = 'ui-form-group';
    const mboxLabel = document.createElement('label');
    mboxLabel.className = 'ui-label';
    mboxLabel.htmlFor = 'oobMailbox';
    mboxLabel.textContent = 'メールボックス / フォルダ (Mailbox)';
    mboxGroup.appendChild(mboxLabel);
    const mboxInput = document.createElement('input');
    mboxInput.type = 'text';
    mboxInput.id = 'oobMailbox';
    mboxInput.className = 'ui-input';
    mboxInput.placeholder = 'INBOX';
    mboxInput.autocomplete = 'off';
    mboxInput.spellcheck = false;
    mboxGroup.appendChild(mboxInput);
    oobForm.appendChild(mboxGroup);

    // Catch-all domain input
    const domainGroup = document.createElement('div');
    domainGroup.className = 'ui-form-group';
    const domainLabel = document.createElement('label');
    domainLabel.className = 'ui-label';
    domainLabel.htmlFor = 'oobDomain';
    domainLabel.textContent = 'OOB ドメイン (Catch-all Domain)';
    domainGroup.appendChild(domainLabel);
    const domainInput = document.createElement('input');
    domainInput.type = 'text';
    domainInput.id = 'oobDomain';
    domainInput.className = 'ui-input';
    domainInput.placeholder = 'oob.example.com';
    domainInput.autocomplete = 'off';
    domainInput.spellcheck = false;
    domainGroup.appendChild(domainInput);
    oobForm.appendChild(domainGroup);

    // Action buttons & status
    const oobActionRow = document.createElement('div');
    oobActionRow.className = 'ui-actions';

    const saveOobBtn = document.createElement('button');
    saveOobBtn.type = 'button';
    saveOobBtn.id = 'saveOobBtn';
    saveOobBtn.className = 'history-btn primary';
    saveOobBtn.textContent = '保存';
    oobActionRow.appendChild(saveOobBtn);

    const clearOobBtn = document.createElement('button');
    clearOobBtn.type = 'button';
    clearOobBtn.id = 'clearOobBtn';
    clearOobBtn.className = 'history-btn';
    clearOobBtn.textContent = '設定削除';
    oobActionRow.appendChild(clearOobBtn);

    const testOobBtn = document.createElement('button');
    testOobBtn.type = 'button';
    testOobBtn.id = 'testOobBtn';
    testOobBtn.className = 'history-btn';
    testOobBtn.textContent = '接続テスト';
    oobActionRow.appendChild(testOobBtn);

    const oobStatusSpan = document.createElement('span');
    oobStatusSpan.id = 'oobStatus';
    oobStatusSpan.className = 'ui-status-text';
    oobStatusSpan.setAttribute('aria-live', 'polite');
    oobActionRow.appendChild(oobStatusSpan);
    oobForm.appendChild(oobActionRow);

    const oobNote = document.createElement('p');
    oobNote.className = 'ui-note';
    oobNote.textContent = 'OOB 受信設定は blind XSS / SSRF、メールヘッダ注入等の確証に使用されます。保存済みパスワードは UI に返さず、入力した新しいパスワードは保存または接続テスト時にのみ送信します。';
    oobForm.appendChild(oobNote);

    oobCard.appendChild(oobForm);
    root.appendChild(oobCard);

    // ── MFA メール（保存値は一番弱い指定） ──
    const mailCard = document.createElement('div');
    mailCard.className = 'ui-card';
    mailCard.id = 'mailCard';
    const mailTitle = document.createElement('h3');
    mailTitle.className = 'ui-card-title';
    mailTitle.textContent = 'MFA メール受信（IMAP）';
    mailCard.appendChild(mailTitle);
    const mailForm = document.createElement('form');
    mailForm.className = 'ui-form';
    mailForm.setAttribute('onsubmit', 'return false;');
    const mailInputs = {};
    [['address', 'mailAddress', 'メールアドレス（必須）', 'email'], ['host', 'mailHost', 'IMAP ホスト（必須）', 'text'],
      ['port', 'mailPort', 'ポート（空欄は自動）', 'text'], ['user', 'mailUser', 'ユーザー名（空欄はアドレス）', 'text'],
      ['password', 'mailPassword', 'パスワード', 'password'], ['ssl', 'mailSsl', 'TLS を使う', 'checkbox'],
    ].forEach(function (spec) {
      const group = document.createElement('div');
      group.className = 'ui-form-group';
      const label = document.createElement('label');
      label.className = 'ui-label';
      label.htmlFor = spec[1];
      label.textContent = spec[2];
      const input = document.createElement('input');
      input.id = spec[1];
      input.type = spec[3];
      if (spec[3] === 'checkbox') {
        label.className = 'ui-checkbox-label';
        label.textContent = '';
        label.appendChild(input);
        label.appendChild(document.createTextNode(' ' + spec[2]));
        group.appendChild(label);
      } else {
        input.className = 'ui-input';
        input.autocomplete = spec[3] === 'password' ? 'new-password' : 'off';
        group.appendChild(label);
        group.appendChild(input);
      }
      mailForm.appendChild(group);
      mailInputs[spec[0]] = input;
    });
    const mailActions = document.createElement('div');
    mailActions.className = 'ui-actions';
    const [saveMailBtn, testMailBtn, deleteMailBtn] = [
      ['saveMailBtn', '保存', 'history-btn primary'], ['testMailBtn', '接続テスト', 'history-btn'],
      ['deleteMailBtn', '削除', 'history-btn'],
    ].map(function (spec) {
      const button = document.createElement('button');
      button.type = 'button';
      button.id = spec[0];
      button.textContent = spec[1];
      button.className = spec[2];
      mailActions.appendChild(button);
      return button;
    });
    const mailStatus = document.createElement('span');
    mailStatus.id = 'mailStatus';
    mailStatus.className = 'ui-status-text';
    mailStatus.setAttribute('aria-live', 'polite');
    mailActions.appendChild(mailStatus);
    mailForm.appendChild(mailActions);
    const mailNote = document.createElement('p');
    mailNote.className = 'ui-note';
    mailNote.id = 'mailNote';
    mailForm.appendChild(mailNote);
    mailCard.appendChild(mailForm);
    root.appendChild(mailCard);

    // ── サーバー設定（項目はサーバーの宣言から描く） ──
    const serverCard = document.createElement('div');
    serverCard.className = 'ui-card';
    serverCard.id = 'serverCard';
    const serverTitle = document.createElement('h3');
    serverTitle.className = 'ui-card-title';
    serverTitle.textContent = 'サーバー設定';
    const serverNote = document.createElement('p');
    serverNote.className = 'ui-note';
    serverNote.textContent = '環境変数と設定ファイルの指定が優先です。指定された制限は、厳しくする方向だけ保存できます。';
    const serverForm = document.createElement('form');
    serverForm.className = 'ui-form';
    serverForm.setAttribute('onsubmit', 'return false;');
    const serverFields = document.createElement('div');
    serverFields.id = 'serverFields';
    const serverActions = document.createElement('div');
    serverActions.className = 'ui-actions';
    const saveServerBtn = document.createElement('button');
    saveServerBtn.type = 'button';
    saveServerBtn.id = 'saveServerBtn';
    saveServerBtn.className = 'history-btn primary';
    saveServerBtn.textContent = '変更を保存';
    saveServerBtn.disabled = true;
    const serverStatus = document.createElement('span');
    serverStatus.id = 'serverStatus';
    serverStatus.className = 'ui-status-text';
    serverStatus.setAttribute('aria-live', 'polite');
    serverActions.appendChild(saveServerBtn);
    serverActions.appendChild(serverStatus);
    serverForm.appendChild(serverFields);
    serverForm.appendChild(serverActions);
    serverCard.appendChild(serverTitle);
    serverCard.appendChild(serverNote);
    serverCard.appendChild(serverForm);
    root.appendChild(serverCard);

    // ── 2.5. Retention Policy & Monitor Buffer Card ──
    const retentionCard = document.createElement('div');
    retentionCard.className = 'ui-card';
    retentionCard.id = 'retentionCard';

    const retentionTitle = document.createElement('h3');
    retentionTitle.className = 'ui-card-title';
    retentionTitle.textContent = '保持ポリシー・Monitor 配信バッファ設定';
    retentionCard.appendChild(retentionTitle);

    const retentionLoading = document.createElement('div');
    retentionLoading.className = 'ui-status loading';
    retentionLoading.id = 'retentionLoading';
    retentionLoading.setAttribute('role', 'status');
    retentionLoading.textContent = '保持ポリシーを読み込み中…';
    retentionCard.appendChild(retentionLoading);

    const retentionError = document.createElement('div');
    retentionError.className = 'ui-status error';
    retentionError.id = 'retentionError';
    retentionError.setAttribute('role', 'status');
    retentionError.hidden = true;
    retentionCard.appendChild(retentionError);

    const retentionForm = document.createElement('form');
    retentionForm.className = 'ui-form';
    retentionForm.id = 'retentionForm';
    retentionForm.hidden = true;
    retentionForm.setAttribute('onsubmit', 'return false;');

    const retentionEnvNotice = document.createElement('div');
    retentionEnvNotice.className = 'ui-status';
    retentionEnvNotice.id = 'retentionEnvNotice';
    retentionEnvNotice.setAttribute('role', 'status');
    retentionEnvNotice.hidden = true;
    retentionForm.appendChild(retentionEnvNotice);

    function addNumberField(id, labelText, minVal, stepVal, placeholderText) {
      const grp = document.createElement('div');
      grp.className = 'ui-form-group';
      const lbl = document.createElement('label');
      lbl.className = 'ui-label';
      lbl.htmlFor = id;
      lbl.textContent = labelText;
      grp.appendChild(lbl);
      const inp = document.createElement('input');
      inp.type = 'number';
      inp.id = id;
      inp.className = 'ui-input';
      inp.min = String(minVal);
      if (stepVal) inp.step = String(stepVal);
      inp.placeholder = placeholderText;
      grp.appendChild(inp);
      retentionForm.appendChild(grp);
      return inp;
    }

    const retentionDaysInput = addNumberField('retentionDaysInput', '保持日数上限 (retention_days, 0=無制限)', 0, 'any', '0');
    const retentionMaxScansInput = addNumberField('retentionMaxScansInput', '最大スキャン保持数 (retention_max_scans, 0=無制限)', 0, '1', '0');
    const retentionMaxBytesInput = addNumberField('retentionMaxBytesInput', '合計サイズ上限 バイト (retention_max_bytes, 0=無制限)', 0, '1048576', '0');
    const wsQueueLimitInput = addNumberField('wsQueueLimitInput', 'クライアント別 WebSocket 送信キュー上限 (ws_queue_limit)', 16, '1', '256');
    const eventHistoryLimitInput = addNumberField('eventHistoryLimitInput', 'サーバ側インメモリ配信履歴上限 (event_history_limit)', 100, '1', '1000');

    const retentionActionRow = document.createElement('div');
    retentionActionRow.className = 'ui-actions';

    const saveRetentionBtn = document.createElement('button');
    saveRetentionBtn.type = 'button';
    saveRetentionBtn.id = 'saveRetentionBtn';
    saveRetentionBtn.className = 'history-btn primary';
    saveRetentionBtn.textContent = '保持設定を保存';
    retentionActionRow.appendChild(saveRetentionBtn);

    const retentionStatusSpan = document.createElement('span');
    retentionStatusSpan.id = 'retentionStatus';
    retentionStatusSpan.className = 'ui-status-text';
    retentionStatusSpan.setAttribute('aria-live', 'polite');
    retentionActionRow.appendChild(retentionStatusSpan);
    retentionForm.appendChild(retentionActionRow);

    const retentionNote = document.createElement('p');
    retentionNote.className = 'ui-note';
    retentionNote.textContent = '配信キューとインメモリ履歴の上限は UI キャッシュのみを制限します。永続証跡（http_requests.jsonl / findings / checkpoint）は別管理され、保持ポリシーを超過しない限り削除されません。';
    retentionForm.appendChild(retentionNote);

    retentionCard.appendChild(retentionForm);
    root.appendChild(retentionCard);

    // ── 3. Settings Declaration & Effective Config Card ──
    const configCard = document.createElement('div');
    configCard.className = 'ui-card';
    configCard.id = 'configCard';

    const configHeader = document.createElement('div');
    configHeader.className = 'ui-card-header';
    const configTitle = document.createElement('h3');
    configTitle.className = 'ui-card-title';
    const configTitleLabel = document.createElement('span');
    configTitleLabel.textContent = 'システム設定リファレンス（宣言・実効値）';
    configTitleLabel.setAttribute('data-context-help', 'settings.secret_scope_and_audit');
    configTitle.appendChild(configTitleLabel);
    configHeader.appendChild(configTitle);
    configCard.appendChild(configHeader);

    const toolbar = document.createElement('div');
    toolbar.className = 'ui-toolbar';

    const modeLabel = document.createElement('label');
    modeLabel.className = 'ui-label';
    modeLabel.htmlFor = 'configModeSelect';
    modeLabel.textContent = 'モード:';
    const modeSelect = document.createElement('select');
    modeSelect.id = 'configModeSelect';
    modeSelect.className = 'ui-select';
    [
      { id: 'normal', label: 'normal (通常)' },
      { id: 'hybrid', label: 'hybrid (Hybrid)' },
      { id: 'agent', label: 'agent (Agent)' },
    ].forEach(function (m) {
      const opt = document.createElement('option');
      opt.value = m.id;
      opt.textContent = m.label;
      modeSelect.appendChild(opt);
    });
    modeLabel.appendChild(modeSelect);
    toolbar.appendChild(modeLabel);

    const profileLabel = document.createElement('label');
    profileLabel.className = 'ui-label';
    profileLabel.htmlFor = 'configProfileSelect';
    profileLabel.textContent = 'Preset:';
    const profileSelect = document.createElement('select');
    profileSelect.id = 'configProfileSelect';
    profileSelect.className = 'ui-select';
    [
      { id: '', label: '(既定値)' },
      { id: 'triage', label: 'triage (高速トリアージ)' },
      { id: 'standard', label: 'standard (標準Web診断)' },
      { id: 'auth', label: 'auth (認証あり診断)' },
      { id: 'precision', label: 'precision (精度重視診断)' },
      { id: 'ctf', label: 'ctf (CTFフラグ探索)' },
    ].forEach(function (p) {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = p.label;
      profileSelect.appendChild(opt);
    });
    profileLabel.appendChild(profileSelect);
    toolbar.appendChild(profileLabel);

    const refreshBtn = document.createElement('button');
    refreshBtn.type = 'button';
    refreshBtn.id = 'refreshConfigBtn';
    refreshBtn.className = 'history-btn';
    refreshBtn.textContent = '↻ 更新';
    toolbar.appendChild(refreshBtn);

    const spacer = document.createElement('span');
    spacer.className = 'spacer';
    toolbar.appendChild(spacer);

    const filterInput = document.createElement('input');
    filterInput.type = 'search';
    filterInput.id = 'configFilterInput';
    filterInput.className = 'history-search-input';
    filterInput.placeholder = '設定キー / ラベルで絞り込み…';
    filterInput.setAttribute('aria-label', '設定項目絞り込み');
    toolbar.appendChild(filterInput);

    configCard.appendChild(toolbar);

    const configLoading = document.createElement('div');
    configLoading.className = 'ui-status loading';
    configLoading.id = 'configLoading';
    configLoading.setAttribute('role', 'status');
    configLoading.textContent = '設定宣言・実効値を読み込み中…';
    configCard.appendChild(configLoading);

    const configUnavailable = document.createElement('div');
    configUnavailable.className = 'ui-status error';
    configUnavailable.id = 'configUnavailable';
    configUnavailable.setAttribute('role', 'status');
    configUnavailable.hidden = true;
    configCard.appendChild(configUnavailable);

    const tableWrap = document.createElement('div');
    tableWrap.className = 'ui-table-wrap';
    tableWrap.id = 'configTableWrap';
    tableWrap.tabIndex = 0;
    tableWrap.setAttribute('aria-label', '設定リファレンステーブル');
    tableWrap.hidden = true;

    const table = document.createElement('table');
    table.className = 'ui-table';

    const thead = document.createElement('thead');
    const headTr = document.createElement('tr');
    [
      { text: '設定キー (Key)', width: '25%' },
      { text: '項目名 (Label)', width: '23%' },
      { text: '型 (Type)', width: '12%' },
      { text: '適用モード', width: '14%' },
      { text: '実効値 (Effective)', width: '14%' },
      { text: 'プリセット差分', width: '12%' },
    ].forEach(function (h) {
      const th = document.createElement('th');
      th.textContent = h.text;
      if (h.width && th.style) th.style.width = h.width;
      headTr.appendChild(th);
    });
    thead.appendChild(headTr);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    tbody.id = 'configTableBody';
    table.appendChild(tbody);
    tableWrap.appendChild(table);
    configCard.appendChild(tableWrap);

    const configNote = document.createElement('p');
    configNote.className = 'ui-note';
    configNote.textContent = '※ 設定リファレンスはサーバーが公開する読取専用の仕様宣言および実効設定です。自由入力欄や秘密値は非公開 [非公開] となり値は開示されません。';
    configCard.appendChild(configNote);

    root.appendChild(configCard);
    container.appendChild(root);

    return {
      root: root,
      notifyLoading: notifyLoading,
      notifyError: notifyError,
      notifyForm: notifyForm,
      webhookInput: urlInput,
      webhookHint: hintSpan,
      notifyEnabled: enabledInput,
      notifyComplete: completeInput,
      notifyMinSeverity: sevSelect,
      saveSettingsBtn: saveBtn,
      deleteWebhookBtn: deleteWebhookBtn,
      testNotificationBtn: testBtn,
      notifyStatus: statusSpan,
      oobLoading: oobLoading,
      oobError: oobError,
      oobEnvNotice: oobEnvNotice,
      oobForm: oobForm,
      oobProtocol: protoSelect,
      oobHost: hostInput,
      oobPort: portInput,
      oobSsl: sslInput,
      oobUsername: userInput,
      oobPassword: passInput,
      oobPasswordHint: passHint,
      oobMailbox: mboxInput,
      oobDomain: domainInput,
      saveOobBtn: saveOobBtn,
      clearOobBtn: clearOobBtn,
      testOobBtn: testOobBtn,
      oobStatus: oobStatusSpan,
      retentionLoading: retentionLoading,
      retentionError: retentionError,
      retentionForm: retentionForm,
      retentionEnvNotice: retentionEnvNotice,
      retentionDaysInput: retentionDaysInput,
      retentionMaxScansInput: retentionMaxScansInput,
      retentionMaxBytesInput: retentionMaxBytesInput,
      wsQueueLimitInput: wsQueueLimitInput,
      eventHistoryLimitInput: eventHistoryLimitInput,
      saveRetentionBtn: saveRetentionBtn,
      serverFields: serverFields,
      saveServerBtn: saveServerBtn,
      serverStatus: serverStatus,
      mailInputs: mailInputs,
      mailStatus: mailStatus,
      mailNote: mailNote,
      saveMailBtn: saveMailBtn,
      testMailBtn: testMailBtn,
      deleteMailBtn: deleteMailBtn,
      retentionStatus: retentionStatusSpan,
      modeSelect: modeSelect,
      profileSelect: profileSelect,
      refreshConfigBtn: refreshBtn,
      filterInput: filterInput,
      configLoading: configLoading,
      configUnavailable: configUnavailable,
      configTableWrap: tableWrap,
      configTableBody: tbody,
    };
  }

  const SERVER_SOURCES = { env: '環境変数', yaml: '設定ファイル', saved: '画面の保存値', default: '既定値' };
  const LIST_KINDS = ['allow_hosts', 'deny_hosts', 'origins'];
  const NUMBER_KINDS = ['limit', 'number', 'integer'];

  function fixedText(value) {
    if (Array.isArray(value)) return value.join(', ');
    if (typeof value === 'boolean') return value ? '有効' : '無効';
    return String(value);
  }

  function serverFieldNote(item) {
    const parts = [item.effect_label, `現在: ${SERVER_SOURCES[item.source] || item.source}`];
    if (item.unreadable) parts.unshift('保存値に読めない部分があります（保存し直すと、読めない部分は消えます）');
    if (item.mode === 'readonly') {
      parts.push('指定があるためこの画面では変更できません');
    } else if (item.mode === 'tighten') {
      parts.push(`指定（${fixedText(item.fixed)}）より厳しくする方向だけ保存できます`);
    }
    return parts.join('。') + '。';
  }

  /** 宣言 1 件を描き、読み取り関数を返す。 */
  function renderServerField(parent, item, onDelete, onResave) {
    const group = document.createElement('div');
    group.className = 'ui-form-group';
    group.dataset.key = item.key;
    const id = `server-${item.key.replace(/\./g, '-')}`;
    const label = document.createElement('label');
    label.className = 'ui-label';
    label.htmlFor = id;
    label.textContent = item.label;
    const list = LIST_KINDS.includes(item.kind);
    const input = document.createElement(list ? 'textarea' : 'input');
    input.id = id;
    let read;
    if (item.kind === 'flag') {
      input.type = 'checkbox';
      input.checked = item.value === true;
      label.className = 'ui-checkbox-label';
      label.textContent = '';
      label.appendChild(input);
      label.appendChild(document.createTextNode(' ' + item.label));
      group.appendChild(label);
      read = () => input.checked;
    } else {
      input.className = 'ui-input';
      input.autocomplete = 'off';
      if (list) {
        input.rows = 3;
        input.value = (item.value || []).join('\n');
        read = () => input.value.split(/[\n,]/).map((v) => v.trim()).filter(Boolean);
      } else if (item.kind === 'secret') {
        input.type = 'password';
        input.autocomplete = 'new-password';
        input.placeholder = item.set ? '設定済み（変更時のみ入力）' : '';
        read = () => input.value;
      } else if (NUMBER_KINDS.includes(item.kind)) {
        input.type = 'number';
        input.step = 'any';
        input.value = String(item.value);
        read = () => (input.value.trim() === '' ? '' : Number(input.value));
      } else {
        input.type = 'text';
        input.value = item.value || '';
        read = () => input.value;
      }
      group.appendChild(label);
      group.appendChild(input);
    }
    input.disabled = item.mode === 'readonly';
    const note = document.createElement('p');
    note.className = 'ui-note';
    note.id = `${id}-note`;
    note.textContent = (item.help ? item.help + ' ' : '') + serverFieldNote(item);
    input.setAttribute('aria-describedby', note.id);
    group.appendChild(note);
    if (item.saved) {
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'history-btn';
      remove.textContent = '保存値を削除';
      remove.setAttribute('aria-label', `${item.label}の保存値を削除`);
      remove.addEventListener('click', () => onDelete(item.key));
      group.appendChild(remove);
    }
    // 読めない保存値は、値を変えなくても今の内容で保存し直せる。
    if (item.unreadable && item.kind !== 'secret' && item.mode !== 'readonly') {
      const resave = document.createElement('button');
      resave.type = 'button';
      resave.className = 'history-btn';
      resave.textContent = 'この内容で保存し直す';
      resave.setAttribute('aria-label', `${item.label}をこの内容で保存し直す`);
      resave.addEventListener('click', () => onResave(item.key, read()));
      group.appendChild(resave);
    }
    parent.appendChild(group);
    const initial = JSON.stringify(read());
    return { key: item.key, read: read, changed: () => JSON.stringify(read()) !== initial };
  }

  /**
   * Render table rows into tbody.
   */
  function renderConfigRows(tbody, schema, effective, mode, filterText) {
    tbody.replaceChildren();

    const normalizedFilter = (filterText || '').trim().toLowerCase();
    const fields = (schema && Array.isArray(schema.fields) ? schema.fields : []).filter(function (field) {
      if (!field.applicable_modes || !field.applicable_modes.includes(mode)) return false;
      if (!normalizedFilter) return true;
      return (
        (field.key && field.key.toLowerCase().includes(normalizedFilter)) ||
        (field.label && field.label.toLowerCase().includes(normalizedFilter))
      );
    });

    if (fields.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.className = 'ui-table-empty';
      td.textContent = normalizedFilter ? '一致する設定項目がありません。' : '設定項目がありません。';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    const values = (effective && effective.values) || {};
    const diff = (effective && effective.diff) || {};
    const redactedKeys = new Set((effective && effective.redacted_keys) || []);

    fields.forEach(function (field) {
      const tr = document.createElement('tr');

      // Key
      const tdKey = document.createElement('td');
      const codeKey = document.createElement('code');
      codeKey.className = 'ui-code';
      codeKey.textContent = field.key;
      tdKey.appendChild(codeKey);
      tr.appendChild(tdKey);

      // Label
      const tdLabel = document.createElement('td');
      tdLabel.textContent = field.label || field.key;
      tr.appendChild(tdLabel);

      // Type
      const tdType = document.createElement('td');
      const badgeType = document.createElement('span');
      badgeType.className = 'ui-badge type';
      badgeType.textContent = field.type;
      tdType.appendChild(badgeType);
      tr.appendChild(tdType);

      // Modes
      const tdModes = document.createElement('td');
      (field.applicable_modes || []).forEach(function (m) {
        const b = document.createElement('span');
        b.className = 'ui-badge mode';
        b.textContent = m;
        tdModes.appendChild(b);
      });
      tr.appendChild(tdModes);

      // Effective value
      const tdVal = document.createElement('td');
      const isRedacted = Boolean(field.redacted) || redactedKeys.has(field.key);
      if (isRedacted) {
        const b = document.createElement('span');
        b.className = 'ui-badge redacted';
        b.textContent = '[非公開]';
        tdVal.appendChild(b);
      } else {
        const val = values[field.key];
        const codeVal = document.createElement('code');
        codeVal.className = 'ui-code';
        codeVal.textContent = formatValue(val);
        tdVal.appendChild(codeVal);
      }
      tr.appendChild(tdVal);

      // Diff
      const tdDiff = document.createElement('td');
      if (diff && Object.prototype.hasOwnProperty.call(diff, field.key)) {
        const d = diff[field.key];
        const spanDiff = document.createElement('span');
        spanDiff.className = 'ui-badge diff';
        spanDiff.textContent = `${formatValue(d.before)} → ${formatValue(d.after)}`;
        tdDiff.appendChild(spanDiff);
      } else {
        const spanNone = document.createElement('span');
        spanNone.className = 'ui-muted';
        spanNone.textContent = '—';
        tdDiff.appendChild(spanNone);
      }
      tr.appendChild(tdDiff);

      tbody.appendChild(tr);
    });
  }

  /**
   * Initializes and renders Settings view into container.
   *
   * @param {HTMLElement} container
   * @param {Object} options
   * @param {Object} options.api - ApiClient instance
   * @returns {Object} { destroy: Function, reload: Function }
   */
  function renderSettingsView(container, options) {
    options = options || {};
    const api = options.api;
    if (!api || typeof api.createScope !== 'function') {
      throw new Error('settings-module requires a valid ApiClient instance');
    }

    const scope = api.createScope();
    const dom = buildSettingsDOM(container);
    const llmSettings = global.VulixLLMSettingsModule && typeof global.VulixLLMSettingsModule.create === 'function'
      ? global.VulixLLMSettingsModule.create({ api: api, container: container }) : null;
    const testValuesSettings = global.VulixTestValuesModule && typeof global.VulixTestValuesModule.create === 'function'
      ? global.VulixTestValuesModule.create({ api: api, container: container }) : null;
    const payloadCatalogSettings = global.VulixPayloadCatalogModule && typeof global.VulixPayloadCatalogModule.create === 'function'
      ? global.VulixPayloadCatalogModule.create({ api: api, container: container }) : null;
    if (global.VulixContextHelp && typeof global.VulixContextHelp.attachContextHelp === 'function') {
      global.VulixContextHelp.attachContextHelp(container, {
        locale: (typeof document !== 'undefined' && document.documentElement && document.documentElement.lang) || 'ja',
      });
    }

    let cachedSchema = null;
    let cachedEffective = null;
    let destroyed = false;
    const inFlight = new Set();

    function redactError(value) {
      const text = value == null ? '' : String(value);
      if (global.VulixSummaryReader && typeof global.VulixSummaryReader.redactErrorText === 'function') {
        return global.VulixSummaryReader.redactErrorText(text);
      }
      return text;
    }

    function apiErrorText(res, fallback) {
      const raw = (res && res.data && (res.data.error || res.data.message)) || (res && res.errorMessage) || fallback;
      return redactError(raw);
    }

    function moveFocusTo(node) {
      if (!node || node.isConnected === false || node.hidden || typeof node.focus !== 'function') return;
      if (typeof node.setAttribute === 'function' && (node.tabIndex === undefined || node.tabIndex < 0)) {
        node.setAttribute('tabindex', '-1');
      }
      node.focus();
    }

    function setStatusEl(el, text, isError) {
      if (!el) return;
      el.textContent = text;
      if (typeof el.setAttribute === 'function') {
        el.setAttribute('role', isError ? 'alert' : 'status');
      }
    }

    async function confirmDestructive(opts) {
      if (global.VulixConfirmDialog && typeof global.VulixConfirmDialog.confirm === 'function') {
        return Boolean(await global.VulixConfirmDialog.confirm(opts));
      }
      if (typeof global.confirm === 'function') {
        return Boolean(global.confirm([opts.title, opts.body, opts.note].filter(Boolean).join('\n')));
      }
      return false;
    }

    async function runConfirmedDelete(lockKey, btn, statusEl, title, body, run, canReenable, fallbackFocusEl) {
      if (btn.disabled || inFlight.has(lockKey)) return;
      const focusTarget = fallbackFocusEl || statusEl;
      const ok = await confirmDestructive({
        title: title, body: body, note: 'この操作は取り消せません。',
        confirmLabel: '削除する', cancelLabel: 'やめる', danger: true, triggerEl: btn,
        fallbackFocusEl: focusTarget,
      });
      if (destroyed) return;
      if (!ok) { setStatusEl(statusEl, '削除しませんでした', false); return; }
      if (inFlight.has(lockKey)) {
        setStatusEl(statusEl, '別の処理を実行中です。完了後にもう一度お試しください。', true);
        return;
      }
      inFlight.add(lockKey);
      btn.disabled = true;
      setStatusEl(statusEl, '削除中…', false);
      try {
        await run();
      } finally {
        inFlight.delete(lockKey);
        if (!destroyed) {
          if (!canReenable || canReenable()) btn.disabled = false;
          const doc = typeof document !== 'undefined' ? document : null;
          const active = doc && doc.activeElement;
          const focusLost = !active || active === doc.body;
          const btnStillFocused = Boolean(active === btn);
          const btnRemovedOrHidden = btn.hidden || btn.disabled || btn.isConnected === false;
          if (focusLost || (btnStillFocused && btnRemovedOrHidden)) {
            moveFocusTo(focusTarget);
          }
        }
      }
    }

    async function loadNotifications(opts) {
      const afterAction = Boolean(opts && opts.afterAction);
      if (!afterAction) {
        dom.notifyLoading.hidden = false;
        dom.notifyError.hidden = true;
        dom.notifyForm.hidden = true;
      }

      try {
        const res = await scope.get('/api/v1/settings');
        if (destroyed) return 'aborted';
        if (scope.getActiveCount() === 0 && !res.ok && res.isAborted && res.isAborted()) return 'aborted';

        if (!afterAction) dom.notifyLoading.hidden = true;
        if (!res.ok || !res.data || !res.data.notifications) {
          if (!afterAction) {
            dom.notifyError.textContent = '通知設定を取得できません（利用不可）。';
            dom.notifyError.hidden = false;
          }
          return false;
        }

        const n = res.data.notifications;
        dom.notifyError.hidden = true;
        dom.notifyForm.hidden = false;
        dom.webhookInput.value = '';
        dom.webhookInput.placeholder = n.webhook_set
          ? '設定済み（変更時のみ入力）'
          : 'https://hooks.slack.com/services/…';
        dom.webhookHint.textContent = n.webhook_set
          ? `現在: ${n.webhook_hint || ''}`
          : '未設定';
        // 設定ファイルの URL は画面から消せない。
        dom.deleteWebhookBtn.hidden = !n.webhook_set || Boolean(n.webhook_from_config);
        if (!inFlight.has('notify-op')) dom.deleteWebhookBtn.disabled = false;
        dom.notifyEnabled.checked = Boolean(n.enabled);
        dom.notifyComplete.checked = Boolean(n.notify_complete);
        dom.notifyMinSeverity.value = n.min_severity || 'high';
        return true;
      } catch (err) {
        if (!destroyed && !afterAction) {
          dom.notifyLoading.hidden = true;
          dom.notifyError.textContent = '通知設定を取得できません（利用不可）。';
          dom.notifyError.hidden = false;
        }
        return false;
      }
    }

    function setNotifyActionButtonsDisabled(disabled) {
      dom.saveSettingsBtn.disabled = disabled;
      dom.deleteWebhookBtn.disabled = disabled;
    }

    async function saveNotifications() {
      if (dom.saveSettingsBtn.disabled || inFlight.has('notify-op')) return;
      const url = dom.webhookInput.value.trim();
      const payload = {
        notifications: {
          enabled: Boolean(dom.notifyEnabled.checked),
          notify_complete: Boolean(dom.notifyComplete.checked),
          min_severity: dom.notifyMinSeverity.value || 'high',
        },
      };
      // Only include webhook_url if user explicitly entered a new string
      if (url) {
        payload.notifications.webhook_url = url;
      }
      inFlight.add('notify-op');
      setNotifyActionButtonsDisabled(true);
      setStatusEl(dom.notifyStatus, '保存中…', false);
      // 送信先を変えるときは確認してから保存する。
      const started = global.VulixConfirmRisk.checkSave('/api/v1/settings', payload,
        (confirmedPayload) => postNotifications(confirmedPayload, undefined, true),
        () => {
          inFlight.delete('notify-op');
          if (!destroyed) {
            setNotifyActionButtonsDisabled(false);
            setStatusEl(dom.notifyStatus, '保存しませんでした', false);
          }
        });
      if (started === false) {
        inFlight.delete('notify-op');
        if (!destroyed) {
          setNotifyActionButtonsDisabled(false);
          setStatusEl(dom.notifyStatus, '別の確認を処理中です。完了後にもう一度お試しください。', true);
        }
      }
    }

    function deleteWebhook() {
      if (dom.deleteWebhookBtn.disabled || inFlight.has('notify-op')) return;
      return runConfirmedDelete(
        'notify-op', dom.deleteWebhookBtn, dom.notifyStatus,
        '保存した Webhook URL を削除しますか？', '保存済みの通知先 Webhook URL を削除します。',
        () => {
          dom.saveSettingsBtn.disabled = true;
          return postNotifications({ notifications: { webhook_url: '' } }, '保存した Webhook URL を削除しました', false)
            .finally(() => { if (!destroyed) dom.saveSettingsBtn.disabled = false; });
        },
        () => !dom.deleteWebhookBtn.hidden,
        dom.notifyStatus
      );
    }

    async function postNotifications(payload, done, manageLock) {
      if (destroyed) {
        if (manageLock) inFlight.delete('notify-op');
        return;
      }
      try {
        const res = await scope.post('/api/v1/settings', payload);
        if (destroyed) return;
        if (!res || !res.ok) {
          setStatusEl(dom.notifyStatus, apiErrorText(res, '保存に失敗しました'), true);
          return;
        }

        dom.webhookInput.value = '';
        const okMsg = typeof done === 'string' ? done : '通知設定を保存しました';
        setStatusEl(dom.notifyStatus, okMsg, false);
        const reloaded = await loadNotifications({ afterAction: true });
        if (destroyed) return;
        if (reloaded === false) {
          setStatusEl(dom.notifyStatus, `${okMsg}。設定の再取得に失敗しました（表示は古い状態です。画面を再読み込みしてください）。`, true);
        }
      } catch (err) {
        if (!destroyed) setStatusEl(dom.notifyStatus, '保存に失敗しました', true);
      } finally {
        if (manageLock) {
          inFlight.delete('notify-op');
          if (!destroyed) setNotifyActionButtonsDisabled(false);
        }
      }
    }

    async function testNotifications() {
      setStatusEl(dom.notifyStatus, 'テスト送信中…', false);
      try {
        const res = await scope.post('/api/v1/settings/test');
        if (destroyed) return;
        if (!res || !res.ok) {
          setStatusEl(dom.notifyStatus, apiErrorText(res, 'テスト送信に失敗しました'), true);
          return;
        }
        setStatusEl(dom.notifyStatus, 'テスト通知を送信しました', false);
      } catch (err) {
        if (!destroyed) setStatusEl(dom.notifyStatus, 'テスト送信に失敗しました', true);
      }
    }

    let oobDirty = false;

    function setOobActionButtonsDisabled(disabled) {
      const readOnly = !dom.oobEnvNotice.hidden;
      dom.saveOobBtn.disabled = disabled || readOnly;
      dom.clearOobBtn.disabled = disabled || readOnly;
      dom.testOobBtn.disabled = disabled;
    }

    async function loadOobSettings(opts) {
      const afterAction = Boolean(opts && opts.afterAction);
      if (!afterAction) {
        dom.oobLoading.hidden = false;
        dom.oobError.hidden = true;
        dom.oobForm.hidden = true;
      }

      try {
        const res = await scope.get('/api/v1/settings/oob');
        if (destroyed) return 'aborted';
        if (scope.getActiveCount() === 0 && !res.ok && res.isAborted && res.isAborted()) return 'aborted';

        if (!afterAction) dom.oobLoading.hidden = true;
        if (!res.ok || !res.data) {
          if (!afterAction) {
            dom.oobError.textContent = 'OOB 設定を取得できません（利用不可）。';
            dom.oobError.hidden = false;
          }
          return false;
        }

        const data = res.data;
        dom.oobError.hidden = true;
        dom.oobForm.hidden = false;
        const isEnv = data.source === 'environment';

        dom.oobEnvNotice.hidden = !isEnv;
        dom.oobProtocol.value = data.protocol || 'imap';
        dom.oobHost.value = data.host || '';
        dom.oobPort.value = data.port ? String(data.port) : '0';
        dom.oobSsl.checked = data.use_ssl !== false && data.ssl !== false;
        dom.oobUsername.value = data.username || '';
        dom.oobPassword.value = '';
        dom.oobPassword.placeholder = data.password_set
          ? '設定済み（変更時のみ入力）'
          : 'パスワード';
        dom.oobPasswordHint.textContent = data.password_set
          ? `現在: ${data.password_hint || '設定済み'}`
          : '未設定';
        dom.oobMailbox.value = data.mailbox || 'INBOX';
        dom.oobDomain.value = data.domain || '';
        oobDirty = false;

        // 環境変数がアクティブな場合は編集・削除を無効化（読み取り専用）
        [
          dom.oobProtocol,
          dom.oobHost,
          dom.oobPort,
          dom.oobSsl,
          dom.oobUsername,
          dom.oobPassword,
          dom.oobMailbox,
          dom.oobDomain,
          dom.saveOobBtn,
          dom.clearOobBtn,
        ].forEach(function (el) {
          el.disabled = isEnv;
        });
        return true;
      } catch (err) {
        if (!destroyed && !afterAction) {
          dom.oobLoading.hidden = true;
          dom.oobError.textContent = 'OOB 設定を取得できません（利用不可）。';
          dom.oobError.hidden = false;
        }
        return false;
      }
    }

    async function saveOobSettings() {
      if (dom.saveOobBtn.disabled || inFlight.has('oob-op')) return;
      inFlight.add('oob-op');
      setOobActionButtonsDisabled(true);
      setStatusEl(dom.oobStatus, '保存中…', false);
      const payload = {
        protocol: dom.oobProtocol.value || 'imap',
        host: dom.oobHost.value.trim(),
        port: parseInt(dom.oobPort.value || '0', 10) || 0,
        ssl: Boolean(dom.oobSsl.checked),
        use_ssl: Boolean(dom.oobSsl.checked),
        username: dom.oobUsername.value.trim(),
        mailbox: dom.oobMailbox.value.trim() || 'INBOX',
        domain: dom.oobDomain.value.trim(),
      };
      const pw = dom.oobPassword.value;
      if (pw) {
        payload.password = pw;
      }

      try {
        const res = await scope.post('/api/v1/settings/oob', payload);
        if (destroyed) return;
        if (!res || !res.ok) {
          setStatusEl(dom.oobStatus, apiErrorText(res, '保存に失敗しました'), true);
          return;
        }
        dom.oobPassword.value = '';
        setStatusEl(dom.oobStatus, 'OOB 設定を保存しました', false);
        const reloaded = await loadOobSettings({ afterAction: true });
        if (destroyed) return;
        if (reloaded === false) {
          setStatusEl(dom.oobStatus, 'OOB 設定を保存しました。設定の再取得に失敗しました（表示は古い状態です。画面を再読み込みしてください）。', true);
        }
      } catch (err) {
        if (!destroyed) setStatusEl(dom.oobStatus, '保存に失敗しました', true);
      } finally {
        inFlight.delete('oob-op');
        if (!destroyed) setOobActionButtonsDisabled(false);
      }
    }

    function clearOobSettings() {
      if (dom.clearOobBtn.disabled || inFlight.has('oob-op')) return;
      return runConfirmedDelete(
        'oob-op', dom.clearOobBtn, dom.oobStatus,
        'OOB メール設定を削除しますか？', '保存済みの OOB メール接続設定（パスワードを含む）を削除します。',
        async () => {
          setOobActionButtonsDisabled(true);
          try {
            const res = await scope.delete('/api/v1/settings/oob');
            if (destroyed) return;
            if (!res || !res.ok) {
              setStatusEl(dom.oobStatus, apiErrorText(res, '削除に失敗しました'), true);
              return;
            }
            dom.oobPassword.value = '';
            setStatusEl(dom.oobStatus, 'OOB 設定を削除しました', false);
            const reloaded = await loadOobSettings({ afterAction: true });
            if (destroyed) return;
            if (reloaded === false) {
              setStatusEl(dom.oobStatus, 'OOB 設定を削除しました。設定の再取得に失敗しました（表示は古い状態です。画面を再読み込みしてください）。', true);
            }
          } catch (_) {
            if (!destroyed) setStatusEl(dom.oobStatus, '削除に失敗しました', true);
          } finally {
            if (!destroyed) setOobActionButtonsDisabled(false);
          }
        },
        () => dom.oobEnvNotice.hidden,
        dom.oobStatus
      );
    }

    async function testOobSettings() {
      if (oobDirty) {
        setStatusEl(dom.oobStatus, '未保存の変更があります。先に設定を保存してください。', false);
        return;
      }
      setStatusEl(dom.oobStatus, '接続テスト中…', false);

      try {
        const res = await scope.post('/api/v1/settings/oob/test', {});
        if (destroyed) return;
        if (!res || !res.ok || !res.data) {
          const err = apiErrorText(res, '接続テストに失敗しました');
          setStatusEl(dom.oobStatus, '✗ 失敗: ' + err, true);
          return;
        }
        const data = res.data;
        if (data.ok) {
          setStatusEl(dom.oobStatus, '✓ 成功: ' + redactError(data.message || '接続と認証に成功しました。'), false);
        } else {
          const kind = data.error_kind || data.stage || 'error';
          setStatusEl(dom.oobStatus, `✗ 失敗 [${kind}]: ${redactError(data.message || '接続できませんでした。')}`, true);
        }
      } catch (err) {
        if (!destroyed) setStatusEl(dom.oobStatus, '接続テストに失敗しました', true);
      }
    }

    async function loadConfigData() {
      const mode = dom.modeSelect.value || 'normal';
      const profile = mode === 'agent' ? '' : (dom.profileSelect.value || '');

      dom.configLoading.hidden = false;
      dom.configUnavailable.hidden = true;
      dom.configTableWrap.hidden = true;

      try {
        const effPath =
          '/api/v1/settings/effective?mode=' +
          encodeURIComponent(mode) +
          (profile ? '&profile=' + encodeURIComponent(profile) : '');

        const [schemaRes, effRes] = await Promise.all([
          scope.get('/api/v1/settings/schema'),
          scope.get(effPath),
        ]);

        if (scope.getActiveCount() === 0 && (!schemaRes.ok || !effRes.ok)) {
          if (schemaRes.isAborted && schemaRes.isAborted()) return;
        }

        dom.configLoading.hidden = true;

        if (!schemaRes.ok || !schemaRes.data || !effRes.ok || !effRes.data) {
          dom.configUnavailable.textContent = '設定情報エンドポイントが利用できません（利用不可）。';
          dom.configUnavailable.hidden = false;
          return;
        }

        cachedSchema = schemaRes.data;
        cachedEffective = effRes.data;

        dom.configTableWrap.hidden = false;
        renderConfigRows(
          dom.configTableBody,
          cachedSchema,
          cachedEffective,
          mode,
          dom.filterInput.value
        );
      } catch (err) {
        dom.configLoading.hidden = true;
        dom.configUnavailable.textContent = '設定情報エンドポイントが利用できません（利用不可）。';
        dom.configUnavailable.hidden = false;
      }
    }

    async function loadRetentionSettings(opts) {
      const afterAction = Boolean(opts && opts.afterAction);
      if (!afterAction) {
        dom.retentionLoading.hidden = false;
        dom.retentionError.hidden = true;
        dom.retentionForm.hidden = true;
      }
      try {
        const res = await scope.get('/api/v1/settings/retention');
        if (destroyed) return 'aborted';
        if (scope.getActiveCount() === 0 && res && !res.ok && res.isAborted && res.isAborted()) return 'aborted';
        if (!afterAction) dom.retentionLoading.hidden = true;
        if (!res || !res.ok || !res.data || !res.data.retention) {
          if (!afterAction) {
            dom.retentionError.textContent = '保持ポリシー設定を取得できません（利用不可）。';
            dom.retentionError.hidden = false;
          }
          return false;
        }
        const r = res.data.retention;
        const envLocked = Array.isArray(res.data.env_locked) ? res.data.env_locked : [];
        const isLocked = envLocked.length > 0;
        dom.retentionError.hidden = true;
        dom.retentionForm.hidden = false;
        dom.retentionEnvNotice.hidden = !isLocked;
        dom.retentionEnvNotice.textContent = isLocked
          ? `環境変数（${envLocked.join(', ')}）で固定されているため、画面からは変更できません。`
          : '';
        dom.retentionDaysInput.value = String(r.retention_days ?? 0);
        dom.retentionMaxScansInput.value = String(r.retention_max_scans ?? 0);
        dom.retentionMaxBytesInput.value = String(r.retention_max_bytes ?? 0);
        dom.wsQueueLimitInput.value = String(r.ws_queue_limit ?? 256);
        dom.eventHistoryLimitInput.value = String(r.event_history_limit ?? 1000);
        [
          dom.retentionDaysInput,
          dom.retentionMaxScansInput,
          dom.retentionMaxBytesInput,
          dom.wsQueueLimitInput,
          dom.eventHistoryLimitInput,
          dom.saveRetentionBtn,
        ].forEach(function (el) {
          el.disabled = isLocked;
        });
        return true;
      } catch (_) {
        if (!destroyed && !afterAction) {
          dom.retentionLoading.hidden = true;
          dom.retentionError.textContent = '保持ポリシー設定を取得できません（利用不可）。';
          dom.retentionError.hidden = false;
        }
        return false;
      }
    }

    async function saveRetentionSettings() {
      if (dom.saveRetentionBtn.disabled || inFlight.has('retention-save')) return;
      inFlight.add('retention-save');
      dom.saveRetentionBtn.disabled = true;
      setStatusEl(dom.retentionStatus, '保存中…', false);
      const payload = {
        retention: {
          retention_days: Number(dom.retentionDaysInput.value || 0),
          retention_max_scans: parseInt(dom.retentionMaxScansInput.value || '0', 10) || 0,
          retention_max_bytes: parseInt(dom.retentionMaxBytesInput.value || '0', 10) || 0,
          ws_queue_limit: parseInt(dom.wsQueueLimitInput.value || '256', 10) || 256,
          event_history_limit: parseInt(dom.eventHistoryLimitInput.value || '1000', 10) || 1000,
        },
      };
      // 上限を減らすと古い結果が消えるので、確認してから保存する。
      const started = global.VulixConfirmRisk.checkSave('/api/v1/settings/retention', payload, postRetention,
        () => {
          inFlight.delete('retention-save');
          if (!destroyed) {
            if (dom.retentionEnvNotice.hidden) dom.saveRetentionBtn.disabled = false;
            setStatusEl(dom.retentionStatus, '保存しませんでした', false);
          }
        });
      if (started === false) {
        inFlight.delete('retention-save');
        if (!destroyed) {
          if (dom.retentionEnvNotice.hidden) dom.saveRetentionBtn.disabled = false;
          setStatusEl(dom.retentionStatus, '別の確認を処理中です。完了後にもう一度お試しください。', true);
        }
      }
    }

    async function postRetention(payload) {
      if (destroyed) {
        inFlight.delete('retention-save');
        return;
      }
      try {
        const res = await scope.post('/api/v1/settings/retention', payload);
        if (destroyed) return;
        if (!res || !res.ok) {
          setStatusEl(dom.retentionStatus, apiErrorText(res, '保存に失敗しました'), true);
          return;
        }
        setStatusEl(dom.retentionStatus, '保持設定を保存しました', false);
        const reloaded = await loadRetentionSettings({ afterAction: true });
        if (destroyed) return;
        if (reloaded === false) {
          setStatusEl(dom.retentionStatus, '保持設定を保存しました。設定の再取得に失敗しました（表示は古い状態です。画面を再読み込みしてください）。', true);
        }
      } catch (_) {
        if (!destroyed) setStatusEl(dom.retentionStatus, '保存に失敗しました', true);
      } finally {
        inFlight.delete('retention-save');
        if (!destroyed && dom.retentionEnvNotice.hidden) dom.saveRetentionBtn.disabled = false;
      }
    }

    const MAIL_URL = '/api/v1/settings/mfa-email';

    function setMailButtonsDisabled(disabled) {
      dom.saveMailBtn.disabled = disabled;
      dom.testMailBtn.disabled = disabled;
      dom.deleteMailBtn.disabled = disabled;
    }

    async function loadMailSettings(opts) {
      const afterAction = Boolean(opts && opts.afterAction);
      try {
        const res = await scope.get(MAIL_URL);
        if (destroyed) return 'aborted';
        if (res && !res.ok && res.isAborted && res.isAborted()) return 'aborted';
        if (!res || !res.ok || !res.data) {
          if (!afterAction) {
            setStatusEl(dom.mailStatus, 'MFA メール設定を取得できません（利用不可）。', true);
          }
          return false;
        }
        const data = res.data;
        ['address', 'host', 'port', 'user'].forEach(function (name) {
          dom.mailInputs[name].value = data[name] || '';
        });
        dom.mailInputs.ssl.checked = data.ssl !== false;
        dom.mailInputs.password.value = '';
        dom.mailInputs.password.placeholder = data.password_set ? '設定済み（変更時のみ入力）' : '';
        const sources = Object.entries(data.overridden || {})
          .map(([name, source]) => `${name}（${source === 'env' ? '環境変数' : '設定ファイル'}）`);
        dom.mailNote.textContent = '保存値は、検査の画面・設定ファイル・環境変数に指定が無い項目にだけ使います。保存したパスワードを使う検査では、検査の画面で指定した項目以外はすべて保存値を使います。受け取ったコードは、その検査で指定したログイン先へ入力されます。パスワードはこのサーバーに平文（所有者だけが読める権限）で保存します。'
          + (sources.length ? ` 現在優先されている指定: ${sources.join(', ')}` : '');
        return true;
      } catch (_) {
        if (!destroyed && !afterAction) {
          setStatusEl(dom.mailStatus, 'MFA メール設定を取得できません（利用不可）。', true);
        }
        return false;
      }
    }

    async function mailRequest(send, done, clearSecret) {
      if (inFlight.has('mail-op')) return;
      inFlight.add('mail-op');
      setMailButtonsDisabled(true);
      setStatusEl(dom.mailStatus, '処理中…', false);
      try {
        const res = await send();
        if (destroyed) return;
        const data = (res && res.data) || {};
        if (!res || !res.ok || data.ok === false) {
          setStatusEl(dom.mailStatus, apiErrorText(res, '失敗しました'), true);
          return;
        }
        if (clearSecret) dom.mailInputs.password.value = '';
        setStatusEl(dom.mailStatus, done, false);
        const reloaded = await loadMailSettings({ afterAction: true });
        if (destroyed) return;
        if (reloaded === false) {
          setStatusEl(dom.mailStatus, `${done}。設定の再取得に失敗しました（表示は古い状態です。画面を再読み込みしてください）。`, true);
        }
      } catch (_) {
        if (!destroyed) setStatusEl(dom.mailStatus, '失敗しました', true);
      } finally {
        inFlight.delete('mail-op');
        if (!destroyed) setMailButtonsDisabled(false);
      }
    }

    function deleteMailSettings() {
      if (dom.deleteMailBtn.disabled || inFlight.has('mail-op')) return;
      return runConfirmedDelete(
        'mail-delete', dom.deleteMailBtn, dom.mailStatus,
        'MFA メール設定を削除しますか？', '保存済みの MFA メール接続設定（パスワードを含む）を削除します。',
        async () => {
          if (inFlight.has('mail-op')) {
            setStatusEl(dom.mailStatus, '別の処理を実行中です。完了後にもう一度お試しください。', true);
            return;
          }
          await mailRequest(() => scope.delete(MAIL_URL), '削除しました', true);
        },
        () => !inFlight.has('mail-op'),
        dom.mailStatus
      );
    }

    function saveMailSettings() {
      if (dom.saveMailBtn.disabled || inFlight.has('mail-op')) return;
      const body = { ssl: Boolean(dom.mailInputs.ssl.checked) };
      ['address', 'host', 'port', 'user', 'password'].forEach(function (name) {
        body[name] = dom.mailInputs[name].value;
      });
      return mailRequest(() => scope.post(MAIL_URL, body), '保存しました', true);
    }

    const SERVER_URL = '/api/v1/settings/server';
    let serverInputs = [];

    function setServerActionButtonsDisabled(disabled) {
      dom.saveServerBtn.disabled = disabled;
      if (dom.serverFields && typeof dom.serverFields.querySelectorAll === 'function') {
        dom.serverFields.querySelectorAll('button').forEach(function (btn) {
          btn.disabled = disabled;
        });
      }
    }

    async function loadServerSettings(opts) {
      const afterAction = Boolean(opts && opts.afterAction);
      try {
        const res = await scope.get(SERVER_URL);
        if (destroyed) return 'aborted';
        if (res && !res.ok && res.isAborted && res.isAborted()) return 'aborted';
        if (!res || !res.ok || !res.data || !Array.isArray(res.data.settings)) {
          if (!afterAction) {
            setStatusEl(dom.serverStatus, apiErrorText(res, 'サーバー設定を取得できません（利用不可）。'), true);
          }
          return false;
        }
        dom.serverFields.replaceChildren();
        const groups = new Map();
        serverInputs = res.data.settings.map(function (item) {
          if (!groups.has(item.group)) {
            const fieldset = document.createElement('fieldset');
            const legend = document.createElement('legend');
            legend.textContent = item.group;
            fieldset.appendChild(legend);
            dom.serverFields.appendChild(fieldset);
            groups.set(item.group, fieldset);
          }
          return renderServerField(groups.get(item.group), item, deleteServerSetting,
            (key, value) => postServerSettings({ [key]: value }));
        });
        const tests = document.createElement('fieldset');
        const legend = document.createElement('legend');
        legend.textContent = '外部情報 API の接続テスト';
        tests.appendChild(legend);
        const note = document.createElement('p');
        note.className = 'ui-note';
        note.textContent = '保存済み・運用者指定の接続先へ固定の公開問い合わせだけを送ります。画面の未保存値や検査対象の情報は送信しません。各テストは最大 3 秒、同時に 1 件です。';
        tests.appendChild(note);
        [['nvd', 'NVD'], ['osv', 'OSV'], ['eol', 'endoflife.date']].forEach(function ([service, label]) {
          const button = document.createElement('button');
          button.type = 'button';
          button.className = 'history-btn';
          button.textContent = `${label} 接続テスト`;
          button.addEventListener('click', () => testIntel(service, label));
          tests.appendChild(button);
        });
        dom.serverFields.appendChild(tests);
        (res.data.notices || []).forEach(function (notice) {
          const p = document.createElement('p');
          p.className = 'ui-status error';
          p.textContent = notice.reason;
          dom.serverFields.appendChild(p);
        });
        setServerActionButtonsDisabled(inFlight.has('server-op'));
        return true;
      } catch (_) {
        if (!destroyed && !afterAction) {
          setStatusEl(dom.serverStatus, 'サーバー設定を取得できません（利用不可）。', true);
        }
        return false;
      }
    }

    // 保存と削除の応答を表示し、成功したら読み直す。
    async function testIntel(service, label) {
      if (inFlight.has('server-op')) return;
      inFlight.add('server-op');
      setServerActionButtonsDisabled(true);
      setStatusEl(dom.serverStatus, `${label}: 接続中…`, false);
      try {
        const res = await scope.post(`${SERVER_URL}/test/${service}`, {});
        if (destroyed) return;
        const result = res && res.data && res.data.result;
        const labels = { success: '接続できました', auth_failed: '認証失敗', rate_limited: 'レート制限', unreachable: '到達不能', busy: '別のテストを実行中です' };
        const withheld = res && res.data && res.data.key_withheld ? '（宛先が変わったため NVD キーは送っていません）' : '';
        setStatusEl(dom.serverStatus, `${label}: ${labels[result] || apiErrorText(res, '接続できませんでした')}${withheld}`, result !== 'success');
      } catch (_) {
        if (!destroyed) setStatusEl(dom.serverStatus, `${label}: 到達不能`, true);
      } finally {
        inFlight.delete('server-op');
        if (!destroyed) setServerActionButtonsDisabled(false);
      }
    }

    async function finishServerChange(res, done) {
      if (destroyed) return;
      if (!res || !res.ok) {
        setStatusEl(dom.serverStatus, apiErrorText(res, '保存に失敗しました'), true);
        return;
      }
      if (dom.serverFields && typeof dom.serverFields.querySelectorAll === 'function') {
        dom.serverFields.querySelectorAll('input[type="password"]').forEach(function (inp) {
          inp.value = '';
        });
      }
      const reloaded = await loadServerSettings({ afterAction: true });
      if (destroyed) return;
      if (reloaded === false) {
        setStatusEl(dom.serverStatus, `${done}。設定の再取得に失敗しました（表示は古い状態です。画面を再読み込みしてください）。`, true);
        return;
      }
      setStatusEl(dom.serverStatus, done, false);
    }

    function saveServerSettings() {
      if (dom.saveServerBtn.disabled || inFlight.has('server-op')) return;
      const values = {};
      serverInputs.forEach(function (field) {
        if (field.changed()) values[field.key] = field.read();
      });
      if (!Object.keys(values).length) {
        setStatusEl(dom.serverStatus, '変更はありません', false);
        return;
      }
      postServerSettings(values);
    }

    function postServerSettings(values) {
      if (inFlight.has('server-op')) return;
      inFlight.add('server-op');
      setServerActionButtonsDisabled(true);
      setStatusEl(dom.serverStatus, '保存中…', false);
      const started = global.VulixConfirmRisk.checkSave(SERVER_URL, { values: values },
        async (payload) => {
          if (destroyed) {
            inFlight.delete('server-op');
            return;
          }
          try {
            await finishServerChange(await scope.post(SERVER_URL, payload), '保存しました');
          } catch (_) {
            if (!destroyed) setStatusEl(dom.serverStatus, '保存に失敗しました', true);
          } finally {
            inFlight.delete('server-op');
            if (!destroyed) setServerActionButtonsDisabled(false);
          }
        },
        () => {
          inFlight.delete('server-op');
          if (!destroyed) {
            setServerActionButtonsDisabled(false);
            setStatusEl(dom.serverStatus, '保存しませんでした', false);
          }
        });
      if (started === false) {
        inFlight.delete('server-op');
        if (!destroyed) {
          setServerActionButtonsDisabled(false);
          setStatusEl(dom.serverStatus, '別の確認を処理中です。完了後にもう一度お試しください。', true);
        }
      }
    }

    async function deleteServerSetting(key) {
      if (inFlight.has('server-op')) return undefined;
      inFlight.add('server-op');
      setServerActionButtonsDisabled(true);
      setStatusEl(dom.serverStatus, '削除中…', false);
      try {
        const url = `${SERVER_URL}/${encodeURIComponent(key)}`;
        const checked = await scope.delete(`${url}?check=true`);
        if (destroyed) return undefined;
        if (!checked || !checked.ok) return await finishServerChange(checked, '');
        const confirmed = global.VulixConfirmRisk.ask(checked.data.warnings, checked.data.notices);
        if (!confirmed) {
          setStatusEl(dom.serverStatus, '削除しませんでした', false);
          return undefined;
        }
        const query = confirmed.map((k) => `confirm=${encodeURIComponent(k)}`).join('&');
        return await finishServerChange(await scope.delete(query ? `${url}?${query}` : url), '削除しました');
      } catch (_) {
        if (!destroyed) setStatusEl(dom.serverStatus, '削除に失敗しました', true);
        return undefined;
      } finally {
        inFlight.delete('server-op');
        if (!destroyed) {
          setServerActionButtonsDisabled(false);
          const doc = typeof document !== 'undefined' ? document : null;
          const active = doc && doc.activeElement;
          if (!active || active === doc.body) moveFocusTo(dom.serverStatus);
        }
      }
    }

    // Attach listeners
    dom.saveServerBtn.addEventListener('click', saveServerSettings);
    dom.saveMailBtn.addEventListener('click', saveMailSettings);
    dom.testMailBtn.addEventListener('click', () => mailRequest(
      () => scope.post(`${MAIL_URL}/test`), '接続できました（保存済みの値を使いました）'));
    dom.deleteMailBtn.addEventListener('click', deleteMailSettings);
    dom.saveSettingsBtn.addEventListener('click', saveNotifications);
    dom.testNotificationBtn.addEventListener('click', testNotifications);
    dom.deleteWebhookBtn.addEventListener('click', deleteWebhook);
    dom.saveOobBtn.addEventListener('click', saveOobSettings);
    dom.clearOobBtn.addEventListener('click', clearOobSettings);
    dom.testOobBtn.addEventListener('click', testOobSettings);
    dom.saveRetentionBtn.addEventListener('click', saveRetentionSettings);
    [dom.oobProtocol, dom.oobHost, dom.oobPort, dom.oobSsl, dom.oobUsername, dom.oobPassword, dom.oobMailbox, dom.oobDomain].forEach(function (el) {
      el.addEventListener('input', function () { oobDirty = true; });
      el.addEventListener('change', function () { oobDirty = true; });
    });

    dom.modeSelect.addEventListener('change', function () {
      const mode = dom.modeSelect.value;
      if (mode === 'agent') {
        dom.profileSelect.disabled = true;
        dom.profileSelect.value = '';
      } else {
        dom.profileSelect.disabled = false;
      }
      loadConfigData();
    });

    dom.profileSelect.addEventListener('change', function () {
      loadConfigData();
    });

    dom.refreshConfigBtn.addEventListener('click', function () {
      loadConfigData();
    });

    dom.filterInput.addEventListener('input', function () {
      if (cachedSchema && cachedEffective) {
        renderConfigRows(
          dom.configTableBody,
          cachedSchema,
          cachedEffective,
          dom.modeSelect.value || 'normal',
          dom.filterInput.value
        );
      }
    });

    // Initial load
    loadNotifications();
    loadOobSettings();
    loadRetentionSettings();
    loadMailSettings();
    loadServerSettings();
    loadConfigData();

    return {
      dom: dom,
      scope: scope,
      destroy: function () {
        destroyed = true;
        if (global.VulixConfirmDialog && typeof global.VulixConfirmDialog.closeActive === 'function') {
          global.VulixConfirmDialog.closeActive();
        }
        scope.cancelAll('Settings view destroyed');
        if (llmSettings) llmSettings.destroy();
        if (testValuesSettings) testValuesSettings.destroy();
        if (payloadCatalogSettings) payloadCatalogSettings.destroy();
        container.replaceChildren();
      },
      reload: function () {
        loadNotifications();
        loadOobSettings();
        loadRetentionSettings();
        loadMailSettings();
        loadServerSettings();
        loadConfigData();
        if (llmSettings) llmSettings.reload();
        if (testValuesSettings) testValuesSettings.reload();
        if (payloadCatalogSettings) payloadCatalogSettings.reload({ skipIfDirty: true });
      },
    };
  }

  /**
   * Creates a module definition conforming to ModuleRegistry.
   *
   * @param {Object} options
   * @param {Object} options.api
   * @param {HTMLElement} options.surfaceEl
   * @param {HTMLElement} [options.titleEl]
   * @param {HTMLElement} [options.contextEl]
   * @param {Function} [options.clearMessage]
   * @param {Function} [options.hideOthers]
   */
  function createSettingsModule(options) {
    options = options || {};
    let viewInstance = null;

    return {
      id: 'settings',
      title: 'Settings',
      route: '#/settings',
      capabilities: ['settings'],
      mount: function (route) {
        if (typeof options.hideOthers === 'function') {
          options.hideOthers();
        }
        if (typeof options.clearMessage === 'function') {
          options.clearMessage();
        }
        if (options.titleEl) {
          options.titleEl.textContent = 'Settings';
        }
        if (options.contextEl) {
          if (route && route.scanId) {
            if (global.VulixAppShell && typeof global.VulixAppShell.renderScanStatus === 'function') {
              global.VulixAppShell.renderScanStatus({ scan_id: route.scanId, status: 'snapshot', freshness: 'snapshot' });
            } else {
              options.contextEl.textContent = `Scan ${route.scanId} · snapshot`;
            }
          } else {
            options.contextEl.textContent = '';
          }
        }
        if (options.surfaceEl) {
          options.surfaceEl.hidden = false;
          viewInstance = renderSettingsView(options.surfaceEl, { api: options.api });
        }
      },
      unmount: function () {
        if (viewInstance) {
          viewInstance.destroy();
          viewInstance = null;
        }
        if (options.surfaceEl) {
          options.surfaceEl.hidden = true;
        }
      },
    };
  }

  const exportObj = {
    buildSettingsDOM: buildSettingsDOM,
    renderConfigRows: renderConfigRows,
    renderSettingsView: renderSettingsView,
    createSettingsModule: createSettingsModule,
    escapeHtml: escapeHtml,
    formatValue: formatValue,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exportObj;
  }
  if (global) {
    global.VulixSettingsModule = exportObj;
  }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
