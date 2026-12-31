/* Setup の「クロール」タブ内に配置する手動巡回・遠隔ブラウザ操作パネル。
 * - HTTP は VulixApiClient (ScopedApiClient)、WebSocket は既存の VulixAppBridge 経由で通信する。
 * - 画面像と入力文字は履歴・監査・localStorage・sessionStorage に一切残さず、停止・離脱時に破棄する。
 */
(function (global) {
  'use strict';

  const DEFAULT_OUTPUT_PATH = 'output/flows/manual_crawl.json';
  const SPECIAL_KEYS = new Set([
    'Enter', 'Backspace', 'Delete',
    'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight',
    'Home', 'End', 'PageUp', 'PageDown',
  ]);

  function redactError(raw) {
    const text = raw === undefined || raw === null ? '' : String(raw);
    if (global.VulixSummaryReader && typeof global.VulixSummaryReader.redactErrorText === 'function') {
      return global.VulixSummaryReader.redactErrorText(text);
    }
    return text;
  }

  function redactUrl(raw) {
    const text = raw === undefined || raw === null ? '' : String(raw);
    if (!text) return '';
    if (global.VulixSummaryReader && typeof global.VulixSummaryReader.redactDisplayUrl === 'function') {
      return global.VulixSummaryReader.redactDisplayUrl(text);
    }
    return text;
  }

  /**
   * クリック位置を表示領域（拡大縮小・CSS transform・object-fit:contain を含む）から
   * 正規化座標 {nx, ny} (0..1) へ変換する純粋関数。範囲外や未描画時は null を返す。
   */
  function computeNormalizedPoint(clientX, clientY, rect, naturalWidth, naturalHeight, objectFit) {
    if (!rect || !Number.isFinite(clientX) || !Number.isFinite(clientY)) return null;
    const width = Number(rect.width);
    const height = Number(rect.height);
    const left = Number(rect.left);
    const top = Number(rect.top);
    if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) return null;
    if (!Number.isFinite(left) || !Number.isFinite(top)) return null;

    let drawLeft = left;
    let drawTop = top;
    let drawWidth = width;
    let drawHeight = height;

    const nw = Number(naturalWidth) || 0;
    const nh = Number(naturalHeight) || 0;
    if (objectFit === 'contain' && nw > 0 && nh > 0) {
      const scale = Math.min(width / nw, height / nh);
      drawWidth = nw * scale;
      drawHeight = nh * scale;
      drawLeft = left + (width - drawWidth) / 2;
      drawTop = top + (height - drawHeight) / 2;
    }

    if (drawWidth <= 0 || drawHeight <= 0) return null;
    const nx = (clientX - drawLeft) / drawWidth;
    const ny = (clientY - drawTop) / drawHeight;
    if (!Number.isFinite(nx) || !Number.isFinite(ny)) return null;
    if (nx < 0 || nx > 1 || ny < 0 || ny > 1) return null;
    return { nx, ny };
  }

  function formatApiError(res, fallback) {
    if (!res) return redactError(fallback);
    if (res.kind === 'unauthorized' || res.status === 401) {
      return '認証が必要です（401）。再ログインしてからやり直してください。';
    }
    if (res.kind === 'network_error') {
      return 'サーバーと通信できませんでした。接続を確認して再試行してください。';
    }
    const serverMsg = (res.data && typeof res.data === 'object' && res.data.error)
      ? String(res.data.error)
      : (res.errorMessage || fallback);
    if (res.status === 403) {
      return `許可されていない操作またはスコープ外です（403）: ${redactError(serverMsg)}`;
    }
    if (res.status === 409) {
      return `実行状態と競合しました（409）: ${redactError(serverMsg)}`;
    }
    if (res.status) {
      return `${redactError(serverMsg)}（HTTP ${res.status}）`;
    }
    return redactError(serverMsg || fallback);
  }

  function createScopedClient(api) {
    if (api && typeof api.createScope === 'function') {
      return { client: api.createScope(), ownsScope: true };
    }
    if (api && typeof api.get === 'function' && typeof api.post === 'function') {
      return { client: api, ownsScope: false };
    }
    if (global.VulixApiClient && typeof global.VulixApiClient.createScope === 'function') {
      return { client: global.VulixApiClient.createScope(), ownsScope: true };
    }
    return { client: null, ownsScope: false };
  }

  function mount(container, options = {}) {
    const doc = options.document || (container && container.ownerDocument) || (typeof document !== 'undefined' ? document : null);
    if (!container || !doc) return null;

    const { client: apiClient, ownsScope } = createScopedClient(options.api);
    let bridge = options.bridge || null;
    let bridgeUnsub = null;
    let destroyed = false;
    let active = true;        // Setup 画面を表示している間だけ true。
    let generation = 0;       // 画面を離れたら進め、古い応答を捨てる。
    let sawRunning = false;   // この画面で実行中を見た記録だけ、停止時に欄へ反映する。
    let statusSeq = 0;        // 状態を反映・要求するたびに進め、追い越された取得結果を捨てる。
    let frameRetry = 0;
    let inFlight = false;
    let running = false;
    let streaming = false;
    let selectingMfa = false;
    let attachingAdvisor = false;
    const english = String(doc.documentElement?.lang || 'ja').toLowerCase().startsWith('en');

    const getTargetUrl = typeof options.getTargetUrl === 'function'
      ? options.getTargetUrl
      : () => (doc.getElementById('cfgInputUrl') ? String(doc.getElementById('cfgInputUrl').value || '').trim() : '');
    const getProxy = typeof options.getProxy === 'function'
      ? options.getProxy
      : () => (doc.getElementById('cfgProxy') ? String(doc.getElementById('cfgProxy').value || '').trim() : '');
    const getMfaSelector = typeof options.getMfaSelector === 'function'
      ? options.getMfaSelector
      : () => (doc.getElementById('cfgMfaSelector') ? String(doc.getElementById('cfgMfaSelector').value || '').trim() : '');
    const setMfaSelector = typeof options.setMfaSelector === 'function'
      ? options.setMfaSelector
      : (selector) => {
          const el = doc.getElementById('cfgMfaSelector');
          if (!el) return;
          el.value = selector;
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
        };
    const setManualCrawlFile = typeof options.setManualCrawlFile === 'function'
      ? options.setManualCrawlFile
      : (path) => {
          const el = doc.getElementById('cfgManualCrawlFile');
          if (!el) return;
          el.value = path;
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
        };
    const getTotpConfig = typeof options.getTotpConfig === 'function'
      ? options.getTotpConfig
      : () => {
          const typeEl = doc.getElementById('cfgMfaType');
          if (!typeEl || String(typeEl.value || '').trim() !== 'totp') return {};
          const v = (id, defVal) => {
            const el = doc.getElementById(id);
            const raw = el ? String(el.value || '').trim() : '';
            return raw || defVal;
          };
          return {
            totp_uri: v('cfgMfaTotpUri', ''),
            totp_secret: v('cfgMfaTotpSecret', ''),
            totp_qr: v('cfgMfaTotpQr', ''),
            totp_digits: v('cfgMfaTotpDigits', '6'),
            totp_period: v('cfgMfaTotpPeriod', '30'),
            totp_algorithm: v('cfgMfaTotpAlgorithm', 'SHA1'),
          };
        };

    // ─── DOM 構築（動的値はすべて textContent で設定する） ───
    const section = doc.createElement('section');
    section.id = 'manualCrawlPanel';
    section.className = 'manual-crawl-panel ui-card';
    section.setAttribute('aria-labelledby', 'manualCrawlHeading');

    const header = doc.createElement('div');
    header.className = 'manual-crawl-header';
    const heading = doc.createElement('h3');
    heading.id = 'manualCrawlHeading';
    heading.className = 'ui-card-title';
    heading.textContent = '手動巡回・遠隔ブラウザ';
    const desc = doc.createElement('p');
    desc.className = 'ui-hint manual-crawl-desc';
    desc.textContent = 'ログイン後の画面やSPAを手動で巡回してシードJSONを作成します。成功すると出力先パスが手動巡回ファイル欄へ反映されます。';
    header.appendChild(heading);
    header.appendChild(desc);
    section.appendChild(header);

    const statusBanner = doc.createElement('div');
    statusBanner.id = 'manualCrawlStatus';
    statusBanner.className = 'ui-status';
    statusBanner.setAttribute('role', 'status');
    statusBanner.setAttribute('aria-live', 'polite');
    statusBanner.textContent = '状態: 未実行';
    section.appendChild(statusBanner);

    const errorBanner = doc.createElement('div');
    errorBanner.id = 'manualCrawlError';
    errorBanner.className = 'ui-status error';
    errorBanner.setAttribute('role', 'alert');
    errorBanner.setAttribute('aria-live', 'assertive');
    errorBanner.hidden = true;
    section.appendChild(errorBanner);

    const fieldsGrid = doc.createElement('div');
    fieldsGrid.className = 'manual-crawl-grid';

    const urlField = doc.createElement('div');
    urlField.className = 'setup-field';
    const urlLabel = doc.createElement('label');
    urlLabel.setAttribute('for', 'manualCrawlStartUrl');
    urlLabel.textContent = '開始URL（空欄時は Target URL を使用）';
    const startUrlInput = doc.createElement('input');
    startUrlInput.type = 'text';
    startUrlInput.id = 'manualCrawlStartUrl';
    startUrlInput.placeholder = 'https://example.com/login';
    urlField.appendChild(urlLabel);
    urlField.appendChild(startUrlInput);

    const outField = doc.createElement('div');
    outField.className = 'setup-field';
    const outLabel = doc.createElement('label');
    outLabel.setAttribute('for', 'manualCrawlOutput');
    outLabel.textContent = '保存先パス（output/ 内）';
    const outputInput = doc.createElement('input');
    outputInput.type = 'text';
    outputInput.id = 'manualCrawlOutput';
    outputInput.value = DEFAULT_OUTPUT_PATH;
    outField.appendChild(outLabel);
    outField.appendChild(outputInput);

    fieldsGrid.appendChild(urlField);
    fieldsGrid.appendChild(outField);
    section.appendChild(fieldsGrid);

    const actionBar = doc.createElement('div');
    actionBar.className = 'manual-crawl-actions';

    const startBtn = doc.createElement('button');
    startBtn.type = 'button';
    startBtn.id = 'manualCrawlStartBtn';
    startBtn.className = 'history-btn primary';
    startBtn.textContent = '可視ブラウザで開始';

    const remoteBtn = doc.createElement('button');
    remoteBtn.type = 'button';
    remoteBtn.id = 'manualCrawlRemoteBtn';
    remoteBtn.className = 'history-btn';
    remoteBtn.textContent = '遠隔ブラウザで開始';

    const stopBtn = doc.createElement('button');
    stopBtn.type = 'button';
    stopBtn.id = 'manualCrawlStopBtn';
    stopBtn.className = 'history-btn';
    stopBtn.textContent = '停止して保存';
    stopBtn.disabled = true;

    const refreshBtn = doc.createElement('button');
    refreshBtn.type = 'button';
    refreshBtn.id = 'manualCrawlRefreshBtn';
    refreshBtn.className = 'history-btn';
    refreshBtn.textContent = '状態を再取得';

    actionBar.appendChild(startBtn);
    actionBar.appendChild(remoteBtn);
    actionBar.appendChild(stopBtn);
    actionBar.appendChild(refreshBtn);
    section.appendChild(actionBar);

    const advisorBtn = doc.createElement('button');
    advisorBtn.type = 'button';
    advisorBtn.id = 'manualCrawlAdvisorBtn';
    advisorBtn.className = 'history-btn';
    advisorBtn.textContent = english ? 'Attach to Advisor (read-only)' : 'Advisor へ添付（読取専用）';
    advisorBtn.setAttribute('aria-describedby', 'manualCrawlAdvisorHint');
    actionBar.appendChild(advisorBtn);
    const advisorHint = doc.createElement('div');
    advisorHint.id = 'manualCrawlAdvisorHint';
    advisorHint.className = 'ui-hint';
    advisorHint.setAttribute('role', 'status');
    advisorHint.setAttribute('aria-live', 'polite');
    section.appendChild(advisorHint);

    const urlsWrap = doc.createElement('div');
    urlsWrap.className = 'manual-crawl-urls-wrap';
    const urlsTitle = doc.createElement('div');
    urlsTitle.className = 'manual-crawl-subheading';
    urlsTitle.textContent = '記録済みURL（直近20件）';
    const urlsList = doc.createElement('ul');
    urlsList.id = 'manualCrawlUrls';
    urlsList.className = 'manual-crawl-urls';
    urlsList.setAttribute('aria-label', '記録済みURL一覧');
    const emptyUrlLi = doc.createElement('li');
    emptyUrlLi.className = 'ui-muted';
    emptyUrlLi.textContent = 'まだ記録されたURLはありません。';
    urlsList.appendChild(emptyUrlLi);
    urlsWrap.appendChild(urlsTitle);
    urlsWrap.appendChild(urlsList);
    section.appendChild(urlsWrap);

    // ─── 遠隔ブラウザ領域 ───────────────────────────────────
    const remoteWrap = doc.createElement('div');
    remoteWrap.id = 'manualCrawlRemoteWrap';
    remoteWrap.className = 'manual-crawl-remote';
    remoteWrap.hidden = true;

    const remoteTitle = doc.createElement('h4');
    remoteTitle.className = 'manual-crawl-subheading';
    remoteTitle.textContent = '遠隔ブラウザ操作';
    remoteWrap.appendChild(remoteTitle);

    const navRow = doc.createElement('div');
    navRow.className = 'manual-crawl-row';
    const navLabel = doc.createElement('label');
    navLabel.setAttribute('for', 'manualCrawlNavUrl');
    navLabel.className = 'manual-crawl-inline-label';
    navLabel.textContent = '移動先URL';
    const navUrlInput = doc.createElement('input');
    navUrlInput.type = 'text';
    navUrlInput.id = 'manualCrawlNavUrl';
    navUrlInput.className = 'manual-crawl-grow-input';
    navUrlInput.placeholder = 'https://example.com/account';
    const navBtn = doc.createElement('button');
    navBtn.type = 'button';
    navBtn.id = 'manualCrawlNavBtn';
    navBtn.className = 'history-btn';
    navBtn.textContent = '移動';
    navRow.appendChild(navLabel);
    navRow.appendChild(navUrlInput);
    navRow.appendChild(navBtn);
    remoteWrap.appendChild(navRow);

    const remoteTools = doc.createElement('div');
    remoteTools.className = 'manual-crawl-actions';

    const armMfaBtn = doc.createElement('button');
    armMfaBtn.type = 'button';
    armMfaBtn.id = 'manualCrawlArmMfaBtn';
    armMfaBtn.className = 'history-btn';
    armMfaBtn.setAttribute('aria-pressed', 'false');
    armMfaBtn.textContent = 'OTP欄を指定';

    const fillTotpBtn = doc.createElement('button');
    fillTotpBtn.type = 'button';
    fillTotpBtn.id = 'manualCrawlFillTotpBtn';
    fillTotpBtn.className = 'history-btn';
    fillTotpBtn.textContent = 'TOTPを再入力';

    const sendTabBtn = doc.createElement('button');
    sendTabBtn.type = 'button';
    sendTabBtn.id = 'manualCrawlSendTabBtn';
    sendTabBtn.className = 'history-btn';
    sendTabBtn.textContent = 'Tab送信';

    const sendEscBtn = doc.createElement('button');
    sendEscBtn.type = 'button';
    sendEscBtn.id = 'manualCrawlSendEscBtn';
    sendEscBtn.className = 'history-btn';
    sendEscBtn.textContent = 'Esc送信';

    const exitKbdBtn = doc.createElement('button');
    exitKbdBtn.type = 'button';
    exitKbdBtn.id = 'manualCrawlRemoteExitKbdBtn';
    exitKbdBtn.className = 'history-btn';
    exitKbdBtn.textContent = 'フォーカス解除';

    remoteTools.appendChild(armMfaBtn);
    remoteTools.appendChild(fillTotpBtn);
    remoteTools.appendChild(sendTabBtn);
    remoteTools.appendChild(sendEscBtn);
    remoteTools.appendChild(exitKbdBtn);
    remoteWrap.appendChild(remoteTools);

    const textRow = doc.createElement('div');
    textRow.className = 'manual-crawl-row';
    const textLabel = doc.createElement('label');
    textLabel.setAttribute('for', 'manualCrawlTextInput');
    textLabel.className = 'manual-crawl-inline-label';
    textLabel.textContent = '文字入力（送信後すぐ消去）';
    const textInput = doc.createElement('input');
    textInput.type = 'password';
    textInput.id = 'manualCrawlTextInput';
    textInput.className = 'manual-crawl-grow-input';
    textInput.autocomplete = 'off';
    textInput.placeholder = '入力した文字は履歴・保存に残りません';
    const sendTextBtn = doc.createElement('button');
    sendTextBtn.type = 'button';
    sendTextBtn.id = 'manualCrawlSendTextBtn';
    sendTextBtn.className = 'history-btn';
    sendTextBtn.textContent = '文字を送信';
    textRow.appendChild(textLabel);
    textRow.appendChild(textInput);
    textRow.appendChild(sendTextBtn);
    remoteWrap.appendChild(textRow);

    const DEFAULT_REMOTE_HINT = '遠隔画面をクリックして操作できます。フォーカス中は Tab / Shift+Tab または Esc キーでフォーカスを抜けられます（遠隔ページへ Tab / Esc を送るには上のボタンを使用）。';
    const remoteHint = doc.createElement('div');
    remoteHint.id = 'manualCrawlRemoteHint';
    remoteHint.className = 'ui-hint manual-crawl-hint';
    remoteHint.setAttribute('role', 'status');
    remoteHint.setAttribute('aria-live', 'polite');
    remoteHint.textContent = DEFAULT_REMOTE_HINT;
    remoteWrap.appendChild(remoteHint);

    const screenFrame = doc.createElement('div');
    screenFrame.className = 'manual-crawl-screen-frame';
    const remoteScreen = doc.createElement('img');
    remoteScreen.id = 'manualCrawlRemoteScreen';
    remoteScreen.className = 'manual-crawl-screen';
    remoteScreen.tabIndex = 0;
    remoteScreen.alt = '遠隔ブラウザ画面（クリックで操作、Tab / Shift+Tab または Esc でフォーカス解除）';
    screenFrame.appendChild(remoteScreen);
    remoteWrap.appendChild(screenFrame);
    section.appendChild(remoteWrap);

    // ─── URL 一覧取り込み ───────────────────────────────────
    const importWrap = doc.createElement('div');
    importWrap.className = 'manual-crawl-import';
    const importLabel = doc.createElement('label');
    importLabel.setAttribute('for', 'manualCrawlImportUrls');
    importLabel.textContent = 'URL 一覧の取り込み（1行につき1URL）';
    const importTextarea = doc.createElement('textarea');
    importTextarea.id = 'manualCrawlImportUrls';
    importTextarea.rows = 3;
    importTextarea.placeholder = 'https://example.com/account\nhttps://example.com/settings';
    const importActions = doc.createElement('div');
    importActions.className = 'manual-crawl-actions';
    const importBtn = doc.createElement('button');
    importBtn.type = 'button';
    importBtn.id = 'manualCrawlImportBtn';
    importBtn.className = 'history-btn';
    importBtn.textContent = 'URLを取り込む';
    importActions.appendChild(importBtn);
    importWrap.appendChild(importLabel);
    importWrap.appendChild(importTextarea);
    importWrap.appendChild(importActions);
    section.appendChild(importWrap);

    container.appendChild(section);

    // ─── 状態管理ヘルパー ───────────────────────────────────
    function clearError() {
      errorBanner.hidden = true;
      errorBanner.textContent = '';
    }

    function showError(msg) {
      errorBanner.textContent = redactError(msg);
      errorBanner.hidden = false;
    }

    function setStatus(text, kind) {
      statusBanner.textContent = text;
      statusBanner.className = 'ui-status' + (kind ? ` ${kind}` : '');
    }

    function clearRemoteScreen() {
      remoteScreen.removeAttribute('src');
      textInput.value = '';
      selectingMfa = false;
      armMfaBtn.setAttribute('aria-pressed', 'false');
    }

    function updateButtons() {
      startBtn.disabled = inFlight || running;
      remoteBtn.disabled = inFlight || running;
      stopBtn.disabled = inFlight || !running;
      refreshBtn.disabled = inFlight;
      importBtn.disabled = inFlight;
      armMfaBtn.disabled = inFlight || !running || !streaming;
      fillTotpBtn.disabled = inFlight || !running || !streaming;
      navBtn.disabled = !running || !streaming;
      sendTabBtn.disabled = !running || !streaming;
      sendEscBtn.disabled = !running || !streaming;
      sendTextBtn.disabled = !running || !streaming;
      advisorBtn.setAttribute('aria-disabled', advisorReason() || attachingAdvisor ? 'true' : 'false');
      if (!attachingAdvisor) advisorHint.textContent = advisorReason() || (english
        ? 'Attach saved evidence matching the selected URL. No requests are sent to the target.'
        : '選択URLに一致する保存済み証跡を添付します。対象への通信は行いません。');
    }

    function advisorReason() {
      if (!running || !streaming) return english ? 'The remote browser is not running.' : '遠隔ブラウザが動いていません。';
      if (typeof global.VulixContextChat?.attachPageUrl !== 'function' ||
          typeof global.VulixContextChat?.syncActiveScope !== 'function') {
        return english ? 'Advisor is unavailable in this workspace.' : 'このワークスペースでは Advisor を利用できません。';
      }
      if (!global.VulixAppShell?.getActiveScanId?.()) return english ? 'Select a Scan with saved evidence.' : '保存済み証跡のある Scan を選択してください。';
      return '';
    }

    async function attachToAdvisor() {
      if (destroyed || !active || attachingAdvisor) return;
      const reason = advisorReason();
      if (reason) { advisorHint.textContent = reason; return; }
      const advisor = global.VulixContextChat;
      const scan = global.VulixAppShell.getActiveScanId();
      const assessment = global.VulixWorkspace?.getActiveAssessmentId?.() || 'default';
      advisor.syncActiveScope(assessment, scan);
      attachingAdvisor = true;
      const started = generation;
      updateButtons();
      try {
        // 旧画面と同じ保存済み文脈・scope 検査。画面像や入力値・認証情報は渡さない。
        const attached = await advisor.attachPageUrl(String(navUrlInput.value || '').slice(0, 4096), {
          assessmentId: assessment, scanId: scan,
          isCurrent: () => !destroyed && active && started === generation &&
            global.VulixAppShell?.getActiveScanId?.() === scan &&
            (global.VulixWorkspace?.getActiveAssessmentId?.() || 'default') === assessment,
        });
        if (destroyed || started !== generation) return;
        advisorHint.textContent = attached
          ? (english ? 'Saved evidence attached to Advisor.' : '保存済み証跡を Advisor に添付しました。')
          : (english ? 'Could not attach saved evidence. See Advisor for the reason.' : '保存済み証跡を添付できませんでした。Advisor の理由表示を確認してください。');
      } catch (_) {
        if (!destroyed && started === generation) advisorHint.textContent = english
          ? 'Could not attach saved evidence to Advisor.' : '保存済み証跡を Advisor に添付できませんでした。';
      } finally {
        attachingAdvisor = false;
        if (!destroyed) advisorBtn.setAttribute('aria-disabled', advisorReason() ? 'true' : 'false');
      }
    }

    function renderUrls(urls) {
      while (urlsList.firstChild) urlsList.removeChild(urlsList.firstChild);
      if (!Array.isArray(urls) || urls.length === 0) {
        const li = doc.createElement('li');
        li.className = 'ui-muted';
        li.textContent = 'まだ記録されたURLはありません。';
        urlsList.appendChild(li);
        return;
      }
      for (const rawUrl of urls) {
        const li = doc.createElement('li');
        li.textContent = redactUrl(rawUrl);
        urlsList.appendChild(li);
      }
    }

    // この画面で見た停止と取り込みで保存できた出力だけを、手動巡回ファイル欄へ 1 回入れる。
    // 以前の記録は状態表示に留める（別の対象のシードが次の検査へ紛れないように）。
    function publishOutput(status) {
      if (status.running) {
        sawRunning = true;
        return;
      }
      const path = typeof status.output_path === 'string' ? status.output_path : '';
      if (!path || !(status.imported || (status.saved && sawRunning))) return;
      sawRunning = false;
      outputInput.value = path;
      setManualCrawlFile(path);
    }

    // 静止した画面は次の画像が来ないので、今の画像を送り直してもらう。
    // WebSocket の接続前は頼めないので、画像が届くまで間隔を空けて繰り返す。
    function requestFrame() {
      clearTimeout(frameRetry);
      if (!active || !running || !streaming || remoteScreen.getAttribute('src')) return;
      if (bridge && typeof bridge.sendManualCrawlInput === 'function') {
        bridge.sendManualCrawlInput({ type: 'refresh' });
      }
      frameRetry = setTimeout(requestFrame, 1000);
    }

    function applyStatus(status) {
      if (destroyed || !active || !status || typeof status !== 'object') return;
      statusSeq += 1;
      running = Boolean(status.running);
      streaming = Boolean(status.streaming);
      const urlCount = Number(status.url_count || 0);
      const stepCount = Number(status.step_count || 0);
      const outPath = typeof status.output_path === 'string' ? status.output_path : '';
      const stopReasonMsg = typeof status.stop_reason_message === 'string' ? status.stop_reason_message.trim() : '';

      if (running && outPath) outputInput.value = outPath;
      publishOutput(status);

      if (running) {
        const modeLabel = streaming ? '遠隔ブラウザ記録中' : '記録中';
        setStatus(`${modeLabel}: ${urlCount} URL / ${stepCount} 操作（保存先: ${outPath || DEFAULT_OUTPUT_PATH}）`, 'success');
        if (streaming) {
          remoteWrap.hidden = false;
        }
      } else {
        clearRemoteScreen();
        remoteWrap.hidden = true;
        if (status.start_failed) {
          setStatus('状態: 開始失敗', 'error');
        } else if (stopReasonMsg) {
          setStatus(`自動停止: ${stopReasonMsg}（${urlCount} URL / 保存先: ${outPath || DEFAULT_OUTPUT_PATH}）`, 'error');
        } else if (status.save_failed) {
          setStatus(`停止済み・保存失敗: ${urlCount} URL / ${stepCount} 操作（記録は保存されていません）`, 'error');
        } else if (status.imported) {
          setStatus(`URL取り込み完了: ${urlCount} URL（保存先: ${outPath || DEFAULT_OUTPUT_PATH}）`, 'success');
        } else if (outPath || urlCount > 0 || status.stopped_at) {
          setStatus(`停止済み: ${urlCount} URL / ${stepCount} 操作（保存先: ${outPath || DEFAULT_OUTPUT_PATH}）`, '');
        } else {
          setStatus('状態: 未実行', '');
        }
      }

      if (Array.isArray(status.urls)) {
        renderUrls(status.urls);
      }
      updateButtons();
      requestFrame();
    }

    function resolveStartUrl() {
      return (startUrlInput.value || '').trim() || getTargetUrl();
    }

    function resolveOutputPath() {
      return (outputInput.value || '').trim() || DEFAULT_OUTPUT_PATH;
    }

    async function runAction(loadingLabel, fn) {
      if (destroyed || inFlight) return;
      if (!apiClient) {
        showError('API クライアントが初期化されていません。');
        return;
      }
      inFlight = true;
      clearError();
      const previous = [statusBanner.textContent, statusBanner.className];
      setStatus(loadingLabel, 'loading');
      updateButtons();
      const started = generation;
      try {
        await fn(() => destroyed || started !== generation);
      } finally {
        inFlight = false;
        if (!destroyed) {
          // 状態を書き換えない操作（OTP 欄の指定など）や失敗では、元の表示へ戻す。
          if (statusBanner.textContent === loadingLabel) [statusBanner.textContent, statusBanner.className] = previous;
          updateButtons();
        }
      }
    }

    async function refreshStatus() {
      if (destroyed || !active || !apiClient) return;
      const started = generation;
      const seq = ++statusSeq;
      const res = await apiClient.get('/api/v1/manual-crawl/status');
      if (destroyed || started !== generation || seq !== statusSeq || !res || res.kind === 'aborted') return;
      if (!res.ok) {
        showError(formatApiError(res, '手動巡回の状態を取得できませんでした。'));
        return;
      }
      // 直前の操作のエラーは消さない（裏の再取得でも呼ぶ。操作は runAction が開始時に消す）。
      applyStatus(res.data || { running: false });
    }

    async function startCrawl(asRemote) {
      const url = resolveStartUrl();
      if (!url || !/^https?:\/\//i.test(url)) {
        showError('http:// または https:// で始まる開始URLを入力してください。');
        return;
      }
      const payload = {
        url,
        output_path: resolveOutputPath(),
        proxy: getProxy(),
        headless: Boolean(asRemote),
      };
      if (asRemote) {
        payload.stream = true;
        Object.assign(payload, getTotpConfig());
      }
      await runAction(asRemote ? '遠隔ブラウザを起動中…' : '手動巡回を起動中…', async (stale) => {
        const res = await apiClient.post('/api/v1/manual-crawl/start', payload);
        if (stale() || !res || res.kind === 'aborted') {
          refreshStatus(); // 離れて戻っていた場合は、開始の成否を取り直す。
          return;
        }
        if (!res.ok) {
          showError(formatApiError(res, '手動巡回を開始できませんでした。'));
          if (res.status === 409 && res.data && res.data.status) {
            applyStatus(res.data.status);
          } else {
            setStatus('状態: 開始失敗', 'error');
          }
          return;
        }
        clearError();
        if (asRemote) remoteHint.textContent = DEFAULT_REMOTE_HINT;
        applyStatus(res.data);
      });
    }

    async function stopCrawl() {
      await runAction('記録を保存して停止中…', async (stale) => {
        const res = await apiClient.post('/api/v1/manual-crawl/stop', {});
        if (stale() || !res || res.kind === 'aborted') return;
        if (!res.ok) {
          showError(formatApiError(res, '手動巡回を停止できませんでした。'));
          setStatus('状態: 停止失敗', 'error');
          await refreshStatus(); // 保存に失敗しても停止はしている。実際の状態を表示する。
          return;
        }
        clearError();
        clearRemoteScreen();
        applyStatus(res.data);
      });
    }

    async function importUrls() {
      const rawUrls = (importTextarea.value || '').trim();
      if (!rawUrls) {
        showError('取り込む URL を1件以上入力してください。');
        return;
      }
      await runAction('URL一覧を取り込み中…', async (stale) => {
        const res = await apiClient.post('/api/v1/manual-crawl/import', {
          url: resolveStartUrl(),
          urls: rawUrls,
          output_path: resolveOutputPath(),
        });
        if (stale() || !res || res.kind === 'aborted') return;
        if (!res.ok) {
          showError(formatApiError(res, 'URL一覧を取り込めませんでした。'));
          setStatus('状態: 取り込み失敗', 'error');
          return;
        }
        clearError();
        applyStatus(res.data);
      });
    }

    function sendRemoteInput(eventObj) {
      if (destroyed || !running || !streaming) return false;
      if (!bridge || typeof bridge.sendManualCrawlInput !== 'function') {
        showError('WebSocket 接続がまだ準備できていません。ページを再読み込みしてください。');
        return false;
      }
      const sent = bridge.sendManualCrawlInput(eventObj);
      if (!sent) {
        showError('WebSocket が切断されています。再接続後に操作してください。');
      }
      return sent;
    }

    async function selectMfaAtPoint(point) {
      await runAction('OTP入力欄を取得中…', async (stale) => {
        const res = await apiClient.post('/api/v1/manual-crawl/mfa-selector', point);
        if (stale() || !res || res.kind === 'aborted') return;
        if (!res.ok) {
          const msg = formatApiError(res, 'OTP入力欄を指定できませんでした。');
          showError(msg);
          remoteHint.textContent = msg;
          return;
        }
        clearError();
        const data = res.data || {};
        if (data.selector) {
          setMfaSelector(String(data.selector));
        }
        // TOTPコードや秘密は表示せず、桁数と反映結果のみ案内する。
        if (data.filled) {
          remoteHint.textContent = `OTP欄を認証設定に反映し、現在のTOTPを入力しました（${Number(data.digits || 6)}桁）。`;
        } else if (data.error) {
          remoteHint.textContent = `OTP欄を反映しましたが自動入力はできませんでした: ${redactError(data.error)}`;
        } else {
          remoteHint.textContent = `OTP欄を認証設定に反映しました: ${String(data.selector || '')}`;
        }
      });
    }

    async function fillTotp() {
      const selector = getMfaSelector();
      await runAction('TOTPを入力中…', async (stale) => {
        const res = await apiClient.post('/api/v1/manual-crawl/fill-totp', { selector });
        if (stale() || !res || res.kind === 'aborted') return;
        if (!res.ok) {
          const msg = formatApiError(res, 'TOTPを入力できませんでした。');
          showError(msg);
          remoteHint.textContent = msg;
          return;
        }
        clearError();
        const data = res.data || {};
        remoteHint.textContent = `現在のTOTPを入力しました（${Number(data.digits || 6)}桁）。`;
      });
    }

    // ─── イベントリスナー ───────────────────────────────────
    function getScreenPoint(ev) {
      const rect = remoteScreen.getBoundingClientRect();
      const computed = global.getComputedStyle ? global.getComputedStyle(remoteScreen) : null;
      const fit = computed ? computed.objectFit : 'contain';
      return computeNormalizedPoint(
        ev.clientX,
        ev.clientY,
        rect,
        remoteScreen.naturalWidth,
        remoteScreen.naturalHeight,
        fit
      );
    }

    startBtn.addEventListener('click', () => { startCrawl(false); });
    remoteBtn.addEventListener('click', () => { startCrawl(true); });
    stopBtn.addEventListener('click', () => { stopCrawl(); });
    refreshBtn.addEventListener('click', () => { runAction('状態を取得中…', refreshStatus); });
    importBtn.addEventListener('click', () => { importUrls(); });
    advisorBtn.addEventListener('click', attachToAdvisor);

    navBtn.addEventListener('click', () => {
      const target = (navUrlInput.value || '').trim();
      if (!/^https?:\/\//i.test(target)) {
        showError('http:// または https:// で始まる移動先URLを入力してください。');
        return;
      }
      clearError();
      sendRemoteInput({ type: 'navigate', url: target });
    });

    armMfaBtn.addEventListener('click', () => {
      if (!running || !streaming) return;
      selectingMfa = !selectingMfa;
      armMfaBtn.setAttribute('aria-pressed', selectingMfa ? 'true' : 'false');
      remoteHint.textContent = selectingMfa
        ? '遠隔画面上の OTP 入力欄をクリックして指定してください。'
        : DEFAULT_REMOTE_HINT;
    });

    fillTotpBtn.addEventListener('click', () => { fillTotp(); });
    sendTabBtn.addEventListener('click', () => { sendRemoteInput({ type: 'key', key: 'Tab' }); });
    sendEscBtn.addEventListener('click', () => { sendRemoteInput({ type: 'key', key: 'Escape' }); });
    exitKbdBtn.addEventListener('click', () => {
      exitKbdBtn.focus();
      remoteHint.textContent = '遠隔画面のキーボード入力から抜けました。';
    });

    function submitTextInput() {
      const val = textInput.value;
      if (!val) return;
      textInput.value = '';
      sendRemoteInput({ type: 'text', text: val });
    }
    sendTextBtn.addEventListener('click', submitTextInput);
    textInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        submitTextInput();
      }
    });

    remoteScreen.addEventListener('click', (e) => {
      e.preventDefault();
      remoteScreen.focus();
      const point = getScreenPoint(e);
      if (!point) return;
      if (selectingMfa) {
        selectingMfa = false;
        armMfaBtn.setAttribute('aria-pressed', 'false');
        selectMfaAtPoint(point);
        return;
      }
      sendRemoteInput({ type: 'click', nx: point.nx, ny: point.ny });
    });

    remoteScreen.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      const point = getScreenPoint(e);
      if (!point) return;
      sendRemoteInput({ type: 'click', nx: point.nx, ny: point.ny, button: 'right' });
    });

    remoteScreen.addEventListener('wheel', (e) => {
      e.preventDefault();
      sendRemoteInput({ type: 'scroll', dy: e.deltaY });
    }, { passive: false });

    remoteScreen.addEventListener('keydown', (e) => {
      // キーボードトラップ防止: Tab / Shift+Tab はブラウザ標準の移動を妨げず、Escape で確実に抜ける。
      if (e.key === 'Tab') return;
      if (e.key === 'Escape') {
        e.preventDefault();
        exitKbdBtn.focus();
        remoteHint.textContent = 'Esc キーで遠隔画面のキーボード入力から抜けました。';
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key.length === 1) {
        e.preventDefault();
        sendRemoteInput({ type: 'text', text: e.key });
      } else if (SPECIAL_KEYS.has(e.key)) {
        e.preventDefault();
        sendRemoteInput({ type: 'key', key: e.key });
      }
    });

    function onBridgeEvent(eventType, data) {
      if (destroyed || !active) return;
      // 切断中の停止通知は届かないので、画像を消して、復帰したら状態を取り直す。
      if (eventType === 'connection') {
        if (data && data.connected) refreshStatus();
        else remoteScreen.removeAttribute('src');
        return;
      }
      if (eventType === 'manual_crawl_status') {
        applyStatus(data);
        return;
      }
      // 停止後に遅れて届いた画像では画面を戻さない。
      if (eventType === 'manual_crawl_frame' && running && streaming && data && typeof data.data === 'string' && data.data) {
        remoteScreen.src = 'data:image/jpeg;base64,' + data.data;
      }
    }

    function unsubscribe() {
      if (bridgeUnsub) {
        try { bridgeUnsub(); } catch (_) {}
        bridgeUnsub = null;
      }
    }

    function subscribe() {
      unsubscribe();
      if (bridge && typeof bridge.subscribeManualCrawl === 'function') {
        bridgeUnsub = bridge.subscribeManualCrawl(onBridgeEvent);
      }
    }

    // Setup 画面へ入ったとき（bridge の準備ができたとき）に呼ぶ。状態はサーバーから取り直す。
    function activate(nextBridge) {
      if (destroyed) return;
      active = true;
      if (nextBridge) bridge = nextBridge;
      subscribe();
      refreshStatus();
    }

    // Setup 画面を離れるときに呼ぶ。画像と入力中の文字を消し、以後の応答は画面に反映しない。
    function deactivate() {
      active = false;
      generation += 1;
      unsubscribe();
      clearRemoteScreen();
    }

    function focus() {
      if (destroyed) return;
      if (typeof section.scrollIntoView === 'function') {
        try { section.scrollIntoView({ block: 'start' }); } catch (_) {}
      }
      if (typeof startUrlInput.focus === 'function') {
        startUrlInput.focus();
      }
    }

    function destroy() {
      if (destroyed) return;
      deactivate();
      destroyed = true;
      bridge = null;
      if (ownsScope && apiClient && typeof apiClient.cancelAll === 'function') {
        apiClient.cancelAll('ManualCrawlPanel destroyed');
      }
    }

    subscribe();
    refreshStatus();

    return {
      root: section,
      activate,
      deactivate,
      refreshStatus,
      focus,
      destroy,
    };
  }

  const exported = {
    mount,
    computeNormalizedPoint,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
  if (global) {
    global.VulixManualCrawlPanel = exported;
  }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
