/* 保存された設定を Setup のフォームへ戻す共通の処理。
 * 文章からの自動設定・設定ファイルの読み込み・中断した検査の再開が同じ review() を使う。
 * 設定の宣言にあるキーだけを扱い、利用者が確認の画面で確定するまで何も変えない。 */
(function (global) {
  'use strict';

  const KIND = 'wscan-scan-config';
  const MAX_FILE_BYTES = 1024 * 1024;
  const ROLES = ['planner', 'payload', 'adaptive', 'triage', 'report'];
  const ACCOUNT_ROLES = ['user', 'admin', 'manager', 'guest'];
  const STEP_KEYS = ['action', 'url', 'selector', 'field', 'target', 'value', 'ms'];
  const STEP_ACTIONS = ['navigate', 'fill', 'click', 'submit', 'wait'];
  // 書き出しに入れず、画面の一覧でも値を出さない。
  const SECRET_KEYS = new Set([
    'auth_user', 'auth_pass', 'cookies', 'low_priv_cookies', 'headers', 'bearer', 'mfa_totp_uri',
    'mfa_totp_secret', 'mfa_totp_qr', 'mfa_email_imap_password', 'tls_client_cert_password', 'accounts',
  ]);
  // 一般 Setup 設定の書き出しから省略する正常入力値項目（管理画面の専用書き出しを使う）。
  const TEST_VALUE_KEYS = new Set(['test_values', 'test_value_profile', 'test_value']);
  const URL_KEYS = new Set([
    'url', 'target_urls', 'access_urls', 'exclude_urls', 'login_url', 'proxy', 'openai_base_url',
    'ollama_url', 'agent_ollama_url', 'hybrid_ollama_url', 'allowed_llm_endpoints',
  ]);
  const SCOPE_KEYS = ['url', 'target_urls', 'access_urls', 'login_url'];
  const LIST_SEPARATORS = {
    target_urls: '\n', access_urls: '\n', exclude_urls: '\n', allowed_hours: '\n',
    forbidden_hours: '\n', exclude_fields: ', ', allowed_llm_endpoints: ',',
  };
  // 送信内容のキーが宣言のキーと違う項目。
  const REQUEST_NAMES = {
    'toggles.community_payloads': 'enable_community_payloads',
    'toggles.component_intel': 'enable_component_intel',
    'toggles.tls_scan': 'enable_tls_scan',
  };
  const IGNORED = new Set(['_meta', '_client_nonce', 'confirm', 'requires_credentials', 'agent_mode', 'hybrid_mode']);
  const AUTO_KEYS = ['checks', 'depth', 'headless', 'skip_registration', 'exclude_urls', 'exclude_fields', 'max_forms', 'timeout'];
  const LLM_FIELDS = {
    llm: 'provider', ollama_model: 'ollama_model', openai_model: 'openai_model', gemini_model: 'gemini_model',
    claude_model: 'claude_model', llm_timeout_seconds: 'llm_timeout_seconds', ollama_url: 'ollama_url',
    openai_base_url: 'openai_base_url',
  };
  const MARK = /\*\*\*REDACTED\*\*\*|__redacted\d*__|<redacted>|%3Credacted%3E/i;

  const isObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
  const lines = (v, separator = /\n/) => String(v || '').split(separator).map((s) => s.trim()).filter(Boolean);
  const secretName = (name) => {
    let decoded = name;
    try { decoded = decodeURIComponent(name); } catch (_) {}
    return Boolean(global.VulixSummaryReader?.isSecretKey(decoded));
  };

  /** URL の userinfo と、秘密らしい名前の引数（query・fragment・path の ;name=）を落とす。 */
  function cleanUrl(raw) {
    const text = String(raw).replace(/^(\s*(?:[a-z][a-z0-9+.-]*:\/\/|\/\/)?)[^/?#\s]*@/i, '$1');
    const at = text.search(/[?#]/);
    const head = (at < 0 ? text : text.slice(0, at))
      .replace(/;([^=;/]+)=[^;/]*/g, (all, name) => (secretName(name) ? '' : all));
    if (at < 0) return head;
    const tail = text.slice(at);
    let kept = tail.split(/(?=[?&#])/).filter((part) => !secretName(part.slice(1).split('=')[0])).join('');
    if (tail.startsWith('?') && kept.startsWith('&')) kept = `?${kept.slice(1)}`;
    return head + kept;
  }

  /** 欄の中の URL を区切りごとに掃除する。userinfo が残る値は書き出さない（null）。 */
  function cleanUrlField(key, raw) {
    const split = key === 'allowed_llm_endpoints' ? /([\s,]+)/ : /(\s+|,(?=\s*[a-z][a-z0-9+.-]*:\/\/))/i;
    const text = String(raw).split(split).map((part, i) => (i % 2 ? part : cleanUrl(part))).join('');
    return /(^|[\s,]|\/\/)[^\s,/?#]*:[^\s,/?#]*@/.test(text) ? null : text;
  }

  // flow の入力値は、欄の名前が秘密になり得ない語だけでできている時に限り残す。欄の種類は selector
  // からは確かめられないので、要素 1 個を直接指す形（#id、[name=x]、input[name=x]）か素の欄名に限る。
  const PLAIN_WORDS = new Set(['user', 'username', 'email', 'mail', 'login', 'name', 'search', 'query', 'q']);
  const DIRECT_FIELD = /^(?:#([\w.-]+)|(?:input)?\[name=(["']?)([\w.-]+)\2\]|([a-z_][\w.-]*))$/i;
  const WORD_BREAK = /[_.\-\d]+|(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/;

  function plainInput(step) {
    const targets = [step.selector, step.field].filter(Boolean);
    return targets.length > 0 && targets.every((target) => {
      const match = DIRECT_FIELD.exec(String(target).trim());
      const words = match ? (match[1] || match[3] || match[4]).split(WORD_BREAK).filter(Boolean) : [];
      return words.length > 0 && words.every((word) => PLAIN_WORDS.has(word.toLowerCase()));
    });
  }

  /** 書き出してよい step の値か。fill 以外の値は検査で使わないので、操作を変える前の入力の残りとみなす。 */
  function plainValue(step) {
    if (step.action === 'wait') return /^\s*\d*\s*$/.test(String(step.value));
    return step.action === 'fill' && plainInput(step);
  }

  const shownUrl = (line) => (/:\/\/|@|[?#]/.test(line) ? (global.VulixSummaryReader?.redactDisplayUrl(line) || '') : line);
  const safeError = (text) => global.VulixSummaryReader?.redactErrorText(text) || '';

  function display(key, value) {
    let text;
    if (SECRET_KEYS.has(key)) text = value && value.length ? '（秘密の値。表示しません）' : '';
    else if (typeof value === 'boolean') return value ? 'オン' : 'オフ';
    else if (key === 'flows') text = value.map((f) => `${f.name}（${f.steps.length} ステップ）`).join(', ');
    else if (key === 'role_models') text = Object.entries(value).map(([r, m]) => `${r}=${m}`).join(', ');
    else if (Array.isArray(value)) text = value.join(', ');
    else if (URL_KEYS.has(key)) text = lines(value, /\n|,(?=\s*https?:)/).map(shownUrl).join(', ');
    else text = String(value);
    return text ? (text.length > 200 ? `${text.slice(0, 200)}…` : text) : '（空）';
  }

  /** 画面の flow の欄を通した後の形（getFlows と同じ）にする。 */
  function formStep(step) {
    const action = step.action;
    const target = String(step.url || step.selector || step.field || step.target || '').trim();
    const value = String(step.value ?? step.ms ?? '').trim();
    const out = { action };
    if (target) {
      out.target = target;
      if (action === 'navigate') out.url = target;
      else if (action !== 'wait') {
        out.selector = target;
        if (action === 'fill') out.field = target;
      } else if (!Number.isNaN(parseInt(target, 10))) out.ms = parseInt(target, 10);
    }
    if (value) {
      out.value = value;
      if (action === 'wait' && !Number.isNaN(parseInt(value, 10))) out.ms = parseInt(value, 10);
    }
    return out;
  }

  /** 宣言の型に合わせた {value, note?} か、入れない理由 {error}。 */
  function normalize(field, raw, validate) {
    const key = field.key;
    const bad = (error) => ({ error });
    if (MARK.test(JSON.stringify(raw) || '')) return bad('伏せた値があります。入力し直してください');
    if (field.type === 'boolean') return typeof raw === 'boolean' ? { value: raw } : bad('オン・オフの値ではありません');
    if (key === 'test_values') {
      return bad('正常入力値の全体設定は Settings > 正常入力値の専用読み込みを使用してください');
    }
    if (key === 'test_value_profile') {
      return typeof raw === 'string' ? { value: raw.trim() } : bad('正常入力値プロファイルは文字列 ID で指定してください');
    }
    if (key === 'test_value') {
      if (!Array.isArray(raw) || !raw.every((item) => typeof item === 'string' && item.includes('='))) {
        return bad('正常入力値の個別指定は "NAME=VALUE" 文字列の配列で指定してください');
      }
      const badSecret = raw.find((item) => secretName(item.split('=', 1)[0].trim()));
      if (badSecret) return bad('秘密らしい欄の個別指定は読み込めません（Settings の env 規則を使用してください）');
      return { value: raw.map((item) => item.trim()).filter(Boolean).join('\n') };
    }
    if (key === 'checks') {
      return Array.isArray(raw) && raw.every((c) => typeof c === 'string') ? { value: raw } : bad('検査項目の一覧ではありません');
    }
    if (key === 'role_models') {
      if (!isObject(raw)) return bad('役割ごとのモデルの形ではありません');
      const names = Object.keys(raw);
      if (names.some((r) => !ROLES.includes(r) || typeof raw[r] !== 'string')) return bad('知らない役割か、文字列でないモデル名があります');
      return { value: Object.fromEntries(ROLES.filter((r) => raw[r]?.trim()).map((r) => [r, raw[r].trim()])) };
    }
    if (key === 'accounts') {
      const valid = Array.isArray(raw) && raw.every((a) => isObject(a) && typeof a.username === 'string'
        && ['string', 'undefined'].includes(typeof a.password) && ACCOUNT_ROLES.includes(a.role ?? 'user')
        && Object.keys(a).every((k) => ['username', 'password', 'role'].includes(k)));
      if (!valid) return bad('アカウントの形が合いません');
      return { value: raw.map((a) => ({ username: a.username.trim(), password: a.password || '', role: a.role || 'user' })).filter((a) => a.username) };
    }
    if (key === 'flows') {
      const valid = Array.isArray(raw) && raw.every((f) => isObject(f) && typeof f.name === 'string' && Array.isArray(f.steps)
        && f.steps.every((s) => isObject(s) && STEP_ACTIONS.includes(s.action)
          && Object.values(s).every((v) => v === null || typeof v !== 'object')));
      if (!valid) return bad('フローの形か操作が合いません');
      const dropped = new Set(raw.flatMap((f) => f.steps.flatMap((s) => Object.keys(s).filter((k) => !STEP_KEYS.includes(k)))));
      return {
        value: raw.filter((f) => f.steps.length).map((f) => ({ name: f.name.trim(), steps: f.steps.map(formStep) })),
        note: dropped.size ? `フローの次の項目は画面で扱えないため引き継ぎません: ${[...dropped].join(', ')}` : '',
      };
    }
    let value = raw;
    if (key === 'headers' && isObject(value)) {
      if (!Object.values(value).every((v) => typeof v === 'string')) return bad('ヘッダの値が文字列ではありません');
      value = Object.entries(value).map(([n, v]) => `${n}: ${v}`).join('\n');
    }
    if (LIST_SEPARATORS[key] && Array.isArray(value)) {
      if (!value.every((v) => typeof v === 'string')) return bad('文字列の一覧ではありません');
      value = value.join(LIST_SEPARATORS[key]);
    }
    if (field.type === 'integer' || field.type === 'number') {
      if (!['number', 'string'].includes(typeof value)) return bad('数値ではありません');
      const text = String(value).trim();
      const error = validate(text, field);
      return error ? bad(error) : { value: text };
    }
    return typeof value === 'string' ? { value } : bad('文字列ではありません');
  }

  function create(env) {
    const doc = env.document;
    const setup = env.setup;
    const byKey = new Map((env.schema.fields || []).map((f) => [f.key, f]));
    byKey.set('llm_connection', { key: 'llm_connection', type: 'string', label: 'LLM 接続', applicable_modes: ['normal', 'agent', 'hybrid'] });
    // leave() で打ち切るので自分だけの scope を使う。env.api は画面の共有 scope のことがあり、
    // それを打ち切ると手動巡回など別の処理の要求まで失う。
    const client = env.api?.createScope?.() || global.VulixApiClient?.createScope?.() || env.api;
    const touched = new Set();
    // 画面を離れるたびに進める。await の後で変わっていたら、何も書き換えない。
    let generation = 0;
    let busy = false;
    let reviewing = false;
    let resume = null;

    const watchLeave = () => {
      const at = generation;
      return () => at !== generation;
    };
    const byId = (id) => doc.getElementById(id);
    const control = (key) => byId(setup.KEY_TO_ID_MAP[key] || `field_${key.replace(/\./g, '_')}`);
    const fire = (node, type) => node.dispatchEvent(new (doc.defaultView || global).Event(type, { bubbles: true }));
    const checkBoxes = () => Array.from(doc.querySelectorAll('#setupChecks input[type=checkbox][data-check]'));
    const roleInput = (role) => byId(`cfg${role.charAt(0).toUpperCase()}${role.slice(1)}Model`);
    const lists = {
      accounts: { box: 'accountsList', row: '.setup-account-row', add: 'addAccountRow' },
      flows: { box: 'cfgFlowsList', row: '.flow-item', add: 'addFlowItem' },
    };
    const present = (key) => {
      if (key === 'checks') return checkBoxes().length > 0;
      if (key === 'role_models') return Boolean(roleInput('planner'));
      if (lists[key]) return Boolean(byId(lists[key].box));
      return Boolean(control(key));
    };

    function read(key) {
      if (key === 'checks') return checkBoxes().filter((c) => c.checked).map((c) => c.dataset.check);
      if (key === 'role_models') {
        return Object.fromEntries(ROLES.map((r) => [r, roleInput(r).value.trim()]).filter(([, m]) => m));
      }
      if (key === 'accounts') return setup.getAccounts(doc);
      if (key === 'flows') return setup.getFlows(doc);
      const node = control(key);
      return byKey.get(key).type === 'boolean' ? node.checked : node.value;
    }

    function write(key, value) {
      if (key === 'llm_connection') { const node = byId('cfgLlmConnection'); if (node) { node.value = value || 'saved'; fire(node, 'change'); } return; }
      const set = (node, v, property = 'value') => {
        node[property] = v;
        fire(node, 'input');
        fire(node, 'change');
      };
      if (key === 'checks') checkBoxes().forEach((c) => set(c, value.includes(c.dataset.check), 'checked'));
      else if (key === 'role_models') ROLES.forEach((r) => set(roleInput(r), value[r] || ''));
      else if (lists[key]) {
        const box = byId(lists[key].box);
        box.querySelectorAll(lists[key].row).forEach((row) => row.remove());
        value.forEach((item) => box[lists[key].add](item));
        fire(box, 'change');
      } else set(control(key), value, byKey.get(key).type === 'boolean' ? 'checked' : 'value');
      if (['llm', 'role_models', 'agent_model', 'hybrid_llm', 'hybrid_model', 'openai_base_url', 'ollama_url',
        'llm_send_policy', 'allow_external_llm', 'allowed_llm_endpoints'].includes(key)) {
        const connection = byId('cfgLlmConnection');
        if (connection) { if (connection.useScreen) connection.useScreen(); else connection.value = 'legacy'; }
      }
    }

    /** 入力（宣言のキーか送信内容のキー）から、変える項目と入れない項目を分ける。何も変えない。 */
    function plan(input) {
      const entries = new Map();
      const rejected = [];
      const notes = [];
      Object.keys(input).forEach((name) => {
        if (IGNORED.has(name)) return;
        if (name === 'toggles' && isObject(input[name])) {
          // 旧画面は、この画面では toggles の外にある切り替えも toggles の下に書き出す。
          Object.keys(input[name]).forEach((t) => {
            const flat = !byKey.has(`toggles.${t}`) && byKey.get(t)?.type === 'boolean';
            entries.set(flat ? t : `toggles.${t}`, input[name][t]);
          });
          return;
        }
        const alias = Object.keys(REQUEST_NAMES).find((k) => REQUEST_NAMES[k] === name)
          || (byKey.has(`toggles.${name}`) ? `toggles.${name}` : name);
        entries.set(alias, input[name]);
      });
      const changes = [];
      // 宣言の順に入れる（モデル名より先に LLM、検査項目より先に切り替え、のような順を保つ）。
      const order = [...byKey.keys()];
      [...entries].sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0])).forEach(([key, raw]) => {
        const field = byKey.get(key);
        if (key === 'test_values') {
          rejected.push({ label: '正常入力値（test_values）', reason: '正常入力値の全体設定は Settings > 正常入力値の専用読み込みを使用してください' });
          return;
        }
        if (!field || IGNORED.has(key) || !present(key)) {
          rejected.push({ label: key, reason: '知らない項目、またはこの画面に欄がありません' });
          return;
        }
        const label = field.label && field.label !== key ? `${field.label}（${key}）` : key;
        const result = normalize(field, raw, setup.validateFieldConstraint);
        if (result.error) {
          rejected.push({ label, reason: result.error });
          return;
        }
        let value = result.value;
        if (result.note) notes.push(result.note);
        if (key === 'test_value_profile' && value) {
          const tvNode = control('test_value_profile');
          let known = [];
          try { known = JSON.parse(tvNode?.dataset?.knownProfiles || '[]'); } catch (_) { known = []; }
          const optionValues = tvNode?.tagName === 'SELECT' ? Array.from(tvNode.options).map((o) => o.value) : [];
          const hasProfile = known.includes(value) || optionValues.includes(value);
          if (!hasProfile) {
            rejected.push({ label, reason: `未知のプロファイル ID「${value}」のため拒否しました（黙って継承しません）` });
            return;
          }
        }
        if (key === 'checks') {
          const known = checkBoxes().map((c) => c.dataset.check);
          const unknown = value.filter((c) => !known.includes(c));
          if (unknown.length) rejected.push({ label, reason: `知らない検査項目: ${unknown.join(', ')}` });
          value = known.filter((c) => value.includes(c));
          if (!value.length && unknown.length) return;
        }
        const node = control(key);
        if (node?.tagName === 'SELECT' && !Array.from(node.options).some((o) => o.value === value)) {
          rejected.push({ label, reason: '選択肢にない値です' });
          return;
        }
        const current = read(key);
        if (JSON.stringify(current) === JSON.stringify(value)) return;
        if (node?.dataset.envLocked === 'true') {
          rejected.push({ label, reason: '環境変数で固定されています' });
          return;
        }
        changes.push({ key, label, from: current, to: value });
      });
      return { changes, rejected, notes };
    }

    const requestName = (key) => REQUEST_NAMES[key] || key.replace(/^toggles\./, '');

    /** サーバーに危険な変更と対象範囲を尋ねるための、変える値だけの要求。秘密は送らない。 */
    function candidate(changes) {
      const next = new Map(changes.map((c) => [c.key, c.to]));
      const effective = (key) => (next.has(key) ? next.get(key) : (present(key) ? read(key) : ''));
      const shape = (key, value) => (LIST_SEPARATORS[key]
        ? lines(value, key === 'exclude_fields' ? ',' : (key === 'allowed_llm_endpoints' ? /[\s,]+/ : /\n/))
        : value);
      const config = {};
      ['url', 'login_url', 'llm', 'hybrid_llm', 'target_urls', 'access_urls'].forEach((key) => {
        config[key] = shape(key, effective(key));
      });
      changes.filter((c) => !SECRET_KEYS.has(c.key)).forEach((c) => { config[requestName(c.key)] = shape(c.key, c.to); });
      const connection = byId('cfgLlmConnection')?.dataset.loadFailed === 'true' ? 'legacy' : effective('llm_connection');
      if (connection && connection !== 'legacy') {
        Object.keys(LLM_FIELDS).concat(['role_models', 'agent_model', 'hybrid_llm', 'hybrid_model',
          'agent_ollama_url', 'hybrid_ollama_url', 'llm_send_policy', 'allow_external_llm', 'allowed_llm_endpoints'])
          .forEach((key) => delete config[key]);
        if (connection === 'saved') {
          delete config.llm_connection;
          if (byId('cfgLlmConnection')?.dataset.hasAssignments === 'false') {
            config.llm = 'none'; config.hybrid_llm = 'none';
          }
        } else config.llm_connection = connection;
      } else delete config.llm_connection;
      return config;
    }

    // ─── 画面 ────────────────────────────────────────────
    const make = (tag, text, cls) => {
      const node = doc.createElement(tag);
      if (text) node.textContent = text;
      if (cls) node.className = cls;
      return node;
    };
    const button = (text, id, onClick) => {
      const node = make('button', text, 'history-btn');
      node.type = 'button';
      node.id = id;
      node.addEventListener('click', onClick);
      return node;
    };
    const element = make('div', '', 'setup-transfer');
    const auto = make('details', '', 'setup-transfer-auto');
    auto.id = 'setupAutoConfig';
    const autoLabel = make('label', '検査したい内容を文章で書いてください（LLM が設定の案を作ります）');
    autoLabel.htmlFor = 'setupAutoDescription';
    const description = make('textarea');
    description.id = 'setupAutoDescription';
    description.rows = 3;
    const autoButton = button('設定の案を作る', 'setupAutoButton', () => run(autoConfig, () => autoButton));
    const settingsLink = make('a', 'Settings で LLM を設定する', 'setup-transfer-link');
    settingsLink.href = '#/settings';
    settingsLink.hidden = true;
    auto.append(make('summary', '文章から自動設定'), autoLabel, description, autoButton, settingsLink);

    const files = make('div', '', 'setup-transfer-files');
    const exportButton = button('設定を書き出す', 'setupExportButton', exportFile);
    const fileInput = make('input');
    fileInput.type = 'file';
    fileInput.id = 'setupImportFile';
    fileInput.accept = 'application/json,.json';
    fileInput.addEventListener('change', () => {
      const file = fileInput.files?.[0];
      fileInput.value = '';
      if (file) run(() => importFile(file), () => fileInput);
    });
    const fileLabel = make('label', '設定を読み込む');
    fileLabel.htmlFor = fileInput.id;
    files.append(exportButton, fileLabel, fileInput, make('span', '書き出した設定に秘密は含まれません。', 'setup-readiness-desc'));

    const banner = make('div', '', 'setup-resume-banner');
    banner.id = 'setupResumeBanner';
    banner.hidden = true;
    banner.tabIndex = -1;

    const status = make('div', '', 'setup-transfer-status');
    status.id = 'setupTransferStatus';
    status.setAttribute('role', 'status');
    status.tabIndex = -1;
    const alertBox = make('div', '', 'setup-start-error');
    alertBox.id = 'setupTransferError';
    alertBox.setAttribute('role', 'alert');
    alertBox.hidden = true;
    element.append(banner, auto, files, status, alertBox);

    function report(messages) {
      status.replaceChildren(...messages.filter(Boolean).map((text) => make('p', text)));
    }
    function fail(text) {
      alertBox.textContent = safeError(text);
      alertBox.hidden = !text;
    }
    function setBusy(value) {
      busy = value;
      [autoButton, exportButton, fileInput].forEach((n) => { n.disabled = value; });
    }
    /** 画面を離れた。進行中の処理を打ち切り、後から届く応答では何も変えない。 */
    function leave() {
      generation += 1;
      client?.cancelAll?.('Setup left');
      if (reviewing) global.VulixConfirmDialog.closeActive();
      if (busy) report([]);
      setBusy(false);
    }
    async function run(task, origin) {
      if (busy) return;
      const left = watchLeave();
      setBusy(true);
      fail('');
      settingsLink.hidden = true;
      try {
        await task();
      } catch (error) {
        if (!left()) fail(`処理できませんでした: ${error?.message || error}`);
      } finally {
        if (!left()) {
          setBusy(false);
          // 起点を無効にした間にフォーカスが body へ落ちる。他へ移っていたら奪わない。
          if (!doc.activeElement || doc.activeElement === doc.body) origin().focus();
        }
      }
    }
    const reason = (res) => res.data?.error || res.errorMessage;

    /** 一覧を見せて確定されたら入れる。戻り値は確定されたか（変える項目が無ければ true）。 */
    async function review(input, options) {
      const left = watchLeave();
      // 接続の選択肢が揃ってから検証する。離脱後の復元は行わない。
      if (Object.prototype.hasOwnProperty.call(input, 'llm_connection')) {
        const ready = byId('cfgLlmConnection')?.llmReady;
        if (ready) await ready;
        if (left()) return false;
      }
      if (Object.prototype.hasOwnProperty.call(input, 'test_value_profile')) {
        const tvReady = byId('cfgTestValueProfile')?.testValuesReady;
        if (tvReady) await tvReady;
        if (left()) return false;
      }
      const mode = options.mode && options.mode !== env.getMode() ? options.mode : null;
      const { changes, rejected, notes } = plan(input);
      // 他の LLM 欄の復元が選択を画面指定へ戻しても、明示された同じ選択を保つ。
      const retainedConnection = input.llm_connection && input.llm_connection === byId('cfgLlmConnection')?.value
        ? input.llm_connection : null;
      (options.extraRejected || []).forEach((item) => rejected.push(item));
      const skipped = rejected.map((r) => `反映しない: ${r.label} — ${r.reason}`);
      let warnings = [];
      let scopeError = '';
      if (changes.length) {
        const res = await client.post('/api/v1/scan/check', { config: candidate(changes) });
        if (left()) return false;
        if (!res.ok || !Array.isArray(res.data?.warnings)) {
          fail(`危険な設定かを確認できないため、反映しませんでした: ${reason(res)}`);
          report(skipped);
          return false;
        }
        warnings = res.data.warnings;
        scopeError = res.data.scope_error || '';
      }
      const risky = new Map(warnings.map((w) => [w.key, w.reason]));
      const dangerous = new Set(changes.filter((c) => risky.has(requestName(c.key))));
      const extra = [...(options.messages || []), ...notes];
      if (!changes.length && !mode) {
        report([...extra, '反映する変更はありません。', ...skipped]);
        return true;
      }
      const items = [];
      if (mode) items.push({ text: `実行モード: ${env.getMode()} → ${mode}`, strong: true });
      changes.forEach((c) => {
        const added = SCOPE_KEYS.includes(c.key)
          ? lines(c.to, /\n/).filter((line) => !lines(c.from, /\n/).includes(line)) : [];
        const risk = dangerous.has(c)
          ? `【危険な側への変更${options.allowDangerous ? '' : '。反映しません'}: ${risky.get(requestName(c.key))}】` : '';
        items.push({
          text: `${risk}${added.length ? '【訪問・攻撃の対象が増えます】' : ''}${c.label}: ${display(c.key, c.from)} → ${display(c.key, c.to)}`,
          strong: Boolean(risk || added.length),
        });
      });
      items.push(...skipped);
      reviewing = true;
      const answer = await global.VulixConfirmDialog.confirm({
        document: doc,
        title: options.title,
        body: [scopeError ? `サーバーの許可範囲の外です。このままでは開始できません: ${safeError(scopeError)}` : '', ...extra],
        items,
        checkbox: dangerous.size && options.allowDangerous ? `危険な側への変更（${dangerous.size} 件）も反映する` : '',
        confirmLabel: '反映する',
      });
      reviewing = false;
      if (left()) return false;
      if (!answer) {
        report(['取り消しました。何も変えていません。']);
        return false;
      }
      const withDangerous = Boolean(answer.checked);
      if (mode) env.applyMode(mode);
      const applied = changes.filter((c) => withDangerous || !dangerous.has(c));
      applied.filter((c) => c.key !== 'llm_connection').forEach((c) => write(c.key, c.to));
      applied.filter((c) => c.key === 'llm_connection').forEach((c) => write(c.key, c.to));
      if (retainedConnection) write('llm_connection', retainedConnection);
      env.applyMode(env.getMode());
      report([
        `${applied.length} 件を反映しました。`, ...extra,
        ...(withDangerous ? [] : [...dangerous].map((c) => `反映しない: ${c.label} — 危険な側への変更`)),
        ...skipped,
      ]);
      if (scopeError) fail(`サーバーの許可範囲の外です: ${scopeError}`);
      return true;
    }

    // ─── 書き出し・読み込み ──────────────────────────────
    function exportData() {
      const mode = env.getMode();
      const out = { _meta: { tool: 'WScan', kind: KIND, version: 1, exported_at: new Date().toISOString(), mode } };
      const toggles = {};
      const omitted = [];
      let testValueOmitted = false;
      byKey.forEach((field, key) => {
        if (TEST_VALUE_KEYS.has(key)) {
          testValueOmitted = true;
          return;
        }
        if (IGNORED.has(key) || SECRET_KEYS.has(key) || !present(key)) return;
        if (control(key)?.dataset.envLocked === 'true') return;
        let value = read(key);
        if (key.startsWith('toggles.')) {
          toggles[key.slice(8)] = value;
          return;
        }
        if (URL_KEYS.has(key)) {
          value = cleanUrlField(key, value);
          if (value === null) {
            omitted.push(key);
            return;
          }
        }
        if (key === 'flows') {
          value = value.map((flow) => ({
            name: flow.name,
            steps: flow.steps.map((step) => {
              const clean = { ...step };
              if (step.action === 'navigate') clean.url = clean.target = cleanUrlField('url', step.url || '') || '';
              if (clean.value && !plainValue(step)) {
                delete clean.value;
                omitted.push(`フロー「${flow.name}」の ${step.selector || step.field || step.action} の入力値`);
              }
              return clean;
            }),
          }));
        }
        out[key] = value;
      });
      const choice = byId('cfgLlmConnection')?.value;
      // 画面の選択状態は接続 ID と分けて記録し、検査要求には送らない。
      if (choice === 'saved' || choice === 'legacy') out._meta.llm_selection = choice;
      if (choice && choice !== 'legacy') {
        Object.keys(LLM_FIELDS).concat(['role_models', 'agent_model', 'agent_ollama_url', 'hybrid_llm', 'hybrid_model',
          'hybrid_ollama_url', 'llm_send_policy', 'allow_external_llm', 'allowed_llm_endpoints']).forEach((key) => delete out[key]);
        if (choice === 'saved') delete out.llm_connection;
        else out.llm_connection = choice;
      } else delete out.llm_connection;
      out.toggles = toggles;
      if (testValueOmitted || present('test_value_profile') || present('test_value')) {
        omitted.push('正常入力値（test_values / test_value_profile / test_value — Settings > 正常入力値の専用書き出しを使用してください）');
      }
      return { data: out, omitted };
    }

    function exportFile() {
      fail('');
      const { data, omitted } = exportData();
      const view = doc.defaultView || global;
      const link = make('a');
      link.href = view.URL.createObjectURL(new view.Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
      link.download = `scan-config-${data._meta.exported_at.replace(/\D/g, '').slice(0, 14)}.json`;
      doc.body.appendChild(link);
      link.click();
      link.remove();
      view.setTimeout(() => view.URL.revokeObjectURL(link.href), 0);
      report([
        '設定を書き出しました。秘密は含まれません（パスワード、Cookie、ヘッダ、アカウントなどは入力し直してください）。',
        omitted.length ? `秘密の可能性があるため書き出していません: ${omitted.join('、')}` : '',
      ]);
    }

    async function importFile(file) {
      if (file.size > MAX_FILE_BYTES) return fail('設定ファイルは 1 MB までです。');
      const left = watchLeave();
      let data;
      try {
        data = JSON.parse(await file.text());
      } catch (_) {
        return left() ? undefined : fail('JSON として読めないファイルです。');
      }
      if (left()) return undefined;
      if (!isObject(data)) return fail('設定ファイルの中身がオブジェクトではありません。');
      if (data._meta?.kind !== KIND) return fail('Vulix の検査設定ファイルではありません（種類が違います）。');
      if (data._meta.version !== 1) return fail('この版の設定ファイルは読み込めません。');
      const mode = ['normal', 'agent', 'hybrid'].includes(data._meta.mode) ? data._meta.mode
        : (data.hybrid_mode ? 'hybrid' : (data.agent_mode ? 'agent' : null));
      if (['saved', 'legacy'].includes(data._meta.llm_selection)) data.llm_connection = data._meta.llm_selection;
      const hasAnyTvKey = ['test_values', 'test_value_profile', 'test_value']
        .some((k) => Object.prototype.hasOwnProperty.call(data, k));
      const messages = hasAnyTvKey
        ? []
        : ['正常入力値（test_values / test_value_profile / test_value）はファイルに含まれないため、現在の選択を維持します。'];
      return review(data, { title: '設定の読み込み', mode, allowDangerous: true, messages });
    }

    // ─── 文章からの自動設定 ──────────────────────────────
    function llmSelection() {
      const config = {};
      Object.entries(LLM_FIELDS).forEach(([key, name]) => {
        const node = control(key);
        if (node && touched.has(node.id) && node.value.trim()) config[name] = node.value.trim();
      });
      const roles = Object.fromEntries(ROLES.filter((r) => touched.has(roleInput(r)?.id) && roleInput(r).value.trim())
        .map((r) => [r, roleInput(r).value.trim()]));
      if (Object.keys(roles).length) config.role_models = roles;
      return Object.keys(config).length ? config : null;
    }

    async function autoConfig() {
      const text = description.value.trim();
      if (!text) return fail('設定の説明を入力してください。');
      report(['設定の案を作っています…']);
      const llm = llmSelection();
      const left = watchLeave();
      const res = await client.post('/api/auto-config', { description: text, ...(llm ? { llm_config: llm } : {}) });
      if (left()) return undefined;
      if (!res.ok || !isObject(res.data)) {
        report([]);
        settingsLink.hidden = res.status !== 400 && res.status !== 409;
        return fail(`設定の案を作れませんでした: ${reason(res)}`);
      }
      const data = res.data;
      const input = {};
      AUTO_KEYS.forEach((key) => {
        const value = data[key];
        if (value === undefined || value === null) return;
        if (key === 'checks' && Array.isArray(value) && !value.length) return;
        // 除外は足すだけで、今ある除外は外さない。
        if (key.startsWith('exclude_') && Array.isArray(value)) {
          const separator = key === 'exclude_urls' ? /\n/ : /,/;
          const current = present(key) ? lines(read(key), separator) : [];
          input[key] = [...new Set([...current, ...value])];
          return;
        }
        input[key] = value;
      });
      const messages = [data.notes, ...(Array.isArray(data.warnings) ? data.warnings : []), data.privacy_notice]
        .flat().filter((m) => typeof m === 'string' && m).map(safeError);
      return review(input, { title: '自動設定の確認', messages, allowDangerous: false });
    }

    // ─── 中断した検査の再開 ──────────────────────────────
    function setTestValuesFrozen(summary) {
      const profNode = byId('cfgTestValueProfile');
      const ovNode = byId('cfgTestValueOverrides');
      const noteNode = byId('cfgTestValueResumeNote');
      const frozen = Boolean(summary);
      [profNode, ovNode].forEach((node) => {
        if (!node) return;
        if (frozen) {
          node.dataset.resumeFrozen = 'true';
          node.disabled = true;
          node.setAttribute?.('aria-disabled', 'true');
        } else {
          delete node.dataset.resumeFrozen;
          node.disabled = node.dataset?.envLocked === 'true';
          if (!node.disabled) node.removeAttribute?.('aria-disabled');
        }
      });
      if (noteNode) {
        if (frozen) {
          const profLabel = summary.legacy
            ? '旧チェックポイント（正常入力値スナップショットなし・従来の動作）'
            : (summary.active_profile
              ? `${summary.active_profile_name ? `${summary.active_profile_name} ` : ''}[${summary.active_profile}]`
              : 'プロファイルなし（全体規則と既定値）');
          noteNode.textContent = `再開スナップショット固定（読み取り専用）: ${profLabel}`
            + (summary.legacy ? '' : ` · 規則 ${summary.rule_count || 0} 件 · 個別指定 ${summary.override_count || 0} 件。保存設定の変更や再読み込みの影響を受けません。`);
          noteNode.hidden = false;
        } else {
          noteNode.textContent = '';
          noteNode.hidden = true;
        }
      }
    }

    function releaseResume() {
      resume = null;
      setTestValuesFrozen(null);
      banner.hidden = true;
      banner.replaceChildren();
    }

    function showResume(info) {
      const phase = { prepare: '準備', discover: '巡回' }[resume.rerun];
      banner.replaceChildren(
        make('strong', phase ? `この検査の「${phase}」をやり直す: ${resume.id}` : `この検査の続きから: ${resume.id}`),
        make('p', phase ? '前の検査の記録は変えません。結果は新しい検査として保存します。開始ボタンを押すまで何も送りません。'
          : `完了した ${info.completed_units} 単位は送り直しません。結果は新しい検査として保存します。`),
      );
      if (info.test_values_snapshot) {
        const snap = info.test_values_snapshot;
        const profDesc = snap.legacy
          ? '旧チェックポイント（正常入力値スナップショットなし）'
          : `開始時スナップショット固定（プロファイル: ${snap.active_profile ? `${snap.active_profile_name || ''} [${snap.active_profile}]` : 'なし'} / 規則 ${snap.rule_count || 0} 件 / 個別指定 ${snap.override_count || 0} 件）`;
        banner.append(make('p', `正常入力値（読み取り専用）: ${profDesc}`));
        setTestValuesFrozen(snap);
      } else {
        setTestValuesFrozen({ frozen: true, legacy: true });
      }
      if (info.needs_input?.length) {
        banner.append(make('p', `秘密などは保存していません。入力し直してください: ${info.needs_input.join(', ')}`));
      }
      if (info.needs_input?.includes('flows')) {
        banner.append(make('p', 'フローの入力値は戻していません。フローの欄で入力し直してください。'));
      }
      if (info.mode === 'hybrid') {
        const group = make('fieldset');
        group.append(make('legend', 'Hybrid の偵察'));
        [['hybrid', '偵察をやり直す（LLM の Agent が偵察を最初から行います）'],
          ['normal', '偵察せず通常スキャンで続ける（偵察でだけ見つかった URL の残りは検査しません）']].forEach(([mode, text]) => {
          const label = make('label');
          const radio = make('input');
          radio.type = 'radio';
          radio.name = 'setupResumeRecon';
          radio.value = mode;
          radio.addEventListener('change', () => {
            resume.reconChosen = true;
            env.applyMode(mode);
          });
          label.append(radio, make('span', text));
          group.append(label);
        });
        banner.append(group);
      }
      banner.append(button(phase ? 'やり直しを解除して新しい検査にする' : '再開を解除して新しい検査にする', 'setupResumeRelease', () => {
        releaseResume();
        report(['再開を解除しました。開始すると新しい検査になります。']);
      }));
      banner.hidden = false;
    }

    async function loadResume(id, rerun = '') {
      releaseResume();
      const left = watchLeave();
      const res = await client.get(`/api/v1/scans/${encodeURIComponent(id)}/resume${rerun ? '?rerun=1' : ''}`);
      if (left()) return;
      const info = res.data;
      if (!res.ok || !info?.resumable) {
        fail(`この検査は再開できません: ${res.ok ? info?.reason : reason(res)}`);
        return;
      }
      const input = { ...(info.config || {}), checks: info.checks };
      const extraRejected = [];
      // 対象が伏せてある（秘密を含む）ときは戻さず、別の対象が入ったままにもしない。
      const target = input.url || info.target || '';
      if (MARK.test(target)) {
        input.url = '';
        extraRejected.push({ label: '対象 URL', reason: '秘密を含むため入力し直してください' });
      } else input.url = target;
      const accepted = await review(input, {
        title: rerun ? 'フェーズからのやり直し' : '中断した検査の再開',
        mode: info.mode,
        allowDangerous: true,
        extraRejected,
        messages: info.config ? [] : ['元の設定は保存されていません。対象と検査項目だけを戻します。'],
      });
      if (!accepted || left()) return;
      resume = { id, rerun, mode: info.mode, reconChosen: info.mode !== 'hybrid' };
      showResume(info);
      env.onResume?.();
    }

    // 利用者が画面で実際に触った LLM の欄だけを覚える（反映の処理が起こすイベントは数えない）。
    const remember = (event) => { if (event.isTrusted && event.target?.id) touched.add(event.target.id); };
    env.root.addEventListener('input', remember);
    env.root.addEventListener('change', remember);

    return {
      element,
      plan,
      startResume: (id, rerun) => (busy ? fail('別の処理中のため再開を始めていません。終わってから、もう一度「再開」を押してください。')
        : run(() => loadResume(id, rerun), () => (banner.hidden ? status : banner))),
      rerunPhase: () => resume?.rerun || '',
      /** 開始できない理由（無ければ空）。 */
      blockReason: () => (resume && !resume.reconChosen ? 'Hybrid の偵察をやり直すかを選んでください。' : ''),
      decorate: (payload) => {
        if (!resume) return payload;
        const next = { ...payload, resume_scan_id: resume.id };
        delete next.test_value_profile;
        delete next.test_value;
        delete next.test_values;
        return next;
      },
      scanAccepted: releaseResume,
      leave,
    };
  }

  global.VulixConfigTransfer = Object.freeze({ create, plainInput });
})(typeof window !== 'undefined' ? window : globalThis);
