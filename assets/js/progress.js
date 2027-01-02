const witchProgress = (() => {
  const {projects, inks, state} = JSON.parse(document.querySelector('#witchData').textContent);
  const site = document.querySelector('meta[name=kitty-site]').content;
  const legacyKey = `kitty-widget:${site}:hedgewitch`;
  const key = legacyKey + ':sync';
  const status = document.querySelector('#widgetSync');
  let token = document.querySelector('meta[name=csrf-token]').content;
  let timer, running, fallback, retry = 5000;
  function message(text) {
    if (status) status.textContent = text;
  }
  function read(name = key) {
    try { return JSON.parse(localStorage.getItem(name)); }
    catch { return null; }
  }
  function store(data) {
    try {
      localStorage.setItem(key, JSON.stringify(data));
      fallback = null;
    } catch {
      fallback = data;
      message('Browser storage unavailable. Progress may not be saved.');
    }
  }
  const current = () => fallback || read();
  const defaults = () => ({project: '', letters: 0, run: '', balance: 0, colors: 'Sage', owned: ['Sage'], art: 'The writing desk'});
  const project = name => projects.find(p => p.name === name);
  function initialise() {
    const saved = current();
    const old = read(legacyKey);
    if (saved) {
      if (!library.shell && !saved.batch && !saved.pending.length && state) {
        saved.state = state;
        store(saved);
      }
      return;
    }
    if (!old && !state) return;
    const data = fresh();
    if (old) {
      const legacy = defaults();
      const p = project(old.project);
      if (p) {
        legacy.project = p.name;
        legacy.run = crypto.randomUUID();
        if (Number.isSafeInteger(old.letters) && old.letters >= 0 && old.letters < p.words * 5) legacy.letters = old.letters;
      }
      if (Number.isSafeInteger(old.balance) && old.balance >= 0 && old.balance <= 2 ** 40) legacy.balance = old.balance;
      if (Array.isArray(old.owned)) legacy.owned = Object.keys(inks).filter(name => !inks[name] || old.owned.includes(name));
      if (legacy.owned.includes(old.colors)) legacy.colors = old.colors;
      if (['Moonrise', 'One Line'].includes(old.art)) legacy.art = old.art;
      if (!state) data.state = legacy;
      data.pending.push({kind: 'import', legacy});
    }
    store(data);
  }
  function fresh() {
    return {device: crypto.randomUUID(), sequence: 0, state: state || defaults(), pending: []};
  }

  // Project the unacknowledged actions over the latest account save. Only
  // counts, never editor contents, go into the queue.
  function apply(s, a) {
    if (a.kind === 'start' && a.previous === s.run) {
      return {...s, project: a.value, letters: 0, run: a.run};
    }
    if (a.kind === 'write' && s.run && a.run === s.run) {
      const letters = s.letters + a.letters;
      const p = project(s.project);
      if (letters < p.words * 5) return {...s, letters};
      return {...s, project: '', run: '', letters: 0, balance: s.balance + p.stars};
    }
    if (a.kind === 'art') return {...s, art: a.value};
    if (a.kind === 'ink') {
      if (s.owned.includes(a.value)) return {...s, colors: a.value};
      if (s.balance >= inks[a.value]) {
        return {...s, colors: a.value, owned: [...s.owned, a.value], balance: s.balance - inks[a.value]};
      }
    }
    return s;
  }
  function dispatch(action) {
    const data = current() || fresh();
    const before = data.state;
    if (action.kind === 'start') {
      action.previous = before.run;
      action.run = crypto.randomUUID();
    }
    if (action.kind === 'write') {
      if (!before.run) return before;
      action.run = before.run;
    }
    const last = data.pending.at(-1);
    if (action.kind === 'write' && last?.kind === 'write' && last.run === action.run) last.letters += action.letters;
    else data.pending.push(action);
    data.state = apply(before, action);
    store(data);
    if (!fallback) message('Saved on this device · Waiting to sync');
    if (action.kind !== 'write' || !data.state.run) sync();
    else if (!timer) timer = setTimeout(sync, 5000);
    return data.state;
  }
  async function request(data, batch) {
    const path = '/dashboard/hedgewitch?device=' + data.device;
    const response = await fetch(path, {
      method: batch ? 'POST' : 'GET', redirect: 'error', keepalive: !!batch,
      headers: {'X-Kitty-Site': site, 'X-CSRF-Token': token},
      body: batch ? new URLSearchParams({batch: JSON.stringify(batch)}) : undefined,
      signal: AbortSignal.timeout(12000)
    });
    if (!response.ok) {
      token = '';
      throw new Error('Progress sync unavailable');
    }
    const result = await response.json();
    token = result.csrf;
    return result;
  }
  async function send() {
    let data = current();
    if (!data || !navigator.onLine) return;
    if (!token && (data.batch || data.pending.length)) await request(data);
    data = current();
    // Freeze the exact batch before sending it. A lost response or closed
    // tab can retry the same sequence while new keystrokes stay separate.
    if (!data.batch && data.pending.length) {
      data.batch = {sequence: ++data.sequence, actions: data.pending.splice(0, 128)};
      store(data);
    }
    const result = await request(data, data.batch);
    const next = current();
    if (next?.device !== data.device || next.sequence !== data.sequence || next.sequence !== result.receipt) return;
    const imported = next.batch?.actions[0].kind === 'import';
    delete next.batch;
    const before = JSON.stringify(next.state);
    next.state = next.pending.reduce(apply, result.state || defaults());
    store(next);
    if (imported && !fallback) {
      try { localStorage.removeItem(legacyKey); } catch {}
    }
    if (JSON.stringify(next.state) !== before) window.dispatchEvent(new Event('kitty:progress'));
    retry = 5000;
    if (next.pending.length) {
      clearTimeout(timer);
      timer = setTimeout(sync, 1000);
    } else if (!fallback) message('Progress synced across your devices.');
  }
  function sync() {
    if (running) return running;
    clearTimeout(timer);
    timer = null;
    running = (navigator.locks ? navigator.locks.request(key, send) : send()).catch(() => {
      if (!fallback) message('Saved on this device · Waiting to sync');
      clearTimeout(timer);
      timer = setTimeout(sync, retry);
      retry = Math.min(60000, retry * 2);
    }).finally(() => { running = null; });
    return running;
  }
  function flush() {
    const data = current();
    if (data?.batch || data?.pending.length) {
      if (!fallback) message('Saved on this device · Waiting to sync');
      sync();
    }
  }
  function refresh() {
    if (!current()) store(fresh());
    sync();
  }
  initialise();
  flush();
  window.addEventListener('online', sync);
  window.addEventListener('pagehide', flush);
  document.addEventListener('visibilitychange', () => document.hidden ? flush() : sync());
  window.addEventListener('storage', e => {
    if (e.key === key) window.dispatchEvent(new Event('kitty:progress'));
  });
  return {projects, inks, dispatch, refresh, read: () => current()?.state || state || defaults()};
})();
