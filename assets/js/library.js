const library = (() => {
  const $ = selector => document.querySelector(selector);
  const meta = $('meta[name=kitty-site]');
  const shell = meta.hasAttribute('data-shell');
  const key = 'kitty-offline';
  let site = meta.content;
  const status = $('#offlineStatus');
  const toggle = $('#offlineToggle');
  const welcome = $('#offlineWelcome');
  const usage = $('#offlineUsage');
  const list = $('#localEntries');
  const pending = $('#pendingEntries');
  const notice = $('#libraryNotice');
  const reopen = $('#reopenDashboard');
  let unavailable;
  let supported = false;
  function message(text) {
    if (status) status.textContent = text;
    if (welcome?.open) {
      const output = welcome.querySelector('output');
      output.hidden = false;
      output.textContent = text;
    }
  }
  async function checkSpace() {
    const warning = $('#storageWarning');
    if (warning) warning.hidden = !(enabled && (await writingSpace()).low);
  }
  function libraryConnection(online) {
    if (!notice) return;
    notice.hidden = !online && !unavailable;
    notice.querySelector('span').textContent = online ? 'Back online.' : `${unavailable} needs a connection. You can keep writing here.`;
    reopen.hidden = !online;
    $('#connection').textContent = online ? 'On this device' : 'Offline';
  }
  let enabled = false, store, sync, running, timer;
  let editor, retry = 5000;
  const account = modeKey + ':';
  try {
    supported = window.isSecureContext && window.indexedDB && navigator.locks && 'serviceWorker' in navigator;
    const active = localStorage.getItem(key);
    if (!site && active?.startsWith(account)) site = active.slice(account.length);
    enabled = !!site && supported && active === account + site;
    if (!shell && active && active !== account + site) {
      localStorage.removeItem(key);
      caches.delete('kitty-device');
    }
  } catch { supported = false; }

  function connect() {
    store = writingStore(site);
    sync = store.startSync(row => {
      if (editor?.id === row.id) editor.saved(row);
    });
  }
  if (enabled) connect();
  const install = $('#installKitty');
  const standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone;
  if (standalone && $('#installHint')) $('#installHint').hidden = true;
  if (install && !standalone) window.addEventListener('beforeinstallprompt', e => {
    e.preventDefault();
    install.hidden = false;
    install.onclick = () => { e.prompt(); install.hidden = true; };
  });

  async function prepare(setup = false) {
    const registration = await navigator.serviceWorker.register('/dashboard-worker.js', {scope: '/dashboard'});
    const worker = registration.installing || registration.waiting;
    if (worker) {
      await new Promise((resolve, reject) => {
        worker.onstatechange = () => {
          if (worker.state === 'activated') resolve();
          if (worker.state === 'redundant') reject(new Error('Could not download the offline editor. Try again.'));
        };
      });
    }
    await navigator.serviceWorker.ready;
    const shells = await Promise.all(['/dashboard/offline', '/dashboard/offline/editor'].map(async path => {
      const response = await fetch(path, {redirect: 'error', signal: AbortSignal.timeout(12000)});
      if (!response.ok) throw new Error('Could not prepare the offline editor.');
      if (response.headers.get('X-Kitty-Site') !== site) throw new Error('Sign in again to prepare this library.');
      const html = await response.text();
      // Never replace a working offline shell if the release changed during
      // installation or its worker failed to finish precaching the new files.
      const script = html.match(/src="(\/assets\/[^/"]+\/js\/library\.js)"/)?.[1];
      if (!script || !await caches.match(script)) throw new Error('Could not download the offline editor. Try again.');
      return [path, new Response(html, {headers: {'Content-Type':'text/html; charset=utf-8', 'X-Kitty-Site': site}})];
    }));
    if (!setup && localStorage.getItem(key) !== account + site) return;
    const cache = await caches.open('kitty-device');
    for (const [path, response] of shells) await cache.put(path, response);
  }

  async function removeCopy() {
    await sync.locked(async () => {
      await store.clear();
      enabled = false;
      clearTimeout(timer);
      if (usage) usage.hidden = true;
      checkSpace();
      if (localStorage.getItem(key) === account + site) {
        localStorage.removeItem(key);
        await caches.delete('kitty-device');
      }
    });
  }

  async function changeOffline(button) {
    button.disabled = true;
    if (welcome) $('#welcomeLater').disabled = true;
    try {
      if (enabled) {
        if ((await store.summary()).some(row => row.dirty)) return message('Sync or review your local drafts before removing this copy.');
        if (!confirm('Remove downloaded writing from this browser profile? Your writing on the server and copies in other browsers will stay intact.')) return;
        await removeCopy();
        message('Offline copy removed.');
      } else {
        message('Downloading your writing…');
        connect();
        await store.ready;
        await prepare(true);
        // Record the opt-in before downloading batches so a closed tab or
        // interrupted connection can resume, and sign-out can clear the copy.
        localStorage.setItem(key, account + site);
        enabled = true;
        navigator.storage?.persist?.().catch(() => {});
        welcome?.close();
        if ($('#deviceLink')) $('#deviceLink').textContent = 'Offline writing';
        await refresh();
      }
    } catch (error) {
      if (!enabled && !localStorage.getItem(key)) await caches.delete('kitty-device');
      message(error instanceof TypeError ? 'Connect to the internet and try again.' : error.message);
    } finally {
      button.disabled = false;
      if (welcome) $('#welcomeLater').disabled = false;
      if (toggle) toggle.textContent = enabled ? 'Remove offline copy' : 'Enable offline writing';
    }
  }

  async function showRows(rows) {
    checkSpace();
    if (!status) return;
    const dirty = rows.filter(row => row.dirty);
    rows.sort((a, b) => b.updated - a.updated);
    if (list) {
      const filter = $('#filter');
      const type = $('#typeFilter');
      const render = () => {
        list.replaceChildren();
        const query = filter.value.trim().toLowerCase();
        for (const row of rows) {
          const d = row.data;
          if (type?.value && d.type !== type.value) continue;
          if (![d.title, d.tags, d.body, d.type].some(s => s?.toLowerCase().includes(query))) continue;
          const el = $('#localRow').content.cloneNode(true);
          const a = el.querySelector('a');
          a.href = '/dashboard/entry/' + row.id;
          a.textContent = d.title || 'Untitled';
          el.querySelector('.meta').textContent = [d.type, new Date(row.updated).toLocaleDateString(), d.tags].filter(Boolean).join(' · ');
          el.querySelector('.badge').textContent = row.conflict ? 'Needs review' : row.dirty ? 'Saved locally' : row.draft ? 'Draft' : 'Published';
          list.append(el);
        }
        $('#noEntries').hidden = !!list.childElementCount;
        $('#noEntries').textContent = query || type?.value ? 'No matching entries.' : 'Start your first entry. Your draft will sync when you reconnect.';
      };
      filter.oninput = render;
      if (type) type.onchange = render;
      render();
    }
    if (pending) {
      pending.replaceChildren();
      pending.hidden = !dirty.length;
      for (const row of dirty) {
        const link = document.createElement('a');
        link.href = '/dashboard/entry/new?draft=' + row.id;
        link.textContent = `${row.data.title || 'Untitled'} · ${row.conflict ? 'Needs review' : 'Saved locally'}`;
        pending.append(link);
      }
    }
    const count = dirty.length;
    if (!navigator.onLine) libraryConnection(false);
    if (dirty.some(row => row.conflict)) message('Changes need review.');
    else if (count) message(`${count} waiting to sync`);
    else if (store.downloading()) message(navigator.onLine ? 'Downloading your writing…' : 'Reconnect to finish downloading your writing.');
    else if (!navigator.onLine) message(store.partial() ? 'Recent entries only' : 'Writing on this device');
    else message(`${store.partial() ? 'Recent entries offline' : 'Available offline'} · ${rows.length} ${rows.length === 1 ? 'entry' : 'entries'}`);
    if (usage) {
      const bytes = await store.usage(rows);
      const size = bytes < MiB ? `${Math.ceil(bytes / 1024)} KB` : `${(bytes / MiB).toFixed(1)} MB`;
      usage.textContent = (bytes ? `Writing and photos use about ${size} in this browser.` : 'No writing or photos stored in this browser yet.') +
        (store.partial() ? ' Connect to see your full library.' : '');
      usage.hidden = !enabled;
    }
  }

  async function refresh() {
    if (!enabled || running) return running;
    clearTimeout(timer);
    running = (async () => {
      const rows = list ? await store.all() : await store.summary();
      await showRows(rows);
      if (!navigator.onLine) return;
      let failure;
      for (const row of rows) {
        if (!row.dirty || row.conflict || row.id === editor?.id) continue;
        try { await sync.push(row.id); }
        catch (error) { failure = error; if (error instanceof TypeError) break; }
      }
      if (editor) await editor.retry();
      if (!failure && !editor && enabled) await sync.pull();
      if (!enabled) return;
      if (!failure) libraryConnection(navigator.onLine);
      await showRows(list ? await store.all() : await store.summary());
      if (failure) throw failure;
      retry = 5000;
      if (pending && rows.some(row => row.dirty) && pending.hidden) location.reload();
    })().catch(error => {
      const disconnected = error instanceof TypeError || error.name === 'TimeoutError';
      if (disconnected) {
        libraryConnection(false);
        message(store.downloading() ? 'Download paused · Will resume automatically' :
          store.partial() ? 'Recent entries only · Waiting for connection' : 'Waiting for connection');
      } else message(error.message);
      timer = setTimeout(refresh, retry);
      retry = Math.min(60000, retry * 2);
    }).finally(() => { running = null; });
    return running;
  }

  if (list) {
    if (!['/dashboard', '/dashboard/', '/dashboard/offline'].includes(location.pathname)) {
      const page = {'/dashboard/history': 'History', '/dashboard/settings': 'Settings'}[location.pathname];
      unavailable = page || 'This page';
      if (page) {
        reopen.href = location.href;
        reopen.textContent = `Open ${page}`;
      }
      history.replaceState(null, '', '/dashboard');
    }
    libraryConnection(false);
    $('#offlineType').onchange = e => { $('#newOffline').href = '/dashboard/entry/new?type=' + encodeURIComponent(e.target.value); };
    if (!enabled) message('This offline library is unavailable. Reconnect to open Kitty.');
  }
  if (toggle) {
    toggle.textContent = enabled ? 'Remove offline copy' : 'Enable offline writing';
    toggle.disabled = !supported;
    if (!supported) message('Offline writing needs a secure connection and browser storage.');
    toggle.onclick = () => changeOffline(toggle);
  }
  if (welcome && supported && standalone) {
    const seen = 'kitty-welcome:' + site;
    if (!enabled && !localStorage.getItem(seen)) {
      $('#welcomeEnable').onclick = e => changeOffline(e.currentTarget);
      $('#welcomeLater').onclick = () => welcome.close();
      welcome.oncancel = e => { if ($('#welcomeEnable').disabled) e.preventDefault(); };
      welcome.showModal();
    }
    localStorage.setItem(seen, '1');
  }
  if (enabled && $('#deviceLink')) $('#deviceLink').textContent = 'Offline writing';
  if (enabled && !$('#writer')) refresh();
  if (enabled && !shell && (toggle || pending)) sync.locked(() => prepare()).catch(() => {});
  window.addEventListener('online', refresh);
  window.addEventListener('offline', refresh);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  window.addEventListener('storage', e => {
    if (enabled && (e.key === key || e.key === null) && e.newValue !== account + site) {
      enabled = false;
      location.replace('/dashboard');
    }
  });
  for (const form of document.querySelectorAll('form[action="/logout"], form[action="/dashboard/delete-account"]')) {
    form.addEventListener('submit', async e => {
      // Another tab may have enabled offline writing since this page opened.
      if (!enabled && supported && site && localStorage.getItem(key) === account + site) {
        connect();
        enabled = true;
      }
      if (!enabled) return;
      e.preventDefault();
      if (!navigator.onLine) return alert('Reconnect before signing out.');
      try {
        await removeCopy();
        form.submit();
      } catch (error) { alert(error.message); }
    });
  }
  return {
    get enabled() { return enabled; },
    get store() { return store; },
    get sync() { return sync; },
    shell, checkSpace,
    watch(active) { editor = active; refresh(); }
  };
})();
