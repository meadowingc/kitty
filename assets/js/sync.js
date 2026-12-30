// Return overlapping edits to the writer. Never guess which version to keep.
function mergeDraft(base, local, remote) {
  const data = {};
  const conflicts = [];
  for (const key of new Set([...Object.keys(base), ...Object.keys(local), ...Object.keys(remote)])) {
    const before = base[key] || '', mine = local[key] || '', theirs = remote[key] || '';
    let value;
    if (mine === theirs || theirs === before) value = mine;
    else if (mine === before) value = theirs;
    else if (key === 'body') value = mergeLines(before, mine, theirs);
    if (value === undefined) {
      conflicts.push(key);
      value = mine;
    }
    if (value || !['unlisted', 'discover'].includes(key)) data[key] = value;
  }
  // A type switch can invalidate fields edited independently on another device.
  if (local.type !== remote.type && Object.keys(data).some(key => key.startsWith('field_') && !key.startsWith(`field_${data.type}_`) && data[key])) {
    conflicts.push('type');
  }
  return {data, conflicts};
}

function mergeLines(before, mine, theirs) {
  const lines = before.split('\n');
  function change(text) {
    const next = text.split('\n');
    let from = 0, end = lines.length, stop = next.length;
    while (from < end && from < stop && lines[from] === next[from]) from++;
    while (end > from && stop > from && lines[end - 1] === next[stop - 1]) { end--; stop--; }
    return {from, end, replacement: next.slice(from, stop)};
  }
  const [a, b] = [change(mine), change(theirs)].sort((x, y) => x.from - y.from);
  if (a.end > b.from || a.from === b.from) return;
  return [...lines.slice(0, a.from), ...a.replacement, ...lines.slice(a.end, b.from),
    ...b.replacement, ...lines.slice(b.end)].join('\n');
}

const MiB = 1024 * 1024;
const encoder = new TextEncoder();
const entryBytes = row => encoder.encode(JSON.stringify(row)).length;

function draftPhotos(data) {
  const ids = new Set();
  for (const [key, value] of Object.entries(data)) {
    if (key !== 'body' && key !== 'image' && !key.startsWith('field_')) continue;
    for (const [, id] of value.matchAll(/(?:^|[\s("'<=])\/media\/([0-9a-f-]{36})\.webp/g)) ids.add(id);
  }
  return ids;
}

async function writingSpace() {
  let estimate;
  try { estimate = await navigator.storage?.estimate?.(); } catch {}
  if (!Number.isFinite(estimate?.quota) || !Number.isFinite(estimate.usage)) return {available: Infinity, low: false};
  // Leave room for typing, conflict copies and the next editor update.
  const reserve = Math.min(8 * MiB, estimate.quota / 10);
  const free = estimate.quota - estimate.usage;
  return {available: free - reserve, low: free <= reserve * 2};
}

function writingStore(site) {
  const opened = new Promise((resolve, reject) => {
    const request = indexedDB.open('kitty-writing-' + site, 2);
    request.onupgradeneeded = event => {
      if (!event.oldVersion) {
        request.result.createObjectStore('entries', {keyPath: 'id'});
        request.result.createObjectStore('images', {keyPath: 'id'});
      }
      request.result.createObjectStore('photos', {keyPath: 'id'}).createIndex('used', 'used');
    };
    request.onsuccess = () => {
      request.result.onversionchange = () => request.result.close();
      resolve(request.result);
    };
    request.onblocked = () => reject(new Error('Close other Kitty tabs and reopen to update offline writing.'));
    request.onerror = () => reject(request.error);
  });

  async function transaction(name, mode, fn, extra = []) {
    const db = await opened;
    return new Promise((resolve, reject) => {
      const tx = db.transaction([name, ...extra], mode);
      const result = fn(tx.objectStore(name));
      tx.oncomplete = () => resolve(result?.result);
      tx.onabort = () => reject(tx.error || new Error('Writing storage unavailable'));
    });
  }

  function startSync(notify) {
    let token = document.querySelector('meta[name=csrf-token]').content;
    function headers() {
      return {'X-Kitty-Site': site, 'X-CSRF-Token': token};
    }
    async function request(path, body, extra = {}) {
      const response = await fetch('/dashboard/' + path, {
        method: body ? 'POST' : 'GET', body, headers: {...headers(), ...extra}, redirect: 'manual',
        signal: AbortSignal.timeout(body instanceof FormData ? 30000 : 12000)
      });
      if (response.type === 'opaqueredirect' || [401, 403].includes(response.status)) {
        token = '';
        throw new Error('Sign in again to sync this library.');
      }
      if (response.status === 408 || response.status === 429 || response.status >= 500) throw new TypeError('Server unavailable');
      return response;
    }
    async function download(ids = []) {
      const query = new URLSearchParams(ids.map(id => ['id', id]));
      const res = await request('library' + (ids.length ? '?' + query : ''));
      if (res.status === 409) throw new Error('Sign in to the original account to sync.');
      if (!res.ok) throw new Error('Could not download your writing.');
      const snapshot = await res.json();
      if (snapshot.site !== site) throw new Error('Sign in to the original account to sync.');
      token = snapshot.csrf;
      if ('media' in snapshot) {
        const active = new Set(snapshot.media);
        const removed = (await store.photoIDs()).filter(id => !active.has(id + '.webp'));
        if (removed.length) await store.removePhotos(removed);
      }
      return snapshot.entries;
    }
    async function upload(id, file) {
      const payload = new FormData();
      payload.append('image', file);
      const response = await request('media', payload, {'X-Kitty-Upload': id});
      if (!response.ok) throw new Error('Photo not uploaded. ' + await response.text());
    }
    async function saveDraft(id, version, data) {
      const body = new URLSearchParams({...data, action: 'save', version});
      const photos = draftPhotos(data);
      for (const key of photos) body.append('required_media', key + '.webp');
      const save = () => request('entry/' + id, body);
      const response = await save();
      if (response.status !== 422) return response;
      // Another device may have removed an image while this draft was offline.
      for (const name of (await response.json()).missingMedia) {
        const key = name.slice(0, -5);
        const file = photos.has(key) && ((await store.image(key))?.file || await store.photo(key));
        if (!file) throw new Error('A photo is missing. Replace it or remove its link to sync this draft.');
        await upload(key, file);
      }
      const retry = await save();
      if (retry.status === 422) throw new Error('A photo was removed during sync. Try saving again.');
      return retry;
    }
    async function syncOne(id) {
      const row = await store.read(id);
      if (!row?.dirty || row.conflict) return row;
      if (!token) await download([id]);
      const pending = [];
      for (const key of draftPhotos(row.data)) {
        const image = await store.image(key);
        if (!image) continue;
        await upload(key, image.file);
        pending.push(key);
      }
      let data = row.data;
      let response = await saveDraft(id, row.version, data);
      let saved;
      if (response.status === 409) {
        const remote = (await download([id]))[id];
        const merged = remote && mergeDraft(row.base, data, remote.data);
        if (!remote || merged.conflicts.length) {
          return store.update(id, current => current && {...current, conflict: {remote}});
        }
        data = merged.data;
        // A save can reach the server even when the response is lost.
        if (Object.keys(data).every(key => (remote.data[key] || '') === data[key]) &&
            Object.keys(remote.data).every(key => (data[key] || '') === remote.data[key])) {
          saved = {version: remote.version, wikiBindings: remote.bindings};
        } else {
          response = await saveDraft(id, remote.version, data);
        }
      }
      if (!saved) {
        if (!response.ok) throw new Error(await response.text() || 'Could not sync this draft.');
        saved = await response.json();
      }
      for (const key of pending) await store.removeImage(key);
      return store.update(id, current => {
        if (!current) return;
        const next = {...current, version: saved.version, bindings: saved.wikiBindings, unresolved: saved.unresolved};
        if (current.stamp === row.stamp) {
          return {...next, dirty: false, data, base: undefined};
        }
        // The user typed again while this request was in flight. Rebase only
        // those new edits, not the original changes that were just accepted.
        const merged = mergeDraft(row.data, current.data, data);
        if (merged.conflicts.length) return {...next, base: row.data, conflict: {remote: {id, version: saved.version, data}}};
        return {...next, base: data, data: merged.data};
      });
    }
    function locked(fn) {
      return navigator.locks.request('kitty-sync-' + site, fn);
    }
    async function push(id) {
      const row = await locked(() => syncOne(id));
      if (row) notify(row);
      return row;
    }
    async function pull() {
      return locked(async () => refresh(await download(), download));
    }
    return {push, pull, headers, locked};
  }
  const read = (id, name = 'entries') => transaction(name, 'readonly', store => store.get(id));
  const all = (name = 'entries') => transaction(name, 'readonly', store => store.getAll());
  const quota = error => error.name === 'QuotaExceededError';
  const coverageKey = 'kitty-coverage:' + site;

  // Keep scans inside the caller's transaction without loading every body at once.
  function scanEntries(entries, visit, done, range) {
    const request = entries.getAll(range, 128);
    request.onsuccess = () => {
      const rows = request.result;
      rows.forEach(visit);
      if (rows.length === 128) scanEntries(entries, visit, done, IDBKeyRange.lowerBound(rows.at(-1).id, true));
      else done?.();
    };
  }
  async function summary() {
    const rows = [];
    await transaction('entries', 'readonly', entries => scanEntries(entries, row => {
      const {id, updated, version, dirty, conflict, data} = row;
      rows.push({id, updated, version, dirty, conflict: !!conflict,
        data: {title: data.title, path: data.path, aliases: data.aliases}, bytes: entryBytes(row)});
    }));
    return rows;
  }

  // Check drafts and delete photos in one transaction, including when another
  // tab is editing or the service worker is making room for a new thumbnail.
  async function trimPhotos(limit, photo, removed) {
    let freed = 0;
    await transaction('photos', 'readwrite', photos => {
      const request = photos.index('used').getAll();
      request.onsuccess = () => {
        const rows = request.result.filter(row => row.id !== photo?.id && (!removed || removed.has(row.id)));
        let bytes = rows.reduce((sum, row) => sum + row.file.size, photo?.file.size || 0);
        if (bytes <= limit) {
          if (photo) photos.put(photo);
          return;
        }
        const keep = new Set();
        scanEntries(photos.transaction.objectStore('entries'), row => {
          if (row.dirty) for (const id of draftPhotos(row.data)) keep.add(id);
        }, () => {
          for (const row of rows) {
            if (bytes <= limit) break;
            if (keep.has(row.id)) continue;
            photos.delete(row.id);
            freed += row.file.size;
            bytes -= row.file.size;
          }
          if (photo && bytes <= limit) photos.put(photo);
        });
      };
    }, ['entries']);
    return freed;
  }
  async function photoBytes() {
    return (await all('photos')).reduce((sum, row) => sum + row.file.size, 0);
  }
  async function cachePhoto(id, file) {
    const {available} = await writingSpace();
    const bytes = await photoBytes();
    const limit = Math.min(32 * MiB, (bytes + available) / 4);
    if (file.size <= limit) await trimPhotos(limit, {id, file, used: Date.now()});
  }
  async function photo(id) {
    let file;
    await transaction('photos', 'readwrite', photos => {
      const request = photos.get(id);
      request.onsuccess = () => {
        if (!request.result) return;
        file = request.result.file;
        photos.put({id, file, used: Date.now()});
      };
    }).catch(error => { if (!file || !quota(error)) throw error; });
    return file;
  }
  async function usage(rows) {
    let bytes = rows.reduce((sum, row) => sum + row.bytes, 0);
    for (const name of ['images', 'photos']) {
      for (const row of await all(name)) bytes += row.file.size;
    }
    return bytes;
  }

  // Recheck inside the write transaction: a draft may have changed since
  // the download or the storage estimate began.
  function prune(ids) {
    return transaction('entries', 'readwrite', entries => {
      for (const id of ids) {
        const request = entries.get(id);
        request.onsuccess = () => {
          if (request.result && !request.result.dirty) entries.delete(id);
        };
      }
    });
  }
  async function makeRoom(bytes, keep) {
    const photos = await photoBytes();
    if (photos) bytes -= await trimPhotos(Math.max(0, photos - bytes));
    if (bytes <= 0) return;
    const rows = (await summary()).filter(row => !row.dirty && row.id !== keep).sort((a, b) => a.updated - b.updated);
    const discard = [];
    for (const row of rows) {
      if (bytes <= 0) break;
      discard.push(row.id);
      bytes -= row.bytes;
    }
    if (discard.length) {
      await prune(discard);
      localStorage.setItem(coverageKey, 'partial');
    }
  }
  async function protect(write, keep) {
    try { return await write(); }
    catch (error) {
      if (!quota(error)) throw error;
      await makeRoom(MiB, keep);
      return write();
    }
  }
  async function update(id, fn) {
    let result;
    await protect(() => transaction('entries', 'readwrite', store => {
      const request = store.get(id);
      request.onsuccess = () => {
        result = fn(request.result);
        if (result) store.put(result);
      };
    }), id);
    return result;
  }

  // Quota estimates are advisory. If a browser rejects a batch, try its
  // newest half first, down to individual entries, without losing prior batches.
  async function cacheEntries(rows) {
    try {
      await transaction('entries', 'readwrite', entries => {
        for (const row of rows) {
          const request = entries.get(row.id);
          request.onsuccess = () => {
            const current = request.result;
            if (!current?.dirty && (!current || current.version < row.version)) entries.put(row);
          };
        }
      });
      return true;
    } catch (error) {
      if (!quota(error)) throw error;
      if (rows.length <= 1) return false;
      const mid = Math.ceil(rows.length / 2);
      return await cacheEntries(rows.slice(0, mid)) && cacheEntries(rows.slice(mid));
    }
  }
  async function refresh(index, download) {
    const local = new Map((await summary()).map(row => [row.id, row]));
    const clean = [...local.values()].filter(row => !row.dirty);
    const {available} = await writingSpace();
    let budget = clean.reduce((sum, row) => sum + row.bytes, available * .8);
    const photos = await photoBytes();
    for (const row of clean) {
      if (index[row.id]?.version === row.version) index[row.id].bytes = row.bytes;
    }
    const needed = Object.entries(index).reduce((n, [id, item]) => n + (local.get(id)?.dirty ? 0 : item.bytes), 0);
    if (needed > budget && photos) {
      const reclaim = Math.min(photos, Math.ceil((needed - budget) / .8));
      budget += (await trimPhotos(photos - reclaim)) * .8;
    }
    const selected = new Set();
    const batches = [];
    let size = 0;
    let partial = false;
    for (const [id, item] of Object.entries(index).sort((a, b) => b[1].updated - a[1].updated)) {
      const row = local.get(id);
      if (row?.dirty) continue;
      if (item.bytes > budget) { partial = true; continue; }
      budget -= item.bytes;
      selected.add(id);
      if (row?.version >= item.version) continue;
      if (!batches.length || batches.at(-1).length === 64 || size + item.bytes > MiB) {
        batches.push([]);
        size = 0;
      }
      batches.at(-1).push(id);
      size += item.bytes;
    }
    if (batches.length) localStorage.setItem(coverageKey, 'downloading');
    await prune(clean.filter(row => !selected.has(row.id)).map(row => row.id));
    for (const ids of batches) {
      const rows = await download(ids);
      if (!await cacheEntries(ids.map(id => rows[id]).filter(Boolean))) {
        partial = true;
        break;
      }
    }
    localStorage.setItem(coverageKey, partial ? 'partial' : 'full');
  }
  async function clear() {
    const db = await opened;
    await new Promise((resolve, reject) => {
      const tx = db.transaction(['entries', 'images', 'photos'], 'readwrite');
      const entries = tx.objectStore('entries');
      const request = entries.openCursor();
      request.onsuccess = () => {
        const cursor = request.result;
        if (cursor?.value.dirty) return tx.abort();
        if (cursor) return cursor.continue();
        entries.clear();
        tx.objectStore('images').clear();
        tx.objectStore('photos').clear();
      };
      tx.oncomplete = resolve;
      tx.onabort = () => reject(tx.error || new Error('Sync or review the drafts on this device first.'));
    });
    localStorage.removeItem(coverageKey);
  }
  function resolve(row, result, copy) {
    return protect(() => transaction('entries', 'readwrite', store => {
      const request = store.get(row.id);
      request.onsuccess = () => {
        if (request.result?.stamp !== row.stamp) return store.transaction.abort();
        if (result) store.put(result);
        else store.delete(row.id);
        if (copy) store.add(copy);
      };
    }), row.id);
  }
  const store = {
    ready: opened,
    read, all, summary, update, cacheEntries, clear, resolve, startSync, usage, photo, cachePhoto,
    partial: () => localStorage.getItem(coverageKey) === 'partial',
    downloading: () => !['full', 'partial'].includes(localStorage.getItem(coverageKey)),
    photoIDs: () => transaction('photos', 'readonly', store => store.index('used').getAllKeys()),
    removePhotos: ids => trimPhotos(0, null, new Set(ids)),
    image: id => read(id, 'images'),
    async addImage(row) {
      const {available} = await writingSpace();
      if (row.file.size > available) {
        await makeRoom(row.file.size - available);
        if (row.file.size > (await writingSpace()).available) throw new Error('Storage full');
      }
      await protect(() => transaction('images', 'readwrite', store => store.put(row)));
    },
    removeImage: id => transaction('images', 'readwrite', store => store.delete(id))
  };
  return store;
}
