window.editorReady = (async () => {
  const $ = selector => document.querySelector(selector);
  const form = $('#writer');
  const status = $('#status');
  const body = $('#body');
  const title = $('#title');
  const publish = $('[data-action="publish"]');
  const details = $('#details');
  const images = $('#images');
  const device = library.enabled;
  const params = new URLSearchParams(location.search);
  if (library.shell) {
    const path = location.pathname.split('/').pop();
    const draft = params.get('draft');
    form.dataset.id = path === 'new' ? (/^[0-9a-f-]{36}$/.test(draft) ? draft : crypto.randomUUID()) : path;
    const type = params.get('type') || 'post';
    if (Array.from(form.elements.type.options).some(option => option.value === type)) form.elements.type.value = type;
  }
  const id = form.dataset.id;
  const endpoint = `/dashboard/entry/${id}`;
  const key = `kitty:${form.dataset.site}:${id}`;
  const token = $('meta[name="csrf-token"]').content;
  let version = Number(form.dataset.version);
  let baseVersion = version;
  let dirty = false;
  let pending;
  let timer;
  let conflict = false;
  let busy = false;
  let connected = !library.shell && navigator.onLine;
  let base, stamp, displayed, review, writing, storageError;
  let retryDelay = 5000;
  let spaceCheck;

  function report(message, error = false) {
    status.textContent = error ? (dirty ? 'Not saved' : 'Action failed') : message;
    for (const alert of [$('#writerError'), $('#detailsError')]) {
      alert.hidden = !error;
      alert.textContent = error ? message : '';
    }
    if (error) $(details.open ? '#detailsError' : '#writerError').scrollIntoView({block:'nearest'});
  }

  function fields() {
    return Object.fromEntries(new FormData(form));
  }

  function fill(data) {
    for (const el of form.elements) {
      if (!el.name) continue;
      if (el.type === 'checkbox') el.checked = el.name in data;
      else if (el.value !== (data[el.name] || '')) el.value = data[el.name] || '';
    }
    updateFields();
  }

  function remember() {
    if (device) {
      const previous = stamp;
      const before = displayed;
      stamp = crypto.randomUUID();
      displayed = fields();
      const edit = {id, stamp, data: displayed, updated: Date.now(), draft: true, dirty: true};
      if (recovered && conflict) edit.conflict = {remote: {id, version, data: base}};
      if (status.textContent !== 'Saved locally') report('Saving…');
      writing = library.store.update(id, current => {
        if (current?.dirty && current.stamp !== previous) return;
        if (!previous || current?.stamp !== previous) return {...current, ...edit, version, base};
        const next = {...current, ...edit, base: current.base || current.data};
        // A background tab can sync this stamp and merge remote edits that
        // aren't on screen yet. Apply only what changed since our last input.
        if (!next.conflict && current.version !== version) {
          const merged = mergeDraft(before, edit.data, current.data);
          if (merged.conflicts.length) {
            next.conflict = {remote: {id, version: current.version, data: next.base}};
            next.base = before;
          } else next.data = merged.data;
        }
        return next;
      }).then(row => {
        if (!row) throw new Error('This draft is open in another tab. Copy your changes before leaving.');
        if (stamp !== edit.stamp) return;
        storageError = null;
        if (recovered) {
          try { localStorage.removeItem(key); } catch {}
          recovered = false;
        }
        if (row.conflict && !conflict) {
          conflict = true;
          connection();
        }
        report(row.conflict ? 'Needs review' : 'Saved locally');
        clearTimeout(spaceCheck);
        spaceCheck = setTimeout(library.checkSpace, 1500);
      }).catch(error => {
        storageError = error;
        report('Cannot save on this device. ' + error.message, true);
      }).finally(() => { if (stamp === edit.stamp) writing = null; });
      return;
    }
    try {
      localStorage.setItem(key, JSON.stringify({version: baseVersion, data: fields()}));
    } catch {
      report('Local recovery unavailable', true);
    }
  }

  function updateFields() {
    const type = form.elements.type;
    for (const panel of form.querySelectorAll('[data-fields]')) {
      if (panel.hidden && panel.dataset.fields === type.value) panel.open = true;
      panel.hidden = panel.dataset.fields !== type.value;
      for (const input of panel.querySelectorAll('input')) input.disabled = panel.hidden;
    }
    const canShare = !form.elements.unlisted.checked && type.selectedOptions[0]?.dataset.archive === 'true';
    form.elements.discover.disabled = !canShare;
    if (!canShare) form.elements.discover.checked = false;
  }

  function changed() {
    $('#pathExample').textContent = form.elements.path.value.replace(/^\/+/, '') || '…';
    updateFields();
    if (!version && !dirty && !recovered && Object.entries(fields()).every(([key, value]) => value === base[key])) return;
    publish.disabled = device && (!connected || library.shell || conflict);
    $('#reopenEntry').hidden = true;
    $('#draft').hidden = false;
    if (!version) history.replaceState(null, '', `/dashboard/entry/new?draft=${id}`);
    dirty = true;
    remember();
    if (conflict) return;
    if (!device) report('Unsaved');
    clearTimeout(timer);
    timer = setTimeout(() => run('save'), 1200);
  }

  async function send(action, extra = {}) {
    const payload = new URLSearchParams({...extra, action, version});
    const response = await fetch(endpoint, {
      method: 'POST', body: payload, headers: device ? library.sync.headers() : {'X-CSRF-Token': token}, redirect: 'error'
    });
    if (response.status === 409) {
      // A failed publication action has no stored draft conflict to review.
      // Keep autosave running so the next edit can go through normal merging.
      if (device) throw new Error('This entry changed elsewhere. Reopen it before trying that action again.');
      conflict = true;
    }
    if (!response.ok) throw new Error(await response.text());
    const saved = await response.json();
    if (!dirty) wiki.saved(saved.unresolved, saved.wikiBindings);
    if (!version) history.replaceState(null, '', endpoint);
    version = saved.version;
    baseVersion = version;
    if (!dirty && saved.path) form.elements.path.value = saved.path;
  }

  // Drain changes made during a request before issuing a publication command.
  async function flush() {
    if (device) {
      while (dirty && !conflict) {
        while (writing) await writing;
        if (storageError) throw storageError;
        if (!navigator.onLine) return;
        report('Syncing…');
        if (!await library.sync.push(id)) throw new Error('Draft not found on this device.');
      }
      return;
    }
    while (dirty && !conflict) {
      dirty = false;
      report('Saving…');
      try {
        await send('save', fields());
      } catch (error) {
        dirty = true;
        throw error;
      }
      if (dirty) remember();
      else {
        try {
          const recovery = JSON.parse(localStorage.getItem(key));
          if (recovery && recovery.version === version - 1 &&
              JSON.stringify(recovery.data) === JSON.stringify(fields())) localStorage.removeItem(key);
        } catch {}
        report('Saved');
      }
    }
  }

  async function run(action) {
    if (busy || conflict) return;
    if (device && action !== 'save' && (!navigator.onLine || library.shell)) {
      report('Reconnect and reopen this entry to ' + action + '.', true);
      return;
    }
    if (action === 'trash' && !confirm('Move this entry to trash? This also removes any live version.')) return;
    if (action === 'unpublish' && !confirm('Remove the live entry and keep the draft?')) return;
    if (action === 'schedule') {
      const when = $('#when');
      when.min = new Date(Date.now() - new Date().getTimezoneOffset() * 60000 + 60000).toISOString().slice(0,16);
      when.required = true;
      const valid = when.reportValidity();
      when.required = false;
      if (!valid) return;
    }
    const preview = action === 'preview' || action === 'gemini';
    const tab = preview ? window.open('about:blank', '_blank') : null;
    try {
      clearTimeout(timer);
      if (action !== 'save') {
        busy = true;
        details.close();
        form.inert = true;
      }
      if (!pending) pending = flush().finally(() => { pending = null; });
      await pending;
      if (device && (dirty || conflict)) {
        tab?.close();
        if (!conflict) report('Saved locally');
        return;
      }
      if (!version) throw new Error('Write something first.');
      if (action === 'save') return;
      if (action === 'history') {
        location.assign('/dashboard/history?entry=' + id);
        return;
      }
      if (preview) {
        if (!tab) throw new Error('Allow pop-ups for preview.');
        tab.location = `/dashboard/preview/${id}?format=${action}`;
        return;
      }
      if ((action === 'publish' || action === 'schedule') && !title.value.trim()) {
        form.inert = false;
        title.focus();
        throw new Error('Add a title before publishing.');
      }
      const extra = {};
      if (action === 'schedule') {
        if (!$('#when').value) throw new Error('Choose a local publishing time.');
        extra.at = new Date($('#when').value).toISOString();
      }
      await send(action, extra);
      location.replace(action === 'trash' ? '/dashboard' : endpoint);
    } catch (error) {
      tab?.close();
      if (device && dirty && !storageError) {
        if (error instanceof TypeError || error.name === 'TimeoutError') {
          connection(false);
          report('Saved locally');
          clearTimeout(timer);
          timer = setTimeout(() => run('save'), retryDelay);
          retryDelay = Math.min(60000, retryDelay * 2);
        } else {
          report('Saved locally. ' + error.message, true);
          status.textContent = 'Saved locally';
        }
        return;
      }
      report(conflict ? 'Edited elsewhere. Copy your changes, then reload.' :
        error instanceof TypeError ? 'Not saved. Check your connection and sign-in, then retry.' : error.message, true);
    } finally {
      if (action !== 'save') {
        form.inert = false;
        busy = false;
      }
    }
  }

  const count = () => {
    const n = body.value.match(/\S+/g)?.length || 0;
    $('#count').textContent = `${n} ${n === 1 ? 'word' : 'words'}`;
  };
  let recovered = false;
  updateFields();
  base = fields();
  if (device) {
    form.inert = true;
    const row = await library.store.read(id);
    if (row && (library.shell || row.dirty)) {
      fill(row.data);
      displayed = row.data;
      version = row.version;
      base = row.base || row.data;
      stamp = row.stamp;
      dirty = !!row.dirty;
      conflict = !!row.conflict;
      review = row;
      publish.disabled = !(row.draft || row.dirty);
      $('#draft').hidden = publish.disabled;
      report(conflict ? 'Needs review' : dirty ? 'Saved locally' : 'Saved');
    } else if (library.shell && !location.pathname.endsWith('/new')) {
      form.replaceChildren('This entry is not on this device. Return to Writing or reconnect to update your library.');
      return;
    } else if (!library.shell && version && row?.version !== version) {
      const item = {id, version, data: base, updated: Date.now(), draft: !$('#draft').hidden, bindings: wikiBindings};
      if (entryBytes(item) <= (await writingSpace()).available) await library.store.cacheEntries([item]);
    }
    form.inert = false;
  } else if (library.shell) {
    form.replaceChildren('Reconnect to open your library.');
    return;
  }
  try {
    const local = JSON.parse(localStorage.getItem(key));
    if (local && !dirty && confirm('Recover unsaved changes from this browser?')) {
      fill(local.data);
      recovered = true;
      baseVersion = local.version;
      conflict = version !== local.version;
    } else if (local && !dirty) localStorage.removeItem(key);
  } catch {}
  count();
  const wiki = window.wikiHighlighter(wikiTargets, review?.bindings || wikiBindings, review?.unresolved || missingLinks);
  const [editor] = new OverType('#paper', {
    value: body.value, toolbar: true, autoResize: true, minHeight: '42vh',
    toolbarButtons: window.defaultToolbarButtons.filter(button => button.name !== 'viewMode'),
    transformLinkUrl: url => url.startsWith('/media/') ? '/dashboard' + url : url,
    fontSize: '17px', lineHeight: 1.75, padding: '24px 0',
    mobile: {fontSize:'16px', lineHeight:1.65, padding:'18px 0'},
    placeholder: 'Start writing in Markdown…', spellcheck: true,
    textareaProps: {
      'aria-label': 'Markdown',
      'aria-description': 'Tab indents, Shift+Tab outdents. Press Escape then Tab to leave the editor.'
    },
    onRender: wiki.render,
    onChange(value) {
      if (body.value === value) return;
      body.value = value;
      count();
      changed();
    }
  });
  body.hidden = true;
  updateFields();
  wiki.attach(editor.textarea);
  const copyPermalink = $('#copyPermalink');
  if (copyPermalink) {
    const link = $('#permalink');
    let reset;
    copyPermalink.onclick = async () => {
      clearTimeout(reset);
      try {
        await navigator.clipboard.writeText(link.value);
        link.hidden = true;
        copyPermalink.textContent = 'Copied!';
        reset = setTimeout(() => { copyPermalink.textContent = 'Copy permalink'; }, 2000);
      } catch {
        copyPermalink.textContent = 'Copy manually';
        link.hidden = false;
        link.focus();
        link.select();
      }
    };
  }
  if ($('#entryHistory')) $('#entryHistory').onclick = e => {
    if (e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault();
    run('history');
  };
  title.onkeydown = e => {
    if (e.key === 'Enter' && !e.isComposing) {
      e.preventDefault();
      editor.textarea.focus();
    }
  };
  title.oninput = () => {
    if (title.value.includes('\n')) title.value = title.value.replace(/\n+/g, ' ');
  };
  if (recovered) {
    changed();
    if (conflict && !device) report('Newer server copy. Copy recovered text before reloading.', true);
  } else if (!version && !dirty) {
    if (params.get('starter') === 'welcome') {
      title.value = 'Hello, world';
      editor.setValue('Welcome to my little corner of the web.\n\n## What I’ll write about\n\n');
      body.value = editor.textarea.value;
      count();
      changed();
    } else if (params.get('title')) {
      title.value = params.get('title');
      changed();
    }
  }
  const suggestions = $('#wikiSuggestions');
  editor.textarea.addEventListener('input', () => {
    const input = editor.textarea;
    const pos = input.selectionStart;
    const before = input.value.slice(0, pos);
    const match = /(?<!\\)\[\[([^\n[\]|#]*)$/.exec(before);
    suggestions.replaceChildren();
    suggestions.hidden = true;
    if (!match || /^(?: {4}|\t)/.test(before.split('\n').at(-1)) ||
        (before.match(/^ {0,3}(`{3,}|~{3,})/gm) || []).length % 2 ||
        (before.split('\n').at(-1).match(/`+/g) || []).length % 2) return;
    for (const name of wikiTargets || []) {
      if (!name.toLowerCase().includes(match[1].toLowerCase())) continue;
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = name;
      button.onclick = () => {
        const end = pos + (input.value.startsWith(']]',pos) ? 2 : 0);
        input.setRangeText(name+']]', pos-match[1].length, end, 'end');
        input.dispatchEvent(new Event('input',{bubbles:true}));
        input.focus();
      };
      suggestions.append(button);
      suggestions.hidden = false;
      if (suggestions.childElementCount === 5) break;
    }
  });
  let tabMovesFocus = false;
  editor.textarea.addEventListener('blur', () => { tabMovesFocus = false; });
  editor.textarea.addEventListener('keydown', e => {
    if (e.key === 'Shift') return;
    const navigate = tabMovesFocus || !suggestions.hidden;
    tabMovesFocus = e.key === 'Escape' && !e.isComposing;
    if (tabMovesFocus) suggestions.hidden = true;
    if (e.key !== 'Tab') return;
    // OverType captures Tab only for selections. Allow keyboard navigation
    // even with a selection, and use the same indent commands at a caret.
    if (navigate || e.ctrlKey || e.metaKey || e.altKey || e.isComposing) {
      e.stopImmediatePropagation();
      return;
    }
    if (editor.textarea.selectionStart !== editor.textarea.selectionEnd) return;
    e.preventDefault();
    if (e.shiftKey) editor.outdentSelection();
    else editor.indentSelection();
  }, true);
  if ($('#snippetsButton')) {
    const picker = $('#snippetPicker');
    $('#snippetsButton').onclick = () => picker.showModal();
    picker.onclick = e => {
      if (!e.target.dataset.lua) return;
      const input = editor.textarea;
      input.setRangeText(`<%= ${e.target.dataset.lua} %>`,input.selectionStart,input.selectionEnd,'end');
      input.dispatchEvent(new Event('input',{bubbles:true}));
      picker.close();
      input.focus();
    };
  }
  form.oninput = e => { if (e.target.name && e.target !== body) changed(); };
  form.onsubmit = e => { e.preventDefault(); run('save'); };
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key === 's') {
      e.preventDefault();
      run('save');
    }
  });
  window.addEventListener('beforeunload', e => {
    if (device ? writing || storageError : dirty || pending) { e.preventDefault(); e.returnValue = true; }
  });
  if (!device) window.addEventListener('online', () => { if (dirty) run('save'); });
  for (const button of form.querySelectorAll('[data-action]')) button.onclick = () => run(button.dataset.action);
  for (const button of document.querySelectorAll('[data-close]')) button.onclick = () => button.closest('dialog').close();
  $('#focusMode').onclick = () => {
    const active = document.body.classList.toggle('focus');
    $('#focusMode').setAttribute('aria-pressed', active);
    $('#focusMode span').textContent = active ? 'Exit focus' : 'Focus';
    editor.textarea.focus({preventScroll:true});
  };
  $('#detailsButton').onclick = () => {
    $('#pathExample').textContent = form.elements.path.value || '…';
    updateFields();
    details.showModal();
  };
  $('#imageButton').onclick = async () => {
    images.showModal();
    if (!device || (!library.shell && navigator.onLine)) return;
    const ids = await library.store.photoIDs();
    const gallery = $('.gallery');
    gallery.replaceChildren();
    for (const id of ids.reverse()) {
      const button = document.createElement('button');
      button.type = 'button';
      button.dataset.image = `/media/${id}.webp`;
      const thumbnail = new Image(96, 96);
      thumbnail.loading = 'lazy';
      thumbnail.src = '/dashboard' + button.dataset.image;
      thumbnail.alt = 'Reuse image';
      button.append(thumbnail);
      gallery.append(button);
    }
  };

  function insert(url) {
    const input = editor.textarea;
    const alt = $('#alt').value.replace(/[[\]]/g, '');
    input.setRangeText(`![${alt}](${url.replaceAll(')', '%29')})`, input.selectionStart, input.selectionEnd, 'end');
    input.dispatchEvent(new Event('input', {bubbles:true}));
    images.close();
    input.focus();
  }
  $('#useURL').onclick = () => {
    if (/^https?:\/\//.test($('#external').value)) insert($('#external').value);
    else $('#progress').textContent = 'Enter an HTTP or HTTPS URL.';
  };
  $('.gallery').onclick = e => {
    const button = e.target.closest('[data-image]');
    if (button) insert(button.dataset.image);
  };
  async function upload(image) {
    if (!image) return;
    if (device) {
      const imageID = crypto.randomUUID();
      try {
        await library.store.addImage({id: imageID, file: image});
        insert(`/media/${imageID}.webp`);
      } catch {
        $('#progress').textContent = 'Not enough space to keep this image on your device.';
      }
      library.checkSpace();
      return;
    }
    const data = new FormData();
    data.append('image', image);
    $('#progress').textContent = 'Optimizing…';
    const controls = images.querySelectorAll('button, input');
    controls.forEach(el => el.disabled = true);
    try {
      const res = await fetch('/dashboard/media', {method:'POST', body:data, headers:{'X-CSRF-Token':token}, redirect:'error'});
      if (!res.ok) throw new Error(await res.text());
      const {url} = await res.json();
      const button = document.createElement('button');
      button.type = 'button';
      button.dataset.image = url;
      const thumbnail = new Image(96);
      thumbnail.src = '/dashboard' + url;
      thumbnail.alt = 'Reuse image';
      button.append(thumbnail);
      $('.gallery').prepend(button);
      if (images.open) insert(url);
    } catch (e) { $('#progress').textContent = e.message; }
    finally { controls.forEach(el => el.disabled = false); }
  }
  images.onclose = () => {
    $('#alt').value = $('#external').value = $('#progress').textContent = '';
    if ($('#upload')) {
      $('#upload').value = '';
      $('#insertFile').hidden = true;
      URL.revokeObjectURL($('#thumbnail').src);
      $('#thumbnail').hidden = true;
    }
  };
  if ($('#upload')) {
    $('#upload').onchange = () => {
      const file = $('#upload').files[0];
      const preview = $('#thumbnail');
      URL.revokeObjectURL(preview.src);
      preview.hidden = $('#insertFile').hidden = !file;
      preview.onerror = () => preview.hidden = true;
      if (file) preview.src = URL.createObjectURL(file);
      $('#progress').textContent = '';
    };
    for (const event of ['paste', 'drop', 'dragover']) {
      $('#paper').addEventListener(event, e => {
        const transfer = e.clipboardData || e.dataTransfer;
        if (!transfer.types.includes('Files')) return;
        e.preventDefault();
        if (event === 'dragover') return;
        images.showModal();
        $('#upload').files = transfer.files;
        $('#upload').onchange();
      }, true);
    }
    $('#insertFile').onclick = () => upload($('#upload').files[0]);
  }
  if (!device) return;

  function connection(online = connected) {
    connected = online;
    for (const button of form.querySelectorAll('[data-action]:not([data-action=save])')) {
      button.disabled = !online || library.shell || conflict || (button === publish && $('#draft').hidden);
    }
    $('#syncNotice').hidden = !conflict && (online ? !library.shell : !!$('#connection'));
    $('#reviewChanges').hidden = !conflict;
    $('#reopenEntry').hidden = !library.shell || !online || dirty;
    $('#reopenEntry').href = version ? endpoint : '/dashboard/entry/new';
    $('#syncMessage').textContent = conflict ? 'Two versions need your review.' :
      online ? 'Back online. Reopen for publishing and history.' : 'Offline · Your writing will sync when you reconnect.';
    $('#connection')?.replaceChildren(online ? 'On this device' : 'Offline');
  }
  window.addEventListener('online', () => connection(!library.shell));
  window.addEventListener('offline', () => connection(false));
  connection();

  $('#reviewChanges').onclick = async () => {
    await writing;
    const row = await library.store.read(id);
    if (!row?.conflict) return location.reload();
    const remote = row.conflict.remote;
    const merged = remote && mergeDraft(row.base, row.data, remote.data);
    const dialog = $('#reviewDraft');
    const describe = data => Object.entries(data).filter(([k, v]) => k !== 'body' && v)
      .map(([k, v]) => `${k}: ${v}`).join('\n');
    $('#reviewReason').textContent = remote ?
      `Both copies changed (${merged.conflicts.join(', ') || 'draft'}). Edit the device text to combine them. Saving uses your version of conflicting fields.` :
      'This entry was removed on the server. Keep the writing as a new private draft.';
    $('#localText').value = merged?.data.body ?? row.data.body;
    $('#localDetails').textContent = describe(merged?.data || row.data);
    $('#serverText').parentElement.hidden = !remote;
    $('#serverText').value = remote?.data.body || '';
    $('#serverDetails').textContent = remote ? describe(remote.data) : '';
    $('#resolveMine').hidden = !remote || merged.conflicts.includes('type');
    $('#resolveServer').hidden = !remote;
    async function resolve(choice) {
      if (choice === 'server' && !confirm('Discard the changes on this device and use the server version?')) return;
      let result = remote, copy;
      const edit = {stamp: crypto.randomUUID(), dirty: true, draft: true, updated: Date.now()};
      if (choice === 'mine') {
        result = {...remote, ...edit, base: remote.data, data: {...merged.data, body: $('#localText').value}};
      } else if (choice === 'copy') {
        copy = {...edit, id: crypto.randomUUID(), version: 0, base: {},
          data: {...row.data, body: $('#localText').value, title: (row.data.title || 'Untitled') + ' (copy)', path: '', aliases: ''}};
      }
      try {
        await library.store.resolve(row, result, copy);
        location.replace(copy ? '/dashboard/entry/new?draft=' + copy.id : endpoint);
      } catch {
        $('#reviewReason').textContent = 'The draft changed. Close this comparison and review it again.';
      }
    }
    $('#resolveMine').onclick = () => resolve('mine');
    $('#resolveCopy').onclick = () => resolve('copy');
    $('#resolveServer').onclick = () => resolve('server');
    dialog.showModal();
  };

  library.watch({
    id,
    async retry() {
      if (dirty && !pending && navigator.onLine) return run('save');
      if (library.shell && !dirty && !connected) {
        await library.sync.pull();
        connection(true);
      }
    },
    saved(row) {
      if (row.conflict) {
        conflict = true;
        report('Needs review');
        connection(true);
        return;
      }
      if (writing) return;
      if (stamp !== row.stamp) {
        storageError = new Error('This draft changed in another tab. Copy your changes before leaving.');
        return;
      }
      version = row.version;
      base = row.base || row.data;
      displayed = row.data;
      retryDelay = 5000;
      dirty = row.dirty;
      const input = editor.textarea;
      const {selectionStart, selectionEnd} = input;
      fill(row.data);
      if (input.value !== row.data.body) {
        editor.setValue(row.data.body);
        input.setSelectionRange(selectionStart, selectionEnd);
        count();
      }
      history.replaceState(null, '', endpoint);
      wiki.saved(row.unresolved, row.bindings);
      report(dirty ? 'Saved locally' : 'Saved');
      connection(true);
    }
  });
})().catch(error => {
  const alert = document.querySelector('#writerError');
  alert.hidden = false;
  alert.textContent = 'Could not open your draft. Reconnect or check device storage. ' + error.message;
});
