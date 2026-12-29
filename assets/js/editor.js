(() => {
  const $ = selector => document.querySelector(selector);
  const form = $('#writer');
  const status = $('#status');
  const body = $('#body');
  const title = $('#title');
  const publish = $('[data-action="publish"]');
  const details = $('#details');
  const images = $('#images');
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

  function remember() {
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
    if (!version && !body.value && !title.value && !dirty &&
        !Array.from(form.querySelectorAll('[data-fields] input:enabled')).some(input => input.value)) return;
    publish.disabled = false;
    $('#draft').hidden = false;
    if (!version) history.replaceState(null, '', `/dashboard/entry/new?draft=${id}`);
    dirty = true;
    remember();
    if (conflict) return;
    report('Unsaved');
    clearTimeout(timer);
    timer = setTimeout(() => run('save'), 1200);
  }

  async function send(action, extra = {}) {
    const payload = new URLSearchParams({...extra, action, version});
    const response = await fetch(endpoint, {
      method: 'POST', body: payload, headers: {'X-CSRF-Token': token}, redirect: 'error'
    });
    if (response.status === 409) conflict = true;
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
  try {
    const local = JSON.parse(localStorage.getItem(key));
    if (local && confirm('Recover unsaved changes from this browser?')) {
      for (const el of form.elements) {
        if (!el.name) continue;
        if (el.type === 'checkbox') el.checked = el.name in local.data;
        else el.value = local.data[el.name] || '';
      }
      recovered = true;
      baseVersion = local.version;
      conflict = version !== local.version;
    } else if (local) localStorage.removeItem(key);
  } catch {}
  count();
  const wiki = window.wikiHighlighter(wikiTargets, wikiBindings, missingLinks);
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
    if (conflict) report('Newer server copy. Copy recovered text before reloading.', true);
  } else if (!version) {
    const params = new URLSearchParams(location.search);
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
    if (dirty || pending) { e.preventDefault(); e.returnValue = true; }
  });
  window.addEventListener('online', () => { if (dirty) run('save'); });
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
  $('#imageButton').onclick = () => images.showModal();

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
})();
