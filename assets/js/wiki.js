window.wikiHighlighter = (targets, bindings, missing) => {
  const key = name => name.trim().replace(/^\/+|\/+$/g, '').toLowerCase();
  const known = new Set((targets || []).map(key));
  const enableLua = !!document.querySelector('#snippetsButton');
  const hint = document.querySelector('#wikiHint');
  const warning = document.querySelector('#wikiWarning');
  const menu = document.querySelector('#wikiSuggestions');
  const panels = document.querySelectorAll('#writer, .manuscript');
  let bound, unresolved, input, pointer, frame;
  let links = [];
  // An older offline shell can still have just the flat list of link names.
  const entries = typeof wikiEntries === 'undefined'
    ? (targets || []).map(name => ({id: name, title: name, names: [name]})) : wikiEntries.slice();
  let completion, selected;

  // Include drafts written since the last download of the offline editor.
  async function localDrafts() {
    const rows = (await library.store.summary()).filter(row => row.dirty);
    const names = new Map();
    for (const {id, data} of rows) {
      const entry = {id, title: data.title, path: data.path, names: [], draft: true};
      for (const name of [data.title || '', data.path || '', ...(data.aliases || '').split(',')]) {
        const k = key(name);
        if (!k || known.has(k) || /[#|[\]\n]/.test(name)) continue;
        if (!names.has(k)) names.set(k, {entry, name: name.trim()});
        else if (names.get(k)?.entry !== entry) names.set(k, null);
      }
    }
    for (const [k, match] of names) {
      if (!match) continue;
      if (!match.entry.names.length) entries.push(match.entry);
      match.entry.names.push(match.name);
      known.add(k);
    }
    links.forEach(mark);
    if (completion) suggest();
  }

  function matches(query) {
    const best = new Map();
    for (const entry of entries) {
      for (const name of entry.names) {
        const text = key(name);
        const at = text.indexOf(query);
        if (at < 0) continue;
        const score = text === query ? 0 : at === 0 ? 1 : /[\s/-]/.test(text[at - 1]) ? 2 : 3;
        if (best.has(entry.id) && best.get(entry.id).score <= score) continue;
        best.set(entry.id, {entry, name, score});
      }
    }
    return [...best.values()].sort((a, b) => a.score - b.score).slice(0, 5);
  }

  function closeMenu() {
    completion = null;
    menu.hidden = true;
    input.removeAttribute('aria-activedescendant');
  }

  function choose(index) {
    if (!completion) return;
    const {start, pos, results} = completion;
    closeMenu();
    if (input.selectionStart !== pos || input.selectionEnd !== pos) return;
    const tail = input.value.slice(pos);
    // Replace only the target of an existing link, not its heading or label.
    const suffix = /^[^[\]\n#|]*([#|][^[\]\n]*)?\]\]/.exec(tail);
    const end = pos + (suffix?.[0].length || (tail.startsWith(']') ? 1 : 0));
    const text = results[index].name + (suffix?.[1] || '') + ']]';
    input.setRangeText(text, start, end, 'end');
    input.dispatchEvent(new Event('input', {bubbles:true}));
  }

  function select(index) {
    const rows = menu.children;
    selected = (index + rows.length) % rows.length;
    const row = rows[selected];
    for (const option of rows) option.setAttribute('aria-selected', option === row);
    input.setAttribute('aria-activedescendant', row.id);
    if (row.offsetTop < menu.scrollTop) menu.scrollTop = row.offsetTop;
    else if (row.offsetTop + row.offsetHeight > menu.scrollTop + menu.clientHeight) {
      menu.scrollTop = row.offsetTop + row.offsetHeight - menu.clientHeight;
    }
  }

  function suggest(event) {
    closeMenu();
    const pos = input.selectionStart;
    if (event?.isComposing || input.selectionEnd !== pos || document.activeElement !== input) return;
    const before = input.value.slice(0, pos);
    const line = before.slice(before.lastIndexOf('\n') + 1);
    const match = /(?<!\\)\[\[([^[\]|#]*)$/.exec(line);
    if (!match || /^(?: {4}|\t)/.test(line) || (line.match(/`+/g) || []).length % 2 ||
        (before.match(/^(?: {0,3}> ?)* {0,3}(?:`{3,}|~{3,})/gm) || []).length % 2) return;
    const results = matches(key(match[1]));
    if (!results.length) return;
    completion = {start: pos - match[1].length, pos, results};
    menu.replaceChildren();
    results.forEach(({entry, name}, index) => {
      const option = document.createElement('div');
      option.id = 'wikiOption' + index;
      option.setAttribute('role', 'option');
      const label = document.createElement('span');
      label.textContent = name;
      option.append(label);
      const detail = name === entry.title ? entry.path : entry.title;
      if (detail && key(detail) !== key(name).replace(/\s+/g, '-')) {
        const small = document.createElement('small');
        small.textContent = detail;
        option.append(small);
      }
      if (entry.draft) {
        const draft = document.createElement('small');
        draft.textContent = 'Draft';
        option.append(draft);
      }
      option.onclick = () => choose(index);
      menu.append(option);
    });
    hideHint();
    menu.hidden = false;
    menu.scrollTop = 0;
    select(0);
    refresh();
  }

  function completeKey(event) {
    if (!completion || event.isComposing || event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.key === 'Escape' || event.key === 'Tab' && event.shiftKey) return closeMenu();
    if (event.shiftKey) return;
    if (!['ArrowUp', 'ArrowDown', 'Enter', 'Tab'].includes(event.key)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    if (event.key === 'ArrowUp' || event.key === 'ArrowDown') select(selected + (event.key === 'ArrowUp' ? -1 : 1));
    else choose(selected);
  }

  function mark(link) {
    const name = key(link.name);
    link.missing = unresolved.has(name) || !(bound.has(name) || known.has(name));
    link.span.classList.toggle('wiki-missing', link.missing);
  }

  function saved(names, keys) {
    bound = new Set(keys);
    unresolved = new Set((names || []).map(key));
    warning.hidden = !names?.length;
    warning.textContent = names?.length ? `No unique match: ${names.join(', ')}. Check the spelling or use the path.` : '';
    links.forEach(mark);
    refresh();
  }

  function render(preview, mode, editor) {
    links = [];
    pointer = null;
    if (mode === 'normal') {
      window.highlightMarkdown(preview, editor.textarea.value, enableLua, (text, name, start) => {
        const span = document.createElement('span');
        span.className = 'wiki-link';
        span.textContent = text;
        const link = {span, name, start, end: start + text.length};
        mark(link);
        links.push(link);
        return span;
      });
    }
    refresh();
  }

  function hideHint() {
    hint.hidden = true;
    input.removeAttribute('aria-describedby');
  }

  function visibleArea() {
    const viewport = window.visualViewport;
    let top = viewport?.offsetTop || 0;
    let bottom = top + (viewport?.height || innerHeight);
    let left = viewport?.offsetLeft || 0;
    let right = left + (viewport?.width || document.documentElement.clientWidth);
    // In Focus mode the manuscript can scroll independently of the page.
    for (const panel of panels) {
      const bounds = panel.getBoundingClientRect();
      left = Math.max(left, bounds.left);
      right = Math.min(right, bounds.right);
      if (getComputedStyle(panel).overflowY !== 'auto') continue;
      top = Math.max(top, bounds.top);
      bottom = Math.min(bottom, bounds.bottom);
    }
    const bar = document.querySelector('#focusBar');
    if (!bar.hidden) bottom = Math.min(bottom, bar.getBoundingClientRect().top);
    else top = Math.max(top, document.querySelector('.tools').getBoundingClientRect().bottom);
    return {top, bottom, left, right};
  }

  function placeMenu() {
    const {pos} = completion;
    const range = OverType.getInstance('#paper').linkTooltip?.rangeForOffsets(pos, pos);
    const rect = range?.getBoundingClientRect();
    const {top, bottom, left, right} = visibleArea();
    if (!rect?.height || rect.bottom < top || rect.top > bottom) return closeMenu();
    const above = rect.top - top - 12, below = bottom - rect.bottom - 12;
    if (Math.max(above, below) < 44) return closeMenu();
    menu.style.maxWidth = `${right - left - 24}px`;
    const height = Math.min(menu.scrollHeight + 2, 184);
    const up = below < height && above > below;
    menu.style.maxHeight = `${Math.min(height, up ? above : below)}px`;
    menu.style.left = `${Math.max(left + 12, Math.min(rect.left - 12, right - menu.offsetWidth - 12))}px`;
    menu.style.top = `${up ? rect.top - menu.offsetHeight - 6 : rect.bottom + 6}px`;
  }

  function showHint() {
    frame = null;
    if (completion) return placeMenu();
    // The transparent textarea receives pointer events, not the marked spans.
    let active;
    if (pointer) {
      active = links.find(link => link.missing && [...link.span.getClientRects()].some(rect =>
        pointer.x >= rect.left && pointer.x <= rect.right && pointer.y >= rect.top && pointer.y <= rect.bottom));
    }
    if (!active && document.activeElement === input && input.selectionStart === input.selectionEnd) {
      const pos = input.selectionStart;
      active = links.find(link => link.missing && pos >= link.start && pos <= link.end);
    }
    if (!active) return hideHint();
    const {top, bottom} = visibleArea();
    const rect = active.span.getBoundingClientRect();
    if (rect.bottom <= top || rect.top >= bottom) return hideHint();
    const name = active.name.length > 60 ? active.name.slice(0, 60) + '…' : active.name;
    const message = `No unique match for “${name}”. Try a unique path.`;
    if (hint.textContent !== message) hint.textContent = message;
    hint.hidden = false;
    input.setAttribute('aria-describedby', hint.id);
    hint.style.left = Math.max(8, Math.min(rect.left, innerWidth - hint.offsetWidth - 8)) + 'px';
    const above = rect.top - hint.offsetHeight - 8;
    hint.style.top = (above >= top + 8 ? above : rect.bottom + 8) + 'px';
  }

  function refresh() {
    if (input && !frame && (completion || links.length || !hint.hidden)) frame = requestAnimationFrame(showHint);
  }

  function attach(textarea) {
    input = textarea;
    if (library.shell && library.enabled) localDrafts().catch(() => {});
    input.setAttribute('aria-controls', menu.id);
    input.setAttribute('aria-autocomplete', 'list');
    input.addEventListener('input', suggest);
    input.addEventListener('compositionend', suggest);
    input.addEventListener('keydown', completeKey, true);
    input.addEventListener('blur', closeMenu);
    menu.addEventListener('mousedown', e => e.preventDefault());
    function reposition() {
      if (completion && (input.selectionStart !== completion.pos || input.selectionEnd !== completion.pos)) closeMenu();
      pointer = null;
      refresh();
    }
    for (const event of ['focus', 'blur', 'click', 'selectionchange', 'pointerleave']) input.addEventListener(event, reposition);
    document.addEventListener('selectionchange', reposition);
    input.addEventListener('keydown', event => {
      if (event.key === 'Escape') {
        cancelAnimationFrame(frame);
        frame = null;
        hideHint();
      } else reposition();
    });
    input.addEventListener('pointermove', event => {
      if (event.pointerType !== 'mouse' || event.buttons) return;
      pointer = {x: event.clientX, y: event.clientY};
      refresh();
    });
    window.addEventListener('scroll', reposition, true);
    window.addEventListener('resize', reposition);
    window.visualViewport?.addEventListener('resize', reposition);
    window.visualViewport?.addEventListener('scroll', reposition);
  }

  saved(missing, bindings);
  return {render, attach, saved};
};
