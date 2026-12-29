window.wikiHighlighter = (targets, bindings, missing) => {
  const key = name => name.trim().replace(/^\/+|\/+$/g, '').toLowerCase();
  const published = new Set((targets || []).map(key));
  const enableLua = !!document.querySelector('#snippetsButton');
  const hint = document.querySelector('#wikiHint');
  const warning = document.querySelector('#wikiWarning');
  const panels = document.querySelectorAll('#writer, .manuscript');
  let bound, unresolved, input, pointer, frame;
  let links = [];

  function mark(link) {
    const name = key(link.name);
    link.missing = unresolved.has(name) || !(bound.has(name) || published.has(name));
    link.span.classList.toggle('wiki-missing', link.missing);
  }

  function saved(names, keys) {
    bound = new Set(keys);
    unresolved = new Set((names || []).map(key));
    warning.hidden = !names?.length;
    warning.textContent = names?.length ? `No unique published match: ${names.join(', ')}. Check the spelling or use the path.` : '';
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

  function showHint() {
    frame = null;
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
    const viewport = window.visualViewport;
    let top = viewport?.offsetTop || 0;
    let bottom = top + (viewport?.height || innerHeight);
    // In Focus mode the manuscript can scroll independently of the page.
    for (const panel of panels) {
      if (getComputedStyle(panel).overflowY !== 'auto') continue;
      const bounds = panel.getBoundingClientRect();
      top = Math.max(top, bounds.top);
      bottom = Math.min(bottom, bounds.bottom);
    }
    const rect = active.span.getBoundingClientRect();
    if (rect.bottom <= top || rect.top >= bottom) return hideHint();
    const name = active.name.length > 60 ? active.name.slice(0, 60) + '…' : active.name;
    const message = `No unique match for “${name}”. Try a published path.`;
    if (hint.textContent !== message) hint.textContent = message;
    hint.hidden = false;
    input.setAttribute('aria-describedby', hint.id);
    hint.style.left = Math.max(8, Math.min(rect.left, innerWidth - hint.offsetWidth - 8)) + 'px';
    const above = rect.top - hint.offsetHeight - 8;
    hint.style.top = (above >= top + 8 ? above : rect.bottom + 8) + 'px';
  }

  function refresh() {
    if (input && !frame && (links.length || !hint.hidden)) frame = requestAnimationFrame(showHint);
  }

  function attach(textarea) {
    input = textarea;
    function reposition() {
      pointer = null;
      refresh();
    }
    for (const event of ['focus', 'blur', 'click', 'selectionchange', 'pointerleave']) input.addEventListener(event, reposition);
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
