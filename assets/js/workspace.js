(() => {
  const root = document.documentElement;
  const key = modeKey + '-workspace';

  // Keep the same passage in view when changing scroll containers.
  function readingPosition() {
    const preview = document.querySelector('#paper .overtype-preview');
    if (!preview || preview.getBoundingClientRect().top > 0) return;
    const y = innerHeight / 2;
    for (const line of preview.children) {
      const {top, bottom, height} = line.getBoundingClientRect();
      if (top <= y && bottom > y) {
        const fraction = (y - top) / height;
        return () => {
          const rect = line.getBoundingClientRect();
          const target = [preview.closest('.manuscript'), preview.closest('#writer')].find(el => getComputedStyle(el).overflowY === 'auto');
          (target || window).scrollBy(0, rect.top + rect.height * fraction - y);
        };
      }
    }
  }

  function resizeEditor(restore) {
    if (!document.querySelector('#paper textarea')) return;
    // OverType measures the wrapped text again on resize, not on font changes.
    window.dispatchEvent(new Event('resize'));
    document.fonts.ready.then(() => {
      window.dispatchEvent(new Event('resize'));
      restore?.();
    });
  }

  function apply(theme) {
    const restore = readingPosition();
    root.dataset.workspace = ['pocket', 'desktop', 'terminal'].includes(theme) ? theme : 'kitty';
    const select = document.querySelector('#workspaceTheme');
    if (select) select.value = root.dataset.workspace;
    for (const radio of document.querySelectorAll('#workspace input[name=workspace]')) {
      radio.checked = radio.value === root.dataset.workspace;
    }
    resizeEditor(restore);
  }

  function choose(event) {
    apply(event.target.value);
    try { localStorage.setItem(key, root.dataset.workspace); } catch {}
  }

  function pocketCaret(editor) {
    if (!editor?.linkTooltip?.rangeForOffsets) return;
    const {textarea, wrapper} = editor;
    const caret = document.createElement('span');
    caret.className = 'lcd-caret';
    caret.setAttribute('aria-hidden', 'true');
    caret.hidden = true;
    const trail = caret.cloneNode();
    trail.className = 'lcd-trail';
    wrapper.append(caret, trail);
    const reduced = matchMedia('(prefers-reduced-motion: reduce)');
    const forced = matchMedia('(forced-colors: active)');
    let frame, typed = false;
    function draw() {
      frame = null;
      const pos = textarea.selectionStart;
      const active = root.dataset.workspace === 'pocket' && document.activeElement === textarea &&
        pos === textarea.selectionEnd && !forced.matches;
      // Reuse the highlighted text's geometry. Leave the native caret in
      // place if OverType cannot map this position to a visible line.
      const rect = active && editor.linkTooltip.rangeForOffsets(pos, pos)?.getBoundingClientRect();
      if (rect?.height) {
        const box = wrapper.getBoundingClientRect();
        const x = rect.left - box.left;
        const y = rect.bottom - box.top;
        const step = x - caret.offsetLeft;
        const sameLine = Math.abs(y - caret.offsetTop) < 2;
        if (!sameLine || Math.abs(step) >= 1 || reduced.matches) stopTrail();
        if (typed && !reduced.matches && !caret.hidden && sameLine && Math.abs(step - caret.offsetWidth) < 2) {
          // Hold the old underline for a beat, then crossfade without delaying input.
          trail.style.left = caret.style.left;
          trail.style.top = caret.style.top;
          if (root.hasAttribute('data-crt')) trail.dataset.glyph = textarea.value.charAt(pos - 1);
          trail.hidden = false;
          const timing = {delay: 15, duration: 55, fill: 'backwards'};
          caret.animate({opacity: [0, 1]}, timing);
          trail.animate({opacity: [1, 0]}, timing).onfinish = () => { trail.hidden = true; };
        }
        caret.style.left = `${x}px`;
        caret.style.top = `${y}px`;
      } else {
        stopTrail();
      }
      caret.hidden = !rect?.height;
      typed = false;
    }
    function stopTrail() {
      if (trail.hidden) return;
      for (const el of [caret, trail]) {
        for (const animation of el.getAnimations()) animation.cancel();
      }
      trail.hidden = true;
    }
    function update(event) {
      if (root.dataset.workspace !== 'pocket' && caret.hidden) return;
      if (event.inputType === 'insertText') typed = true;
      frame ||= requestAnimationFrame(draw);
    }
    for (const event of ['focus', 'blur', 'input', 'selectionchange']) textarea.addEventListener(event, update);
    document.addEventListener('selectionchange', update);
    reduced.addEventListener('change', update);
    forced.addEventListener('change', update);
    window.addEventListener('resize', update);
  }

  try { apply(localStorage.getItem(key)); } catch { apply('kitty'); }
  window.addEventListener('storage', event => {
    if (event.key === key) apply(event.newValue);
  });
  document.addEventListener('DOMContentLoaded', async () => {
    for (const control of document.querySelectorAll('#workspaceTheme, #workspace input[name=workspace]')) control.onchange = choose;
    apply(root.dataset.workspace);

    const mode = document.querySelector('#mode');
    const appearance = document.querySelector('#editorAppearance');
    const next = {auto: 'light', light: 'dark', dark: 'auto'};
    function reflectMode() {
      const current = root.dataset.mode;
      if (mode) mode.value = current;
      if (appearance) {
        const icon = appearance.querySelector('use');
        icon.setAttribute('href', icon.getAttribute('href').split('#')[0] + '#' + current);
        appearance.title = `Appearance: ${current}. Switch to ${next[current]}.`;
        appearance.setAttribute('aria-label', appearance.title);
      }
    }
    function chooseMode(value) {
      applyMode(value);
      document.cookie = `${modeKey}=${value}; Path=/; Max-Age=31536000; SameSite=Lax`;
      try { localStorage.setItem(modeKey, value); }
      catch {
        const message = document.querySelector('#modeStatus');
        if (message) {
          message.hidden = false;
          message.textContent = 'Enable browser storage to remember this choice.';
        }
      }
    }
    reflectMode();
    window.addEventListener('kitty:appearance', reflectMode);
    if (mode) mode.onchange = () => chooseMode(mode.value);
    if (appearance) appearance.onclick = () => chooseMode(next[root.dataset.mode]);
    const bar = document.querySelector('#focusBar');
    if (!bar) return;
    await window.editorReady;
    if (!document.querySelector('#focusMode')) return;
    pocketCaret(OverType.getInstance('#paper'));
    const focus = document.querySelector('#focusMode');
    const widgets = document.querySelector('#widgets');
    const status = document.querySelector('#status');
    const count = document.querySelector('#count');
    const info = document.querySelector('#focusInfo');
    function readout() {
      info.textContent = `${count.textContent} · ${status.textContent}`;
    }
    const observer = new MutationObserver(readout);
    for (const node of [status, count]) observer.observe(node, {childList: true});
    readout();

    let restore;
    focus.addEventListener('click', () => { restore = readingPosition(); }, true);
    focus.addEventListener('click', () => {
      const active = document.body.classList.contains('focus');
      bar.hidden = !active;
      const controls = active ? bar : document.querySelector('.shortcuts');
      if (widgets) controls.append(widgets);
      if (appearance) controls.append(appearance);
      controls.append(focus);
      resizeEditor(restore);
      restore = null;
    });
    if (location.hash === '#crt') {
      apply('pocket');
      const screen = document.createElement('select');
      screen.id = 'screenTest';
      screen.setAttribute('aria-label', 'Pocket screen effect');
      for (const label of ['Original', 'Subtle', 'Medium', 'Retro']) screen.add(new Option(label, label.toLowerCase()));
      screen.value = root.classList.contains('dark') ? 'medium' : 'subtle';
      function compare() {
        if (screen.value === 'original') delete root.dataset.crt;
        else root.dataset.crt = screen.value;
      }
      screen.onchange = compare;
      bar.querySelector('#workspaceTheme').before(screen);
      compare();
      focus.click();
    }
  });
})();
