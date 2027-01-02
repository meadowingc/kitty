const $ = selector => document.querySelector(selector);
const mobile = matchMedia('(max-width: 840px)');
const picker = $('#widgetPicker');
const launcher = $('#widgets');
const site = $('#writer').dataset.site;

function read(key) {
  try {
    const data = JSON.parse(localStorage.getItem(key));
    if (data && typeof data === 'object') return data;
  } catch {}
  return {};
}

function save(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    $('#widgetError').textContent = 'Browser storage unavailable. Widget progress may not be saved.';
    $('#widgetError').hidden = false;
  }
}

function widgetWindow(host, state, remember, close) {
  const root = host.attachShadow({mode: 'open'});
  root.innerHTML = `
    <div id="handle">
      <div id="tools"></div>
      <span id="move" tabindex="0" role="group" aria-label="Move widget with arrow keys"></span>
      <button id="size" aria-label="Change widget size" title="Change size">
        <svg viewBox="0 0 20 20"><path d="M3 11v6h6M11 3h6v6M3 17l5-5M17 3l-5 5"/></svg>
      </button>
      <button id="collapse"><svg viewBox="0 0 20 20"><path d="M4 10h12"/><path class="plus" d="M10 4v12"/></svg></button>
      <button id="dismiss" aria-label="Close widget" title="Close widget">
        <svg viewBox="0 0 20 20"><path d="M4 4l12 12M4 16 16 4"/></svg>
      </button>
    </div>
    <div id="content"></div>`;
  const handle = root.querySelector('#handle');
  const collapse = root.querySelector('#collapse');
  const widths = [322, 482, 274];
  const width = () => Math.min(widths[state.size] || widths[0], innerWidth * .38);
  let drag;

  function fit() {
    if (mobile.matches || host.hidden) return;
    host.style.setProperty('--width', `${width()}px`);
    document.body.style.setProperty('--widget-space', `${width() + 40}px`);
    const right = document.documentElement.clientWidth - host.offsetWidth - 8;
    const bottom = innerHeight - host.offsetHeight - 8;
    host.style.setProperty('--x', `${Math.max(8, Math.min(state.x ?? right - 12, right))}px`);
    host.style.setProperty('--y', `${Math.max(8, Math.min(state.y ?? bottom - 80, bottom))}px`);
  }
  function layout() {
    document.body.classList.toggle('widget-side', !host.hidden && state.x == null);
    fit();
    window.dispatchEvent(new Event('resize'));
  }
  function move(x, y) {
    state.x = x;
    state.y = y;
    fit();
    const rect = host.getBoundingClientRect();
    state.x = rect.left;
    state.y = rect.top;
  }
  handle.onpointerdown = event => {
    if (mobile.matches || event.target.closest('button') || event.button || !event.isPrimary) return;
    const rect = host.getBoundingClientRect();
    drag = {x: event.clientX - rect.left, y: event.clientY - rect.top};
    handle.setPointerCapture(event.pointerId);
  };
  handle.onpointermove = event => {
    if (drag && event.isPrimary && !mobile.matches) move(event.clientX - drag.x, event.clientY - drag.y);
  };
  handle.onlostpointercapture = () => {
    if (!drag) return;
    drag = null;
    if (state.x + host.offsetWidth >= document.documentElement.clientWidth - 32) {
      delete state.x;
    }
    layout();
    remember();
  };
  root.querySelector('#move').onkeydown = event => {
    const offset = {ArrowUp: [0,-1], ArrowDown: [0,1], ArrowLeft: [-1,0], ArrowRight: [1,0]}[event.key];
    if (!offset) return;
    event.preventDefault();
    const rect = host.getBoundingClientRect();
    move(rect.left + offset[0] * 16, rect.top + offset[1] * 16);
    if (state.x + host.offsetWidth >= document.documentElement.clientWidth - 8) delete state.x;
    layout();
    remember();
  };
  root.querySelector('#size').onclick = () => {
    const rect = host.getBoundingClientRect();
    state.size = ((state.size || 0) + 1) % widths.length;
    if (state.x != null) move(rect.right - width(), rect.top);
    layout();
    remember();
  };
  function minimise(mini) {
    host.classList.toggle('mini', mini);
    collapse.title = mini ? 'Restore' : 'Minimise';
    collapse.setAttribute('aria-label', collapse.title);
    collapse.setAttribute('aria-expanded', !mini);
  }
  collapse.onclick = () => {
    state.mini = !host.classList.contains('mini');
    minimise(state.mini);
    remember();
  };
  root.querySelector('#dismiss').onclick = close;
  minimise(!!state.mini);
  new ResizeObserver(fit).observe(host);
  window.addEventListener('resize', fit);
  window.visualViewport?.addEventListener('resize', () => {
    if (host.hidden || !mobile.matches) return;
    if (visualViewport.height < innerHeight * .8 && document.activeElement.matches('textarea')) minimise(true);
    else if (visualViewport.height >= innerHeight * .8) minimise(!!state.mini);
  });
  return {root, layout};
}

function stylesheet(root, name) {
  return new Promise((resolve, reject) => {
    const link = document.createElement('link');
    link.rel = 'stylesheet';
    link.href = new URL(`../css/${name}.css`, import.meta.url);
    link.onload = resolve;
    link.onerror = reject;
    root.append(link);
  });
}

function watchWriting(editor, onLetters) {
  for (const field of [$('#title'), editor.textarea]) {
    let typing = false;
    function count(event) {
      const letters = event.data?.match(/\p{L}/gu)?.length;
      if (letters) onLetters(letters);
    }
    // OverType also fires insertText when it reformats a selection via execCommand.
    field.addEventListener('beforeinput', event => {
      typing = event.inputType === 'insertText' && !event.isComposing;
    });
    field.addEventListener('input', event => {
      if (typing && !event.isComposing && event.inputType === 'insertText') count(event);
      typing = false;
    });
    field.addEventListener('compositionend', count);
  }
}

async function setup() {
  await window.editorReady;
  if (!launcher?.isConnected) return;
  const editor = OverType.getInstance('#paper');
  const toggle = $('#toggleHedgewitch');
  const hint = $('#widgetHint');
  const introduction = hint.textContent;
  const key = `kitty-widget:${site}:hedgewitch`;
  const state = read(key + ':window');
  const remember = () => save(key + ':window', state);
  const host = document.createElement('aside');
  host.setAttribute('aria-label', 'Hedgewitch');
  host.hidden = true;
  $('#widgetDock').append(host);
  let game, frame, pendingLetters = 0;

  function show(open) {
    state.open = open;
    host.hidden = !open;
    frame.layout();
    toggle.textContent = open ? 'Close' : 'Open';
    toggle.setAttribute('aria-label', `${toggle.textContent} Hedgewitch`);
    toggle.classList.toggle('primary', !open);
    hint.textContent = open ? 'Minimise to keep writing together. Close to pause.' : introduction;
    game.visible(open);
  }
  function unavailable() {
    $('#widgetError').textContent = 'Could not load Hedgewitch. Reconnect and try again.';
    $('#widgetError').hidden = false;
  }
  async function open() {
    toggle.disabled = true;
    try {
      if (!frame) {
        frame = widgetWindow(host, state, remember, () => {
          show(false);
          remember();
          launcher.focus({preventScroll: true});
        });
      }
      if (!game) {
        const [module] = await Promise.all([
          import('./hedgewitch.js'), stylesheet(frame.root, 'widget'), stylesheet(frame.root, 'hedgewitch')
        ]);
        game = module.create(frame.root, witchProgress);
        window.addEventListener('kitty:progress', game.refresh);
      }
      show(true);
      if (pendingLetters) game.write(pendingLetters);
      pendingLetters = 0;
    } catch {
      unavailable();
    } finally {
      toggle.disabled = false;
    }
  }
  watchWriting(editor, n => {
    if (!state.open) return;
    if (game) game.write(n);
    else pendingLetters += n;
  });
  async function preview() {
    if (!picker.open) return;
    try {
      const module = await import('./hedgewitch.js');
      module.preview(picker.querySelector('canvas'), witchProgress.read());
    } catch { unavailable(); }
  }
  window.addEventListener('kitty:appearance', preview);
  window.addEventListener('kitty:progress', preview);
  launcher.onclick = () => {
    picker.showModal();
    witchProgress.refresh();
    preview();
  };
  toggle.onclick = async () => {
    if (host.hidden) {
      await open();
      if (host.hidden) return;
    } else show(false);
    remember();
    picker.close();
    if (mobile.matches && !host.hidden) host.scrollIntoView({block: 'nearest'});
  };

  // Successful publication navigates straight back to the editor.
  const published = `kitty-published:${site}`;
  window.addEventListener('kitty:published', () => {
    if (!host.hidden) {
      try { sessionStorage.setItem(published, $('#writer').dataset.id); } catch {}
    }
  });
  launcher.hidden = false;
  if (state.open) await open();
  try {
    if (sessionStorage.getItem(published) === $('#writer').dataset.id) {
      sessionStorage.removeItem(published);
      game?.published();
    }
  } catch {}
}
setup();
