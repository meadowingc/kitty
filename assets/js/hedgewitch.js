import {moon} from './moon.js';
import {vignette} from './vignette.js';

const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const drawings = [
  {name: 'The writing desk', draw: canvas => moon(canvas, true), snooze: [76, 33, 1]},
  {name: 'Moonrise', draw: canvas => moon(canvas), snooze: [95, 32, -.45]},
  {name: 'One Line', draw: vignette, snooze: [89, 42, -1]}
];
const inks = [
  {name: 'Sage', cost: 0, light: {ink: '#273630', paper: '#e6ecdd'}, dark: {ink: '#d4e3c5', paper: '#23312c'}},
  {name: 'Blackberry', cost: 5, light: {ink: '#3c2a44', paper: '#f1e5ee'}, dark: {ink: '#efd5e7', paper: '#33263a'}},
  {name: 'Midnight', cost: 10, light: {ink: '#28334c', paper: '#e2e8f4'}, dark: {ink: '#eae8c9', paper: '#212838'}}
];
const originals = [
  {name: 'Journal entry', task: 'One evening in her own words.', words: 1000, stars: 1},
  {name: 'Letter to the coven', task: 'Share the latest village gossip.', words: 3000, stars: 5},
  {name: 'Witch’s Weekly submission', task: 'Send in a story for the autumn issue.', words: 10000, stars: 19}
];
// Count letter runs (including internal apostrophes and hyphens) between the
// Gutenberg plain-text markers, including notes. Round to the nearest thousand.
const volumes = [
  {name: 'The Golden Calf, Which the World Adores, and Desires', author: 'Johann Friedrich Helvetius', edition: 14641, words: 16000, stars: 33},
  {name: 'The Kybalion', author: 'Three Initiates', edition: 14209, words: 34000, stars: 78},
  {name: 'Alchemy: Ancient and Modern', author: 'H. Stanley Redgrove', edition: 43240, words: 41000, stars: 99},
  {name: 'The Book of Talismans, Amulets, and Zodiacal Gems', author: 'William Thomas & Kate Pavitt', edition: 78789, words: 60000, stars: 150},
  {name: 'The Folk-lore of Plants', author: 'T. F. Thiselton-Dyer', edition: 10118, words: 76000, stars: 198},
  {name: 'Hidden Symbolism of Alchemy and the Occult Arts', author: 'Herbert Silberer · tr. Smith Ely Jelliffe', edition: 27755, words: 113000, stars: 316},
  {name: 'The Golden Bough: A Study of Magic and Religion', author: 'James George Frazer · abridged', edition: 3623, words: 410000, stars: 1435}
];
const lettersPerWord = 5;
const format = n => n.toLocaleString('en-US');

function tint(palette) {
  return document.documentElement.classList.contains('dark') ? palette.dark : palette.light;
}

export function preview(canvas, saved) {
  const art = drawings.find(d => d.name === saved.art) || drawings[0];
  const {ink, paper} = tint(inks.find(i => i.name === saved.colors) || inks[0]);
  canvas.parentElement.style.background = paper;
  art.draw(canvas)(1, 'writing', ink, paper);
}

export function create(root, read, save) {
  const $ = selector => root.querySelector(selector);
  const widget = root.host;
  $('#tools').innerHTML = `
    <button id="wallet" title="Ink shop" aria-haspopup="dialog"><b aria-hidden="true">✦</b><span id="stars"></span></button>`;
  $('#content').innerHTML = `
    <canvas id="scene" aria-label="A little witch and her cat"></canvas>
    <button id="project" title="Projects, shop and art" aria-haspopup="dialog">
      <span id="reward" role="status"></span>
      <span id="name"></span><span id="progress"></span>
      <span class="track"><span></span></span>
    </button>
    <dialog aria-label="Hedgewitch notebook">
      <div class="tabs">
        <button data-page="projects">Projects</button>
        <button data-page="shop">Shop</button>
        <button data-page="art">Art</button>
        <button aria-label="Close" id="close"><svg viewBox="0 0 20 20"><path d="M4 4l12 12M4 16 16 4"/></svg></button>
      </div>
      <div id="items"></div>
      <p id="note"></p>
    </dialog>
    <dialog id="switch" aria-labelledby="switchTitle">
      <h2 id="switchTitle">Discard this manuscript?</h2>
      <p id="loss"></p>
      <div class="actions">
        <button id="keep" autofocus>Keep writing</button>
        <button id="discard">Discard &amp; switch</button>
      </div>
    </dialog>`;
  const dialog = $('dialog'), scene = $('#scene');
  let project, letters, balance, palette, colors, art, owned, draw, interval;
  let edited = null, rewardUntil = 0, lastPose, sleepStart;
  const opened = performance.now();
  function refresh() {
    const saved = read();
    project = [...originals, ...volumes].find(p => p.name === saved.project);
    letters = project && Number.isSafeInteger(saved.letters) ? saved.letters : 0;
    balance = Number.isSafeInteger(saved.balance) ? saved.balance : 0;
    palette = inks.find(i => i.name === saved.colors) || inks[0];
    owned = new Set([inks[0].name, ...(Array.isArray(saved.owned) ? saved.owned : [])]);
    const next = drawings.find(d => d.name === saved.art) || drawings[0];
    if (next !== art) {
      art = next;
      draw = art.draw(scene);
    }
    recolor();
    update(false);
    if (dialog.open) notebook($('.tabs [aria-pressed=true]').dataset.page);
  }
  function recolor() {
    colors = tint(palette);
    widget.style.setProperty('--paper', colors.paper);
    widget.style.setProperty('--ink', colors.ink);
    render(true);
  }

  function snores(elapsed) {
    const g = scene.getContext('2d');
    const [x, y, direction] = art.snooze;
    g.fillStyle = colors.ink;
    // A breath sends three little letters up in a loose arc, then a pause.
    for (let i = 0; i < 3; i++) {
      const age = elapsed % 4.8 - i * .78;
      if (age < 0 || age >= 2.7) continue;
      const step = Math.floor(age * 8);
      const left = x + direction * Math.round(step * .65 + Math.sin(step / 3));
      const top = y - step;
      const size = step < 10 ? 4 : 5;
      g.fillRect(left, top, size, 1);
      g.fillRect(left, top + size - 1, size, 1);
      for (let j = 1; j < size - 1; j++) g.fillRect(left + size - j - 1, top + j, 1, 1);
    }
  }
  function render(force = false) {
    const now = performance.now();
    const idle = now - (edited ?? opened);
    const pose = now < rewardUntil ? 'celebrate' : edited !== null && idle < 1450 ? 'writing' :
      idle > 30000 ? 'sleep' : 'rest';
    if (rewardUntil && pose !== 'celebrate') {
      rewardUntil = 0;
      $('#reward').textContent = '';
    }
    if (widget.hidden || widget.classList.contains('mini') || document.hidden) {
      lastPose = null;
      return;
    }
    if (!force && reduced.matches && lastPose === pose) return;
    if (pose === 'sleep' && lastPose !== pose) sleepStart = now;
    lastPose = pose;
    const still = {writing: 1, rest: 2, sleep: 3, celebrate: 4};
    draw(reduced.matches ? still[pose] : now / 1000, pose, colors.ink, colors.paper);
    if (pose === 'sleep') snores(reduced.matches ? 2 : (now - sleepStart) / 1000);
  }
  function update(persist = true) {
    $('#stars').textContent = format(balance);
    $('#wallet').setAttribute('aria-label', `${balance} stars · Open ink shop`);
    $('#project').classList.toggle('idle', !project);
    $('#name').textContent = project ? project.name : 'Choose a project';
    $('#progress').textContent = project ? `${format(Math.floor(letters / lettersPerWord))} / ${format(project.words)} words` : '→';
    $('.track span').style.width = project ? `${100 * letters / (project.words * lettersPerWord)}%` : '0';
    if (persist) save({project: project?.name, letters, balance, colors: palette.name, art: art.name, owned: [...owned]});
  }
  function celebrate(message) {
    $('#reward').textContent = message;
    rewardUntil = performance.now() + 2600;
    render(true);
  }
  function write(n) {
    edited = performance.now();
    if (!project) return;
    letters += n;
    if (letters >= project.words * lettersPerWord) {
      balance += project.stars;
      const finished = project.edition ? 'Transcription complete' : 'Writing complete';
      celebrate(`${finished}!  +${format(project.stars)} ✦`);
      project = undefined;
      letters = 0;
    }
    update();
  }

  const switchDialog = $('#switch');
  $('#keep').onclick = () => switchDialog.close();
  function choose(next) {
    function start() {
      project = next;
      letters = 0;
      rewardUntil = 0;
      $('#reward').textContent = '';
      update();
      dialog.close();
    }
    if (!letters) return start();
    const words = Math.floor(letters / lettersPerWord);
    const amount = words ? `${format(words)} ${words === 1 ? 'word' : 'words'}` : 'less than one word';
    $('#loss').textContent = `Starting “${next.name}” means losing all progress on “${project.name}” (${amount}). Your own text and stars are safe.`;
    $('#discard').onclick = () => {
      switchDialog.close();
      start();
    };
    switchDialog.showModal();
  }
  function notebook(page) {
    for (const button of root.querySelectorAll('[data-page]')) {
      button.setAttribute('aria-pressed', button.dataset.page === page);
    }
    $('#items').replaceChildren();
    function item(title, detail, value, select) {
      const button = document.createElement('button');
      button.className = 'item';
      button.innerHTML = `<span>${title}<small>${detail}</small></span><span>${value}</span>`;
      if (select) button.onclick = () => {
        select();
        update();
        render(true);
        dialog.close();
      };
      $('#items').append(button);
      return button;
    }
    if (page === 'projects') {
      function shelf(name, description, entries) {
        $('#items').insertAdjacentHTML('beforeend', `<h3>${name}</h3><p>${description}</p>`);
        for (const p of entries) {
          const row = item(p.name, `<em>${p.author || p.task}</em>${format(p.words)} words · <span>+${format(p.stars)} ✦</span>`,
            p === project ? 'Current' : 'Start');
          row.classList.toggle('active', p === project);
          row.onclick = () => p === project ? dialog.close() : choose(p);
        }
      }
      shelf('Write', 'She writes something of her own.', originals);
      shelf('Study by transcription', 'She copies a book while you write your own text.', volumes);
      $('#note').textContent = 'Five typed letters make one project word. Switching discards progress.';
    } else if (page === 'shop') {
      for (const option of inks) {
        const cost = owned.has(option.name) ? 0 : option.cost;
        const button = item(option.name, 'Ink & paper', option === palette ? 'In use' : cost ? `${cost} ✦` : 'Use', () => {
          balance -= cost;
          owned.add(option.name);
          palette = option;
          recolor();
        });
        button.disabled = balance < cost;
        button.style.backgroundColor = tint(option).paper;
        button.style.color = tint(option).ink;
      }
      $('#note').textContent = `You have ${format(balance)} ✦. Purchased inks are yours to reuse.`;
    } else {
      for (const option of drawings) {
        const button = item(option.name, option === art ? 'In use' : 'Use', '', () => {
          art = option;
          draw = art.draw(scene);
        });
        const preview = document.createElement('canvas');
        option.draw(preview)(1, 'writing', colors.ink, colors.paper);
        button.lastChild.replaceWith(preview);
      }
      $('#note').textContent = 'Choose a scene. All use the ink and paper selected in the shop.';
    }
    if (!dialog.open) dialog.showModal();
    dialog.scrollTop = 0;
  }
  for (const button of root.querySelectorAll('[data-page]')) button.onclick = () => notebook(button.dataset.page);
  $('#wallet').onclick = () => notebook('shop');
  $('#project').onclick = () => notebook('projects');
  $('#close').onclick = () => dialog.close();
  dialog.onclick = event => {
    if (event.target !== dialog) return;
    const r = dialog.getBoundingClientRect();
    if (event.clientX < r.left || event.clientX > r.right || event.clientY < r.top || event.clientY > r.bottom) dialog.close();
  };

  refresh();
  window.addEventListener('kitty:appearance', () => {
    recolor();
    if (dialog.open && !switchDialog.open) {
      const page = $('.tabs [aria-pressed=true]').dataset.page;
      if (page !== 'projects') notebook(page);
    }
  });
  return {
    write, refresh,
    published: () => celebrate('Published! ✦'),
    visible(open) {
      clearInterval(interval);
      if (!open) return;
      render(true);
      interval = setInterval(() => render(), 100);
    }
  };
}
