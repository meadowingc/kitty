const $ = selector => document.querySelector(selector);
const widget = $('#widget'), handle = $('#handle'), dialog = $('dialog');
const paper = $('#paper'), scene = $('#scene');
const mobile = matchMedia('(max-width: 760px)');
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const drawings = [
  {name: 'The writing desk', draw: canvas => moon(canvas, true), snooze: [76, 33, 1]},
  {name: 'Moonrise', draw: canvas => moon(canvas), snooze: [95, 32, -.45]},
  {name: 'One Line', draw: vignette, snooze: [89, 42, -1]}
];
const inks = [
  {name: 'Sage', ink: '#273630', paper: '#e6ecdd', cost: 0},
  {name: 'Blackberry', ink: '#3c2a44', paper: '#f1e5ee', cost: 5},
  {name: 'Midnight', ink: '#eae8c9', paper: '#212838', cost: 10}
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
const storageKey = 'kitty.ink.desk.v1';
let saved = {};
try {
  saved = JSON.parse(localStorage.getItem(storageKey)) || {};
} catch {}
let project = [...originals, ...volumes].find(p => p.name === saved.project);
// Let writers finish a manuscript started in the previous desk preview.
const previous = new Map([
  ['A Letter to the Rain', [3000, 5]], ['The Silent Book', [6000, 11]],
  ['The Moth Almanac', [12000, 24]], ['The Ripley Scroll', [25000, 55]],
  ['Splendor Solis', [40000, 96]], ['Atalanta Fugiens', [80000, 208]],
  ['The Glass Orchard', [125000, 350]], ['Two Moons, One Sea', [200000, 600]],
  ['The Salt Trilogy', [300000, 990]], ['The Library of Night', [1000000, 4000]],
  ['On Moonflower Ink', [3000, 5]], ['The Grammar of Rain', [10000, 19]]
]);
if (previous.has(saved.project)) {
  const [words, stars] = previous.get(saved.project);
  project = {name: saved.project, words, stars};
}
let letters = project && Number.isSafeInteger(saved.letters) ? saved.letters : 0;
let balance = saved.balance || 0;
let colors = inks.find(i => i.name === saved.colors) || inks[0];
let art = drawings.find(d => d.name === saved.art) || drawings[0];
for (const palette of inks) if (saved.owned?.includes(palette.name)) palette.cost = 0;
let draw = art.draw(scene), edited = null, rewardUntil = 0, lastPose, sleepStart;
const opened = performance.now();
function saveGame() {
  try {
    localStorage.setItem(storageKey, JSON.stringify({
      project: project?.name, letters, balance, colors: colors.name, art: art.name,
      owned: inks.filter(i => !i.cost).map(i => i.name)
    }));
  } catch {
    $('header > span').textContent = 'Nothing saved';
  }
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
  if (widget.hidden || widget.classList.contains('mini') || document.hidden) return;
  if (!force && reduced.matches && lastPose === pose) return;
  if (pose === 'sleep' && lastPose !== pose) sleepStart = now;
  lastPose = pose;
  const still = {writing: 1, rest: 2, sleep: 3, celebrate: 4};
  draw(reduced.matches ? still[pose] : now / 1000, pose, colors.ink, colors.paper);
  if (pose === 'sleep') snores(reduced.matches ? 2 : (now - sleepStart) / 1000);
  $('#nap').setAttribute('aria-pressed', pose === 'sleep');
  $('#nap').textContent = pose === 'sleep' ? 'Wake up' : 'Preview sleep';
}
function update() {
  widget.style.setProperty('--paper', colors.paper);
  widget.style.setProperty('--ink', colors.ink);
  $('#stars').textContent = format(balance);
  $('#wallet').setAttribute('aria-label', `${balance} stars · Open ink shop`);
  $('#project').classList.toggle('idle', !project);
  $('#name').textContent = project ? project.name : 'Choose a project';
  $('#progress').textContent = project ? `${format(Math.floor(letters / lettersPerWord))} / ${format(project.words)} words` : '→';
  $('.track span').style.width = project ? `${100 * letters / (project.words * lettersPerWord)}%` : '0';
  saveGame();
  render(true);
}
function celebrate(message) {
  $('#reward').textContent = message;
  rewardUntil = performance.now() + 2600;
  render(true);
}
function addLetters(n) {
  if (!n || !project) return;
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
function typed(text) {
  addLetters(text?.match(/\p{L}/gu)?.length || 0);
}
for (const field of [paper, $('#title')]) {
  field.addEventListener('input', event => {
    edited = performance.now();
    if (field === paper) {
      const count = paper.value.match(/\S+/g)?.length || 0;
      $('#count').textContent = count === 1 ? '1 word' : `${count} words`;
    }
    if (event.inputType === 'insertText' && !event.isComposing) typed(event.data);
  });
  field.addEventListener('compositionend', event => typed(event.data));
}
$('#sample').onclick = () => celebrate('Preview · Manuscript complete!');
$('#nap').onclick = () => {
  if (widget.hidden) $('#toggle').click();
  if (widget.classList.contains('mini')) minimise(false);
  edited = performance.now() - (lastPose === 'sleep' ? 2000 : 31000);
  rewardUntil = 0;
  $('#reward').textContent = '';
  render(true);
};
update();
setInterval(() => render(), 100);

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
  for (const button of document.querySelectorAll('[data-page]')) {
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
    for (const palette of inks) {
      const button = item(palette.name, 'Ink & paper', palette === colors ? 'In use' : palette.cost ? `${palette.cost} ✦` : 'Use', () => {
        balance -= palette.cost;
        palette.cost = 0;
        colors = palette;
      });
      button.disabled = balance < palette.cost;
      button.style.backgroundColor = palette.paper;
      button.style.color = palette.ink;
    }
    $('#note').textContent = `You have ${format(balance)} ✦. Only game progress is saved in this browser, not your writing.`;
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
for (const button of document.querySelectorAll('[data-page]')) button.onclick = () => notebook(button.dataset.page);
$('#wallet').onclick = () => notebook('shop');
$('#project').onclick = $('#menu').onclick = () => notebook('projects');
$('#close').onclick = () => dialog.close();
dialog.onclick = event => {
  if (event.target !== dialog) return;
  const r = dialog.getBoundingClientRect();
  if (event.clientX < r.left || event.clientX > r.right || event.clientY < r.top || event.clientY > r.bottom) dialog.close();
};

let drag, size = 0;
function position(x, y, width) {
  widget.classList.add('moved');
  widget.style.width = `${Math.min(width, innerWidth-16)}px`;
  widget.style.left = `${Math.max(8, Math.min(x, innerWidth-widget.offsetWidth-8))}px`;
  widget.style.top = `${Math.max(8, Math.min(y, innerHeight-widget.offsetHeight-8))}px`;
}
function fit() {
  if (!widget.classList.contains('moved') || widget.hidden) return;
  if (mobile.matches) {
    widget.classList.remove('moved');
    for (const prop of ['width','left','top']) widget.style.removeProperty(prop);
    size = 0;
  } else {
    const r = widget.getBoundingClientRect();
    position(r.left, r.top, r.width);
  }
}
handle.onpointerdown = event => {
  if (mobile.matches || event.target.closest('button') || event.button) return;
  const r = widget.getBoundingClientRect();
  drag = {x: event.clientX-r.left, y: event.clientY-r.top, width: r.width};
  handle.setPointerCapture(event.pointerId);
};
handle.onpointermove = event => {
  if (drag && !mobile.matches) position(event.clientX-drag.x, event.clientY-drag.y, drag.width);
};
handle.onlostpointercapture = () => { drag = null; };
$('#size').onclick = () => {
  const r = widget.getBoundingClientRect();
  size = (size+1)%3;
  const width = [322,482,274][size];
  position(r.right-width, r.top, width);
};
function minimise(mini) {
  widget.classList.toggle('mini', mini);
  $('#collapse').setAttribute('aria-label', mini ? 'Restore' : 'Minimise');
  $('#collapse').setAttribute('aria-expanded', !mini);
  fit();
  render(true);
}
$('#collapse').onclick = () => minimise(!widget.classList.contains('mini'));
$('#toggle').onclick = () => {
  widget.hidden = !widget.hidden;
  $('#toggle').setAttribute('aria-expanded', !widget.hidden);
  fit();
  render(true);
};
window.addEventListener('resize', fit);
window.visualViewport?.addEventListener('resize', () => {
  if (mobile.matches && visualViewport.height < innerHeight*.8 && document.activeElement.matches('textarea, input')) minimise(true);
});
