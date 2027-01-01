const $ = selector => document.querySelector(selector);
const gallery = $('.gallery');
const phone = matchMedia('(max-width: 760px)');
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const poses = [...document.querySelectorAll('#poses button')];
let selected = 2, solo = true, revealed = false, zoom = false, contest = false;
let state = 'rest', paused = reduced.matches, slow = false;
let frame = 0, idleFrames = null, celebration = null;
const fps = 12;

const entries = [
  ['Original', 'Original', canvas => illustration(canvas, 0)],
  ['A', 'Opus 5.6', opus],
  ['Revised A', 'Revised A', canvas => opus(canvas, true)],
].map(([label, artist, create], index) => {
  const card = document.createElement('button');
  card.className = 'entry';
  card.innerHTML = `<span class="label"><span></span><span></span></span>
    <span class="screen"><canvas></canvas></span>`;
  gallery.append(card);
  const tab = document.createElement('button');
  $('#switcher').append(tab);
  tab.onclick = () => { selected = index; layout(); };
  card.onclick = () => {
    if (phone.matches) selected = (index + 1) % entries.length;
    else {
      selected = index;
      solo = !solo;
    }
    layout();
  };
  const canvas = card.querySelector('canvas');
  return {card, tab, label, artist, draw: create(canvas), canvas};
});

function sparkle(canvas, progress) {
  const ctx = canvas.getContext('2d');
  ctx.save();
  ctx.resetTransform();
  for (let i = 0; i < 26; i++) {
    const t = (progress - (i % 7) * .05) * 1.5;
    if (t <= 0 || t >= 1) continue;
    const angle = i * 2.4;
    const x = Math.round(91 + Math.sin(angle) * (16 + Math.sqrt(t) * 74));
    const y = Math.round(104 - (100 + Math.cos(angle) * 42) * t + 35 * t * t);
    const r = Math.round(Math.sin(Math.PI * t) * (i % 3 ? 1 : 3));
    ctx.fillStyle = ['#fff4bb', '#ffbc6a', '#ffa594'][i % 3];
    ctx.fillRect(x-r, y, 2*r+1, 1);
    ctx.fillRect(x, y-r, 1, 2*r+1);
    ctx.fillStyle = '#fffbe6';
    ctx.fillRect(x, y, 1, 1);
  }
  ctx.restore();
}

function layout() {
  gallery.classList.toggle('solo', solo || phone.matches);
  const action = phone.matches ? 'Next →' : solo ? 'Compare all' : 'Enlarge ↗';
  entries.forEach(({card, tab, label, artist}, i) => {
    card.classList.toggle('chosen', i === selected);
    tab.setAttribute('aria-pressed', i === selected);
    tab.textContent = card.querySelector('.label span').textContent = revealed ? artist : label;
    card.querySelector('.label span:last-child').textContent = action;
  });
  draw();
}
function draw() {
  const seconds = frame / fps;
  for (const entry of entries) {
    if (!entry.card.offsetWidth) continue;
    entry.draw(seconds, state);
    if (celebration !== null) sparkle(entry.canvas, (frame - celebration) / (2 * fps));
  }
}
function controls() {
  gallery.dataset.pose = state;
  for (const pose of poses) pose.setAttribute('aria-pressed', pose.dataset.state === state);
  const button = $('#pause');
  button.title = paused ? 'Play' : 'Pause';
  button.setAttribute('aria-label', button.title);
  button.querySelector('path').setAttribute('d', paused ? 'M5 3L16 10L5 17Z' : 'M6 4h2v12H6zM12 4h2v12h-2z');
  $('.status').textContent = paused ? `Frame ${frame}` : idleFrames === null ? 'Looping' : 'Following you';
}
function advance(step) {
  frame = Math.max(0, frame + step);
  if (idleFrames !== null) {
    idleFrames = Math.max(0, idleFrames + step);
    const idle = idleFrames / fps;
    const next = idle < 1.4 ? 'writing' : idle < 3.5 ? 'rest' : idle < 6.2 ? 'pet' : idle < 11 ? 'rest' : 'sleep';
    if (next !== state) {
      state = next;
      controls();
    }
  }
  draw();
}
for (const pose of poses) {
  pose.onclick = () => {
    idleFrames = null;
    celebration = null;
    state = pose.dataset.state;
    frame = 0;
    controls();
    draw();
  };
}
$('#text').oninput = () => {
  if (idleFrames === null || state !== 'writing') {
    frame = 0;
    celebration = null;
  }
  idleFrames = 0;
  state = 'writing';
  paused = reduced.matches;
  controls();
  draw();
};
$('#pause').onclick = () => { paused = !paused; controls(); };
$('#celebrate').onclick = () => {
  celebration = frame - (reduced.matches ? fps : 0);
  paused = reduced.matches;
  controls();
  draw();
};
function step(amount) {
  paused = true;
  advance(amount);
  controls();
}
$('#next').onclick = () => step(1);
$('#back').onclick = () => step(-1);
$('#slow').onclick = event => {
  slow = !slow;
  event.currentTarget.setAttribute('aria-pressed', slow);
};
$('#zoom').onclick = event => {
  zoom = !zoom;
  event.currentTarget.setAttribute('aria-pressed', zoom);
  gallery.classList.toggle('zoom', zoom);
};
$('#version').onclick = event => {
  const entry = entries[2];
  contest = !contest;
  entry.label = contest ? 'B' : 'Revised A';
  entry.artist = contest ? 'Astra 6.3' : 'Revised A';
  entry.draw = contest ? astra(entry.canvas) : opus(entry.canvas, true);
  event.currentTarget.textContent = contest ? 'Show revision' : 'Show contest';
  $('#reveal').hidden = !contest;
  selected = 2;
  solo = !contest;
  layout();
};
$('#reveal').onclick = event => {
  revealed = !revealed;
  event.currentTarget.setAttribute('aria-pressed', revealed);
  event.currentTarget.textContent = revealed ? 'Hide artists' : 'Reveal artists';
  layout();
};
phone.addEventListener('change', layout);
controls();
layout();
let tick = 0;
setInterval(() => {
  if (document.hidden || paused) return;
  if (!slow || ++tick % 3 === 0) advance(1);
}, 1000 / fps);
