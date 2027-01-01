const $ = selector => document.querySelector(selector);
const room = $('aside'), paper = $('textarea'), grip = $('#grip');
const choices = [...document.querySelectorAll('nav button')];
const scenes = choices.map((button, i) => {
  illustration(button.querySelector('canvas'), i)(1, 'writing');
  button.onclick = () => choose(i);
  return illustration($('#picture'), i);
});
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
let scene, lastEdit = -Infinity, lastState, units = 0;

function choose(i) {
  scene = i;
  choices.forEach((button, index) => button.setAttribute('aria-pressed', index === i));
  room.dataset.scene = i;
  lastState = null;
  paint();
}
function paint() {
  const now = performance.now(), idle = now - lastEdit;
  let state = 'rest';
  if (idle < 1400) state = 'writing';
  else if (idle > 3500 && idle < 6200) state = 'pet';
  else if (idle > 11000 && Number.isFinite(idle)) state = 'sleep';
  if (reduced.matches && lastState === state) return;
  scenes[scene](reduced.matches ? 1 : now/1000, state);
  lastState = state;
  if (room.classList.contains('mini')) {
    $('#portrait').getContext('2d').drawImage($('#picture'), 39, 10, 96, 96, 0, 0, 96, 96);
  }
}
choose(0);
setInterval(() => { if (!document.hidden) paint(); }, 80);

const projects = ['A luck charm', 'Moonflower ink', 'A spell for rain'];
function progress() {
  const done = Math.floor(units/40);
  const words = paper.value.match(/\S+/g)?.length || 0;
  $('#count').textContent = `${words} ${words===1 ? 'word' : 'words'}`;
  $('#name').textContent = projects[done % projects.length];
  $('#coins').textContent = done * 10;
  $('#progress').textContent = `${units % 40} / 40`;
  $('.track div').style.width = `${units % 40 * 2.5}%`;
}
progress();
for (const field of [paper, $('input')]) {
  field.oninput = event => {
    lastEdit = performance.now();
    if (!event.isComposing) units++;
    progress();
  };
}
$('#mode').onclick = event => {
  const dark = document.documentElement.classList.toggle('dark');
  event.currentTarget.setAttribute('aria-pressed', dark);
};

const viewport = window.visualViewport;
const phone = matchMedia('(max-width: 760px)');
let drag, size = 0;
function position(x, y, width) {
  const left = viewport?.offsetLeft || 0, top = viewport?.offsetTop || 0;
  const w = viewport?.width || innerWidth, h = viewport?.height || innerHeight;
  room.classList.add('moved');
  room.style.width = Math.min(width, w-16, Math.max(245, (h-125)*208/128))+'px';
  room.style.left = Math.max(left+8, Math.min(x, left+w-room.offsetWidth-8))+'px';
  room.style.top = Math.max(top+8, Math.min(y, top+h-room.offsetHeight-8))+'px';
}
function fit() {
  if (!room.classList.contains('moved')) return;
  const r = room.getBoundingClientRect();
  position(r.left, r.top, r.width);
}
function reset() {
  room.classList.remove('moved');
  room.removeAttribute('style');
  size = 0;
}
grip.onpointerdown = e => {
  if (e.button || e.target.closest('button')) return;
  const r = room.getBoundingClientRect();
  drag = {x:e.clientX-r.left, y:e.clientY-r.top, w:r.width};
  grip.setPointerCapture(e.pointerId);
};
grip.onpointermove = e => {
  if (drag) position(e.clientX-drag.x, e.clientY-drag.y, drag.w);
};
grip.onlostpointercapture = () => { drag = null; };
grip.ondblclick = e => { if (!e.target.closest('button')) minimise(false); };
$('#size').onclick = () => {
  size = (size+1)%3;
  if (!size) return reset();
  const r = room.getBoundingClientRect(), w = size===1 ? 628 : 280;
  position(r.right-w, r.top, w);
};
function minimise(mini) {
  const r = room.getBoundingClientRect();
  room.classList.toggle('mini', mini);
  const action = mini ? 'Restore' : 'Minimise';
  $('#hide').title = action;
  $('#hide').setAttribute('aria-label', action);
  if (mini) position(r.right-184, r.top, 184);
  else reset();
  lastState = null;
  paint();
}
$('#hide').onclick = () => minimise(!room.classList.contains('mini'));
function resize() {
  if (phone.matches && viewport.height < innerHeight*.78 && !room.classList.contains('mini')) {
    minimise(true);
    position(innerWidth-192, viewport.offsetTop+8, 184);
  }
  fit();
}
window.addEventListener('resize', fit);
viewport?.addEventListener('resize', resize);
viewport?.addEventListener('scroll', fit);
