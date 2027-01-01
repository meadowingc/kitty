// One Line: a witch writes the ground, and the far end of the line is her cat's tail.
// Strictly two colours, no antialiasing. Each state is an authored pose; changes ease between them.
export function vignette(canvas) {
  const W = canvas.width = 160, H = canvas.height = 72, GROUND = 61;
  const screen = canvas.getContext('2d');
  const bits = new Uint8Array(W * H);
  const TAU = Math.PI * 2;

  // ---- Pixels ----------------------------------------------------------------
  function dot(x, y, on = 1) {
    x = Math.round(x);
    y = Math.round(y);
    if (x >= 0 && y >= 0 && x < W && y <= GROUND) bits[y * W + x] = on;
  }
  // A one-pixel pen line; the elbow of every stair step is dropped so curves stay thin.
  function stroke(points, on = 1) {
    const run = [];
    points.forEach(([x, y], i) => {
      x = Math.round(x);
      y = Math.round(y);
      const [u, v] = i ? run[run.length - 1] : [x, y];
      const n = Math.max(Math.abs(x - u), Math.abs(y - v));
      if (!i) run.push([x, y]);
      for (let k = 1; k <= n; k++) run.push([Math.round(u + (x - u) * k / n), Math.round(v + (y - v) * k / n)]);
    });
    for (let i = 1; i < run.length - 1; i++) {
      const [a, b, c] = [run[i - 1], run[i], run[i + 1]];
      if (Math.abs(a[0] - c[0]) === 1 && Math.abs(a[1] - c[1]) === 1 && (a[0] === b[0] || a[1] === b[1])) run.splice(i, 1);
    }
    for (const [x, y] of run) dot(x, y, on);
  }
  function curve(points, closed = false) {
    const out = [], n = points.length;
    const p = i => points[closed ? (i + n) % n : Math.max(0, Math.min(n - 1, i))];
    for (let i = 0; i < (closed ? n : n - 1); i++) {
      const [a, b, c, d] = [p(i - 1), p(i), p(i + 1), p(i + 2)];
      for (let t = 0; t < 1; t += .1) {
        out.push([0, 1].map(k => b[k] + .5 * t * (c[k] - a[k] + t * (2*a[k] - 5*b[k] + 4*c[k] - d[k] + t * (3*(b[k] - c[k]) + d[k] - a[k])))));
      }
    }
    out.push(closed ? out[0] : points[n - 1]);
    return out;
  }
  function fill(points, on) {
    for (let y = 0; y < H; y++) {
      const xs = [];
      points.forEach(([x, v], i) => {
        const [u, w] = points[(i || points.length) - 1];
        if ((v > y) !== (w > y)) xs.push(x + (u - x) * (y - v) / (w - v));
      });
      xs.sort((a, b) => a - b);
      for (let i = 1; i < xs.length; i += 2) for (let x = Math.ceil(xs[i - 1]); x <= xs[i]; x++) dot(x, y, on);
    }
  }
  function shape(points, on = 0) {
    const edge = curve(points, true);
    fill(edge, on);
    stroke(edge);
  }
  function stamp(rows, x, y) {
    rows.forEach((row, j) => [...row].forEach((c, i) => {
      if (c !== '.') dot(Math.round(x) + i, Math.round(y) + j, +(c === '#'));
    }));
  }

  // ---- Poses -------------------------------------------------------------------
  // Matching point lists, so any pose can ease into any other.
  const POSES = {
    writing: {
      robe: [[107,43], [104,47], [100,52], [94,56], [91,61], [91,61], [112,61], [127,61], [127,61], [125,54], [120,47], [114,43]],
      sleeve: [[112,47], [102,47], [89,52], [89,52], [90,56], [90,56], [99,59], [106,57], [113,54]],
      hair: [[111,34], [118,40], [122,48], [128,56], [139,60], [126,60], [116,55], [110,45]],
      head: [106, 38], hat: [107, 31], tilt: [-.08, 0], nib: [80, 61], quill: [-.04, 0]
    },
    rest: {
      robe: [[110,43], [106,47], [101,52], [95,55], [91,61], [91,61], [112,61], [128,61], [128,61], [127,54], [123,46], [117,42]],
      sleeve: [[115,46], [106,48], [92,51], [92,51], [92,55], [92,55], [99,59], [107,57], [115,53]],
      hair: [[115,33], [123,39], [127,47], [131,56], [141,60], [129,60], [120,55], [114,44]],
      head: [109, 37], hat: [112, 29], tilt: [.3, 0], nib: [90, 57], quill: [-.72, 0]
    },
    sleep: {
      robe: [[106,50], [100,52], [95,55], [91,58], [90,61], [90,61], [112,61], [129,61], [129,61], [128,55], [122,49], [114,47]],
      sleeve: [[113,55], [105,56], [93,57], [93,57], [90,61], [90,61], [99,61], [106,61], [113,61]],
      hair: [[108,45], [117,46], [124,50], [131,57], [142,60], [130,60], [120,57], [112,52]],
      head: [101, 53], hat: [103, 48], tilt: [-.34, 0], nib: [54, 60], quill: [1.45, 0]
    },
    celebrate: {
      robe: [[108,40], [105,44], [102,51], [96,56], [93,61], [93,61], [112,61], [126,61], [126,61], [125,53], [120,44], [115,40]],
      sleeve: [[113,43], [102,44], [87,38], [87,38], [86,42], [86,42], [97,53], [105,53], [113,50]],
      hair: [[113,31], [121,36], [126,45], [132,53], [141,56], [129,58], [119,53], [112,42]],
      head: [107, 35], hat: [110, 26], tilt: [.24, 0], nib: [79, 43], quill: [.3, 0]
    }
  };
  const names = Object.keys(POSES);

  // Profiles facing the page; 'o' is paper, so the face always covers what is behind it.
  const FACE = eye => ['.#ooooooo', '.#ooooooo', ...eye, '#oooooooo', '#oooooooo', '.#ooooooo', '.#ooooooo', '..#oooooo', '...###ooo'];
  const FACES = {
    down: FACE(['.#ooooooo', '.#o##oooo']),
    open: FACE(['.#oo#oooo', '.#oo#oooo']),
    shut: FACE(['.#ooooooo', '.#o###ooo'])
  };
  const CATS = {
    sit: [
      '.....#...#....',
      '.....##.##....',
      '....#######...',
      '....########..',
      '....########..',
      '....#######...',
      '.....#####....',
      '....######....',
      '...########...',
      '...########...',
      '..##########..',
      '..##########..',
      '.############.',
      '.############.',
      '.############.',
      '.############.',
      '..###########.'
    ],
    crouch: [
      '......#...#....',
      '......##.##....',
      '.....#######...',
      '.....########..',
      '....########...',
      '...########....',
      '..##########...',
      '.############..',
      '.############..',
      '.############..',
      '..###########..'
    ],
    curl: [
      '.......#####.......',
      '.#..#.########.....',
      '.##############....',
      '.###############...',
      '################...',
      '#################..',
      '#################..',
      '.################..',
      '..###############..'
    ],
    reach: [
      '......#...#....',
      '......##.##....',
      '.....#######...',
      '.....########..',
      '.....########..',
      '.....#######..#',
      '......#####..##',
      '......########.',
      '.....#######...',
      '....########...',
      '....########...',
      '....########...',
      '...#########...',
      '...#########...',
      '...##########..',
      '..###########..',
      '..###########..',
      '..###########..',
      '...##########..'
    ]
  };

  // ---- Handwriting ---------------------------------------------------------------
  // Loop heights spell unhurried words; a zero is the glide between them.
  const LETTERS = [5,10,5,5,0, 5,5,10,6,0, 10,5,5,5,6,0, 5,10,10,5,0, 6,5,5,5,0];
  const WIDE = 7;
  function script(q) {
    const i = Math.floor(q / WIDE), f = q / WIDE - i, n = LETTERS.length;
    const tall = LETTERS[(i % n + n) % n], a = f * TAU;
    return [tall ? 2.7 * Math.sin(a) : 0, -tall * (1 - Math.cos(a)) / 2];
  }

  // ---- Timing ----------------------------------------------------------------------
  let last = -1, now = '', was = '', since = 9, written = 0, from = [], weight = [];
  function advance(seconds, state) {
    const dt = seconds - last;
    last = seconds;
    if (!now || dt < 0 || dt > .5) {
      now = was = state;
      since = 9;
      written = 300 + seconds * 7;
      weight = names.map(n => +(n === state));
      from = weight;
      return;
    }
    if (state !== now) {
      was = now;
      now = state;
      from = weight;
      since = 0;
    }
    since += dt;
    const t = Math.min(1, since / 1.3), ease = t * t * (3 - 2 * t);
    weight = names.map((n, i) => from[i] + ((n === now) - from[i]) * ease);
    written += dt * 7 * weight[0] ** 2;
  }

  // ---- The line ----------------------------------------------------------------------
  const flutter = t => [Math.sin(t * 1.5) * 2, Math.cos(t * 1.5) * 1.6];
  function thread(t, [, , asleep, joy]) {
    const nib = POSES.celebrate.nib.map((v, k) => v + flutter(t)[k]);
    const line = [], start = 44, end = POSES.writing.nib[0], whole = Math.floor(written);
    const flourish = curve([[44,61], [55,60], [65,54], [69,41], [62,28], [51,27], [47,36], [54,45], [67,47], nib]);
    const from = Math.floor(written * 5) / 5;
    for (let q = from; ; q -= .2) {
      const x = end - (whole - q);
      if (x < start) break;
      const loose = Math.max(0, Math.min(1, (x - 46) / 14)) * (1 - asleep);
      const [dx, dy] = script(q);
      line.push([x + dx * loose, GROUND + dy * loose]);
    }
    line.reverse();
    if (joy > .001) {
      line.forEach((p, i) => {
        const u = i / (line.length - 1), k = u * (flourish.length - 1), j = Math.floor(k);
        const [a, b] = [flourish[j], flourish[Math.min(j + 1, flourish.length - 1)]];
        const drift = Math.sin(u * Math.PI) * Math.sin(t * 1.5 - u * 5) * 1.6;
        p[0] += (a[0] + (b[0] - a[0]) * (k - j) - p[0]) * joy;
        p[1] += (a[1] + (b[1] - a[1]) * (k - j) + drift - p[1]) * joy;
      });
    }
    stroke(line);
  }

  // ---- Cat -----------------------------------------------------------------------------
  function cat(t) {
    const kind = {writing: 'sit', rest: 'sit', sleep: 'curl', celebrate: 'reach'};
    const turning = kind[was] !== kind[now] && since > .35 && since < .8;
    const kindNow = turning ? 'crouch' : kind[since < .5 ? was : now];
    const rows = CATS[kindNow].slice();
    const beat = t % 7.3;
    if (kindNow === 'sit' && beat > 5 && beat < 5.25) rows[0] = '.........##...';
    if (kindNow === 'curl' && t % 4.4 > 2.2) rows[0] = '...................';
    stamp(rows, 20, GROUND + 1 - rows.length);
    // Now and then the tail lifts, and its ripple runs a little way into the line.
    const flick = kindNow === 'sit' ? Math.max(0, Math.sin(t * .9)) ** 2 * 3 : 0;
    const tail = curve([[29,60], [36,61 - flick], [44,61]]);
    stroke(tail);
    stroke(tail.filter(p => p[0] < 40).map(([x, y]) => [x, y - 1]));
  }

  // ---- Witch -----------------------------------------------------------------------------
  function quill([x, y], angle, sway) {
    const s = Math.sin(angle), c = Math.cos(angle);
    const spot = (along, side, bend = 0) => [x + s * along + c * (side + bend), y - c * along + s * (side + bend)];
    shape([spot(8, 0), spot(12, -2, sway * .2), spot(19, -3, sway * .6), spot(26, 0, sway), spot(20, 3, sway * .7), spot(12, 2, sway * .2)]);
    stroke(curve([spot(0, 0), spot(8, 0), spot(16, 0, sway * .4), spot(22, 0, sway * .8)]));
  }
  function hat([x, y], tilt, sway) {
    const s = Math.sin(tilt), c = Math.cos(tilt);
    const put = ([u, v]) => [x + u * c - v * s, y + u * s + v * c];
    shape([[-16,2], [-9,-1], [0,-3], [9,-2], [17,1], [9,3], [0,3], [-9,3]].map(put), 1);
    shape([[-7,0], [-6,-6], [-3,-13], [2,-19], [9 + sway,-22], [16 + sway,-19], [18 + sway,-14 + sway], [13 + sway,-16], [9,-13], [8,-7], [8,0]].map(put), 1);
    stroke(curve([[-7,-4], [0,-3], [8,-5]].map(put)), 0);
  }
  function witch(t, blend, nib, pose, feather) {
    const [scribe, , asleep, joy] = blend;
    const breath = Math.sin(t * (1.5 - asleep * .5)) * .6;
    const lift = ([x, y]) => [x, y + (y < 58 ? breath * (61 - y) / 22 : 0)];
    const angle = pose.quill[0], grip = [nib[0] + 7 * Math.sin(angle), nib[1] - 7 * Math.cos(angle)];
    const drift = Math.sin(t * .8);

    shape(pose.robe.map(lift));
    const lock = pose.hair.map(([x, y], i) => lift([x + (i > 1 && i < 6 ? drift * .7 : 0), y - (i === 4 ? .5 + drift * .8 : 0)]));
    shape(lock, 1);

    const [x, y] = lift(pose.head);
    const blink = t % 5.1 > 4.95;
    if (asleep < .75) stamp(FACES[blink || asleep > .2 ? 'shut' : scribe > .5 ? 'down' : 'open'], x - 8, y - 4);
    // One paper-white strand keeps the hair from closing up into a block.
    stroke(curve([1, 2, 3].map(i => [(lock[i][0] * 2 + lock[8 - i][0]) / 3, (lock[i][1] * 2 + lock[8 - i][1]) / 3])), 0);
    hat(lift(pose.hat), pose.tilt[0] + drift * .015, drift * .8);

    const follow = [0, .2, 1, 1, 1, 1, .4, .1, 0];
    const cuff = lift(pose.sleeve[2]), held = Math.max(0, 1 - asleep * 1.6);
    const reach = [(grip[0] + 5 - cuff[0]) * held, (grip[1] - 1 - cuff[1]) * held];
    const cloth = pose.sleeve.map((p, i) => {
      const [u, v] = lift(p);
      return [u + reach[0] * follow[i], v + reach[1] * follow[i]];
    });
    // The shoulder is left open so the arm belongs to the cloak.
    const edge = curve(cloth);
    fill(edge, 0);
    stroke(edge);
    feather();
    if (held > .3) stamp(['.####', '#oooo', '.####'], grip[0] - 1, cloth[2][1]);
  }

  // ---- Small weather: one thing in the sky, drawn rather than faded in ---------------------
  function moon(amount) {
    if (amount < .5) return;
    const rim = [], inner = [];
    for (let k = 0; k <= 1; k += .04) {
      const a = -.9 - k * 4.1, b = -1.32 - (1 - k) * 3.26;
      rim.push([60 + 8 * Math.cos(a), 22 + 8 * Math.sin(a)]);
      inner.push([64 + 6.6 * Math.cos(b), 22 + 6.6 * Math.sin(b)]);
    }
    inner.push(rim[0]);
    const all = rim.concat(inner);
    stroke(all.slice(0, Math.ceil(all.length * (amount - .5) * 2)));
  }
  function stars(t, amount) {
    [[38,16, 0], [70,11, 1.1], [144,13, 2.2]].forEach(([x, y, d]) => {
      const pulse = (t * .5 + d) % 3.3;
      if (amount < .6 || pulse > 2.2) return;
      dot(x, y);
      if (pulse > .35 && pulse < 1.8) for (const [u, v] of [[1,0], [-1,0], [0,1], [0,-1]]) for (const k of [1, 2]) dot(x + u * k, y + v * k);
    });
  }

  return function draw(seconds, state, ink, paper) {
    const tick = Math.round(seconds * 12) / 12;
    advance(tick, POSES[state] ? state : 'writing');
    bits.fill(0);
    const pose = {};
    for (const part of ['robe', 'sleeve', 'hair']) {
      pose[part] = POSES.writing[part].map((_, i) => [0, 1].map(k => names.reduce((sum, n, j) => sum + POSES[n][part][i][k] * weight[j], 0)));
    }
    for (const part of ['head', 'hat', 'tilt', 'nib', 'quill']) {
      pose[part] = [0, 1].map(k => names.reduce((sum, n, j) => sum + POSES[n][part][k] * weight[j], 0));
    }
    const [scribe, resting, asleep, joy] = weight;
    const [dx, dy] = script(written);
    const nib = [
      pose.nib[0] + (dx + written % 1) * scribe + flutter(tick)[0] * joy,
      pose.nib[1] + dy * scribe + Math.sin(tick * 1.1) * .8 * resting + flutter(tick)[1] * joy
    ];
    moon(asleep);
    stars(tick, joy);
    thread(tick, weight);
    cat(tick);
    witch(tick, weight, nib, pose, () => quill(nib, pose.quill[0], (dx * .8 * scribe + Math.sin(tick * 1.2)) * (1 - asleep)));

    screen.fillStyle = paper;
    screen.fillRect(0, 0, W, H);
    screen.fillStyle = ink;
    for (let y = 0; y < H; y++) {
      for (let x = 0, n; x < W; x += n) {
        for (n = 1; x + n < W && bits[y * W + x + n] === bits[y * W + x];) n++;
        if (bits[y * W + x]) screen.fillRect(x, y, n, 1);
      }
    }
  };
}
