// Hearth, redrawn. Hands, cuffs and faces are pixel maps; every arm position is its own drawing.
// Poses step at 10 drawings a second, and state changes play short in-betweens when time is continuous.
function opus(canvas, refined = false) {
  const W = canvas.width = 208, H = canvas.height = 128, FPS = 10;
  const layer = () => {
    const c = document.createElement('canvas');
    c.width = W;
    c.height = H;
    return c;
  };
  const screen = canvas.getContext('2d');
  const room = layer(), desk = layer(), bust = layer(), skew = layer();
  let g = room.getContext('2d');
  let seed = 421;
  const roll = n => Math.floor((seed = seed * 16807 % 2147483647) / 2147483647 * n);

  const ink = '#1c142c', cream = '#fff4bf', gold = '#ffbe5d', amber = '#d9803f';
  const night = '#33224a', robe = '#4d3264', fold = '#6f4b86', rim = '#c08096', lining = '#5e2b49';
  const hair = '#b84f3b', shade = '#7a3038', shine = '#ff9453';
  const face = '#ffc289', blush = '#ed825f';
  const swatch = {
    k: ink, o: '#7d3440', d: '#c96a50', b: '#ee9a69', s: face, h: '#ffe0ae',
    w: cream, m: '#a34a48', g: gold, n: '#5b2438', p: '#ff7f8c', q: '#9c3557'
  };

  // ---- Drawing tools -------------------------------------------------------
  function box(c, x, y, w = 1, h = 1) {
    g.fillStyle = c;
    g.fillRect(Math.round(x), Math.round(y), w, h);
  }
  function line(c, x, y, u, v, weight = 1) {
    const n = Math.max(Math.abs(u - x), Math.abs(v - y), 1);
    for (let i = 0; i <= n; i++) box(c, x + (u - x) * i / n, y + (v - y) * i / n, weight, weight);
  }
  function path(c, ...p) {
    for (let i = 2; i < p.length; i += 2) line(c, p[i-2], p[i-1], p[i], p[i+1]);
  }
  function poly(c, ...p) {
    const ys = p.filter((_, i) => i % 2);
    for (let y = Math.min(...ys); y < Math.max(...ys); y++) {
      const xs = [];
      for (let i = 0, j = p.length - 2; i < p.length; j = i, i += 2) {
        if ((p[i+1] > y) !== (p[j+1] > y)) {
          xs.push(Math.round(p[i] + (p[j] - p[i]) * (y - p[i+1]) / (p[j+1] - p[i+1])));
        }
      }
      xs.sort((a, b) => a - b);
      for (let i = 1; i < xs.length; i += 2) box(c, xs[i-1], y, xs[i] - xs[i-1]);
    }
    path(c, ...p, p[0], p[1]);
  }
  function oval(c, x, y, w, h = w) {
    for (let i = -h; i <= h; i++) {
      const r = Math.round(w * Math.sqrt(1 - (i / h) ** 2));
      box(c, x - r, y + i, 2 * r + 1);
    }
  }
  function at(x, y, draw) {
    g.save();
    g.translate(x, y);
    draw();
    g.restore();
  }
  function outlined(c, ...p) {
    for (const [x, y] of [[-1, 0], [1, 0], [0, -1], [0, 1]]) at(x, y, () => poly(ink, ...p));
    poly(c, ...p);
  }
  function stamp(rows, x, y) {
    rows.forEach((row, j) => {
      for (let i = 0; i < row.length;) {
        let n = 1;
        while (row[i + n] === row[i]) n++;
        if (swatch[row[i]]) box(swatch[row[i]], x + i, y + j, n);
        i += n;
      }
    });
  }
  function wash(y, h, ...colors) {
    const gradient = g.createLinearGradient(0, y, 0, y + h);
    colors.forEach((c, i) => gradient.addColorStop(i / (colors.length - 1), c));
    box(gradient, 0, y, W, h);
  }
  function glow(x, y, r, color) {
    const light = g.createRadialGradient(x, y, 0, x, y, r);
    light.addColorStop(0, color);
    light.addColorStop(1, color.slice(0, 7) + '00');
    box(light, x - r, y - r, 2 * r, 2 * r);
  }
  function star(c, x, y, r) {
    box(c, x - r, y, 2 * r + 1);
    box(c, x, y - r, 1, 2 * r + 1);
    if (r > 2) box(c, x - 1, y - 1, 3, 3);
  }

  // ---- The room, painted once ----------------------------------------------
  function bottle(x, y, c, d) {
    oval(ink, x, y - 4, 5, 4);
    oval('#91677e', x, y - 4, 4, 3);
    box('#bb8792', x - 2, y - 12, 5, 8);
    box('#734452', x - 1, y - 14, 3, 3);
    box('#e3ad83', x - 2, y - 14, 5);
    box('#ffd897', x - 3, y - 11, 7);
    oval(c, x, y - 4, 4, 3);
    box(d, x - 3, y - 6, 7, 2);
    box(cream, x - 2, y - 7, 1, 3);
    box(d, x, y - 2, 2);
    glow(x, y - 5, 12, d + '36');
  }
  function books(x, y, count) {
    for (let i = 0; i < count; i++) {
      const w = 4 + roll(5), h = 12 + roll(11);
      const c = ['#884040', '#79507a', '#b06049', '#3b6069', '#b87946', '#77435c'][roll(6)];
      box(ink, x, y - h, w, h);
      box(c, x, y - h, w - 1, h - 1);
      box('#48244370', x + w - 3, y - h + 1, 2, h - 2);
      for (const j of [y - h + 2, y - h + 4, y - 4]) box('#f4b56f', x, j, w - 2);
      box('#ffd29770', x + 1, y - h + 6, 1, h - 11);
      x += w;
    }
  }
  function pine(c, x, y, h) {
    box(c, x, y - h, 1, h);
    for (let i = 2; i < h; i += 2) {
      const w = Math.floor(i / 5) + roll(2);
      line(c, x, y - h + i - 2, x - w, y - h + i + w / 2, 2);
      line(c, x, y - h + i - 2, x + w, y - h + i + w / 2, 2);
    }
  }
  function cottage() {
    wash(0, H, '#23182f', '#633348', '#a95538');
    for (let y = 1; y < 94; y += 12) {
      box('#361e34', 0, y, W, 2);
      for (let i = 0; i < 26; i++) box('#ffbd661c', roll(W), y + 3 + roll(9), roll(12));
    }
    for (const x of [0, 48, 118, 198]) {
      box('#26162d', x, 0, 9, 100);
      box('#71384a', x + 2, 0, 5, 100);
      box('#ae5d4c', x + 6, 0, 1, 100);
    }
    for (const y of [22, 51, 81]) {
      box('#25172d', 0, y, 54, 6);
      box('#914648', 0, y, 54, 3);
      box('#df8553', 0, y, 54);
      if (y === 51) {
        bottle(9, y - 1, '#236a67', '#85e5b0');
        bottle(22, y - 1, '#b13a60', '#ff7791');
        books(30, y, 3);
      } else books(2, y, 7);
    }
    // Round-topped leaded window, looking north.
    for (const [r, c] of [[35, ink], [33, '#96504a'], [31, '#4c2941'], [29, ink]]) {
      oval(c, 162, 36, r);
      box(c, 162 - r, 36, r * 2 + 1, 49);
    }
    g.save();
    g.beginPath();
    g.arc(162, 36, 27, Math.PI, 0);
    g.lineTo(189, 81);
    g.lineTo(135, 81);
    g.clip();
    wash(8, 74, '#222058', '#554e9f', '#bd82ab');
    for (let i = 0; i < 46; i++) box('#dec9ef', 135 + roll(54), 10 + roll(50));
    glow(171, 29, 22, '#f9c7b790');
    oval('#ffedba', 171, 29, 9);
    oval('#635698', 175, 26, 8);
    star(cream, 148, 35, 2);
    for (let i = 0; i < 3; i++) {
      for (let x = 133; x < 196; x += 5) pine(['#604b89', '#373260', '#27213f'][i], x, 81, 15 + roll(27) - i * 5);
    }
    for (const x of [155, 165]) box('#36213d', x, 8, 2, 75);
    box('#36213d', 134, 43, 58, 3);
    box('#ac6763', 134, 46, 58);
    g.restore();
    box(ink, 126, 82, 75, 5);
    box('#bd6a52', 126, 82, 75, 2);
    for (let i = 0; i < 8; i++) {
      const x = 187 + roll(20), h = 18 + roll(47);
      line('#27373c', x, 0, x - 3, h);
      for (let y = 2; y < h; y += 6) {
        const a = x + roll(9) - 6;
        oval(['#325354', '#608060', '#243847'][roll(3)], a, y, 2, 4);
        box('#a2a45f', a - 1, y - 2, 1, 2);
      }
    }
    // Dried herbs, string of brass stars.
    path(ink, 48, 0, 66, 9, 85, 12, 109, 9, 134, 0);
    for (const [x, y] of [[61, 7], [76, 11], [108, 9], [124, 4]]) {
      const drop = roll(10) + 4;
      box('#d68752', x, y, 1, drop);
      star(gold, x, y + drop, 2);
      box(cream, x, y + drop);
    }
    for (let i = 0; i < 16; i++) oval(i % 2 ? '#827448' : '#485647', 55 + roll(9), 13 + roll(17), 1, 4);
    glow(68, 76, 59, '#ff944b62');
    glow(162, 77, 47, '#ef8a5833');
  }
  // Squat, wide-mouthed inkwell. The front is repainted over a dipped nib.
  function inkwell(front) {
    if (!front) {
      oval(ink, 31, 112, 9, 6);
      box(ink, 26, 103, 11, 4);
      box('#0f0a1c', 27, 104, 9, 2);
    }
    oval('#513361', 31, 112, 8, 5);
    oval('#7c5a96', 29, 111, 4, 2);
    box('#c79bc4', 26, 110, 3);
    box(ink, 25, 105, 1, 2);
    box(ink, 37, 105, 1, 2);
    box(gold, 26, 106, 11);
    box(amber, 27, 107, 9);
  }
  function table() {
    box(ink, 0, 95, W, 33);
    box('#984541', 0, 97, W, 31);
    for (let i = 0; i < 90; i++) box(i % 2 ? '#321d3955' : '#feb6704d', roll(W), 97 + roll(30), roll(23));
    for (const y of [97, 122]) {
      box('#391e38', 0, y, W);
      box('#ffa76f', 0, y + 1, W);
    }
    box(ink, 0, 124, W, 4);
    box('#642e3f', 0, 125, W);
    glow(20, 89, 45, '#ff9d4855');
    oval('#26143177', 88, 117, 53, 6);
    // Stitched leather cover, page edges and ribbon.
    for (const [y, c] of [[5, ink], [3, '#a23a39'], [2, '#642934'], [1, '#db945f'], [0, cream]]) {
      poly(c, 43, 115+y, 54, 95+y, 75, 94+y, 89, 97+y, 103, 94+y, 122, 95+y, 135, 115+y, 105, 114+y, 89, 118+y, 74, 114+y);
    }
    poly('#f5c678', 89, 97, 102, 95, 94, 98, 89, 117, 82, 96);
    line('#b47055', 89, 98, 89, 117);
    // Right-hand page: a moonflower study and two notes.
    path('#6f8a5c', 107, 111, 107, 106, 109, 102);
    box('#6f8a5c', 105, 107, 2);
    box('#6f8a5c', 108, 108, 2);
    star('#8d6ba6', 109, 101, 2);
    box(gold, 109, 101);
    for (const [x, y, w] of [[115, 100, 7], [116, 103, 8], [116, 106, 6], [117, 109, 9]]) box('#d99866', x, y, w);
    poly('#be4251', 95, 110, 99, 110, 103, 125, 99, 122, 97, 126);
    box('#e8705f', 96, 111, 1, 11);
    // Three stacked books: the cat's own seat.
    for (let i = 0; i < 3; i++) {
      const x = 139 + [2, 0, 5][i], y = 114 - i * 6;
      box(ink, x - 2, y - 1, 51, 8);
      box(['#577d75', '#bf5549', '#86547a'][i], x, y, 48, 5);
      box('#efad78', x + 6, y + 1, 41, 3);
      box('#b36d62', x + 12, y + 2, 35);
    }
    bottle(198, 114, '#3a6e81', '#7eeae0');
    // Candle.
    oval(ink, 15, 103, 13, 3);
    oval(gold, 15, 102, 10, 2);
    box('#a44d3d', 10, 81, 11, 21);
    box('#ffbf63', 11, 81, 8, 20);
    box(cream, 11, 81, 4, 19);
    box(cream, 16, 81, 3, 8);
    box(ink, 15, 76, 1, 6);
    oval('#26143177', 31, 118, 11, 3);
    inkwell();
  }

  // ---- Hands: palm-size pixel drawings, all lit from the candle at left -----
  const HANDS = {
    palm: [
      '.......ooooooo...',
      '....ooohhhhhhsoo.',
      '..oohhhsssssssso.',
      '.ohhhssssssssssso',
      'ohhsssssssssbbbbo',
      'ossssssssbsssssdo',
      'osssssssbbbbddoo.',
      '.obbbbbooooooo...',
      '..ooooo..........'
    ],
    curl: [
      '......oooooo....',
      '...ooohhhhhsoo..',
      '..ohhhsssssssho.',
      '.ohhsssssssssso.',
      'ohssssssssssbbbo',
      'ossssssssbssbsbo',
      'obssssssbbbbbbo.',
      '.obbbbbboooooo..',
      '..oooooo........'
    ],
    // Tripod grip in two layers: the fist sits behind the shaft, the index finger over it.
    grip: [
      '.....oooo..........',
      '...oohhhsoo........',
      '.oohhhsssssso......',
      'ohhhssssssssso.....',
      'hhsssssssssssso....',
      'ssssssssssssssso...',
      'ossssssdooossoo....',
      'obssssdohhhssso....',
      'obsssssdssssssbo...',
      '.obssssdddbbbdo....',
      '.obbssdsssdsso.....',
      '..odbbbbbdbbo......',
      '...ooooooooo.......'
    ],
    gripFinger: [
      '........oo.........',
      '.......ohso........',
      '.......ohsso.......',
      '........ohsso......',
      '.........ohsso.....',
      '..........ohsso....',
      '...........ohsso...',
      '............ohso...',
      '............ohbo...',
      '.............oo....'
    ],
    // The pull of a downstroke: knuckles rise and the fingers fold.
    pull: [
      '......oooo.........',
      '....oohhhsoo.......',
      '..oohhsssssso......',
      '.ohhhssssssssoo....',
      'hhhssssssssssso....',
      'sssssssssssssso....',
      'ossssssdooossoo....',
      'obssssdohhhsso.....',
      'obsssssdsssssbo....',
      '.obssssdddbbdo.....',
      '.obbssdsssdsso.....',
      '..odbbbbbdbbo......',
      '...ooooooooo.......'
    ],
    pullFinger: [
      '.........ooo.......',
      '........ohhso......',
      '........ohsssoo....',
      '.........oohssso...',
      '...........ohsso...',
      '............ohso...',
      '............ohso...',
      '............ohbo...',
      '.............oo....'
    ],
    // Pen hand off duty: fingers long and slack, side of the hand on the paper.
    loose: [
      '...................',
      '....ooooo..........',
      '..oohhhssoo........',
      '.ohhhsssssso.......',
      'hhhssssssssso......',
      'ssssssssssssso.....',
      'osssssssdoosso.....',
      'obsssssdhhhssbo....',
      'obsssssdssssbo.....',
      '.obsdsssddbbdo.....',
      '.odbsodssdsso......',
      '..ooboobboobo......',
      '....oo.oo.oo.......'
    ],
    looseFinger: [
      '...................',
      '........oo.........',
      '........ohso.......',
      '.........ohso......',
      '.........ohsso.....',
      '..........ohsso....',
      '..........ohsso....',
      '...........ohbo....',
      '............oo.....'
    ],
    // Over the inkwell: wrist high, fingertips pointing down.
    dip: [
      '.....ooooooo....',
      '...oohhhhhssooo.',
      '..ohhhssssssssss',
      '.ohhssssssssssss',
      '.ohsssdssssssssb',
      'ohsssdssssssbbbo',
      'ohssdsssdsbbooo.',
      'osssosssbdoo....',
      'ohssohssbo......',
      'osssosbdo.......',
      '.osoosoo........',
      '..o..o..........'
    ],
    // Petting: flat palm, then fingers curled for a scritch.
    stroke: [
      '..........ooooo.....',
      '.......ooohhhhsoo...',
      '....ooohhhhsssssso..',
      '..oohhhsssssssssssoo',
      'oohhssssssssdssdssso',
      'hhsssssssssodssodsso',
      'sssssssssssoodsoosso',
      'ssssbbboosso.oo..oo.',
      'sbbbooo..oo.........',
      'booo................'
    ],
    scritch: [
      '.........ooooo......',
      '......ooohhhhsooo...',
      '....oohhhhsssssssoo.',
      '..oohhsssssdssdssdo.',
      'oohhsssssssdssdssdo.',
      'hhssssssssodsodsodo.',
      'sssssssbsoosoosooso.',
      'ssssbbboso.oo.oo.oo.',
      'sbbbooo.oo..........',
      'booo................'
    ],
    // Cheek propped on a soft fist; the sleeve has slid to the elbow.
    cheek: [
      '....ooooo.....',
      '..oohhhhsoo...',
      '.ohhhssssssoo.',
      'ohhsssssssssbo',
      'ohssdsssdsssbo',
      'ohsdssdssdssbo',
      'ossdssdssdssbo',
      'ossossossosbbo',
      '.oosoosoossbo.',
      '...oohsssssbo.',
      '....ohsssssbo.',
      '....ohssssbbo.',
      '....ohssssbo..',
      '....ohssssbo..',
      '....ohssssbo..',
      '....ohssssbo..',
      '....ohssssbo..',
      '....ohssssbo..',
      '....ohssssbo..',
      '....ohsssbbo..',
      '....ohsssbbo..',
      '....ossssbdo..',
      '....odddddoo..'
    ],
    // Off hand spread flat to hold the page.
    page: [
      '..........oooo..',
      '......oooohhsso.',
      '...oohhhhssssss.',
      '.oohhhssssssssss',
      'ohhsssdssssssssb',
      'osssddsssssssbb.',
      'oddohssdsssssbo.',
      '.oohsdosssssbo..',
      '.ohssoohssdbo...',
      '.osso.ohsobo....',
      '..oo..osso......',
      '.......oo.......'
    ],
    // Fingertips drooping off a folded arm.
    asleep: [
      '....ooooooo.',
      '.ooohhhsssso',
      'ohhsssssssso',
      'ohsssdssssso',
      'ossddsssssbo',
      '.oosssssbbo.',
      'ohsddssbbo..',
      '.oosssboo...',
      '...oooo.....'
    ]
  };

  // ---- Sleeves: one drawing per arm position, never interpolated -------------
  // [silhouette, lit plane, crease, cuff opening, gold hem]
  const SLEEVES = {
    writeA: [
      [67,84, 57,84, 48,88, 41,94, 37,102, 39,108, 45,109, 51,105, 53,98, 52,92, 59,92, 69,90],
      [61,85, 50,89, 43,95, 40,102, 45,99, 49,93, 58,89],
      [64,89, 55,90, 48,95, 45,101],
      [45,109, 51,105, 53,98, 52,92, 49,95, 46,102],
      [51,91, 48,95, 45,102, 44,109]],
    writeB: [
      [67,84, 58,84, 51,88, 46,94, 42,102, 43,109, 49,111, 56,107, 60,99, 59,92, 63,92, 70,90],
      [63,85, 54,88, 48,94, 45,102, 50,99, 54,93, 61,89],
      [65,89, 58,91, 53,96, 50,102],
      [49,111, 56,107, 60,99, 59,92, 55,96, 51,103],
      [58,91, 54,96, 50,103, 48,111]],
    writeC: [
      [67,84, 59,84, 53,88, 49,95, 47,103, 49,110, 55,112, 62,108, 67,101, 66,93, 69,92, 73,90],
      [63,85, 56,89, 52,95, 50,102, 55,100, 60,94, 65,90],
      [68,90, 62,93, 58,98, 55,104],
      [55,112, 62,108, 67,101, 66,93, 62,97, 57,104],
      [65,92, 61,97, 56,104, 54,112]],
    reach: [
      [67,84, 58,82, 50,83, 44,86, 42,91, 43,99, 47,106, 52,106, 55,99, 60,94, 69,91],
      [62,84, 53,84, 47,87, 45,91, 50,91, 56,88, 63,88],
      [64,90, 56,92, 51,97, 50,102],
      [43,87, 41,92, 43,99, 47,106, 48,99, 46,92],
      [44,86, 47,92, 49,99, 48,106]],
    // The other arm.
    page: [
      [113,84, 122,85, 129,90, 133,97, 134,104, 130,109, 124,109, 119,104, 118,97, 111,91],
      [116,86, 123,88, 128,94, 130,101, 126,98, 121,92],
      [115,90, 122,95, 125,102],
      [124,109, 119,104, 118,97, 122,100, 126,106],
      [118,96, 122,99, 126,105, 126,109]],
    halfway: [
      [113,84, 121,85, 127,88, 131,87, 136,88, 138,94, 137,102, 132,107, 126,106, 119,100, 111,92],
      [115,86, 122,88, 128,92, 134,90, 130,97, 122,93],
      [114,91, 121,97, 128,99],
      [136,88, 139,94, 137,102, 132,107, 133,99, 133,93],
      [135,88, 133,94, 133,101, 131,107]],
    petA: [
      [112,83, 119,84, 125,87, 130,82, 134,77, 137,76, 141,80, 142,88, 139,98, 134,104, 128,103, 120,99, 112,92],
      [115,85, 121,86, 127,91, 135,79, 133,89, 127,95, 119,91],
      [114,91, 120,96, 126,99, 132,94],
      [135,76, 139,77, 142,82, 142,89, 139,98, 134,104, 137,94, 137,84],
      [134,76, 137,83, 137,92, 133,104]],
    petB: [
      [112,83, 120,83, 127,86, 133,81, 138,75, 141,74, 145,78, 146,86, 143,96, 137,102, 131,102, 122,98, 112,92],
      [115,85, 122,85, 129,90, 139,77, 137,87, 130,94, 120,90],
      [114,91, 122,96, 129,98, 136,92],
      [139,74, 143,75, 146,80, 146,87, 143,96, 137,102, 141,92, 141,82],
      [138,74, 141,81, 141,90, 136,102]],
    petC: [
      [113,83, 121,83, 129,85, 136,80, 142,74, 145,73, 149,77, 150,85, 147,94, 141,101, 134,101, 125,97, 113,92],
      [116,85, 123,85, 131,89, 143,76, 141,86, 133,93, 122,90],
      [115,91, 124,96, 132,97, 140,90],
      [143,73, 147,74, 150,79, 150,86, 147,94, 141,101, 145,91, 145,81],
      [142,73, 145,80, 145,89, 140,101]],
    prop: [
      [113,85, 122,87, 129,94, 132,103, 129,111, 119,113, 111,110, 107,103, 107,95, 114,92, 118,93],
      [118,87, 124,91, 128,98, 129,106, 124,107, 121,99],
      [120,95, 122,103, 119,110],
      [107,95, 113,92, 119,94, 119,97, 113,99, 108,98],
      [106,96, 109,99, 114,100, 120,97]]
  };
  function sleeve(name, dx = 0, dy = 0) {
    const [shape, light, crease, mouth, hem] = SLEEVES[name];
    at(dx, dy, () => {
      outlined(robe, ...shape);
      poly(fold, ...light);
      path(night, ...crease);
      outlined(lining, ...mouth);
      path(amber, ...hem);
      at(-1, 0, () => path(gold, ...hem));
    });
  }

  // ---- Goose feather --------------------------------------------------------
  // lean: x offset of the tip; tall: its height; whip: how far the soft end trails.
  function quill(x, y, lean, tall, whip = 0) {
    const n = Math.hypot(lean, tall), ux = lean / n, uy = -tall / n;
    const point = (s, side) => {
      const off = side + whip * (s / 40) ** 2;
      return [Math.round(x + ux * s - uy * off), Math.round(y + uy * s + ux * off)];
    };
    const edge = list => list.flatMap(([s, side]) => point(s, side));
    const vane = edge([[17,-1], [20,-5], [25,-6], [26,-5], [32,-7], [39,-5], [45,0], [40,4], [33,5], [28,5], [27,3], [22,4], [18,2]]);
    outlined('#813d56', ...vane);
    poly('#f3bd84', ...vane);
    poly(cream, ...edge([[18,1], [22,3], [27,2], [28,4], [33,4], [40,3], [45,0], [33,0], [22,0]]));
    for (const s of [23, 29, 35]) line('#ce8a68', ...point(s, -1), ...point(s + 3, -4));
    path('#b0603f', ...edge([[0,0], [12,0], [22,0], [32,0], [42,0]]));
    line('#e39a5c', ...point(11, 0), ...point(16, 0));
    line(ink, x, y, ...point(2, 0));
  }

  // ---- Witch ----------------------------------------------------------------
  const EYES = {
    open: ['..kkkk.', '.kkkkkk', 'kkwwkk.', '.kwwkk.', '.kkkmm.', '.kkmmm.', '..kmm..'],
    down: ['.......', '.......', '.......', 'kk...kk', '.kkkkk.', '..kmk..', '.......'],
    glad: ['.......', '.......', '..kkk..', '.kk.kk.', 'kk...kk', '.......', '.......'],
    shut: ['.......', '.......', '.......', 'k.....k', 'kk...kk', '.kkkkk.', '.......'],
    gaze: ['...kkkk.', '.kkkkkkk', 'kkhkkkwk', '.hhkkkkk', '..hhknmo', '...homm.'],
    gazeFar: ['...kkk.', '..kkkkk', '.khkkwk', '.hhkkkk', '..hknmo', '...omm.'],
    gazeHalf: ['..kkkkk.', 'kkkkkkkk', '.hhkknmo', '...homm.'],
    gazeHalfFar: ['..kkkk.', '.kkkkkk', '..hknmo', '...omm.']
  };
  const MOUTHS = {
    smile: ['o....o', '.oooo.'],
    grin: ['oooooo', '.nddn.', '..oo..'],
    small: ['o..o', '.oo.'],
    sigh: ['.oo.', 'onno', '.oo.']
  };
  function body(dy) {
    at(0, dy, () => {
      oval(ink, 90, 99, 33, 22);
      oval(robe, 90, 99, 31, 20);
      poly(fold, 61, 95, 65, 87, 76, 80, 91, 90, 105, 80, 116, 88, 101, 87, 91, 95, 77, 86);
      poly('#40243e', 82, 84, 98, 84, 90, 93);
      path(gold, 80, 84, 90, 93, 100, 84);
      oval(gold, 90, 91, 3);
      oval('#6fc8b0', 90, 91, 2);
      box(cream, 89, 90);
    });
  }
  function backBrim() {
    oval(ink, 88, 52, 43, 7);
    oval('#352441', 88, 51, 41, 6);
  }
  function hat(swing) {
    poly(ink, 46,52, 49,48, 64,43, 69,31, 80,17, 93,11, 116,13, 123,23, 112,20, 105,24, 113,32, 118,43, 129,48, 133,52, 131,55, 114,56, 86,52, 64,55, 48,55);
    poly(robe, 49,52, 53,49, 66,45, 71,32, 81,19, 94,13, 115,15, 119,20, 112,18, 102,23, 111,34, 115,45, 128,50, 130,53, 111,53, 84,50, 64,53);
    poly('#78528b', 50,52, 67,45, 72,32, 82,19, 94,14, 106,15, 92,19, 84,27, 79,37, 72,46, 86,48);
    poly('#34233f', 93,22, 112,18, 102,23, 110,34, 107,40, 87,39, 100,34);
    path(rim, 67,44, 73,31, 83,19, 94,14, 113,15);
    poly('#943c47', 67,44, 70,36, 88,35, 112,38, 115,46, 89,43);
    path(gold, 68,44, 89,43, 115,46);
    path('#f59756', 70,37, 88,36, 112,39);
    path(rim, 49,52, 64,50, 82,49, 110,51, 128,53);
    star(cream, 84, 27, 2);
    box(gold, 91, 21, 2, 2);
    box(gold, 78, 32);
    oval(ink, 106, 41, 7);
    oval(gold, 106, 41, 6);
    oval(robe, 108, 39, 5);
    star(cream, 109, 40, 2);
    line(gold, 120, 22, 121 + swing, 31);
    star(gold, 121 + swing, 32, 3);
    box(cream, 121 + swing, 32);
  }
  // The head is drawn upright, then tipped in whole-pixel rows and columns to keep hard edges.
  function head({x = 0, y = 0, tip = 0, brim = 0, eyes = 'open', look = 0, mouth = 'small', swing = 0, brow = 0, gaze = false}) {
    const out = g;
    g = bust.getContext('2d');
    g.clearRect(0, 0, W, H);
    if (refined) at(0, brim, backBrim);
    for (const side of [-1, 1]) {
      const u = 90 + side * 21;
      for (const [c, r] of [[ink, 10], [shade, 8]]) {
        oval(c, u, 68, r, 17);
        oval(c, u + side * 2, 79, r, r);
        oval(c, u + side * 4, 85, r - 3, 5);
      }
    }
    oval(ink, 90, 64, 26, 22);
    oval(hair, 90, 63, 24, 21);
    if (gaze || refined && state === 'pet') {
      // Keep a broad underside instead of a single low pixel when the head tilts.
      oval(swatch.n, 90, 67, 21, 16);
      oval(blush, 90, 67, 20, 15);
      oval(face, 90, 67, 19, 14);
      [17,16,15,14,12,10,7,4].forEach((r, i) => {
        box(swatch.n, 90-r, 77+i, r*2+1);
        box(blush, 91-r, 77+i, r*2-1);
        if (i < 7) box(face, 92-r, 77+i, r*2-3);
      });
    } else {
      oval(swatch.n, 90, 67, 21, 18);
      oval(blush, 90, 67, 20, 17);
      oval(face, 90, 67, 19, 16);
    }
    oval('#ffd19b', 85, 69, 11, 10);
    for (const s of [-1, 1]) {
      const u = 90 + s * 22;
      oval(hair, u, 69, 5, 13);
      oval(hair, u + s * 3, 79, 5, 6);
      path(shine, u + s*3, 61, u + s*4, 68, u + s, 73, u + s, 77, u + s*4, 80);
      box(shine, u + s*2, 66, 2, 4);
      box(gold, u - 2, 80, 5, 2);
      box('#ffe4ad', u - 1, 80, 2);
      oval(hair, u, 85, 3, 3);
      oval(hair, u - s*2, 89, 2, 2);
    }
    if (refined) poly(hair, 71,49, 108,49, 113,56, 70,57);
    for (const [c, d] of [[shade, 2], [hair, 0]]) {
      // Looking up lets the bangs fall back, clear of both eyes.
      if (gaze) poly(c, 67,55, 114,53, 112,66+d, 109,61+d, 104,57+d, 104,60+d, 97,58+d, 94,54+d, 91,59+d, 83,60+d, 83,57+d, 76,62+d, 70,68+d);
      else poly(c, 67,55, 114,53, 111,68+d, 104,63+d, 101,59+d, 102,64+d, 94,61+d, 91,57+d, 88,62+d, 81,64+d, 82,60+d, 75,66+d, 70,69+d);
    }
    path(shine, 74, 61, 79, 59, 82, 56);
    path(shine, 94, 56, 97, 60, 99, 60);
    at(0, brim, () => {
      if (refined) poly(shade, 71,53, 86,51, 109,54, 108,57, 86,54, 72,56);
      else backBrim();
      hat(swing);
    });

    const slope = tip / 22;
    const across = j => Math.round((80 - j) * slope), down = i => Math.round((i - 90) * slope);
    const lean = skew.getContext('2d');
    lean.clearRect(0, 0, W, H);
    const runs = (end, shift, draw) => {
      for (let i = 0, n; i < end; i += n) {
        for (n = 1; i + n < end && shift(i + n) === shift(i);) n++;
        draw(i, n, shift(i));
      }
    };
    runs(H, across, (j, n, d) => lean.drawImage(bust, 0, j, W, n, d, j, W, n));
    runs(W, down, (i, n, d) => out.drawImage(skew, i, 0, n, H, i + x, d + y, n, H));
    g = out;
    const feature = (rows, u, v) => {
      const a = u + across(v);
      stamp(rows, a + x - Math.floor(rows[0].length / 2), v + down(a) + y);
    };
    if (gaze) {
      const eyeY = eyes === 'gazeHalf' ? 67 : 65;
      feature(EYES[eyes], 84, eyeY);
      feature(eyes === 'shut' ? EYES.shut : EYES[eyes + 'Far'], 102, eyeY);
      feature(['.bbbb.', 'bddddb', '.bbbb.'], 79, 73);
      feature(['.bb.', 'bddb', '.bb.'], 104, 73);
      feature(['bb'], 97, 71);
      feature(mouth === 'smile' ? ['.....o', 'o...o.', '.ooo..'] : MOUTHS.small, 96, 74);
      return;
    }
    for (const u of [80, 100]) {
      const outer = u < 90 ? -4 : 4;
      feature(['.bbbb.', 'bddddb', '.bbbb.'], u + outer, 75);
      feature(EYES[eyes], u + (eyes === 'open' || eyes === 'down' ? look : 0), 67);
      if (brow) feature(u < 90 ? ['..mmm', 'mm...'] : ['mmm..', '...mm'], u, 63);
    }
    feature(['bb'], 91 + look, 74);
    feature(MOUTHS[mouth], 91 + look, 77);
  }

  // ---- Cat --------------------------------------------------------------------
  const fur = '#332940', sheen = '#6a5676', moon = '#8f7fb4';
  function catHead(x, y, eyes, ears, look = 0) {
    const tips = {up: [-11,-13, 10,-13], flat: [-14,-6, 14,-6], half: [-13,-10, 12,-10]}[ears];
    const [a, b, c, d] = tips;
    outlined(fur, -10,0, a+1,b+2, -4,-6, 4,-6, c-1,d+2, 10,0, 8,5, 4,7, -4,7, -8,5);
    if (ears === 'flat') {
      box('#c07483', -11, -3, 3);
      box('#c07483', 9, -3, 3);
    } else {
      box('#c07483', a + 2, b + 5, 2, 3);
      box('#c07483', c - 3, d + 5, 2, 3);
    }
    path(sheen, -9, 1, -8, 4, -5, 6);
    for (const u of [-5, 5]) {
      if (eyes === 'open') {
        box(gold, u - 2, -2, 5, 3);
        box(amber, u - 1, 1, 3);
        box('#ffe28a', u - 1, -3, 3);
        box(ink, u + Math.sign(look), -3, 1, 4);
        box(ink, u + look, -2, 2, 2);
        box(cream, u - 2 + (look < 0 ? 3 : 0), -2);
      } else if (eyes === 'glad') path(gold, u - 2, 1, u, -1, u + 2, 1);
      else path('#c99b63', u - 2, 0, u - 1, 1, u + 1, 1, u + 2, 0);
    }
    box('#f89783', -1, 3, 2);
    path('#a77f88', -2, 5, -1, 5, 0, 4, 1, 5, 2, 5);
    for (const u of [-14, 10]) {
      box('#b99086', u, 2, 5);
      box('#b99086', u, 4, 4);
    }
  }
  function cat(mood, f, touch) {
    if (refined && mood === 'watch') {
      companionCat({g, line, oval, path, poly, box, ink, gold, cream}, last, state === 'writing', false, 99, true);
      return;
    }
    at(3, 0, () => drawCat(mood, f, touch));
  }
  function drawCat(mood, f, touch) {
    const breath = mood === 'sleep' ? +(f % 30 > 14) : +(f % 16 > 7);
    if (mood === 'sleep') {
      // Curled nose to tail.
      outlined(fur, 146,99, 148,92, 156,86-breath, 168,84-breath, 179,87, 185,93, 185,99);
      path(moon, 160, 85 - breath, 168, 84 - breath, 178, 87, 183, 92);
      if (refined) at(150, 91, () => companionFace({poly, box, path, ink, gold, cream}, true));
      else at(152, 92, () => catHead(0, 0, 'shut', 'half'));
      for (const [c, w, o] of [[ink, 6, -1], [fur, 4, 0]]) {
        line(c, 182 + o, 93 + o, 178 + o, 96 + o, w);
        line(c, 178 + o, 96 + o, 160 + o, 97 + o, w);
      }
      path(sheen, 161, 97, 172, 97, 179, 95);
      return;
    }
    const tail = [[187,83, 184,77], [188,83, 187,76], [189,84, 191,77], [188,83, 188,76]][Math.floor(f / 4) % 4];
    for (const [c, w, o] of [[ink, 5, -1], [fur, 3, 0]]) {
      line(c, 172 + o, 94 + o, 184 + o, 94 + o, w);
      line(c, 184 + o, 94 + o, tail[0] + o, tail[1] + o, w);
      line(c, tail[0] + o, tail[1] + o, tail[2] + o, tail[3] + o, w);
    }
    outlined(fur, 146,99, 148,90, 155,85, 166,82-breath, 176,85-breath, 182,92, 181,99);
    path(moon, 162, 83 - breath, 167, 82 - breath, 175, 85 - breath, 180, 90);
    path(ink, 170, 99, 170, 95, 174, 92);
    if (refined) at(151 + touch.push, 86 + touch.drop, () => companionFace({poly, box, path, ink, gold, cream}, true));
    else if (mood === 'pet') at(154 + touch.push, 87 + touch.drop, () => catHead(0, 0, 'glad', touch.ears));
    else at(152, 86, () => catHead(0, 0, f % 37 < 2 ? 'shut' : 'open', f % 53 < 3 ? 'half' : 'up', touch));
    for (const u of [146, 156]) {
      oval(ink, u, 99, 5, 2);
      box(sheen, u - 2, 98, 5);
    }
  }

  // ---- Timing charts ------------------------------------------------------------
  // One pen line: nib x, nib y, grip drawing, how far the plume trails.
  const LINE = [
    [0, 0, 'grip', 0], [1, -1, 'pull', -2], [3, 0, 'grip', -1], [4, 1, 'pull', 1], [6, 0, 'grip', -1],
    [8, -2, 'grip', -3], [9, 0, 'pull', 0], [11, 1, 'pull', 2], [12, 0, 'grip', -1], [14, -1, 'pull', -2],
    [16, 0, 'grip', -1], [17, 1, 'pull', 1], [19, 0, 'grip', -1], [19, 0, 'grip', 1],
    [17, -4, 'grip', 4], [10, -5, 'grip', 5], [3, -3, 'grip', 3]
  ];
  // The trip to the inkwell: sleeve, hand x/y, nib visible above the rim.
  const DIP = [
    ['writeA', 41, 88], ['reach', 33, 82], ['reach', 30, 84], ['reach', 30, 89], ['reach', 30, 91], ['reach', 30, 90],
    ['reach', 30, 91], ['reach', 30, 85], ['reach', 31, 81], ['reach', 30, 82], ['reach', 31, 81], ['reach', 33, 82], ['writeA', 41, 87]
  ];
  const LOOP = LINE.length * 3 + DIP.length;
  // Handwriting, one string per pen line: letters, loops above, gaps between words.
  const SCRIPT = [
    ['..x....x.......x....', 'xxx.xxxx.xx.xxxxx.xx'],
    ['x.....x....x........', 'xxxxx.xxxx.xx.xxx.xx'],
    ['....x.......x.......', 'xx.xxxxx.xxxx.xxxx..']
  ];
  const lineX = i => 61 - i, lineY = i => 104 + i * 4;
  // Hand, sleeve, sleeve offset, and the cat's response.
  const PET = [
    ['petA', 137, 74, 'stroke', 0, 0, 'up'], ['petA', 138, 75, 'stroke', 0, 1, 'half'], ['petB', 141, 75, 'stroke', 0, 2, 'half'],
    ['petB', 143, 75, 'stroke', 0, 2, 'flat'], ['petC', 145, 75, 'stroke', 0, 2, 'flat'], ['petC', 147, 75, 'stroke', 1, 1, 'flat'],
    ['petC', 147, 72, 'stroke', 0, 0, 'half'], ['petB', 143, 69, 'stroke', -1, -1, 'up'], ['petB', 140, 69, 'stroke', -1, -1, 'up'],
    ['petA', 137, 71, 'stroke', -1, 0, 'up']
  ];
  const SCRITCH = [
    ['petB', 142, 75, 'scritch', 0, 1, 'half'], ['petB', 142, 76, 'stroke', 1, 2, 'half'],
    ['petB', 142, 75, 'scritch', 0, 1, 'flat'], ['petB', 141, 76, 'stroke', -1, 2, 'half']
  ];
  const FUSS = [...PET, ...PET, PET[1], PET[2], ...SCRITCH, ...SCRITCH, ...SCRITCH, PET[4], PET[5], PET[6], PET[7], PET[8], PET[9]];

  // ---- Scene pieces ---------------------------------------------------------------
  function writtenPage(frame) {
    const f = frame % LOOP, since = f - LINE.length * 3;
    SCRIPT.forEach(([loops, letters], i) => {
      const at = f - i * LINE.length;
      if (at < 0) return;
      const reach = at < LINE.length ? LINE[at < 13 ? at : 12][0] : 20;
      // While she dips, the finished spell warms to gold and lifts away.
      const lift = Math.max(0, since - 4 - i);
      if (lift > 5) return;
      const color = since < 0 ? '#7b4350' : since < 3 ? '#b5653f' : '#f09a35';
      for (let n = 0; n < reach; n++) {
        if (lift && (n * 7 + i * 3) % 6 < lift) continue;
        if (letters[n] === 'x') box(color, lineX(i) + n, lineY(i) - lift);
        if (loops[n] === 'x') box(color, lineX(i) + n, lineY(i) - 1 - lift);
      }
      if (lift) for (let n = 1; n < 20; n += 6) star(n % 4 ? cream : gold, lineX(i) + n + i, lineY(i) - lift * 4 - n % 5, lift > 2 && lift < 5 ? 1 : 0);
    });
  }
  function penHand(name, nibX, nibY, whip = 0) {
    stamp(HANDS[name], nibX - 17, nibY - 13);
    quill(nibX, nibY, -21, 34, whip);
    stamp(HANDS[name + 'Finger'], nibX - 17, nibY - 13);
  }

  function flame(f, asleep) {
    const [lean, tall] = [[0, 0], [1, 1], [0, 2], [-1, 1], [0, 0], [-1, 2], [1, 0]][Math.floor(f / 2) % 7];
    const low = asleep ? 3 : 0;
    oval('#ff832a', 15, 73 + low / 2, 4 - low / 3, 6 - low);
    poly(gold, 12, 73 + low, 15 + lean, 62 - tall + low * 2, 18, 73 + low);
    oval(cream, 15, 75, 2, 4 - low);
    glow(15, 73, asleep ? 25 : 33 + tall, asleep ? '#ff9b4070' : '#ffab4690');
  }

  const scenes = {
    writing(f, since, turning, pen) {
      const dip = pen - LINE.length * 3, row = Math.min(2, Math.floor(pen / LINE.length));
      const eyes = f % 43 < 2 ? 'shut' : 'down';
      const settle = refined && before === 'rest' ? 9 : turning;
      body(f % 20 > 9 ? 0 : 1);
      g.drawImage(desk, 0, 0);
      writtenPage(pen);
      if (dip < 0) {
        const [dx, dy, grip, whip] = LINE[pen % LINE.length];
        const x = lineX(row) + dx, y = lineY(row) + dy;
        const arm = dx < 6 ? 'writeA' : dx < 13 ? 'writeB' : 'writeC';
        cat('watch', f, dx < 7 ? -2 : -1);
        sleeve(arm, 0, row * 2 - 2);
        restingArm(settle);
        head({x: dx < 6 ? -2 : dx < 13 ? -1 : 0, y: -3 + (grip === 'pull'), tip: -1, eyes, look: dx < 9 ? -2 : -1, swing: [0, 1, 0, -1][Math.floor(f / 3) % 4]});
        penHand(grip, x, y, whip);
        if (grip === 'pull') star(cream, x + 2, y - 1, 0);
      } else {
        const [arm, x, y] = DIP[dip];
        cat('watch', f, -2);
        sleeve(arm);
        restingArm(settle);
        head({x: -3, y: -3, tip: -2, eyes: dip > 8 ? 'open' : eyes, look: -2, mouth: dip > 6 ? 'smile' : 'small', swing: dip % 4 < 2 ? 1 : 0});
        if (arm === 'reach') {
          quill(x + 1, y + 21, 7, 40, dip > 6 && dip < 11 ? (dip % 2 ? 4 : -3) : 1);
          stamp(HANDS.dip, x, y);
          inkwell(true);
          if (dip > 6 && dip < 11) box('#8b67a8', x + 1, y + 22 + (dip - 7) * 2, 1, 2);
        } else penHand('loose', x + 14, y + 14, 3);
      }
    },
    rest(f, since, turning) {
      if (refined) return moonGaze(f, turning);
      const beat = f % 90, look = beat > 58 && beat < 82 ? 3 : beat > 30 && beat < 46 ? -1 : 1;
      const breath = +(f % 24 > 11), tap = beat > 46 && beat < 57 ? [0, -2, -3, -1][beat % 4] : 0;
      const eyes = beat % 41 < 2 || (beat > 7 && beat < 10) ? 'shut' : 'open';
      body(breath);
      g.drawImage(desk, 0, 0);
      writtenPage(Math.min(50, currentPen()));
      cat('watch', f, look === 3 ? -1 : 0);
      sleeve('writeB', 0, 1);
      if (turning < 2) {
        sleeve('page');
        head({x: 1, y: -3, tip: 1, eyes: 'shut'});
        stamp(HANDS.asleep, 110, 98);
      } else {
        head({x: 4, y: -2 + breath, tip: 3, eyes, look, mouth: look === 3 ? 'smile' : 'small', swing: breath});
        sleeve('prop');
        stamp(HANDS.cheek, 105, 75 + breath);
        path(amber, 107, 98, 110, 100, 114, 100, 119, 97);
        path(gold, 106, 97, 109, 99, 114, 99, 119, 96);
      }
      penHand('loose', 71, 109, tap);
    },
    pet(f, since, turning) {
      const [arm, x, y, hand, push, drop, ears] = FUSS[Math.max(0, since - 3) % FUSS.length];
      const beat = f % 16;
      body(0);
      g.drawImage(desk, 0, 0);
      writtenPage(Math.min(50, currentPen()));
      sleeve('writeB', 0, 1);
      if (turning < 2) {
        cat('watch', f, -1);
        sleeve('halfway');
        head({x: 2, y: -3, tip: 1, eyes: 'open', look: 2, mouth: 'smile'});
        stamp(refined ? HANDS.palm : HANDS.stroke, 131, 85 - turning * 3);
      } else {
        cat('pet', f, {push, drop, ears});
        const lift = refined && y < 72 ? 2 : 0;
        sleeve(arm, 0, -lift);
        head({x: 4, y: -3 + (drop > 1), tip: refined ? 1 : 2, eyes: Math.floor(since / 34) % 2 ? 'glad' : 'open',
              look: 3, mouth: refined ? 'smile' : 'grin', swing: push});
        if (refined) {
          const palm = hand === 'stroke' ? HANDS.palm : HANDS.curl;
          const [wrist, cuff] = {petA: [137, 82], petB: [141, 81], petC: [145, 80]}[arm];
          const base = cuff - lift, top = Math.max(70, y);
          poly(swatch.o, wrist,base-3, x+4,top+2, x+8,top+4, x+5,top+8, wrist,base+2);
          stamp(palm, x, top);
          poly(face, wrist,base-2, x+4,top+3, x+7,top+4, x+4,top+7, wrist,base+1);
        } else stamp(HANDS[hand], x, y);
        for (const start of [0, 9]) {
          const k = (since + start) % 18;
          if (since > 6 && k < 13) heart(160 + start + [0, 1, 1, 0, -1, -1][Math.floor(k / 2) % 6], 72 - k * 2, k > 10 ? 1 : 0);
        }
      }
      penHand('loose', 71, 109, beat < 2 ? 1 : 0);
    },
    sleep(f, since, turning) {
      const breath = f % 32, up = breath < 3 ? 1 : breath < 14 ? 0 : breath < 17 ? 1 : 2;
      const sinking = turning < 9 ? [8, 5, 2][turning] : 0;
      body(4);
      g.drawImage(desk, 0, 0);
      writtenPage(Math.min(50, currentPen()));
      box('#17123e40', 0, 0, W, H);
      cat('sleep', f);
      quill(32, 110, 9, 41);
      inkwell(true);
      foldedArms('back');
      const height = refined ? 10 + (up > 1) : 16 + up;
      head({x: 2, y: height - sinking, tip: refined ? 5 : 3, brim: 4, eyes: 'shut', mouth: up ? 'small' : 'sigh', swing: 0});
      foldedArms('front');
      box('#2a164416', 0, 0, W, H);
      glow(24, 84, 74, '#ff9d4840');
      for (let i = 0; i < 3; i++) {
        const k = (f + i * 16) % 48;
        if (k < 40 && (!before || since > 12)) zed(134 + Math.floor(k / 4) + [0, 1, 1, 0][Math.floor(k / 5) % 4], 74 - k, k > 24 ? 5 : k > 10 ? 4 : 3);
      }
    }
  };
  // The pen hovers, forgotten, while she looks up at the moon.
  function moonGaze(f, turning) {
    const breath = +(f % 32 > 15), blink = f % 57;
    const eyes = ['gazeHalf', 'shut', 'shut', 'gazeHalf'][blink - 40] || 'gaze';
    body(1 - breath);
    g.drawImage(desk, 0, 0);
    writtenPage(Math.min(50, currentPen()));
    cat('watch', f, 0);
    sleeve('writeB', 0, -2);
    restingArm(before === 'pet' ? turning : 9);
    if (turning < 2) head({x: 1, y: -4, tip: -1, brim: -2, eyes: 'shut', gaze: true});
    else head({x: 2, y: -5 - breath, tip: -3, brim: -4, eyes, mouth: f % 114 > 60 ? 'smile' : 'small', swing: breath - 1, gaze: true});
    penHand('loose', 72, 100 - breath, -2 - breath);
  }
  function restingArm(turning) {
    if (turning < 2) {
      sleeve('halfway');
      stamp(HANDS.stroke, 130, 90 + turning * 3);
    } else {
      sleeve('page');
      stamp(HANDS.page, 106, 100);
    }
  }
  function foldedArms(part) {
    if (part === 'back') {
      outlined(robe, 58,92, 50,95, 44,102, 44,109, 50,114, 66,116, 90,115, 100,108, 92,98, 74,94);
      poly(fold, 57,94, 50,98, 47,104, 52,106, 58,99, 66,96);
      path(night, 52, 110, 60, 107, 72, 106);
      outlined(robe, 122,92, 131,95, 137,103, 136,110, 129,115, 108,117, 84,116, 78,109, 88,101, 106,96);
      poly(fold, 121,94, 129,97, 133,103, 128,105, 122,100, 112,98);
    } else if (refined) {
      // The upper sleeve cradles the cheek, with the hand tucked under the other elbow.
      outlined(robe, 66,99, 76,94, 87,94, 99,96, 112,95, 125,96, 134,101, 136,108, 130,114, 111,117, 85,117, 68,114, 64,108);
      poly(fold, 68,101, 77,96, 89,97, 102,99, 119,97, 128,100, 121,101, 103,104, 82,102, 69,106);
      path(night, 131,105, 122,110, 108,112, 96,112);
      path(night, 70,104, 78,108, 87,109);
      poly(night, 65,100, 69,98, 68,106, 71,114, 65,113, 63,108);
      path(amber, 70,98, 68,105, 69,110, 72,114);
      path(gold, 71,98, 69,105, 70,110, 73,114);
      outlined(robe, 47,105, 55,103, 63,104, 65,110, 70,114, 63,116, 52,114, 46,110);
      path(fold, 47,106, 54,104, 61,105);
    } else {
      outlined(robe, 74,104, 90,106, 108,105, 124,102, 134,104, 135,110, 128,115, 108,117, 84,117, 72,114);
      poly(fold, 78,106, 92,108, 110,107, 126,104, 131,106, 112,111, 90,111, 77,109);
      path(night, 126, 110, 116, 113, 104, 114);
      poly(ink, 74,103, 71,107, 71,113, 74,115, 76,109);
      path(amber, 75, 103, 73, 108, 74, 115);
      path(gold, 76, 103, 74, 108, 75, 115);
      stamp(HANDS.asleep, 62, 105);
    }
  }
  function heart(x, y, small) {
    stamp(small ? ['.q.q.', 'qpqpq', '.qpq.', '..q..'] : ['.qq.qq.', 'qpwqppq', 'qpppppq', '.qpppq.', '..qpq..', '...q...'], x, y);
  }
  function zed(x, y, n) {
    path(ink, x + 1, y + 1, x + n + 1, y + 1, x + 1, y + n + 1, x + n + 1, y + n + 1);
    path(cream, x, y, x + n, y, x, y + n, x + n, y + n);
  }
  const currentPen = () => Math.floor(pen * FPS + 1e-6) % LOOP;

  const motes = Array.from({length: 14}, () => [roll(W), roll(92), 1 + roll(4)]);

  cottage();
  g = desk.getContext('2d');
  table();
  g = screen;

  // Continuous playback remembers the pen and plays in-betweens. A jump in time lands on the settled pose.
  let last = null, state = null, before = null, began = 0, penStart = 0, pen = 0;

  return (seconds, next) => {
    const t = Math.max(0, seconds || 0);
    if (!['writing', 'pet', 'sleep'].includes(next)) next = 'rest';
    const flowing = last !== null && t > last && t - last < .5;
    if (!flowing) {
      before = null;
      began = penStart = 0;
    } else if (next !== state) {
      before = state;
      began = t;
      if (next === 'writing') penStart = t - pen;
    }
    last = t;
    state = next;
    const f = Math.floor(t * FPS + 1e-6), since = Math.floor((t - began) * FPS + 1e-6);
    if (state === 'writing' || !flowing) pen = t - penStart;
    const penFrame = Math.floor(pen * FPS + 1e-6) % LOOP;
    const turning = before && since < 3 ? since : 9;

    g = screen;
    g.globalAlpha = 1;
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.drawImage(room, 0, 0);
    for (const [x, y, s] of motes) {
      const phase = t * s / 3 + x;
      if (Math.sin(phase) > .1) star(cream, x, Math.round((y + 92 - t * s % 92) % 92), Math.sin(phase) > .97 ? 1 : 0);
    }
    scenes[state](f, since, turning, penFrame);
    flame(f, state === 'sleep');
  };
}
