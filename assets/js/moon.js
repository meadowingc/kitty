// A little bookplate, drawn at print size with two inks.
export function moon(canvas, atDesk = false) {
  canvas.width = 160;
  canvas.height = 72;
  const g = canvas.getContext('2d');
  let ink, paper;
  function dot(x, y, w = 1, h = 1, color = ink) {
    g.fillStyle = color;
    g.fillRect(x, y, w, h);
  }
  function line(...points) {
    for (let i = 2; i < points.length; i += 2) {
      const x = points[i-2], y = points[i-1], dx = points[i]-x, dy = points[i+1]-y;
      const n = Math.max(1, Math.abs(dx), Math.abs(dy));
      for (let j = 0; j <= n; j++) dot(x + Math.round(dx*j/n), y + Math.round(dy*j/n));
    }
  }
  function shape(color, ...p) {
    const ys = p.filter((_, i) => i % 2);
    for (let y = Math.min(...ys); y < Math.max(...ys); y++) {
      const xs = [];
      for (let i = 0, j = p.length - 2; i < p.length; j = i, i += 2) {
        if ((p[i+1] > y) !== (p[j+1] > y)) {
          xs.push(Math.round(p[i] + (p[j]-p[i])*(y-p[i+1])/(p[j+1]-p[i+1])));
        }
      }
      xs.sort((a,b) => a-b);
      for (let i = 0; i < xs.length; i += 2) dot(xs[i], y, xs[i+1]-xs[i], 1, color);
    }
    line(...p, p[0], p[1]);
  }
  function star(x,y,r) {
    dot(x-r,y,r*2+1);
    dot(x,y-r,1,r*2+1);
  }
  function witch(t, state) {
    const sleep = state === 'sleep', writing = state === 'writing';
    const beat = Math.floor(t*8) % 12;
    const nod = sleep ? 3 : writing ? +(beat > 4 && beat < 9) : -1;
    // Cloak, striped stockings and boots.
    line(78,48, 78,54, 81,57, 84,57);
    line(82,48, 82,53, 84,54, 85,54, 85,56, 84,57);
    dot(79,52,3); dot(79,50,3); dot(80,55,5,2);
    shape(ink, 71,31, 79,32, 81,40, 86,45, 84,49, 74,50, 65,47, 69,39);
    dot(72,43,3,1,paper); dot(73,42,1,3,paper); dot(69,46,1,1,paper);
    head(t, state, atDesk && sleep ? 2 : 0, nod);
    if (atDesk) return;
    // Open book on her knees.
    shape(ink, 76,38, 84,40, 94,37, 91,44, 84,46, 78,44);
    shape(paper, 76,36, 81,37, 84,39, 88,37, 94,36, 91,42, 84,44, 78,42);
    line(84,39,84,43);
    if (sleep) {
      line(81,41,93,38);
      return;
    }
    const x = writing ? 84 + Math.floor(beat%6/2) : 85;
    const y = writing ? 40 + beat%2 : 38;
    const tail = x + (writing ? 7 + beat%2 : 9);
    line(x,y,tail,y-11);
    shape(ink, tail-4,y-5, tail-4,y-9, tail+1,y-13, tail,y-8);
    shape(paper, 75,37, 78,38, 80,39, x,y-2, x+1,y, 81,42, 77,42, 75,40);
  }
  function head(t, state, x, y) {
    g.save();
    g.translate(x,y);
    shape(ink, 68,24, 83,25, 80,34, 75,36, 69,35, 65,37, 62,35, 66,34);
    shape(paper, 73,23, 84,23, 84,30, 82,33, 76,33, 73,30);
    shape(ink, 70,24, 80,23, 77,27, 76,26, 74,31, 71,31);
    dot(68,31,1,2,paper); dot(67,33,1,1,paper);
    if (state === 'sleep' || t%7 > 6.75) dot(79,30,3);
    else dot(81,state === 'writing'?29:27,1,2);
    // Bent, trailing point and a ribbon the colour of the paper.
    shape(ink, 59,23, 68,21, 73,12, 65,13, 74,8, 78,9, 84,22, 91,25, 80,25, 63,24);
    line(65,13, 65,16);
    star(65,17,1);
    dot(70,20,12,1,paper); dot(69,21,5,1,paper);
    dot(76,13,1,3,paper); dot(75,14,3,1,paper);
    g.restore();
  }
  function cat(t, sleep) {
    g.save();
    if (atDesk) g.translate(112,36);
    else g.translate(101,46);
    line(2,-2, 5,1, 5,5, 3,7, 1,7, 0,6);
    shape(ink, -4,1, -3,-5, -5,-6, -5,-12, -2,-10, 0,-10, 2,-12, 2,-6, 1,-5, 3,-2, 3,0);
    dot(-4,-7,1,1,paper); dot(-1,-7,1,1,paper);
    if (sleep || t%9>8.8) dot(-4,-7,4);
    dot(-3,-4,4,1,paper);
    g.restore();
  }
  function desk(t, state) {
    const writing = state === 'writing', asleep = state === 'sleep';
    const frame = Math.floor(t*8)%16;
    // A Windsor chair, the desk and two well-thumbed volumes.
    dot(37,64,94);
    line(46,63, 48,50, 44,34, 42,32, 42,30, 45,30, 46,34, 50,49, 65,49, 65,51, 48,51);
    line(60,52,62,63);
    g.save();
    g.translate(-14,0);
    witch(t,state);
    g.restore();
    dot(70,45,53,2);
    line(73,47, 73,63, 75,63, 76,50, 116,50, 117,63, 119,63, 119,47);
    dot(94,48,4);
    line(98,44, 98,41, 116,41, 116,44, 98,44);
    line(100,41, 100,38, 114,38, 114,41);
    cat(t,asleep);
    line(70,43, 81,43, 84,44, 87,43, 96,43);
    dot(91,39,5,4); dot(92,38,3); dot(91,37,5); dot(92,40,1,2,paper);
    if (asleep) {
      shape(paper, 61,38, 71,37, 79,40, 78,44, 67,44, 61,42);
      line(79,42,89,40);
      return;
    }
    const dx = [0,1,2,2,3,3,4,4,5,5,6,6,6,5,3,1];
    const x = writing ? 75+dx[frame] : 76;
    const y = writing ? (frame > 12 ? 39 : 42-frame%2) : state==='celebrate' ? 32 : 38;
    const tip = x + (writing ? 6+frame%2 : 8);
    line(x,y,tip,y-14);
    shape(ink, tip-4,y-7, tip-4,y-11, tip+1,y-16, tip+1,y-11, tip-2,y-7);
    shape(paper, 61,35, 65,36, 68,39, x-4,y-4, x-1,y-4, x+1,y-2, x,y-1, 70,43, 66,43, 61,40);
    line(x-4,y-4, x-3,y-1);
    if (writing) dot(74,42,dx[frame]+1);
  }
  function crescent(t,state) {
    star(41,34,2); star(104,14,2); star(119,25,1);
    dot(47,18); dot(97,18); dot(111,9); dot(38,41); dot(126,41);
    shape(paper, 55,15, 53,24, 54,32, 58,39, 64,44, 72,48, 82,50, 92,50, 102,47,
      109,43, 115,37, 118,32, 116,43, 111,51, 104,58, 95,63, 86,65,
      76,65, 67,62, 59,57, 52,49, 48,40, 47,31, 49,23);
    line(53,43, 57,50, 61,54);
    dot(64,56); dot(65,57); star(93,57,1);
    cat(t,state === 'sleep');
    witch(t,state);
  }
  return (t,state,dark,light) => {
    ink = dark;
    paper = light;
    dot(0,0,160,72,paper);
    if (atDesk) desk(t,state);
    else crescent(t,state);
    if (state === 'celebrate') {
      const rise = Math.floor(t*9)%10;
      const stars = atDesk ? [[32,39],[39,21],[93,17],[107,18],[129,31]] : [[31,38],[54,17],[93,14],[112,33],[129,27]];
      for (const [x,y] of stars) star(x,y-rise,1+rise%2);
    }
  };
}
