// All scenes share a 208 x 128 pixel grid. Cache the still layers between frames.
function illustration(canvas, scene) {
  const W = canvas.width = 208, H = canvas.height = 128;
  const still = document.createElement('canvas');
  still.width = W;
  still.height = H;
  let g = still.getContext('2d');
  let seed = 421;
  const roll = n => Math.floor((seed = seed * 16807 % 2147483647) / 2147483647 * n);
  const pocket = scene === 1, sky = scene === 2;
  const ink = '#1c142c', cream = '#fff4bf', gold = '#ffbe5d';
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
          xs.push(Math.round(p[i] + (p[j]-p[i]) * (y-p[i+1]) / (p[j+1]-p[i+1])));
        }
      }
      xs.sort((a, b) => a - b);
      for (let i = 1; i < xs.length; i += 2) box(c, xs[i-1], y, xs[i]-xs[i-1]);
    }
    path(c, ...p, p[0], p[1]);
  }
  function oval(c, x, y, w, h = w) {
    for (let i = -h; i <= h; i++) {
      const r = Math.round(w * Math.sqrt(1 - (i/h)**2));
      box(c, x-r, y+i, 2*r+1);
    }
  }
  function wash(y, h, ...colors) {
    const gradient = g.createLinearGradient(0, y, 0, y+h);
    colors.forEach((c, i) => gradient.addColorStop(i / (colors.length - 1), c));
    box(gradient, 0, y, W, h);
  }
  function glow(x, y, r, color) {
    const light = g.createRadialGradient(x, y, 0, x, y, r);
    light.addColorStop(0, color);
    light.addColorStop(1, color.slice(0, 7) + '00');
    box(light, x-r, y-r, 2*r, 2*r);
  }
  function star(c, x, y, r) {
    box(c, x-r, y, 2*r+1);
    box(c, x, y-r, 1, 2*r+1);
    if (r > 2) box(c, x-1, y-1, 3, 3);
  }
  function bottle(x, y, c, d) {
    oval(ink, x, y-4, 5, 4);
    oval('#91677e', x, y-4, 4, 3);
    box('#bb8792', x-2, y-12, 5, 8);
    box('#734452', x-1, y-14, 3, 3);
    box('#e3ad83', x-2, y-14, 5);
    box('#ffd897', x-3, y-11, 7);
    oval(c, x, y-4, 4, 3);
    box(d, x-3, y-6, 7, 2);
    box(cream, x-2, y-7, 1, 3);
    box(d, x, y-2, 2);
    glow(x, y-5, 12, d+'36');
  }
  function books(x, y, count) {
    for (let i = 0; i < count; i++) {
      const w = 4+roll(5), h = 12+roll(11);
      const c = ['#884044','#79507a','#b06049','#3b6069','#b87946','#77435c'][roll(6)];
      box(ink, x, y-h, w, h);
      box(c, x, y-h, w-1, h-1);
      box('#48244370', x+w-3, y-h+1, 2, h-2);
      for (const j of [y-h+2, y-h+4, y-4]) box('#f4b56f', x, j, w-2);
      box('#ffd29770', x+1, y-h+6, 1, h-11);
      x += w;
    }
  }
  function pine(c, x, y, h) {
    box(c, x, y-h, 1, h);
    for (let i = 2; i < h; i += 2) {
      const w = Math.floor(i/5) + roll(2);
      line(c, x, y-h+i-2, x-w, y-h+i+w/2, 2);
      line(c, x, y-h+i-2, x+w, y-h+i+w/2, 2);
    }
  }
  function cottage() {
    wash(0,H,'#23182f','#633348','#a95538');
    for (let y = 1; y < 94; y += 12) {
      box('#361e34', 0, y, W, 2);
      for (let i = 0; i < 36; i++) box('#ffbd6620',roll(W),y+3+roll(9),roll(12));
    }
    for (const x of [0, 48, 118, 198]) {
      box('#26162d', x, 0, 9, 100);
      box('#71384a', x+2, 0, 5, 100);
      box('#ae5d4c', x+6, 0, 1, 100);
    }
    for (const y of [22,51,81]) {
      box('#25172d',0,y,54,6);
      box('#914648',0,y,54,3);
      box('#df8553',0,y,54);
      if (y === 51) {
        bottle(9,y-1,'#236a67','#85e5b0');
        bottle(22,y-1,'#b13a60','#ff7791');
        books(30,y,3);
      } else books(2,y,7);
    }
    // Round-topped leaded window, looking north.
    for (const [r,c] of [[35,ink],[33,'#96504a'],[31,'#4c2941'],[29,ink]]) {
      oval(c,162,36,r);
      box(c,162-r,36,r*2+1,49);
    }
    g.save();
    g.beginPath();
    g.arc(162,36,27,Math.PI,0);
    g.lineTo(189,81); g.lineTo(135,81); g.clip();
    wash(8,74,'#222058','#554e9f','#bd82ab');
    for (let i=0; i<58; i++) box('#dec9ef',135+roll(54),10+roll(60));
    glow(171,29,22,'#f9c7b790');
    oval('#ffedba',171,29,9);
    oval('#635698',175,26,8);
    star(cream,148,35,2);
    for (let i=0; i<3; i++) {
      for (let x=133; x<196; x+=5) pine(['#604b89','#373260','#27213f'][i],x,81,15+roll(27)-i*5);
    }
    for (const x of [155,165]) box('#36213d',x,8,2,75);
    box('#36213d',134,43,58,3);
    box('#ac6763',134,46,58);
    g.restore();
    box(ink,126,82,75,5);
    box('#bd6a52',126,82,75,2);
    for (let i=0; i<8; i++) {
      const x=187+roll(20), h=18+roll(47);
      line('#27373c',x,0,x-3,h);
      for(let y=2; y<h; y+=6) {
        const a=x+roll(9)-6;
        oval(['#325354','#608060','#243847'][roll(3)],a,y,2,4);
        box('#a2a45f',a-1,y-2,1,2);
      }
    }
    // Dried herbs, string of brass stars.
    path(ink,48,0,66,9,85,12,109,9,134,0);
    for (const [x,y] of [[61,7],[76,11],[108,9],[124,4]]) {
      const drop=roll(10)+4;
      box('#d68752',x,y,1,drop);
      star(gold,x,y+drop,2);
      box(cream,x,y+drop);
    }
    for (let i=0; i<16; i++) oval(i%2?'#827448':'#485647',55+roll(9),13+roll(17),1,4);
    glow(68,76,59,'#ff944b62');
    glow(162,77,47,'#ef8a5833');
  }
  function lake() {
    box('#fcfadc',0,0,W,H);
    for (const [x,y] of [[34,26],[116,14],[167,32],[74,37]]) {
      for (let i=0; i<6; i++) oval('#ceddb7',x+roll(37),y-roll(4),roll(11)+4,roll(6)+2);
      box('#ceddb7', x-9,y,55,2);
      box('#ceddb7', x-14,y+4,24);
    }
    oval('#b4d0a6',152,24,13);
    oval('#fffcdb',152,24,11);
    for (const [x,y,w] of [[61,42,31],[113,29,42],[139,43,34],[193,37,45]]) {
      poly('#abc595',x-w,70,x,y,x+w,70);
      poly('#789c77',x,70,x,y,x+w,70);
      poly('#fafad3',x-10,y+10,x,y,x+10,y+10,x+3,y+7,x+1,y+11,x-3,y+6);
    }
    for (let x=0;x<W;x+=3) pine('#557859',x,66,5+roll(9));
    box('#d9e8b2',0,66,W,32);
    box('#70977a',0,66,W,2);
    for (let i=0; i<100; i++) box(i%2?'#fff8de':'#a8be91',roll(W),68+roll(25),roll(14));
    for (const [x,y] of [[73,28],[85,23],[133,21]]) path('#4f6957',x-3,y-1,x,y+1,x+3,y-2);
    poly('#333f39',0,0,24,0,19,22,41,8,55,7,37,20,18,37,22,73,34,88,0,98);
    for(let i=0; i<14;i++) line('#748862',roll(17),18,roll(21),81);
    for(let i=0;i<100;i++) {
      const x=roll(96)-6, y=roll(32)-x*.29;
      oval(['#517657','#729b66','#39584a','#92ab65'][roll(4)],x,y,6,6);
    }
    for(let i=0;i<120;i++) box('#d8dc9e',roll(74),roll(17),2);
    for (const x of [27,39,47]) {
      const y=32+roll(19);
      box('#537c57',x,12,1,y-12);
      for(let j=18;j<y;j+=4) oval('#567957',x+roll(5)-2,j,2,1);
    }
    for(let i=0;i<60;i++) oval('#567755',roll(W),87+roll(12),7,4);
    box('#638c57',0,93,W,35);
    for(let i=0;i<230;i++) {
      const x=roll(W),y=85+roll(42);
      line(i%3?'#394d3f':'#d5df8c',x,y,x-1,y+2);
      if (i%7===0) star(cream,x,y-1,1);
    }
  }
  function observatory() {
    wash(0,H,'#1c1946','#5553a2','#e27aab','#ffcc98');
    glow(58,42,65,'#a977ff55');
    for (let i=0; i<160; i++) box(i%3 ? '#fbd6db' : '#8a88d6',roll(W),roll(78));
    for (const [x,y] of [[11,31],[71,7],[93,15],[145,26],[127,6],[192,38],[18,62]]) star(cream,x,y,2);
    for (let layer=0;layer<3;layer++) {
      for(let x=-6;x<W+14;x+=9) {
        const y=53+layer*14+roll(12)+Math.round(Math.sin(x*.07)*6);
        const r=4+roll(10);
        const c=['#db84b4','#905aa7','#524387'][layer];
        oval(['#ffbfaa','#f690b3','#ab71b6'][layer],x,y,r);
        oval(c,x,y+2,r);
        box(c,x-r,y,2*r+1,60);
      }
    }
    glow(162,31,41,'#ffb8a978');
    oval('#ffe2bd',162,31,19);
    oval('#fd988b',162,32,18);
    for (let i=-17;i<18;i++) {
      const r=Math.floor(Math.sqrt(18*18-i*i));
      box(i<-5?'#ffd6a6':i<0?'#ffb293':i<6?'#f79296':'#ef8097',162-r,31+i,r*2);
    }
    for(let i=0;i<4;i++) {
      for(let x=-34;x<35;x++) {
        const y=Math.round(-x*.32+Math.sqrt(1-(x/34)**2)*(7-i));
        box(i%2===0?'#ffebb9':'#f7aac4',162+x,31+y,1,2);
        if (Math.abs(x)>18) box('#d69cd2',162+x,31+Math.round(-x*.32-Math.sqrt(1-(x/34)**2)*(7-i)));
      }
    }
    for (const x of [7,37,172,202]) {
      box('#352459',x,69,4,26);
      box('#ee979c',x,70,1,22);
      oval('#372a5d',x+1,68,3);
      box('#ffce9e',x,65,3);
    }
    box('#332450',0,72,W,4); box('#ffa699',0,72,W);
    for(const [x,y] of [[13,11],[35,18],[53,8],[201,15]]) {
      box('#ffe3ad',x,0,1,y);
      star('#fff6c8',x,y,3);
      glow(x,y,9,'#feb87966');
    }
    // Brass telescope.
    line(ink,33,50,19,93,4); line(ink,33,50,49,93,4);
    line('#b56b80',34,50,20,92); line('#b56b80',34,50,50,92);
    poly(ink,8,30,59,57,55,65,3,42);
    poly('#e98977',9,32,57,58,55,62,5,41);
    line('#ffdc99',9,33,55,57,2);
    for (const x of [7,12,32,48]) line('#402653',x,26+x/2,x-6,39+x/2,3);
    oval('#ffd48f',33,51,3);
    oval('#693860',33,51,1);
  }
  const robe = sky ? '#48366d' : pocket ? '#537356' : '#4d3264';
  const fold = sky ? '#7c60a1' : pocket ? '#8db475' : '#78528b';
  const rim = sky ? '#d397db' : '#c08096';
  const hair = sky ? '#c8bbf1' : pocket ? '#433f3a' : '#b84f3b';
  const shade = sky ? '#79679f' : pocket ? '#2c3533' : '#6d2d3b';
  const shine = sky ? '#fff0ff' : pocket ? '#a4ad73' : '#ff9453';
  const face = '#ffc289', blush = '#ed825f';
  function witch(t, writing, pet, sleeping) {
    const lift = writing ? Math.round(Math.sin(t*10)) : sleeping ? 3 : Math.round(Math.sin(t*2));
    const blink = sleeping || t%4.1 < .17;
    oval(ink,90,97,34,21);
    oval(robe,90,97,32,19);
    poly(fold,60,95,63,88,76,81,91,92,105,81,117,90,102,87,91,96,76,86);
    poly('#40243e',82,86,98,86,90,95);
    oval(gold,90,90,3); oval('#6fc8b0',90,90,2); box(cream,89,89);
    g.save();
    g.translate(pet ? 3 : writing ? -2 : 0, lift);
    // Hair silhouette, turned-up ends and face.
    for (const side of [-1,1]) {
      const x=90+side*21;
      for(const [c,r] of [[ink,10],[shade,8]]) {
        oval(c,x,68,r,17); oval(c,x+side*2,79,r,r);
        oval(c,x+side*4,85,r-3,5);
      }
    }
    oval(ink,90,64,26,22);
    oval(hair,90,63,24,21);
    oval(ink,90,67,21,18);
    oval(blush,90,67,20,17);
    oval(face,90,68,19,15);
    for (const s of [-1,1]) {
      const x=90+s*22;
      oval(hair,x,69,5,13);
      oval(hair,x+s*3,79,5,6);
      path(shine,x+s*3,61,x+s*4,68,x+s,73,x+s,77,x+s*4,80);
      box(shine,x+s*2,66,2,4);
      box(gold,x-2,80,5,2);
      box('#ffe4ad',x-1,80,2);
      oval(hair,x,85,3,3);
      oval(hair,x-s*2,89,2,2);
    }
    // Fringe under the hat.
    for (const [c,d] of [[shade,2],[hair,0]]) {
      poly(c,67,55,114,53,111,68+d,104,63+d,101,59+d,102,65+d,94,61+d,91,57+d,
           88,62+d,81,65+d,82,60+d,75,66+d,70,69+d);
    }
    path(shine,74,61,79,59,82,56);
    path(shine,94,56,97,60,99,60);
    const look = pet ? 3 : writing ? -2 : 0;
    for (const x of [81,99]) {
      oval('#fa8968',x+(x<90?-4:4),76,4,1);
      if (blink) {
        path(ink,x-3,71,x-1,73,x+2,73,x+3,72);
        box(ink,x-2,72,5);
      } else if (writing) {
        const a = x-3 + Math.floor(t*8%12/4);
        box(ink,a-1,70,6,2);
        box(ink,a,72,4,3);
        box('#884340',a+1,74,2);
        box(cream,a+1,72);
      } else {
        box(ink,x-2+look,68,5,6);
        box(ink,x-3+look,68,6);
        box('#814250',x-1+look,72,3);
        box(cream,x-1+look,68,2,2);
      }
    }
    path('#803339',88+look,77,89+look,78,91+look,78,92+look,77);
    // Floppy felt hat with a crooked tip, ribbon and moon clasp.
    oval(ink,88,52,43,7);
    oval('#352441',88,51,41,6);
    poly(ink,46,52,49,48,64,43,69,31,80,17,93,11,116,13,123,23,112,20,105,24,113,32,118,43,129,48,133,52,131,55,114,56,86,52,64,55,48,55);
    poly(robe,49,52,53,49,66,45,71,32,81,19,94,13,115,15,119,20,112,18,102,23,111,34,115,45,128,50,130,53,111,53,84,50,64,53);
    poly(fold,50,52,67,45,72,32,82,19,94,14,106,15,92,19,84,27,79,37,72,46,86,48);
    poly('#34233f',93,22,112,18,102,23,110,34,107,40,87,39,100,34);
    path(rim,67,44,73,31,83,19,94,14,113,15);
    poly('#943c47',67,44,70,36,88,35,112,38,115,46,89,43);
    path(gold,68,44,89,43,115,46);
    path('#f59756',70,37,88,36,112,39);
    path(rim,49,52,64,50,82,49,110,51,128,53);
    star(cream,84,27,2);
    box(gold,91,21,2,2); box(gold,78,32);
    oval(ink,106,41,7); oval(gold,106,41,6); oval(robe,108,39,5);
    star(cream,109,40,2);
    const swing=Math.round(Math.sin(t*2)*1.5);
    line(gold,120,22,121+swing,31);
    star(gold,121+swing,32,3);
    box(cream,121+swing,32);
    g.restore();
  }

  function table() {
    if (pocket) {
      poly(ink,9,127,32,95,170,95,202,127);
      poly('#b0c692',12,127,34,96,169,96,199,127);
      for(let x=22;x<196;x+=8) line('#617c5b',x,127,104+(x-104)*.73,96,2);
      for(let y=99;y<128;y+=7) box('#dfe5b1',36-(y-98)/2,y,134+y-98,2);
    } else {
      box(ink,0,95,W,33);
      box(sky?'#664264':'#984541',0,97,W,31);
      for(let i=0;i<100;i++) box(i%2?'#321d3955':'#feb6704d',roll(W),97+roll(30),roll(23));
      for(const y of [97,108,122]) {
        box('#391e38',0,y,W); box('#ffa76f',0,y+1,W);
      }
      box(ink,0,124,W,4); box('#642e3f',0,125,W);
      glow(20,89,45,'#ff9d4855');
    }
    oval('#26143177',88,115,53,6);
    // Stitched leather cover, page edges, ink and ribbon.
    for (const [y,c] of [[5,ink],[3,'#a23a39'],[2,'#642934'],[1,'#db945f'],[0,cream]]) {
      poly(c,44,113+y,55,94+y,75,93+y,89,96+y,103,93+y,121,94+y,134,113+y,105,112+y,89,116+y,74,112+y);
    }
    poly('#f5c678',89,96,102,94,94,97,89,115,82,95);
    line('#b47055',89,97,89,115);
    for (let j=0;j<5;j++) {
      line('#ae725b',58-j*2,97+j*3,75+roll(8),97+j*3);
      line('#d99866',99,97+j*3,112+roll(6),96+j*3);
    }
    poly('#be4251',95,108,99,108,104,124,100,122,98,125);
    // Stoppered ink bottle.
    oval(ink,35,108,9,3); box(ink,29,101,13,8);
    box('#513361',30,102,11,6); box('#a37092',31,102,2,4);
    box(ink,31,98,9,4); box('#e79265',31,98,9);
    if(!pocket) {
      for(let i=0;i<3;i++) {
        const x=139+[2,0,5][i],y=114-i*6;
        box(ink,x-2,y-1,51,8);
        box(['#577d75','#bf5549','#86547a'][i],x,y,48,5);
        box('#efad78',x+6,y+1,41,3);
        box('#b36d62',x+12,y+2,35);
      }
      bottle(198,112,'#3a6e81','#7eeae0');
      oval(ink,15,103,13,3); oval(gold,15,102,10,2);
      box('#a44d3d',10,81,11,21); box('#ffbf63',11,81,8,20);
      box(cream,11,81,4,19); box(cream,16,81,3,8);
      box(ink,15,76,1,6);
    }
  }

  function hands(t,writing,pet) {
    const dx = writing ? Math.round(t*8%12) : 0, dy=writing ? Math.round(Math.sin(t*30)) : -3;
    const x=62+dx, y=98+dy;
    line(ink,64,89,x-6,y-4,10); line(fold,64,90,x-5,y-3,8);
    oval(ink,x-1,y,7,5); oval(face,x-1,y,6,4);
    box(blush,x-4,y+2,6); box(cream,x-4,y-3,4);
    const sway=writing?Math.round(Math.sin(t*22)*3):Math.round(Math.sin(t*2));
    g.save();
    g.translate(x+4,y+5);
    const a=-24+sway;
    line(ink,0,0,a,-32,2);
    poly('#813d56',-6,-8,-15,-11,a-2,-20,a-3,-32,a+7,-29,-9,-19);
    poly('#ffca8d',-6,-9,-15,-12,a-1,-20,a-2,-32,a+6,-28,-10,-19);
    poly('#fffbd6',a-2,-32,a+6,-28,-10,-19,-6,-9);
    line('#ce7359',-3,-5,a,-28);
    line('#ef9655',-4,-6,0,0);
    line('#a04e4f',a+7,-24,a+10,-25);
    g.restore();
    const u=pet?145+Math.round(Math.sin(t*6)*4):115, v=pet?77:99;
    line(ink,109,89,u-5,v-4,11); line(robe,110,90,u-4,v-3,9);
    line(fold,111,90,u-4,v-3,3);
    oval(ink,u,v,7,5); oval(face,u,v,6,4);
    box(blush,u-4,v+2,7); box(cream,u-4,v-3,5);
  }
  [cottage,lake,observatory][scene]();
  const desk = document.createElement('canvas');
  desk.width = W; desk.height = H;
  g = desk.getContext('2d');
  table();
  const motes = Array.from({length: 20}, () => [roll(W), roll(92), 1+roll(5)]);
  g = canvas.getContext('2d', {willReadFrequently: pocket});
  const greens = [[31,49,43],[78,112,86],[160,187,129],[237,237,179]];
  function fourInks() {
    const image=g.getImageData(0,0,W,H), b=image.data;
    for(let i=0;i<b.length;i+=4) {
      const v=b[i]*.28+b[i+1]*.6+b[i+2]*.12;
      const dither=((i/4 ^ Math.floor(i/4/W)) & 1) ? 5 : -5;
      const level=v+dither;
      const color=greens[level<62?0:level<125?1:level<184?2:3];
      b[i]=color[0]; b[i+1]=color[1]; b[i+2]=color[2];
    }
    g.putImageData(image,0,0);
  }
  return (t, state) => {
    const writing=state==='writing', pet=state==='pet';
    g.drawImage(still,0,0);
    for(const [x,y,s] of motes) {
      const phase=t*s/3+x;
      if (Math.sin(phase)>.1) {
        const v=(y+92-t*s%92)%92;
        star(cream,x,Math.round(v),Math.sin(phase)>.97 ? 1 : 0);
      }
    }
    if (pocket) {
      const x=170+Math.round(Math.sin(t*.8)*14), y=53+Math.round(Math.sin(t*2)*5);
      oval(ink,x-2,y,2,2);
      oval(ink,x+2,y,2,2);
      if(Math.sin(t*10)>0) { oval(cream,x-2,y-2,2); oval(cream,x+2,y-2,2); }
    }
    witch(t,writing,pet,state==='sleep');
    g.drawImage(desk,0,0);
    companionCat({g, line, oval, path, poly, box, ink, gold, cream}, t, writing, pet, pocket ? 105 : 99);
    hands(t,writing,pet);
    if (!pocket) {
      const k=Math.round(Math.sin(t*6));
      oval('#ff832a',15,73,4,6);
      poly(gold,12,73,15+2*k,62+k,18,73);
      oval(cream,15,74,2,4);
      glow(15,73,32+k*3,'#ffab4690');
    }

    if (pet) {
      const y=60+Math.round(Math.sin(t*4)*2);
      poly('#ff7982',147,y,145,y-2,143,y-2,142,y+1,147,y+6,152,y+1,151,y-2,149,y-2);
      box(cream,144,y);
    }
    if (state==='sleep') {
      for (let i=0; i<2; i++) {
        const x=124+i*7, y=68-9*i+Math.round(Math.sin(t*2+i));
        path(cream,x,y,x+4,y,x,y+4,x+4,y+4);
      }
    }
    if(writing) {
      for(let i=0;i<5;i++) {
        const f=(t*1.7+i/5)%1;
        const x=Math.round(68+(i-2)*f*11), y=Math.round(101-32*f);
        star(cream,x,y,f<.6?1:0);
        if(!pocket) glow(x,y,5,'#ffbc6266');
      }
    }
    if(pocket) fourInks();
  };
}

function companionCat(brush, t, writing, pet, y = 99, quiet = false) {
  const {g, line, oval, path, box, ink} = brush;
  const x = 162, tip = quiet ? 0 : Math.round(5*Math.sin(t*2));
  const fur = '#332940';
  for (const [c,w] of [[ink,5],[fur,3]]) {
    line(c,169,y-6,182,y-4,w);
    line(c,182,y-4,187,y-9,w);
    line(c,187,y-9,185+tip,y-17,w);
  }
  const breath = quiet ? +(Math.sin(t*1.65) > .2) : Math.round(Math.sin(t*3));
  oval(ink,x+4,y-8,16,10+breath);
  oval(fur,x+4,y-8,14,8+breath);
  path('#78607e',x+1,y-16-breath,x+7,y-16-breath,x+11,y-15-breath);
  g.save();
  g.translate(x-10, y-(pet?14:writing?12:10));
  const blink = quiet ? t % 8.6 >= 6.5 && t % 8.6 < 6.7 : t % 3.4 < .15;
  companionFace(brush, pet || !writing || blink);
  g.restore();
  oval(ink,147,y,5,2); oval(ink,159,y,5,2);
  box('#796083',145,y-1,5); box('#796083',157,y-1,5);
}

function companionFace({poly, box, path, ink, gold, cream}, closed) {
  const fur = '#332940';
  poly(ink,-11,-1,-11,-13,-4,-8,4,-8,10,-13,11,1,9,6,4,9,-6,9,-11,5);
  poly(fur,-10,-1,-10,-10,-4,-6,4,-6,9,-10,10,0,8,5,-5,6,-10,3);
  box('#c07483',-9,-8,2,3); box('#c07483',7,-8,2,3);
  box('#f89783',-2,3,2);
  for (const a of [-6,3]) {
    if (closed) path('#ffd681',a-2,0,a,1,a+2,0);
    else {
      box(gold,a-2,-1,4,4);
      box(ink,a,-1,1,3); box(cream,a-1,-1);
    }
  }
  for (const a of [-13,8]) {
    box('#b99086',a,3,5); box('#b99086',a,5,4);
  }
}
