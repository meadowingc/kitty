// Astra • The little spellbinder
function astra(canvas) {
  const W = canvas.width = 208, H = canvas.height = 128;
  const ink = '#21152d', deep = '#341e3d', plum = '#483059', violet = '#725084';
  const lilac = '#b4779b', moon = '#adacff', gold = '#ffb554', light = '#fff6bf';
  const skin = '#ffbf89', peach = '#ee825a', cheek = '#bc4b43';
  const auburn = '#853143', copper = '#c24a35', flame = '#ff8339', edge = '#ffd072';
  const sea = '#277074', mint = '#83ead1';
  let g;
  let seed = 749;
  const roll = n => Math.floor((seed = seed * 16807 % 2147483647) / 2147483647 * n);
  function rect(c,x,y,w=1,h=1) {
    g.fillStyle = c;
    g.fillRect(x,y,w,h);
  }
  function path(c,...p) {
    g.fillStyle = c;
    for (let i=2; i<p.length; i+=2) {
      const x=p[i-2], y=p[i-1], u=p[i]-x, v=p[i+1]-y;
      const n = Math.max(Math.abs(u),Math.abs(v),1);
      for (let j=0; j<=n; j++) g.fillRect(x+Math.round(j*u/n),y+Math.round(j*v/n),1,1);
    }
  }
  function shape(c,...p) {
    const ys = p.filter((_,i) => i%2);
    for (let y=Math.min(...ys); y<Math.max(...ys); y++) {
      const xs=[];
      for (let i=0,j=p.length-2; i<p.length; j=i,i+=2) {
        if ((p[i+1]>y)!==(p[j+1]>y))
          xs.push(Math.round(p[i]+(y-p[i+1])*(p[j]-p[i])/(p[j+1]-p[i+1])));
      }
      xs.sort((a,b)=>a-b);
      for (let i=1; i<xs.length; i+=2) rect(c,xs[i-1],y,xs[i]-xs[i-1]);
    }
    path(c,...p,p[0],p[1]);
  }
  function oval(c,x,y,w,h=w) {
    for (let i=-h; i<=h; i++) {
      const r = Math.round(w*Math.sqrt(1-(i/h)**2));
      rect(c,x-r,y+i,2*r+1);
    }
  }
  function glow(x,y,r,color) {
    const gradient = g.createRadialGradient(x,y,0,x,y,r);
    gradient.addColorStop(0,color);
    gradient.addColorStop(1,color.slice(0,7)+'00');
    rect(gradient,x-r,y-r,2*r,2*r);
  }
  function star(c,x,y,r=1) {
    rect(c,x-r,y,2*r+1);
    rect(c,x,y-r,1,2*r+1);
    if (r>2) rect(c,x-1,y-1,3,3);
  }
  function at(x,y,paint,flip=false) {
    g.save();
    g.translate(x,y);
    if (flip) g.scale(-1,1);
    paint();
    g.restore();
  }
  function layer(paint) {
    const sheet = document.createElement('canvas');
    sheet.width = W;
    sheet.height = H;
    g = sheet.getContext('2d');
    paint();
    return sheet;
  }

  function potion(x,y,c,d) {
    at(x,y,()=>{
      oval(ink,0,-5,6,5);
      oval('#815775',0,-5,5,4);
      rect(ink,-3,-14,7,6);
      rect('#c27459',-2,-14,5,4);
      rect(edge,-2,-14,5);
      rect('#dc8c79',-3,-11,7,2);
      rect('#764156',-1,-10,3,2);
      oval(c,0,-4,5,3);
      rect(d,-4,-6,9);
      rect(d,-2,-2,5);
      rect(light,-3,-8,2,3);
      rect(light,-4,-5);
      rect(d,2,-5,1,2);
      glow(0,-4,10,d+'33');
    });
  }
  function study() {
    rect('#49233a',0,0,W,H);
    for (let y=1; y<98; y+=14) {
      rect('#32192e',0,y,W,2);
      rect('#773649',0,y+2,W);
      for (let i=0; i<31; i++) rect('#ff9f6012',roll(W),y+3+roll(10),3+roll(14));
    }
    // Book nook, with brass-bound spines.
    rect(ink,0,0,47,96);
    rect('#7f3e42',46,0,6,96);
    rect('#aa5447',50,0,1,96);
    for (const y of [21,48,79]) {
      if (y===48) {
        potion(8,y-1,sea,mint);
        potion(22,y-1,'#b83660','#ff8297');
      }
      for (let x=y===48?30:-1; x<44;) {
        const w=4+roll(5), h=13+roll(10);
        const c=['#9c4542','#477074','#7f4865','#ae5b3b'][roll(4)];
        rect(c,x,y-h,w-1,h);
        rect('#411f3d88',x+w-3,y-h+1,2,h-1);
        rect('#f78a5388',x,y-h,1,h);
        for (const j of [y-h+2,y-h+4,y-3]) rect('#e3985d',x,j,w-1);
        if (w>5) rect('#ffbc76',x+2,y-7,2,2);
        x+=w;
      }
      rect(ink,0,y,50,6);
      rect('#a04a40',0,y,50,3);
      rect('#f48c50',0,y,50);
      rect('#482138',0,y+3,49);
    }
    rect('#21102e52',0,0,52,95);
    for (const [r,c] of [[35,ink],[33,'#994749'],[32,'#632b45'],[30,ink],[28,'#755781'],[27,'#27224e']]) {
      oval(c,163,37,r);
      rect(c,163-r,37,r*2+1,48);
    }
    // Moon over the firs. Use horizontal pixel runs for the arched glass.
    const sky=g.createLinearGradient(0,8,0,81);
    sky.addColorStop(0,'#202055');
    sky.addColorStop(.6,'#6059af');
    sky.addColorStop(1,'#ff9d9f');
    for (let y=10; y<=81; y++) {
      const r=Math.round(Math.sqrt(729-Math.min(0,y-37)**2));
      rect(sky,163-r,y,2*r+1);
    }
    for (let i=0; i<53; i++) {
      const x=137+roll(52),y=13+roll(51);
      if (y>37 || (x-163)**2+(y-37)**2<660) rect(i%2?moon:'#ffe5cb',x,y);
    }
    glow(170,28,21,'#ffccad66');
    oval('#ffdfa3',170,28,10);
    oval(light,170,27,9);
    oval('#534789',174,24,9);
    rect('#302041',151,13,2,66);
    rect('#302041',181,18,2,64);
    rect('#302041',136,44,55,2);
    rect('#b37889',136,46,55);
    for (let j=0; j<3; j++) {
      const c=['#664d91','#3d386d','#242345'][j];
      for (let x=137; x<190; x+=6) {
        const h=25+roll(14)-j*7;
        rect(c,x,82-h,1,h);
        for (let k=1; k<h; k+=2) {
          const r=Math.min(5,Math.floor(k/4)+roll(2));
          shape(c,x,81-h+k,x-r,82-h+k+r,x+r,82-h+k+r);
        }
      }
    }
    rect(ink,126,82,75,6);
    rect('#a95558',126,82,75,2);
    rect('#ff9a66',128,82,69);
    // Trailing heart-shaped ivy.
    for (const [x,h] of [[182,12],[192,37],[207,78],[200,56]]) {
      path('#2d373f',x,0,x-3,h);
      for (let i=0; i<h; i+=6) {
        at(x-Math.floor(3*i/h),i,()=>{
          shape('#1e273a',-2,1,0,1,2,-1,5,-1,5,3,3,7,-2,4);
          shape(i%12?'#36625a':'#447e66',-1,2,2,2,3,0,4,0,4,3,3,6,-1,4);
          path('#91ad65',-1,2,1,2,2,4);
        },i%12===0);
      }
    }
    path(ink,28,0,52,9,68,10,91,7,113,1,126,6,141,7,153,0);
    for (const [x,y,h] of [[42,5,7],[56,9,12],[67,10,6],[129,6,10],[141,7,5]]) {
      rect('#ce7054',x,y,1,h);
      star(gold,x,y+h,2);
      rect(light,x,y+h);
      glow(x,y+h,7,'#ff843544');
    }
    glow(29,78,66,'#ff672a6b');
    glow(174,54,47,'#9983fd20');
  }

  function desktop() {
    rect(ink,0,95,W,33);
    rect('#904042',0,97,W,28);
    for (let i=0; i<127; i++) rect(i%2?'#38193777':'#ff945b66',roll(W),97+roll(28),2+roll(21));
    for (const y of [97,108,123]) {
      rect('#4d2137',0,y,W);
      rect('#ed8053',0,y+1,W);
    }
    rect('#713045',0,126,W);
    glow(22,92,49,'#ff992d88');
    oval('#371631bb',95,117,58,6);
    oval('#371631bb',167,116,38,6);
    for (const [x,y,c] of [[137,111,sea],[140,104,'#b84236'],[136,97,'#714776']]) {
      rect(ink,x-1,y,55,9);
      rect(c,x,y+1,53,6);
      rect(edge,x+2,y+1,50);
      rect('#d27e5b',x+8,y+2,44,4);
      rect('#ffc783',x+8,y+3,44,2);
      rect('#ae5b50',x+11,y+4,31);
      for (const i of [2,5]) rect(gold,x+i,y+2,1,4);
      rect(ink,x+7,y+2,1,4);
    }
    potion(199,115,'#176172','#65f8db');
    // A double spread of vellum, and the binding peeping out below.
    for (const [y,c] of [[6,ink],[5,'#87283c'],[4,'#e76536'],[3,'#8e413d'],[2,'#ec9961'],[1,'#c7764c'],[0,'#ffedb0']]) {
      shape(c,42,114+y,55,94+y,75,93+y,91,96+y,104,93+y,125,94+y,
        138,114+y,107,113+y,91,117+y,75,113+y);
    }
    shape('#fff7ca',55,96,76,94,86,96,84,112,70,111,46,113);
    shape('#ffd582',91,96,105,94,96,97,93,114,91,117,87,113,84,95);
    path('#be684d',91,97,91,116);
    path('#b66042',46,112,69,111,81,112,87,114);
    path('#cc7554',96,114,107,111,135,112);
    for (let j=0; j<5; j++) {
      for (let x=57-2*j; x<81; x+=5) rect('#db9862',x,97+3*j,roll(3)+2);
      for (let x=112; x<124+j; x+=5) rect('#bc755c',x,97+3*j,roll(3)+2);
    }
    oval('#cb7251',104,104,6,5);
    oval('#ffedb0',104,104,5,4);
    star('#b04b48',104,104,3);
    rect(light,104,104);
    shape('#a32643',109,110,113,110,117,126,113,123,110,126);
    path('#f95948',109,110,111,123);
    rect(gold,111,120,4);
    // Brass saucer and a pool of melted beeswax.
    oval('#411936',15,106,15,4);
    oval(ink,15,104,14,4);
    oval('#df6d34',15,103,13,3);
    oval(edge,15,102,12,2);
    oval('#9c4539',15,102,10,1);
    rect(ink,8,77,15,25);
    rect('#bf552c',9,77,13,25);
    rect(gold,10,77,10,24);
    rect('#ffe486',11,77,6,24);
    oval('#ffd45c',15,101,8,1);
    oval(light,15,77,6,2);
    rect(light,9,77,3,8);
    rect(light,11,79,2,13);
    rect(light,17,78,2,6);
    rect('#ffe376',20,77,2,10);
    path(ink,15,77,15,74,14,73);
    // Ink bottle with a small gilt diamond label.
    oval('#441935',35,112,10,2);
    shape(ink,28,111,27,103,31,99,30,96,40,96,39,99,43,103,42,111);
    rect('#44335d',29,103,12,7);
    rect('#7b517a',29,103,12,2);
    rect('#332342',33,100,5,3);
    rect('#ffa65a',30,97,11);
    rect('#f19366',30,103,2,5);
    rect('#ffebbc',30,103,2,2);
    star(gold,36,106,2);
  }

  function hat(swing) {
    // A crooked cone folded back on itself, the tip weighted with a little bell.
    oval(ink,90,48,48,8);
    oval(deep,90,48,46,7);
    shape(ink,58,47,68,28,80,13,94,6,112,5,122,9,129,20,118,17,110,18,
      107,21,119,34,125,46);
    shape(plum,61,46,70,29,81,15,95,8,111,7,121,11,125,17,117,15,109,16,
      104,21,117,35,123,46);
    shape(violet,61,45,72,27,82,15,96,8,110,7,98,11,89,18,83,27,83,31,99,27,88,37);
    shape(deep,93,19,105,14,117,15,109,16,104,21,117,35,100,33,88,36,106,27);
    path(lilac,64,40,71,28,82,15,95,8,108,7);
    path('#e9a181',66,35,72,26,82,15,91,10);
    path(moon,111,7,120,11,124,16);
    path(violet,102,22,112,30);
    path(gold,126,19,126+swing,26);
    star(ink,126+swing,28,4);
    star(gold,126+swing,28,3);
    star(light,126+swing,28);
    star(light,85,22,2);
    rect(gold,93,15,2,2);
    rect(gold,79,26);
    star('#d98d88',98,26);
    // Garnet ribbon, brooch and two pointed leaves.
    shape(ink,61,43,67,32,79,30,96,30,116,33,123,44);
    shape('#9b2942',62,43,68,33,82,31,95,31,116,34,121,43);
    shape('#e54a38',64,40,68,33,82,31,95,31,86,35,88,39);
    path(gold,68,33,82,31,95,31,115,34);
    path('#ff9249',67,35,82,33);
    shape(ink,109,41,116,29,121,26,118,34,124,33,120,38);
    path(mint,111,39,118,29,116,34);
    path(sea,112,39,121,34);
    oval(ink,106,37,8);
    oval('#d76a44',106,37,7);
    oval(gold,106,36,6);
    oval(light,105,36,5);
    oval(deep,108,34,5);
    star(mint,109,35,2);
    // Broad, bowed brim and contrasting stitched edge.
    shape(ink,40,51,46,46,63,41,82,38,100,39,120,42,134,46,140,51,137,54,
      125,54,106,51,88,50,71,52,52,56,43,55);
    shape(plum,43,51,49,47,63,43,82,40,99,40,120,44,134,48,138,51,
      135,52,123,52,105,49,86,48,69,50,51,54,44,53);
    shape(violet,44,51,51,47,70,42,83,40,96,40,77,43,66,47,56,48);
    path(lilac,44,51,55,46,68,43,83,40,95,40);
    path('#ffc08b',43,51,49,48,57,46);
    path('#9d88cb',117,44,131,47,137,50);
    path('#b76e84',44,53,51,54,69,50,86,48,105,49,123,52,136,52);
    for (const [x,y] of [[55,51],[60,50],[65,49],[70,48],[75,47],[80,46],
        [85,46],[90,46],[95,46],[100,46],[105,47],[110,47],[115,48],[120,49],[125,50]])
      rect('#e6a274',x,y,2);
  }

  function head(state,blink,gaze,swing) {
    for (const flip of [false,true]) {
      at(flip?183:0,0,()=>{
        shape(ink,70,47,60,55,56,71,49,77,55,78,51,85,55,91,64,94,81,89,78,54);
        shape(auburn,69,50,62,56,58,72,54,76,59,75,54,84,56,89,65,92,79,88,77,54);
        shape(copper,67,53,62,60,60,73,56,80,55,86,60,90,58,84,65,76,69,63);
        path(flip?lilac:edge,62,56,59,62,58,70,55,74);
        path(flame,62,65,60,74,56,80,55,85,58,88);
      },flip);
    }
    oval(ink,91,63,26,22);
    oval(auburn,91,62,25,21);
    oval(ink,91,65,22,19);
    oval(peach,91,65,21,18);
    oval(skin,91,67,20,15);
    oval('#ffd193',90,70,17,11);
    for (const [x,side] of [[81,-1],[101,1]]) {
      const a=x+side*3;
      oval('#ff8c68',a,74,4,2);
      rect('#ffb876',a-2,74,2);
      rect(cheek,x-3*side,73);
      rect(cheek,x-5*side,74);
      const u=x+gaze;
      const y=state==='writing'?66:64;
      path(auburn,x-2,62,x,61,x+3,61);
      if (blink || state==='sleep' || state==='pet' && gaze===0) {
        const smile=state==='pet'?-2:2;
        path(ink,x-4,69,x-2,69+smile,x+2,69+smile,x+4,69);
        rect(ink,x-2,68+smile,5);
        rect(ink,x+4*side,68);
      } else {
        rect('#fff3c5',x-4,y+1,9,5);
        rect(ink,u-3,y,7,6);
        rect(ink,u-2,y+6,5);
        rect(sea,u-2,y+3,5,3);
        rect(ink,u-1,y+2,3,3);
        rect(mint,u-1,y+5,3);
        rect(ink,x-4,y,9);
        rect(ink,x-3,y-1,7);
        rect(ink,x+4*side,y-1);
        rect(ink,x+5*side,y-1);
        rect('#fffce4',u-2,y+1,2,2);
        rect(light,u+2,y+4);
      }
    }
    rect(peach,90+gaze,73,2);
    rect(light,90+gaze,72);
    if (state==='sleep') oval(auburn,91,77,1,1);
    else path(auburn,89+gaze,76,90+gaze,77,92+gaze,77,93+gaze,76);
    // Curled forelocks with a second, darker row for their cast shadow.
    for (const [c,d] of [[cheek,2],[copper,0]]) {
      shape(c,66,50,115,47,112,66+d,106,61+d,102,55+d,103,60+d,
        98,59+d,93,53+d,94,58+d,85,62+d,89,55+d,82,59+d,79,59+d,
        80,56+d,76,62+d,70,65+d);
    }
    shape(auburn,67,54,93,48,114,49,110,56,101,53,91,52,78,54);
    for (const flip of [false,true]) {
      at(flip?183:0,0,()=>{
        shape(ink,69,54,74,54,71,65,72,73,77,79,76,85,72,89,65,88,62,83,62,80,
          65,78,64,82,68,84,70,81,63,73,62,64);
        shape(copper,68,54,74,54,70,65,71,74,76,79,75,84,71,87,66,86,64,84,
          69,85,72,81,65,73,63,65);
        shape(flame,66,59,69,56,67,67,68,73,73,78,69,76,65,71,64,65);
        path(flip?'#ff9972':edge,65,60,64,66,66,71);
        rect(edge,66,63,2,2);
        path('#ff914d',74,80,73,84,70,86,67,86);
        star(ink,62,73,3);
        star(gold,62,73,2);
        rect(light,62,73);
      },flip);
    }
    hat(swing);
    shape(auburn,73,57,83,54,86,54,82,58,79,60,80,57,76,61);
    shape(copper,74,56,86,53,83,57,80,58,81,55,77,59,74,60);
    shape(copper,91,54,96,53,99,58,97,57,93,55,91,59,87,60);
    path(flame,75,60,78,55,83,53);
    path(flame,85,56,89,53,91,54,90,57,88,59);
    path(flame,96,54,99,57,101,57);
    rect(edge,77,56,2);
    rect(edge,87,55,2);
    rect('#ffac56',99,56,2);
  }
  function cloak() {
    shape(ink,52,99,57,88,73,80,108,80,124,86,132,99);
    shape(plum,54,99,59,88,73,82,108,82,123,87,130,99);
    shape(deep,74,81,91,86,109,81,106,97,76,97);
    shape('#d67664',71,81,110,81,104,88,96,92,91,89,85,92,77,88);
    shape('#fff1bd',72,81,109,81,104,87,96,90,91,87,85,90,77,87);
    oval(ink,91,89,5,4);
    oval(gold,91,89,4,3);
    oval(sea,91,89,2);
    rect(mint,90,88,2,2);
    rect(light,90,88);
  }

  const colors = {'#':ink,r:cheek,s:peach,p:skin,h:'#ffe2a7',g:gold};
  function sprite(rows) {
    for (let y=0; y<rows.length; y++) {
      const row=rows[y];
      for (let x=0; x<row.length; x++) if (colors[row[x]]) rect(colors[row[x]],x,y);
    }
  }
  // Finger silhouettes are drawn separately from the clothes. In the grip
  // the shaft passes behind the index finger and reappears under the thumb.
  const grip = [
    '.......#####',
    '....##.hhhhh#',
    '..##hh#spppph#',
    '.#hhppp#rsspp#',
    '#hhppppsg.#ss#',
    '#hppppphhg.##',
    '#ppppphhph#',
    '#pppppppps#s#',
    '#sppppssr#ps#',
    '.#sspppppsss#',
    '..##sspsrr##',
    '....######',
  ];
  const pinch = [
    '.......####',
    '....##.hhhh##',
    '..##hh#spppph#',
    '.#hhppp#rsspp#',
    '#hppppssg.#ps#',
    '#ppppphhhg.##',
    '#ppppphpph#',
    '#ppppppppr#s#',
    '#sppppssr#ss#',
    '.#ssppppss##',
    '..##sssss#',
    '....######',
  ];
  const spread = [
    '........#######',
    '.....###hhhhppp#',
    '...##hhppppppps#',
    '..#hhppppppppps#',
    '.#hpppppsppppss#',
    '#hpppppsppsssr#',
    '#pppssppsps###',
    '#ss#sppsps#',
    '.##spp#ps#',
    '..#ss##ss#',
    '...##..##',
  ];
  const tap = [
    '...####...#####',
    '..#hhhh###hpppp#',
    '..#pppphpppppps#',
    '...#sspppppppps#',
    '..#hppppsssppss#',
    '.#hppspprppssr#',
    '.#ppssppsps###',
    '..##sppsps#',
    '...#pp#ps#',
    '...#ss#ss#',
    '....##.##',
  ];
  const cheekPalm = [
    '..###',
    '.#hhp#',
    '.#hpp#',
    '..#ppp#..##',
    '..#hppp##hp#',
    '..#ppppppps#',
    '..#pppspps#',
    '..#pppsps#',
    '.#hpppps#',
    '.#pppps#',
    '#hpppss#',
    '#sppps#',
    '#sspss#',
    '.#####',
  ];
  const curled = [
    '....######',
    '..##hhhhhp##',
    '.#hhppppppph#',
    '#hppppppsssp#',
    '#ppppppppps#',
    '#ppppppsssr#',
    '.#ssppppps#',
    '..##sssss#',
    '....#####',
  ];
  const reach = [
    '.....########',
    '..###hhhhhhhh##',
    '.#hhpppppppppph#',
    '#hppppppppppsspp#',
    '#ppppppppspppp#s#',
    '#spppppss#sspp#.#',
    '.#ssppspp####s#',
    '..####sspp#..#',
    '......####',
  ];
  const pat = [
    '....#########',
    '..##hhhhhhhhh##',
    '.#hhpppppppppph##',
    '#hppppppppppssppp#',
    '#pppppppppsppppss#',
    '#spppppsssp#sss##',
    '.#ssppsppps####',
    '..####ssps#',
    '......####',
  ];
  const scritch = [
    '.......#####',
    '....###hhhhh##',
    '..##hhppppppph#',
    '.#hpppppppsspp#',
    '#hppppppppps#s#',
    '#pppppppsspp###',
    '#sppppspprss#',
    '.#ssppssps##',
    '..########',
  ];

  function feather(flick) {
    // Origin at the nib. Three silhouettes on the upstroke, downstroke and lift.
    at(-9,-15,()=>{
      const x=-22+flick;
      shape(ink,0,1,-7,-1,-14,-6,-12,-6,x+4,-12,x+7,-12,x+2,-17,x,-26,
        x+8,-24,-7,-18,-4,-13,-4,-16,-1,-10);
      shape('#f89b60',-1,-1,-7,-2,-12,-5,-8,-4,x+6,-11,x+11,-9,x+3,-17,x+2,-24,
        x+8,-22,-8,-17,-5,-11,-4,-13,-2,-9);
      shape(light,-1,-1,-5,-9,x+4,-21,x+2,-24,x+8,-22,-8,-17,-5,-11,-4,-13,-2,-9);
      path('#fffde1',x+3,-24,x+9,-21,-9,-17);
      path('#ffdb87',-4,-3,-11,-7,x+7,-11);
      path(light,x+6,-13,x+12,-9);
      path('#a44d4a',x+5,-20,-8,-10,-1,0);
      path('#ffcf72',x+5,-21,-7,-10,0,0);
      path(ink,-9,-17,-10,-14);
      path(ink,x+3,-16,x+8,-13);
      path(ink,x+10,-21,x+10,-18);
      path('#ffb44e',-14,-10,-7,-5);
      path(light,-13,-9,-9,-6);
    });
    shape(ink,-11,-16,-8,-16,0,-2,0,0,-3,-2);
    path('#f58637',-10,-15,-2,-2);
    path(light,-8,-14,-2,-4);
    path(ink,-11,-14,-8,-16);
    path(gold,-10,-13,-7,-15);
    rect(light,-9,-14);
    rect(auburn,-1,-2);
  }
  function parkedQuill() {
    shape(ink,34,96,33,76,36,77,36,96);
    path(gold,35,95,34,78);
    g.save();
    g.translate(-6,0);
    shape(ink,39,79,35,72,34,64,36,67,35,57,38,50,45,41,49,39,50,50,47,57,
      49,54,48,64,46,69,46,66,44,74);
    shape('#ed965c',39,77,36,72,35,67,38,69,36,58,39,50,46,42,48,41,49,50,
      45,59,48,57,47,63,44,68,42,74);
    shape(light,39,75,37,69,39,71,37,59,40,50,46,43,48,41,45,51,42,57);
    path('#b95b4e',47,46,42,57,39,76);
    path('#ffd973',46,46,41,57,38,73);
    path(ink,36,55,39,59);
    path(ink,45,68,42,70);
    path(ink,47,50,50,47);
    path('#ffce7b',45,62,42,65);
    path(ink,37,77,41,78);
    path(gold,37,78,41,79);
    rect(light,38,78);
    g.restore();
  }

  function puff() {
    shape(ink,0,13,2,6,8,1,16,0,23,4,27,12,26,19,22,23,6,23,1,19);
    shape(plum,1,13,4,6,9,2,16,1,22,5,26,13,24,19,21,21,7,22,2,18);
    shape(violet,2,15,4,7,10,2,16,2,21,5,13,5,8,10,5,17);
    shape(deep,5,19,11,18,16,12,25,9,24,18,21,21,7,22);
    path(lilac,2,14,4,7,9,3,15,2);
    path('#ffa96d',3,9,5,6,9,3);
    path(violet,9,13,12,8,15,7);
    star(edge,8,8);
    rect(lilac,6,12);
  }
  function cuff() {
    shape(ink,1,1,7,0,11,2,8,7,8,15,3,15,0,12,-1,6);
    shape(violet,2,2,7,1,9,2,6,7,6,14,3,14,1,11,0,6);
    path(lilac,1,5,3,2,7,1);
    path(gold,5,2,3,7,4,13);
    shape('#f9b773',9,2,11,3,10,6,9,8,10,11,9,14,7,14,6,9,7,5);
    path(light,9,2,7,6,7,9);
    rect(edge,8,11,2);
    rect(ink,9,7,2);
  }
  // The nib travels over the paper in short connected words. The elbow
  // stays planted; the cuff rolls over the puff at each change of position.
  const strokes = [
    [63,102,-1],[64,105,0],[65,103,1],[66,104,0],[67,105,0],
    [68,102,-1],[68,104,0],[69,105,0],[70,104,1],[70,101,1],
    [72,102,-1],[73,105,0],[74,104,0],[75,103,1],[75,105,0],
    [77,104,1],[78,102,1],[78,102,1],[75,100,0],[70,99,-1],[65,100,-1]
  ];
  function write(frame) {
    const [x,y,flick]=strokes[frame];
    const fold = x<67?0:x<72?1:x<76?2:3;
    oval('#62203566',x-6,104,10,2);
    at([36,38,40,42][fold],81,puff);
    at(x-23,y-17,cuff);
    for (let i=0;i<Math.min(frame,16);i++) {
      const [a,b]=strokes[i];
      if (i!==9) path('#5c3151',a,b,strokes[i+1][0],strokes[i+1][1]);
    }
    at(x,y,()=>feather(flick));
    at(x-15,y-14,()=>sprite(flick===1?pinch:grip));
    path(ink,x-5,y-6,x-2,y-2,x,y);
    path(ink,x-4,y-7,x,y-2,x,y);
    path(gold,x-4,y-6,x-1,y-2);
    rect(light,x-3,y-5);
    rect(ink,x,y);
  }
  function pageHand(t,left=false) {
    at(left?182:0,0,()=>{
      oval('#71273755',119,103,13,2);
      at(136,81,puff,true);
      at(131,89,cuff,true);
      const lift=!left && t%3.4>3.1;
      at(108,92,()=>sprite(lift?tap:spread));
    },left);
  }
  function prop() {
    oval('#51203688',64,103,14,2);
    at(50,81,puff);
    shape(ink,53,95,57,85,63,80,73,85,72,97,69,102,59,103);
    shape(plum,54,95,58,85,64,81,72,85,71,97,68,101,59,102);
    shape(violet,54,94,58,85,63,81,66,84,60,91,57,98);
    path(lilac,55,92,58,86,64,82);
    path(deep,62,89,66,95,67,99);
    shape(ink,59,83,64,77,76,82,73,90,65,88);
    shape(violet,61,83,64,79,75,83,72,89,66,87);
    path(gold,62,82,67,85,73,87);
    path(light,63,80,67,82,69,82,71,84,74,84);
    at(65,70,()=>sprite(cheekPalm));
  }
  const rub = [
    [133,64,reach,0],[134,66,reach,0],[136,67,pat,1],[138,68,pat,1],
    [140,68,pat,1],[142,68,pat,0],[144,66,scritch,0],[144,68,scritch,1],
    [143,67,reach,0],[141,66,scritch,0],[141,68,scritch,1],[140,66,reach,0],
    [138,64,reach,0],[135,63,scritch,0],[133,63,scritch,0]
  ];
  function strokeCat([x,y,hand]) {
    at(137,78,puff,true);
    at(x-23,y,()=>{
      shape(ink,0,24,5,17,15,9,18,4,28,10,23,23,15,32,7,33,1,30);
      shape(plum,1,24,7,17,16,10,19,5,27,10,22,22,14,30,8,32,2,29);
      shape(violet,2,23,13,12,18,8,23,10,13,18,9,26,5,28,2,27);
      path(lilac,3,22,14,11,17,10);
      path(deep,13,26,18,23,21,18);
      path(violet,12,29,17,25);
      shape(ink,13,8,19,2,26,5,29,10,25,16,21,15);
      shape(violet,15,8,19,3,25,6,27,10,25,15,22,14);
      path(gold,17,6,22,10,25,13);
      path(light,20,4,23,6,25,6,27,10);
      star(edge,10,21);
    });
    at(x,y,()=>sprite(hand));
  }
  function folded() {
    for (const flip of [false,true]) {
      at(flip?182:0,0,()=>{
        at(45,83,puff);
        shape(ink,48,98,57,89,72,88,84,92,94,94,95,105,85,109,60,108,51,106);
        shape(plum,49,98,57,90,72,89,84,93,93,95,93,104,85,107,60,107,52,105);
        shape(violet,49,99,58,90,71,89,84,93,63,94,56,98,54,104);
        path(lilac,50,98,59,90,68,89,75,90);
        path(deep,61,105,70,102,78,102,87,105);
        path(violet,69,99,76,98,82,99);
        star(gold,59,99);
      },flip);
    }
    at(108,92,cuff,true);
    at(101,96,()=>sprite(curled),true);
    at(73,95,cuff);
    at(81,98,()=>sprite(curled));
  }

  function familiar(t,state,dip) {
    const pet=state==='pet', asleep=state==='sleep';
    const fur='#30263f', blue='#68568c', blush='#e57878';
    const tip=[0,1,2,2,1,0,-1,-3,-4,-4,-3,-2,-1,0][Math.floor(t*7)%14];
    const breath=Math.round(Math.sin(t*2.8));
    at(181,asleep?87:78,()=>{
      for(const [c,d] of [[ink,0],[fur,1]]) {
        shape(c,-6,11,2,10,5+d,6,5+d,1,2+d+tip,-4,2+d+tip,-8+d,5+tip,-10+d,
          9-d+tip,-9+d,10-d+tip,-5,10-d,2,10-d,7,6,13-d,-3,16-d);
      }
      path(blue,4+tip,-8,7+tip,-9,9+tip,-7,9+tip,-5,9,1,9,5,7,10,5,11);
      path(moon,4+tip,-8,7+tip,-9,9+tip,-7);
    });
    oval(ink,169,88,17,11+breath);
    oval(fur,169,88,15,9+breath);
    path(blue,163,81-breath,169,79-breath,175,80-breath,179,82-breath);
    path(moon,170,79-breath,175,80-breath);
    at(pet?152:153,pet?82+dip:asleep?88:85,()=>{
      shape(ink,-13,2,-12,-15,-4,-10,4,-10,12,-15,13,1,11,6,5,10,-5,10,-11,6);
      shape(fur,-11,2,-11,-12,-4,-8,4,-8,11,-12,11,1,9,5,5,8,-5,8,-10,5);
      path(blue,-11,-11,-5,-8,4,-8,11,-12);
      path(moon,6,-9,11,-12,11,-6);
      path('#ffa566',-11,-12,-12,-5,-12,-2);
      shape(blush,-10,-10,-6,-7,-10,-5);
      shape(blush,10,-10,6,-7,10,-5);
      star(gold,0,-5);
      for(const x of [-6,5]) {
        if (state==='writing' && t%3.5>.16) {
          oval(gold,x,0,2,3);
          rect(ink,x-1,-2,2,5);
          rect(light,x-1,-2);
        } else {
          const y=pet?-1:1;
          path(edge,x-2,0,x-1,y,x+1,y,x+2,0);
        }
        rect('#a95760',x-2,3,4);
      }
      rect('#ff9f89',-2,2,3);
      path('#c78c91',-3,4,-2,5,-1,4,0,5,1,4);
      for (const x of [-15,10]) {
        rect('#c79a9f',x,3,5);
        rect('#c79a9f',x,5,4);
      }
    });
    for (const x of [147,160]) {
      oval(ink,x,97,6,3);
      oval(fur,x,97,4,2);
      rect(blue,x-3,95,6);
      rect(blue,x-2,98,1,2);
      rect(blue,x+1,98,1,2);
    }
  }
  function candle(t) {
    const k=[-1,0,0,1,2,1,0,-1,-2,-1,0,1][Math.floor(t*9)%12];
    glow(15,69,37+k,'#ff863ab0');
    oval('#ff7920',15,69,5,6);
    shape('#ffab2d',10,69,15+k,57+k,16+k,62,20,69,18,73,12,73);
    shape(light,12,70,15+k,62,18,70,16,74,14,74);
    oval('#fffce0',15,71,2,2);
    glow(15,69,14,'#ffd35c88');
  }

  const room=layer(study), desk=layer(desktop);
  const dust=Array.from({length:17},()=>[roll(W),roll(92),2+roll(6)]);
  g=canvas.getContext('2d');
  return (t,state)=>{
    const writing=state==='writing', pet=state==='pet', sleeping=state==='sleep';
    const frame=Math.floor(t*12)%strokes.length, rubPose=rub[Math.floor(t*10)%rub.length];
    g.drawImage(room,0,0);
    for (const [x,y,s] of dust) {
      const v=Math.sin(t*1.7+x);
      if (v>0) star(v>.85?light:gold,x,Math.floor((92+y-t*s%92)%92),v>.985?1:0);
    }
    for (const [x,y] of [[145,32],[158,20],[186,38]]) {
      star(light,x,y,Math.sin(t*3+x)>.75?2:1);
    }
    cloak();
    const breath=Math.round(Math.sin(t*2));
    const blink=t%4.4>4.23 || t%7.6>7.47;
    const swing=Math.round(2*Math.sin(t*2.4));
    const gaze=writing?(frame<9?-1:0):pet?(t%3<1.5?2:0):t%6>4?1:0;
    function portrait(x,y) {
      at(x,y,()=>head(state,blink,gaze,swing));
    }
    if (writing) portrait(-2,frame<16?1:0);
    else if (pet) portrait(5,rubPose[3]);
    else if (!sleeping) portrait(-3,breath);
    g.drawImage(desk,0,0);
    if (!writing) parkedQuill();
    familiar(t,state,rubPose[3]);
    if (writing) {
      pageHand(t);
      write(frame);
      const [x,y]=strokes[frame];
      for (let i=0; i<3; i++) {
        const f=(t*1.4+i/3)%1;
        const u=x+2+Math.round(f*(i-1)*9),v=y-2-Math.round(25*f);
        star(light,u,v,f<.3?1:0);
        glow(u,v,5,'#ffb83a55');
      }
    } else if (sleeping) {
      folded();
      portrait(-2,12+breath);
      for (let i=0;i<2;i++) {
        const x=126+i*8, y=71-i*9+Math.round(Math.sin(t*2+i));
        path(light,x,y,x+4,y,x,y+4,x+4,y+4);
      }
    } else if (pet) {
      pageHand(t,true);
      strokeCat(rubPose);
      at(157,54+Math.round(Math.sin(t*4)*2),()=>{
        glow(0,0,10,'#ff6d6a77');
        shape('#cf4761',0,1,2,-1,4,-1,5,1,7,-1,9,-1,10,1,10,3,5,8,0,3);
        shape('#ff8089',1,1,2,0,4,0,5,2,7,0,9,0,9,3,5,7,1,3);
        rect('#ffe6bd',2,1,2);
      });
    } else {
      pageHand(t);
      prop();
    }
    candle(t);
  };
}
