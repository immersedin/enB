/* Radius danger map: a dotted world map where every land dot carries a
 * danger level (L1 hottest .. L5 none), mirroring the level colours in
 * page.css. Land mask is a downsampled equirectangular bitmap; the field
 * is illustrative — a few zones stand in for reported activity. Canvas
 * pauses off screen; under reduced motion it draws one still frame. */
(function () {
  const cv = document.getElementById("mapdots");
  if (!cv) return;
  const ctx = cv.getContext("2d");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

  // oklch(L% C H) -> [r,g,b] 0..1, enough for canvas fills
  function oklchToRgb(l, c, h) {
    const hr = (h * Math.PI) / 180, a = c * Math.cos(hr), b = c * Math.sin(hr);
    const L = l + 0.3963377774 * a + 0.2158037573 * b;
    const M = l - 0.1055613458 * a - 0.0638541728 * b;
    const S = l - 0.0894841775 * a - 1.2914855480 * b;
    const l3 = L * L * L, m3 = M * M * M, s3 = S * S * S;
    let r = 4.0767416621 * l3 - 3.3077115913 * m3 + 0.2309699292 * s3;
    let g = -1.2684380046 * l3 + 2.6097574011 * m3 - 0.3413193965 * s3;
    let bl = -0.0041960863 * l3 - 0.7034186147 * m3 + 1.7076147010 * s3;
    const gam = (v) => (v <= 0.0031308 ? 12.92 * v : 1.055 * Math.pow(v, 1 / 2.4) - 0.055);
    return [gam(r), gam(g), gam(bl)].map((v) => Math.max(0, Math.min(1, v)));
  }
  function cssVar(name) {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    const m = v.match(/oklch\(([^)]+)\)/);
    if (!m) return [0.8, 0.8, 0.8];
    const p = m[1].split(/\s+/);
    return oklchToRgb(parseFloat(p[0]) / 100, parseFloat(p[1]), parseFloat(p[2]));
  }
  const COL = {
    c1: cssVar("--lvl-1"), c2: cssVar("--lvl-2"), c3: cssVar("--lvl-3"),
    c4: cssVar("--lvl-4"), c5: cssVar("--lvl-5"),
  };
  const rgb = (c, a) => `rgba(${c[0] * 255 | 0},${c[1] * 255 | 0},${c[2] * 255 | 0},${a})`;

  // land mask: 160 x 80 cells, 1 bit per cell, MSB first
  const B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD+AP/gAAAAAAAAAAAAAAAAAAAAP/////4AAAAAAAAAAAAAAAAAAAM//////AA/gAAAAAAAAAAAAAAD2f/v///wABwAAGAA/gAAAAAAAAf9/4P///AAAAAH4B//AAAAAAAAB/3/8B//8AAAAA4f///+/wAAH////3/+D//gAAfwDf///////v4//////5+P/8AAH/7//////////7//////P4f8PgA////////////zP/////+/B+A8AP////////////Af////8D8D4AAB+///////////8B/////gP4DAAAH5/////////9+ADwH///g/wAAAMPv////////wOAAMAD///3/wAAD4/////////+A4AAAAH/////AAAP//////////8DAAAAAf////+AAAP//////////wAAAAAA////+4AAAf/////////+4AAAAAB////8gAAB//////////7wAAAAAH////gAAAf//f///////fAAAAAAf///wAAAD+f////////wgAAAAAB///8AAAAPgf/+/////+HAAAAAAD///wAAAAf9N//////+4cAAAAAAP//+AAAAB/wA//////5jgAAAAAAP//wAAAAP/3n//////h+AAAAAAA//+AAAAA//////////P4AAAAAAB/4YAAAAP/////////5+AAAAAAAD/AgAAAA//////////vAAAAAAAAH8CAAAAH/////z///8YAAAAAAAAHzeAAAAf/////H///AAAAAAAAAAf8LAAAB/////4H8/gAAAAAAAAAAfwAAAAH/////AfD+DAAAAAAAAAAHwAAAA/////wB4D8MAAAAAAAAAAHDAAAB////+ADgPwYAAAAAAAAAAMfwAAH////8AOA2AgAAAAAAAAAAf/gAAP////wAcDAGAAAAAAAAAAAP/gAAf///+AAwGDIAAAAAAAAAAA//AAAcf//4AAB8cAAAAAAAAAAAH/+AAAA///AAAD30AAAAAAAAAAA///AAAD//4AAAHfxoAAAAAAAAAD///AAAH//AAAAM/H4AAAAAAAAAP//+AAAf/4AAAA4MHwAAAAAAAAAf//4AAA//gAAAA8APgAAAAAAAAB///gAAD/+AAAAAQAbAAAAAAAAAD//+AAAP/4wAAAAAcgAAAAAAAAAP//wAAA//vAAAAAH2AAAAAAAAAAf//AAAD/+8AAAAB/8AAAAAAAAAAf/8AAAP/zwAAAAP/4AAAAAAAAAB//gAAA/+eAAAAD//wAAAAAAAAAH/8AAAD/54AAAAf//AAAAAAAAAAf/AAAAH/HgAAAB//+AAAAAAAAAD/8AAAAf8MAAAAH//4AAAAAAAAAP/gAAAB/gAAAAAf//gAAAAAAAAA/8AAAAD+AAAAAA//+AwAAAAAAAD/gAAAAPgAAAAAD4/4DgAAAAAAAP8AAAAAAAAAAAAAA/AHAAAAAAAB/gAAAAAAAAAAAAAB4A8AAAAAAAH4AAAAAAAAAAAAAABgDgAAAAAAAfgAAAAAAAAAAAAAAGAeAAAAAAAB8AAAAAAAAAAAAAAAADgAAAAAAAHwAAAAAAAAAAAAAAAAeAAAAAAAAeAAAAAAAAAAAAAAAADwAAAAAAAB4AAAAAAAAAAAAAAAAGAAAAAAAADwAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHAAAAAAAAcAABjAAAAAAAAAAAAA4AAAAAAAf/g/////gAAAAAAAAAPwAAA/////////////gAAAAAD///AAAf/////////////AAAP/////8AAP/////////////4AA//////+AAf//////////////AAL//////AHj//////////////8AAH//////8////////////////gPgf/////////////////////////////////////////////////////////////////////////////w==";
  const CW = 160, CH = 80;
  const raw = atob(B64);
  const land = new Uint8Array(CW * CH);
  for (let i = 0; i < CW * CH; i++) {
    land[i] = (raw.charCodeAt(i >> 3) & (0x80 >> (i & 7))) ? 1 : 0;
  }

  // illustrative danger field: bands in degrees, [radius, level]; the
  // strongest (lowest level number) zone wins, everything else is L5
  const ZONES = [
    { lon: 33, lat: 49, bands: [[3, 1], [7, 2], [13, 3], [23, 4]] }, // eastern europe
    { lon: 39, lat: 33, bands: [[4, 3], [12, 4]] },            // middle east
    { lon: 78, lat: 24, bands: [[5, 4]] },                     // south asia
    { lon: 115, lat: 38, bands: [[6, 4]] },                    // east asia
  ];
  function cellLevel(cx, cy) {
    const lon = -180 + (cx + 0.5) * (360 / CW);
    const lat = 90 - (cy + 0.5) * (180 / CH);
    let best = 5;
    for (const z of ZONES) {
      const dx = (lon - z.lon) * Math.cos((lat * Math.PI) / 180);
      const dy = lat - z.lat;
      const d = Math.hypot(dx, dy);
      for (const [r, lv] of z.bands) {
        if (d <= r && lv < best) best = lv;
      }
    }
    return best;
  }
  const level = new Uint8Array(CW * CH);
  for (let cy = 0; cy < CH; cy++)
    for (let cx = 0; cx < CW; cx++)
      level[cy * CW + cx] = cellLevel(cx, cy);

  const byLevel = [[], [], [], [], [], []];   // 1..5
  for (let cy = 0; cy < CH; cy++)
    for (let cx = 0; cx < CW; cx++)
      if (land[cy * CW + cx]) byLevel[level[cy * CW + cx]].push([cx, cy]);

  const LEVEL_COL = [null, COL.c1, COL.c2, COL.c3, COL.c4, COL.c5];
  const BASE_A = [0, 1.0, 0.95, 0.9, 0.7, 0.42];
  const SIZE_K = [0, 1.35, 1.2, 1.08, 0.95, 0.8];

  let W = 0, H = 0, dpr = 1;
  function resize() {
    const r = cv.getBoundingClientRect();
    dpr = Math.min(2, window.devicePixelRatio || 1);
    W = Math.max(1, r.width | 0); H = Math.max(1, r.height | 0);
    cv.width = W * dpr; cv.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  resize();
  new ResizeObserver(resize).observe(cv);

  let last = 0, raf = 0, running = true, visible = true;

  function frame(now) {
    last = now;
    const t = now / 1000;

    ctx.clearRect(0, 0, W, H);
    const sx = W / CW, sy = H / CH;
    const base = Math.min(sx, sy) * 0.42;

    // static pass: every land dot at its level's colour and weight
    for (let lv = 1; lv <= 5; lv++) {
      const cells = byLevel[lv];
      if (!cells.length) continue;
      ctx.fillStyle = rgb(LEVEL_COL[lv], BASE_A[lv]);
      const s = base * SIZE_K[lv];
      for (const [cx, cy] of cells) {
        ctx.fillRect((cx + 0.5) * sx - s / 2, (cy + 0.5) * sy - s / 2, s, s);
      }
    }

    // pulse pass: hot zones breathe, phase varies across the map
    if (!reduced) {
      ctx.globalCompositeOperation = "lighter";
      for (let lv = 1; lv <= 3; lv++) {
        const cells = byLevel[lv];
        if (!cells.length) continue;
        const s = base * SIZE_K[lv] * 1.15;
        for (const [cx, cy] of cells) {
          const ph = cx * 0.7 + cy * 1.3;
          const a = 0.10 + 0.10 * Math.sin(t * 0.9 + ph);
          if (a <= 0.02) continue;
          ctx.fillStyle = rgb(LEVEL_COL[lv], a);
          ctx.fillRect((cx + 0.5) * sx - s / 2, (cy + 0.5) * sy - s / 2, s, s);
        }
      }
      ctx.globalCompositeOperation = "source-over";
    }

    if (running && visible && !reduced) raf = requestAnimationFrame(frame);
  }

  if (reduced) {
    frame(performance.now());
  } else {
    raf = requestAnimationFrame(frame);
  }

  new IntersectionObserver(([e]) => {
    visible = e.isIntersecting;
    if (visible && running && !reduced && !raf) raf = requestAnimationFrame(frame);
    if (!visible && raf) { cancelAnimationFrame(raf); raf = 0; }
  }).observe(cv);
})();
