#!/usr/bin/env node
'use strict';
// Zero-dependency pure Node.js visual brand asset generator for UserChamp (Rescue Ray / Rae).
// Uses ONLY node:fs, node:path, and node:zlib.
// Generates crisp vector SVGs, anti-aliased RGBA PNGs (via CRC32 + zlib.deflateSync),
// and multi-resolution ICO favicons for both alter-egos (Rescue Ray & Rescue Rae)
// in both Dual Adaptive themes:
//   - Warm Hospitality Light (default): #FFFBF5 cream canvas, #1C1917 espresso ink,
//     #D97706 warm amber lifebuoy/star, #0D9488 calm teal ring
//   - Night-Shift Dark: #141210 obsidian slate, #FAF5EE warm ivory ink,
//     #F59E0B amber glow, #2DD4BF teal highlight
// Honors Didot C✦ / Crew✦ house typography harmony.

const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const ASSETS_DIR = path.join(ROOT, 'assets');
const ICONS_DIR = path.join(ASSETS_DIR, 'icons');

const THEMES = {
  light: {
    id: 'light',
    name: 'Warm Hospitality Light',
    canvas: '#FFFBF5',
    surface: '#F7EFE3',
    ringTrack: '#EFE4D4',
    border: '#E5D5BF',
    ink: '#1C1917',
    muted: '#57534E',
    amber: '#D97706',
    amberHi: '#F59E0B',
    amberDeep: '#B45309',
    teal: '#0D9488',
    tealHi: '#14B8A6',
    tealDeep: '#0F766E',
    rose: '#E11D48',
    starFill: '#D97706',
    starCore: '#FFFBF5',
  },
  dark: {
    id: 'dark',
    name: 'Night-Shift Dark',
    canvas: '#141210',
    surface: '#1F1B18',
    ringTrack: '#2A2521',
    border: '#3C352F',
    ink: '#FAF5EE',
    muted: '#A8A29E',
    amber: '#F59E0B',
    amberHi: '#FBBF24',
    amberDeep: '#D97706',
    teal: '#2DD4BF',
    tealHi: '#5EEAD4',
    tealDeep: '#14B8A6',
    rose: '#FB7185',
    starFill: '#F59E0B',
    starCore: '#141210',
  },
};

const VARIANTS = [
  {
    id: 'default',
    suffix: '',
    label: 'Rescue Ray / Rae',
    shortLabel: 'RAY / RAE',
    subtitle: 'Empathetic · Repro-Verified · Closed-Loop',
    monogram: 'C✦',
  },
  {
    id: 'ray',
    suffix: '-ray',
    label: 'Rescue Ray',
    shortLabel: 'RESCUE RAY',
    subtitle: 'Rescue Ray · Frontline Triage & Repro',
    monogram: 'R✦',
  },
  {
    id: 'rae',
    suffix: '-rae',
    label: 'Rescue Rae',
    shortLabel: 'RESCUE RAE',
    subtitle: 'Rescue Rae · Living KB & Churn Shield',
    monogram: 'R✦',
  },
];

// ---------------------------------------------------------------------------
// Pure-Node CRC32, RGBA PNG Encoder & Multi-Resolution ICO Encoder
// ---------------------------------------------------------------------------

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowOff = y * (stride + 1);
    raw[rowOff] = 0; // filter type None
    raw.set(rgba.subarray(y * stride, (y + 1) * stride), rowOff + 1);
  }

  const compressed = zlib.deflateSync(raw, { level: 6 });
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', compressed),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function encodeIco(entries) {
  // entries: [{ width, height, pngBuffer }]
  const count = entries.length;
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type 1 = ICO
  header.writeUInt16LE(count, 4);

  const dir = Buffer.alloc(count * 16);
  let offset = 6 + count * 16;
  for (let i = 0; i < count; i++) {
    const { width, height, pngBuffer } = entries[i];
    const base = i * 16;
    dir[base + 0] = width >= 256 ? 0 : width;
    dir[base + 1] = height >= 256 ? 0 : height;
    dir[base + 2] = 0; // color palette
    dir[base + 3] = 0; // reserved
    dir.writeUInt16LE(1, base + 4); // planes
    dir.writeUInt16LE(32, base + 6); // bpp
    dir.writeUInt32LE(pngBuffer.length, base + 8);
    dir.writeUInt32LE(offset, base + 12);
    offset += pngBuffer.length;
  }
  return Buffer.concat([header, dir, ...entries.map((e) => e.pngBuffer)]);
}

// ---------------------------------------------------------------------------
// Anti-Aliased SDF Rasterizer (Pure Node)
// ---------------------------------------------------------------------------

function hexToRgba(hex, alpha = 255) {
  const clean = hex.replace('#', '');
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
    alpha,
  ];
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function blendPixel(buf, width, x, y, color, coverage) {
  if (coverage <= 0.001) return;
  const idx = (y * width + x) * 4;
  const sa = (color[3] / 255) * clamp01(coverage);
  const da = buf[idx + 3] / 255;
  const outA = sa + da * (1 - sa);
  if (outA <= 0.0001) return;
  const invOutA = 1 / outA;
  buf[idx] = Math.round((color[0] * sa + buf[idx] * da * (1 - sa)) * invOutA);
  buf[idx + 1] = Math.round((color[1] * sa + buf[idx + 1] * da * (1 - sa)) * invOutA);
  buf[idx + 2] = Math.round((color[2] * sa + buf[idx + 2] * da * (1 - sa)) * invOutA);
  buf[idx + 3] = Math.round(outA * 255);
}

function sdRoundedRect(px, py, cx, cy, hw, hh, r) {
  const dx = Math.abs(px - cx) - hw + r;
  const dy = Math.abs(py - cy) - hh + r;
  const outside = Math.hypot(Math.max(dx, 0), Math.max(dy, 0));
  const inside = Math.min(Math.max(dx, dy), 0);
  return outside + inside - r;
}

function sdFourPointStar(px, py, cx, cy, outerR, pinch = 0.42) {
  // Concave 4-point North Star (✦) using astroid-like signed distance
  const x = Math.abs(px - cx) / outerR;
  const y = Math.abs(py - cy) / outerR;
  const val = Math.pow(x, pinch) + Math.pow(y, pinch) - 1.0;
  // Approximate Euclidean distance scaling for smooth 1px AA
  return val * outerR * 0.52;
}

function sdSegment(px, py, ax, ay, bx, by) {
  const pax = px - ax;
  const pay = py - ay;
  const bax = bx - ax;
  const bay = by - ay;
  const h = clamp01((pax * bax + pay * bay) / (bax * bax + bay * bay || 1));
  return Math.hypot(pax - bax * h, pay - bay * h);
}

function paintShape(buf, width, height, bounds, color, sdfFn) {
  const minX = Math.max(0, Math.floor(bounds.minX));
  const maxX = Math.min(width - 1, Math.ceil(bounds.maxX));
  const minY = Math.max(0, Math.floor(bounds.minY));
  const maxY = Math.min(height - 1, Math.ceil(bounds.maxY));
  for (let y = minY; y <= maxY; y++) {
    const py = y + 0.5;
    for (let x = minX; x <= maxX; x++) {
      const d = sdfFn(x + 0.5, py);
      if (d < 0.75) {
        blendPixel(buf, width, x, y, color, clamp01(0.5 - d));
      }
    }
  }
}

function downsampleRgba(src, sw, sh, dw, dh) {
  const dst = new Uint8Array(dw * dh * 4);
  const scaleX = sw / dw;
  const scaleY = sh / dh;
  for (let y = 0; y < dh; y++) {
    const sy0 = Math.floor(y * scaleY);
    const sy1 = Math.min(sh, Math.max(sy0 + 1, Math.ceil((y + 1) * scaleY)));
    for (let x = 0; x < dw; x++) {
      const sx0 = Math.floor(x * scaleX);
      const sx1 = Math.min(sw, Math.max(sx0 + 1, Math.ceil((x + 1) * scaleX)));
      let r = 0;
      let g = 0;
      let b = 0;
      let a = 0;
      let count = 0;
      for (let sy = sy0; sy < sy1; sy++) {
        for (let sx = sx0; sx < sx1; sx++) {
          const si = (sy * sw + sx) * 4;
          const pa = src[si + 3];
          r += src[si] * pa;
          g += src[si + 1] * pa;
          b += src[si + 2] * pa;
          a += pa;
          count++;
        }
      }
      const di = (y * dw + x) * 4;
      if (a > 0) {
        dst[di] = Math.round(r / a);
        dst[di + 1] = Math.round(g / a);
        dst[di + 2] = Math.round(b / a);
        dst[di + 3] = Math.round(a / count);
      }
    }
  }
  return dst;
}

function drawEmblemCore(buf, w, h, cx, cy, r, theme, variantId) {
  const cAmber = hexToRgba(theme.amber);
  const cAmberHi = hexToRgba(theme.amberHi);
  const cTeal = hexToRgba(theme.teal);
  const cTealHi = hexToRgba(theme.tealHi);
  const cInk = hexToRgba(theme.ink);
  const cCanvas = hexToRgba(theme.canvas);
  const cSurface = hexToRgba(theme.surface);
  const cBorder = hexToRgba(theme.border);
  const cAccentRay = hexToRgba(theme.amberHi, 220);
  const cAccentRae = hexToRgba(theme.tealHi, 220);

  const bounds = { minX: cx - r * 1.15, maxX: cx + r * 1.15, minY: cy - r * 1.15, maxY: cy + r * 1.15 };

  // Subtle outer compass / halo ring
  paintShape(buf, w, h, bounds, cBorder, (px, py) => Math.abs(Math.hypot(px - cx, py - cy) - r * 0.96) - r * 0.025);

  // Distinct alter-ego outer accents
  if (variantId === 'ray') {
    // Rescue Ray: 8 crisp sunburst / beacon radial ticks around the lifebuoy
    for (let k = 0; k < 8; k++) {
      const ang = (k * Math.PI) / 4;
      const r0 = r * 0.85;
      const r1 = r * (k % 2 === 0 ? 1.04 : 0.96);
      const ax = cx + Math.cos(ang) * r0;
      const ay = cy + Math.sin(ang) * r0;
      const bx = cx + Math.cos(ang) * r1;
      const by = cy + Math.sin(ang) * r1;
      paintShape(buf, w, h, bounds, cAccentRay, (px, py) => sdSegment(px, py, ax, ay, bx, by) - r * 0.026);
    }
  } else if (variantId === 'rae') {
    // Rescue Rae: luminous calm-teal twin protective crescent arcs + 4 corner beacon dots
    paintShape(buf, w, h, bounds, cAccentRae, (px, py) => {
      const dx = px - cx;
      const dy = py - cy;
      const dist = Math.hypot(dx, dy);
      const ringD = Math.abs(dist - r * 0.95) - r * 0.028;
      // Keep left and right protective arcs (exclude narrow top/bottom notches)
      const angle = Math.abs(Math.atan2(dy, dx));
      const inArc = angle < 1.15 || angle > Math.PI - 1.15;
      return inArc ? ringD : 999;
    });
    for (let k = 0; k < 4; k++) {
      const ang = Math.PI / 4 + (k * Math.PI) / 2;
      const dx = cx + Math.cos(ang) * r * 0.95;
      const dy = cy + Math.sin(ang) * r * 0.95;
      paintShape(buf, w, h, bounds, cAmberHi, (px, py) => Math.hypot(px - dx, py - dy) - r * 0.042);
    }
  } else {
    // Default UserChamp: balanced 4 cardinal compass ticks (amber N/S, teal E/W)
    for (let k = 0; k < 4; k++) {
      const ang = (k * Math.PI) / 2;
      const ax = cx + Math.cos(ang) * r * 0.86;
      const ay = cy + Math.sin(ang) * r * 0.86;
      const bx = cx + Math.cos(ang) * r * 1.02;
      const by = cy + Math.sin(ang) * r * 1.02;
      const col = k % 2 === 0 ? cAmber : cTeal;
      paintShape(buf, w, h, bounds, col, (px, py) => sdSegment(px, py, ax, ay, bx, by) - r * 0.024);
    }
  }

  // Lifebuoy Rescue Ring (outerR = 0.78r, innerR = 0.46r)
  const outerR = r * 0.78;
  const innerR = r * 0.46;
  const midR = (outerR + innerR) * 0.5;
  const halfThick = (outerR - innerR) * 0.5;

  // Base ring fill: calm teal
  paintShape(buf, w, h, bounds, cTeal, (px, py) => Math.abs(Math.hypot(px - cx, py - cy) - midR) - halfThick);

  // Four diagonal warm-amber hospitality lifebuoy straps (at 45, 135, 225, 315 deg)
  const strapColor = variantId === 'rae' ? cAmberHi : cAmber;
  paintShape(buf, w, h, bounds, strapColor, (px, py) => {
    const dx = px - cx;
    const dy = py - cy;
    const dist = Math.hypot(dx, dy);
    const ringD = Math.abs(dist - midR) - halfThick;
    if (ringD > 2) return ringD;
    // Rotate 45deg to check angular wedge around the 4 diagonal straps
    const ang = Math.atan2(dy, dx);
    // Distance to nearest odd multiple of PI/4
    const mod = (((ang % (Math.PI / 2)) + Math.PI / 2) % (Math.PI / 2)) - Math.PI / 4;
    const arcDist = Math.abs(mod) * dist - r * 0.125;
    return Math.max(ringD, arcDist);
  });

  // Crisp inner & outer ring hairline outlines for editorial precision
  paintShape(buf, w, h, bounds, cInk, (px, py) => Math.abs(Math.hypot(px - cx, py - cy) - outerR) - r * 0.012);
  paintShape(buf, w, h, bounds, cInk, (px, py) => Math.abs(Math.hypot(px - cx, py - cy) - innerR) - r * 0.012);

  // Inner hospitality medallion disc
  paintShape(buf, w, h, bounds, cSurface, (px, py) => Math.hypot(px - cx, py - cy) - (innerR - r * 0.012));

  // Central 4-point Crew North Star (✦)
  const starOuter = r * 0.36;
  const starColor = variantId === 'rae' ? cTeal : cAmber;
  const starInnerColor = variantId === 'rae' ? cAmberHi : cTealHi;
  paintShape(buf, w, h, bounds, starColor, (px, py) => sdFourPointStar(px, py, cx, cy, starOuter, 0.44));
  paintShape(buf, w, h, bounds, starInnerColor, (px, py) => sdFourPointStar(px, py, cx, cy, starOuter * 0.48, 0.48));
  paintShape(buf, w, h, bounds, cCanvas, (px, py) => Math.hypot(px - cx, py - cy) - r * 0.052);
}

function renderLogoPngBuffer(size, theme, variantId) {
  const buf = new Uint8Array(size * size * 4);
  const cCanvas = hexToRgba(theme.canvas);
  const cBorder = hexToRgba(theme.border);
  const cAmber = hexToRgba(theme.amber, 32);
  const cTeal = hexToRgba(theme.teal, 28);
  const full = { minX: 0, maxX: size - 1, minY: 0, maxY: size - 1 };

  // Rounded-square hospitality tile
  const pad = size * 0.04;
  const hw = size * 0.5 - pad;
  const cornerR = size * 0.16;
  paintShape(buf, size, size, full, cCanvas, (px, py) => sdRoundedRect(px, py, size * 0.5, size * 0.5, hw, hw, cornerR));

  // Subtle ambient warm-amber / calm-teal dual-corner editorial sheen inside tile
  paintShape(buf, size, size, full, cAmber, (px, py) => {
    const clip = sdRoundedRect(px, py, size * 0.5, size * 0.5, hw, hw, cornerR);
    const glow = Math.hypot(px - size * 0.3, py - size * 0.28) - size * 0.38;
    return Math.max(clip, glow);
  });
  paintShape(buf, size, size, full, cTeal, (px, py) => {
    const clip = sdRoundedRect(px, py, size * 0.5, size * 0.5, hw, hw, cornerR);
    const glow = Math.hypot(px - size * 0.72, py - size * 0.74) - size * 0.36;
    return Math.max(clip, glow);
  });

  // Outer editorial border
  paintShape(buf, size, size, full, cBorder, (px, py) => {
    const d = sdRoundedRect(px, py, size * 0.5, size * 0.5, hw, hw, cornerR);
    return Math.abs(d) - Math.max(1.2, size * 0.008);
  });

  // Core lifebuoy + North Star emblem
  drawEmblemCore(buf, size, size, size * 0.5, size * 0.5, size * 0.36, theme, variantId);
  return buf;
}

function renderSealPngBuffer(size, theme, variantId) {
  const buf = new Uint8Array(size * size * 4);
  const cx = size * 0.5;
  const cy = size * 0.5;
  const full = { minX: 0, maxX: size - 1, minY: 0, maxY: size - 1 };

  const cCanvas = hexToRgba(theme.canvas);
  const cSurface = hexToRgba(theme.surface);
  const cInk = hexToRgba(theme.ink);
  const cAmber = hexToRgba(theme.amber);
  const cTeal = hexToRgba(theme.teal);

  // Circular hospitality seal base
  paintShape(buf, size, size, full, cCanvas, (px, py) => Math.hypot(px - cx, py - cy) - size * 0.47);
  paintShape(buf, size, size, full, cSurface, (px, py) => Math.hypot(px - cx, py - cy) - size * 0.42);

  // Double outer seal ring
  paintShape(buf, size, size, full, cAmber, (px, py) => Math.abs(Math.hypot(px - cx, py - cy) - size * 0.46) - size * 0.012);
  paintShape(buf, size, size, full, cTeal, (px, py) => Math.abs(Math.hypot(px - cx, py - cy) - size * 0.425) - size * 0.008);

  // 24 radial stamp dots around perimeter
  for (let i = 0; i < 24; i++) {
    const ang = (i * Math.PI * 2) / 24;
    const dx = cx + Math.cos(ang) * size * 0.39;
    const dy = cy + Math.sin(ang) * size * 0.39;
    const dotCol = i % 2 === 0 ? cAmber : cTeal;
    paintShape(buf, size, size, full, dotCol, (px, py) => Math.hypot(px - dx, py - dy) - size * 0.01);
  }

  // Inner subtle ink hairline
  paintShape(buf, size, size, full, cInk, (px, py) => Math.abs(Math.hypot(px - cx, py - cy) - size * 0.35) - size * 0.005);

  // Core emblem scaled inside seal
  drawEmblemCore(buf, size, size, cx, cy, size * 0.31, theme, variantId);
  return buf;
}

function renderBadgePngBuffer(width, height, theme, variantId) {
  const buf = new Uint8Array(width * height * 4);
  const full = { minX: 0, maxX: width - 1, minY: 0, maxY: height - 1 };

  const cCanvas = hexToRgba(theme.canvas);
  const cSurface = hexToRgba(theme.surface);
  const cBorder = hexToRgba(theme.border);
  const cAmber = hexToRgba(theme.amber);
  const cTeal = hexToRgba(theme.teal);
  const cInk = hexToRgba(theme.ink);
  const cMuted = hexToRgba(theme.muted);

  const cx = width * 0.5;
  const cy = height * 0.5;
  const hw = width * 0.5 - 2;
  const hh = height * 0.5 - 2;
  const rad = hh;

  // Pill background
  paintShape(buf, width, height, full, cCanvas, (px, py) => sdRoundedRect(px, py, cx, cy, hw, hh, rad));

  // Left hospitality brand accent band
  const splitX = Math.round(width * 0.36);
  paintShape(buf, width, height, { minX: 0, maxX: splitX + 2, minY: 0, maxY: height - 1 }, cSurface, (px, py) => {
    const pillD = sdRoundedRect(px, py, cx, cy, hw, hh, rad);
    return Math.max(pillD, px - splitX);
  });

  // Pill border
  paintShape(buf, width, height, full, cBorder, (px, py) => Math.abs(sdRoundedRect(px, py, cx, cy, hw, hh, rad)) - 1.25);

  // Vertical hairline divider
  paintShape(
    buf,
    width,
    height,
    { minX: splitX - 2, maxX: splitX + 2, minY: 6, maxY: height - 6 },
    cBorder,
    (px, py) => sdSegment(px, py, splitX, 8, splitX, height - 8) - 0.8
  );

  // Mini lifebuoy + North Star emblem on left
  const emblemCx = height * 0.56;
  drawEmblemCore(buf, width, height, emblemCx, cy, height * 0.34, theme, variantId);

  // Editorial brand rhythm bars (crisp typographic visual bands representing Didot wordmark + 3 gates)
  const barY1 = cy - height * 0.14;
  const barY2 = cy + height * 0.14;
  const leftBarX0 = height * 1.08;
  const leftBarX1 = splitX - 16;
  paintShape(buf, width, height, full, cInk, (px, py) => sdSegment(px, py, leftBarX0, barY1, leftBarX1, barY1) - 2.6);
  paintShape(buf, width, height, full, variantId === 'rae' ? cTeal : cAmber, (px, py) =>
    sdSegment(px, py, leftBarX0, barY2, leftBarX0 + (leftBarX1 - leftBarX0) * 0.68, barY2) - 2.0
  );

  // Three non-negotiable gate indicator pills on right side
  const rightStart = splitX + 18;
  const rightAvail = width - rightStart - 22;
  const segW = (rightAvail - 24) / 3;
  const gateColors = [cAmber, cTeal, variantId === 'rae' ? cTeal : cAmber];
  for (let i = 0; i < 3; i++) {
    const gx0 = rightStart + i * (segW + 12);
    const gcx = gx0 + segW * 0.5;
    paintShape(buf, width, height, full, gateColors[i], (px, py) =>
      Math.hypot(px - (gx0 + 6), py - cy) - 4.2
    );
    paintShape(buf, width, height, full, cInk, (px, py) =>
      sdSegment(px, py, gx0 + 16, barY1, gx0 + segW - 4, barY1) - 2.1
    );
    paintShape(buf, width, height, full, cMuted, (px, py) =>
      sdSegment(px, py, gx0 + 16, barY2, gx0 + segW * 0.78, barY2) - 1.6
    );
    void gcx;
  }

  return buf;
}

// ---------------------------------------------------------------------------
// XML Escaping, Comment Sanitization & Cross-Platform Font Stacks
// ---------------------------------------------------------------------------

const XML_ESCAPE_MAP = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&apos;',
};

function escapeXml(str) {
  if (str === null || str === undefined) return '';
  return String(str).replace(/[&<>"']/g, (ch) => XML_ESCAPE_MAP[ch]);
}

function sanitizeXmlComment(str) {
  const text = str === null || str === undefined ? '' : String(str);
  if (text.includes('--')) {
    throw new Error('Invalid XML comment: "--" sequence is forbidden inside XML comments.');
  }
  if (text.endsWith('-')) {
    throw new Error('Invalid XML comment: trailing "-" is forbidden before "-->".');
  }
  return text;
}

const FONT_SERIF = "Didot, 'Bodoni 72', 'Playfair Display', Georgia, serif";
const FONT_SANS =
  "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif";
const FONT_MONO = "'SFMono-Regular', Consolas, 'Liberation Mono', Menlo, monospace";

// ---------------------------------------------------------------------------
// Crisp Vector SVG Builders (Didot C✦ / Crew✦ House Typography Harmony)
// ---------------------------------------------------------------------------

function variantAccentSvg(theme, variantId, cx, cy, r) {
  if (variantId === 'ray') {
    const rays = [];
    for (let k = 0; k < 8; k++) {
      const ang = (k * Math.PI) / 4;
      const r0 = r * 0.87;
      const r1 = r * (k % 2 === 0 ? 1.07 : 0.99);
      const x1 = (cx + Math.cos(ang) * r0).toFixed(1);
      const y1 = (cy + Math.sin(ang) * r0).toFixed(1);
      const x2 = (cx + Math.cos(ang) * r1).toFixed(1);
      const y2 = (cy + Math.sin(ang) * r1).toFixed(1);
      rays.push(
        `    <line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${escapeXml(theme.amberHi)}" stroke-width="${(r * 0.055).toFixed(1)}" stroke-linecap="round"/>`
      );
    }
    return rays.join('\n');
  }
  if (variantId === 'rae') {
    const arcR = (r * 0.98).toFixed(1);
    const dots = [];
    for (let k = 0; k < 4; k++) {
      const ang = Math.PI / 4 + (k * Math.PI) / 2;
      const dx = (cx + Math.cos(ang) * r * 0.98).toFixed(1);
      const dy = (cy + Math.sin(ang) * r * 0.98).toFixed(1);
      dots.push(`    <circle cx="${dx}" cy="${dy}" r="${(r * 0.045).toFixed(1)}" fill="${escapeXml(theme.amberHi)}"/>`);
    }
    return [
      `    <circle cx="${cx}" cy="${cy}" r="${arcR}" fill="none" stroke="${escapeXml(theme.tealHi)}" stroke-width="${(r * 0.05).toFixed(1)}" stroke-dasharray="${(r * 1.4).toFixed(1)} ${(r * 0.8).toFixed(1)}" stroke-linecap="round"/>`,
      ...dots,
    ].join('\n');
  }
  const ticks = [];
  for (let k = 0; k < 4; k++) {
    const ang = (k * Math.PI) / 2;
    const x1 = (cx + Math.cos(ang) * r * 0.88).toFixed(1);
    const y1 = (cy + Math.sin(ang) * r * 0.88).toFixed(1);
    const x2 = (cx + Math.cos(ang) * r * 1.04).toFixed(1);
    const y2 = (cy + Math.sin(ang) * r * 1.04).toFixed(1);
    const col = k % 2 === 0 ? theme.amber : theme.teal;
    ticks.push(
      `    <line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${escapeXml(col)}" stroke-width="${(r * 0.048).toFixed(1)}" stroke-linecap="round"/>`
    );
  }
  return ticks.join('\n');
}

function lifebuoyEmblemSvg(theme, variantId, cx, cy, r) {
  const outerR = r * 0.78;
  const innerR = r * 0.46;
  const midR = (outerR + innerR) * 0.5;
  const strokeW = outerR - innerR;
  const circ = 2 * Math.PI * midR;
  const strapLen = circ * 0.075;
  const gapLen = circ * 0.25 - strapLen;
  const starR = r * 0.34;
  const starIn = r * 0.11;
  const starPath = [
    `M ${cx} ${(cy - starR).toFixed(1)}`,
    `Q ${(cx + starIn * 0.55).toFixed(1)} ${(cy - starIn * 0.55).toFixed(1)} ${(cx + starR).toFixed(1)} ${cy}`,
    `Q ${(cx + starIn * 0.55).toFixed(1)} ${(cy + starIn * 0.55).toFixed(1)} ${cx} ${(cy + starR).toFixed(1)}`,
    `Q ${(cx - starIn * 0.55).toFixed(1)} ${(cy + starIn * 0.55).toFixed(1)} ${(cx - starR).toFixed(1)} ${cy}`,
    `Q ${(cx - starIn * 0.55).toFixed(1)} ${(cy - starIn * 0.55).toFixed(1)} ${cx} ${(cy - starR).toFixed(1)} Z`,
  ].join(' ');
  const starFill = variantId === 'rae' ? theme.teal : theme.amber;
  const strapColor = variantId === 'rae' ? theme.amberHi : theme.amber;

  return `  <g>
    <circle cx="${cx}" cy="${cy}" r="${(r * 0.98).toFixed(1)}" fill="none" stroke="${escapeXml(theme.border)}" stroke-width="${(r * 0.03).toFixed(1)}"/>
${variantAccentSvg(theme, variantId, cx, cy, r)}
    <circle cx="${cx}" cy="${cy}" r="${midR.toFixed(1)}" fill="none" stroke="${escapeXml(theme.teal)}" stroke-width="${strokeW.toFixed(1)}"/>
    <circle cx="${cx}" cy="${cy}" r="${midR.toFixed(1)}" fill="none" stroke="${escapeXml(strapColor)}" stroke-width="${strokeW.toFixed(1)}" stroke-dasharray="${strapLen.toFixed(2)} ${gapLen.toFixed(2)}" transform="rotate(31.5 ${cx} ${cy})"/>
    <circle cx="${cx}" cy="${cy}" r="${outerR.toFixed(1)}" fill="none" stroke="${escapeXml(theme.ink)}" stroke-width="${Math.max(1.2, r * 0.022).toFixed(1)}" opacity="0.85"/>
    <circle cx="${cx}" cy="${cy}" r="${innerR.toFixed(1)}" fill="${escapeXml(theme.surface)}" stroke="${escapeXml(theme.ink)}" stroke-width="${Math.max(1.2, r * 0.022).toFixed(1)}" opacity="0.95"/>
    <path d="${escapeXml(starPath)}" fill="${escapeXml(starFill)}"/>
    <circle cx="${cx}" cy="${cy}" r="${(r * 0.055).toFixed(1)}" fill="${escapeXml(theme.canvas)}"/>
  </g>`;
}

function buildLogoSvg(theme, variant) {
  const serif = escapeXml(FONT_SERIF);
  const sans = escapeXml(FONT_SANS);
  const ariaLabel = escapeXml(`UserChamp — ${variant.label} (${theme.name})`);
  const tagline = variant.id === 'default'
    ? 'RESCUE RAY / RAE · SHIP & RUN'
    : `${variant.shortLabel} · SHIP & RUN`;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" width="512" height="512" role="img" aria-label="${ariaLabel}">
  <defs>
    <radialGradient id="uc-glow-a" cx="28%" cy="24%" r="60%">
      <stop offset="0%" stop-color="${escapeXml(theme.amber)}" stop-opacity="0.16"/>
      <stop offset="100%" stop-color="${escapeXml(theme.amber)}" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="uc-glow-t" cx="76%" cy="76%" r="58%">
      <stop offset="0%" stop-color="${escapeXml(theme.teal)}" stop-opacity="0.15"/>
      <stop offset="100%" stop-color="${escapeXml(theme.teal)}" stop-opacity="0"/>
    </radialGradient>
  </defs>
  <rect x="16" y="16" width="480" height="480" rx="82" fill="${escapeXml(theme.canvas)}" stroke="${escapeXml(theme.border)}" stroke-width="4"/>
  <rect x="16" y="16" width="480" height="480" rx="82" fill="url(#uc-glow-a)"/>
  <rect x="16" y="16" width="480" height="480" rx="82" fill="url(#uc-glow-t)"/>
  <text x="256" y="72" text-anchor="middle" font-family="${serif}" font-size="22" font-weight="600" letter-spacing="4" fill="${escapeXml(theme.muted)}">${escapeXml('CREW✦')}</text>
${lifebuoyEmblemSvg(theme, variant.id, 256, 224, 128)}
  <text x="256" y="408" text-anchor="middle" font-family="${serif}" font-size="46" font-weight="700" letter-spacing="1.2" fill="${escapeXml(theme.ink)}">${escapeXml('UserChamp')}</text>
  <line x1="156" y1="426" x2="356" y2="426" stroke="${escapeXml(theme.amber)}" stroke-width="2" opacity="0.75"/>
  <text x="256" y="454" text-anchor="middle" font-family="${sans}" font-size="15" font-weight="600" letter-spacing="2.6" fill="${escapeXml(theme.teal)}">${escapeXml(tagline)}</text>
</svg>
`;
}

function buildBadgeSvg(theme, variant) {
  const serif = escapeXml(FONT_SERIF);
  const sans = escapeXml(FONT_SANS);
  const ariaLabel = escapeXml(`UserChamp ${variant.label} Badge (${theme.name})`);
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 520 44" width="520" height="44" role="img" aria-label="${ariaLabel}">
  <rect x="1.5" y="1.5" width="517" height="41" rx="20.5" fill="${escapeXml(theme.canvas)}" stroke="${escapeXml(theme.border)}" stroke-width="2"/>
  <path d="M 22 2.5 H 188 V 41.5 H 22 A 19.5 19.5 0 0 1 22 2.5 Z" fill="${escapeXml(theme.surface)}"/>
  <line x1="188" y1="7" x2="188" y2="37" stroke="${escapeXml(theme.border)}" stroke-width="1.5"/>
${lifebuoyEmblemSvg(theme, variant.id, 26, 22, 13.5)}
  <text x="48" y="27" font-family="${serif}" font-size="16" font-weight="700" fill="${escapeXml(theme.ink)}">${escapeXml('Crew✦ UserChamp')}</text>
  <circle cx="204" cy="22" r="3.5" fill="${escapeXml(variant.id === 'rae' ? theme.teal : theme.amber)}"/>
  <text x="216" y="26.5" font-family="${sans}" font-size="12.5" font-weight="600" letter-spacing="0.3" fill="${escapeXml(theme.muted)}">${escapeXml(variant.subtitle)}</text>
</svg>
`;
}

function sealStar4PointsSvg(cx, cy, rOut, rIn) {
  const pts = [];
  for (let i = 0; i < 8; i++) {
    const ang = -Math.PI / 2 + (i * Math.PI) / 4;
    const rad = i % 2 === 0 ? rOut : rIn;
    pts.push(`${(cx + Math.cos(ang) * rad).toFixed(1)},${(cy + Math.sin(ang) * rad).toFixed(1)}`);
  }
  return pts.join(' ');
}

function sealRosettePointsSvg(cx, cy, rOut, notches, toothDepth) {
  const pts = [];
  const total = notches * 2;
  const rIn = rOut - toothDepth;
  for (let i = 0; i < total; i++) {
    const ang = -Math.PI / 2 + (i * Math.PI * 2) / total;
    const rad = i % 2 === 0 ? rOut : rIn;
    pts.push(`${(cx + Math.cos(ang) * rad).toFixed(1)},${(cy + Math.sin(ang) * rad).toFixed(1)}`);
  }
  return pts.join(' ');
}

function wrapSealSvgWithPngBuffer(pngBuffer, title, ariaLabel) {
  const uri = `data:image/png;base64,${pngBuffer.toString('base64')}`;
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" ` +
    `viewBox="0 0 512 512" role="img" aria-label="${escapeXml(ariaLabel)}">\n` +
    `  <title>${escapeXml(title)}</title>\n` +
    `  <image href="${uri}" x="0" y="0" width="512" height="512"/>\n` +
    `</svg>\n`
  );
}

function buildSealSvg(theme, variant, pngBufferOrPath = null) {
  const title = `UserChamp ${variant.label} Verification Seal — 3-Gate Verified (${theme.name})`;
  const ariaLabel = `UserChamp ${variant.label} 512x512 serrated tax-stamp verification seal (${theme.name}): Empathetic-Not-Robotic, Repro-Verified, Closed-Loop`;

  if (Buffer.isBuffer(pngBufferOrPath)) {
    return wrapSealSvgWithPngBuffer(pngBufferOrPath, title, ariaLabel);
  }
  if (typeof pngBufferOrPath === 'string' && fs.existsSync(pngBufferOrPath)) {
    return wrapSealSvgWithPngBuffer(fs.readFileSync(pngBufferOrPath), title, ariaLabel);
  }

  // Fallback canonical 512x512 serrated tax-stamp vector medallion (transparent outer canvas)
  const mono = escapeXml(FONT_MONO);
  const isRae = variant.id === 'rae';
  const accent = isRae ? (theme.id === 'dark' ? theme.tealDeep : theme.teal) : theme.amber;
  const accent2 = isRae ? theme.amber : theme.teal;
  const ribbonFill = isRae ? '#0F766E' : '#B45309';
  const topLabel =
    variant.id === 'default'
      ? `USERCHAMP · ${variant.shortLabel}`
      : `USERCHAMP · ${variant.shortLabel}`;
  const stars = [0, 1, 5, 6, 7, 11].map((i) => {
    const ang = (i * Math.PI * 2) / 12;
    const sx = 256 + Math.cos(ang) * 192.5;
    const sy = 256 + Math.sin(ang) * 192.5;
    const col = i === 0 || i === 6 ? accent2 : accent;
    return `  <polygon points="${sealStar4PointsSvg(sx, sy, 8.0, 2.8)}" fill="${escapeXml(col)}"/>`;
  });

  return `<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512" role="img" aria-label="${escapeXml(ariaLabel)}">
  <title>${escapeXml(title)}</title>
  <polygon points="${sealRosettePointsSvg(256, 256, 238, 36, 16)}" fill="${escapeXml(accent)}"/>
  <circle cx="256" cy="256" r="210" fill="${escapeXml(theme.canvas)}"/>
  <circle cx="256" cy="256" r="203" fill="none" stroke="${escapeXml(accent2)}" stroke-width="5"/>
  <circle cx="256" cy="256" r="182" fill="none" stroke="${escapeXml(accent)}" stroke-width="2.5"/>
${stars.join('\n')}
  <circle cx="256" cy="256" r="156" fill="${escapeXml(theme.surface)}" stroke="${escapeXml(accent)}" stroke-width="4.5"/>
  <circle cx="256" cy="256" r="149" fill="none" stroke="${escapeXml(theme.ink)}" stroke-opacity="0.24" stroke-width="1.5"/>
${lifebuoyEmblemSvg(theme, variant.id, 256, 256, 108)}
  <rect x="103" y="54" width="306" height="40" rx="20" fill="${escapeXml(theme.canvas)}" stroke="${escapeXml(accent)}" stroke-width="3"/>
  <text x="256" y="79" text-anchor="middle" font-family="${mono}" font-size="15" font-weight="700" fill="${escapeXml(theme.ink)}">${escapeXml(topLabel)}</text>
  <rect x="100" y="406" width="312" height="44" rx="22" fill="${escapeXml(ribbonFill)}" stroke="${escapeXml(theme.canvas)}" stroke-width="3.5"/>
  <polyline points="154,429 158.5,433.5 167,422.5" fill="none" stroke="#FFFFFF" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="256" y="434" text-anchor="middle" font-family="${mono}" font-size="16" font-weight="700" fill="#FFFFFF">3-GATE VERIFIED</text>
  <polygon points="${sealStar4PointsSvg(352, 428, 7.2, 2.5)}" fill="#FFFFFF"/>
</svg>
`;
}

// ---------------------------------------------------------------------------
// Orchestrator: Generate 12 Vector SVGs + 45 Portrait-Derived PNG/SVG/ICO Assets
// ---------------------------------------------------------------------------

function writeAsset(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content);
}

const PORTRAIT_DERIVED_PATHS = [
  'assets/logo.png',
  'assets/logo-dark.png',
  'assets/logo-ray.png',
  'assets/logo-ray-dark.png',
  'assets/logo-rae.png',
  'assets/logo-rae-dark.png',
  'assets/badge.png',
  'assets/badge-dark.png',
  'assets/badge-ray.png',
  'assets/badge-ray-dark.png',
  'assets/badge-rae.png',
  'assets/badge-rae-dark.png',
  'assets/seal.png',
  'assets/seal.svg',
  'assets/seal-light.png',
  'assets/seal-light.svg',
  'assets/seal-dark.png',
  'assets/seal-dark.svg',
  'assets/seal-ray.png',
  'assets/seal-ray.svg',
  'assets/seal-ray-light.png',
  'assets/seal-ray-light.svg',
  'assets/seal-ray-dark.png',
  'assets/seal-ray-dark.svg',
  'assets/seal-rae.png',
  'assets/seal-rae.svg',
  'assets/seal-rae-light.png',
  'assets/seal-rae-light.svg',
  'assets/seal-rae-dark.png',
  'assets/seal-rae-dark.svg',
  'assets/icons/icon-1024.png',
  'assets/icons/icon-512.png',
  'assets/icons/icon-192.png',
  'assets/icons/apple-touch-icon.png',
  'assets/icons/favicon-48x48.png',
  'assets/icons/favicon-32x32.png',
  'assets/icons/favicon-16x16.png',
  'assets/icons/icon-ray-1024.png',
  'assets/icons/icon-ray-512.png',
  'assets/icons/icon-rae-1024.png',
  'assets/icons/icon-rae-512.png',
  'favicon.ico',
  'assets/favicon.ico',
  'assets/icons/favicon-ray.ico',
  'assets/icons/favicon-rae.ico',
];

function findPillowRunner() {
  const candidates = [];
  if (process.env.USERCHAMP_PYTHON) {
    candidates.push([process.env.USERCHAMP_PYTHON, []]);
  }
  candidates.push(['python3', []], ['python', []], ['uv', ['run', '--with', 'pillow', 'python3']]);

  for (const [cmd, prefixArgs] of candidates) {
    const probe = spawnSync(cmd, [...prefixArgs, '-c', 'import PIL'], {
      stdio: 'ignore',
      shell: false,
      timeout: 15000,
    });
    if (probe.status === 0) {
      return { cmd, prefixArgs };
    }
  }
  return null;
}

function rebuildPortraitRasterAssets() {
  const pyScript = path.join(__dirname, 'build-assets.py');
  const hasPortraits =
    fs.existsSync(path.join(ASSETS_DIR, 'ray.png')) &&
    fs.existsSync(path.join(ASSETS_DIR, 'rae.png'));

  if (!hasPortraits || !fs.existsSync(pyScript)) {
    return false;
  }

  const runner = findPillowRunner();
  if (!runner) {
    process.stderr.write(
      'Notice: Python Pillow not found on PATH; preserved existing Dec 7 portrait-derived PNG/ICO assets.\n' +
        'Set USERCHAMP_PYTHON=/path/to/python3 (with Pillow) or install Pillow to rebuild portrait PNG/ICO assets.\n'
    );
    return true;
  }

  const res = spawnSync(runner.cmd, [...runner.prefixArgs, pyScript], {
    stdio: 'inherit',
    shell: false,
    timeout: 60000,
  });
  if (res.status !== 0) {
    throw new Error(`scripts/build-assets.py failed with exit code ${res.status}`);
  }
  return true;
}

function buildAllAssets() {
  fs.mkdirSync(ASSETS_DIR, { recursive: true });
  fs.mkdirSync(ICONS_DIR, { recursive: true });

  const generated = [];

  for (const variant of VARIANTS) {
    for (const themeKey of ['light', 'dark']) {
      const theme = THEMES[themeKey];
      const themeSuffix = themeKey === 'dark' ? '-dark' : '';
      const stem = `${variant.suffix}${themeSuffix}`;

      // 1. Lightweight Vector Emblem SVGs (logo, badge)
      const logoSvgPath = path.join(ASSETS_DIR, `logo${stem}.svg`);
      writeAsset(logoSvgPath, buildLogoSvg(theme, variant));
      generated.push(logoSvgPath);

      const badgeSvgPath = path.join(ASSETS_DIR, `badge${stem}.svg`);
      writeAsset(badgeSvgPath, buildBadgeSvg(theme, variant));
      generated.push(badgeSvgPath);
    }
  }

  // 2. Portrait-derived PNG logos, 2x retina badges, canonical 512x512 serrated tax-stamp seals (PNG + paired SVG),
  //    app icons & ICO favicons
  if (rebuildPortraitRasterAssets()) {
    // Guarantee exact PNG/SVG parity for all 9 seal pairs even if Pillow was unavailable and PNGs were preserved
    for (const variant of VARIANTS) {
      for (const themeKey of ['light', 'dark']) {
        const theme = THEMES[themeKey];
        const stems = themeKey === 'light'
          ? [`${variant.suffix}`, `${variant.suffix}-light`]
          : [`${variant.suffix}-dark`];
        for (const stem of stems) {
          const sealPngPath = path.join(ASSETS_DIR, `seal${stem}.png`);
          const sealSvgPath = path.join(ASSETS_DIR, `seal${stem}.svg`);
          if (fs.existsSync(sealPngPath)) {
            writeAsset(sealSvgPath, buildSealSvg(theme, variant, sealPngPath));
          }
        }
      }
    }
    for (const rel of PORTRAIT_DERIVED_PATHS) {
      generated.push(path.join(ROOT, rel));
    }
    return generated;
  }

  // Fallback only if curated ray.png/rae.png portraits are absent
  const masterLightBuffers = {};
  for (const variant of VARIANTS) {
    for (const themeKey of ['light', 'dark']) {
      const theme = THEMES[themeKey];
      const themeSuffix = themeKey === 'dark' ? '-dark' : '';
      const stem = `${variant.suffix}${themeSuffix}`;
      const masterSize = themeKey === 'light' ? 1024 : 512;
      const masterBuf = renderLogoPngBuffer(masterSize, theme, variant.id);
      if (themeKey === 'light') {
        masterLightBuffers[variant.id] = masterBuf;
      }
      const logo512 = masterSize === 512 ? masterBuf : downsampleRgba(masterBuf, 1024, 1024, 512, 512);
      const logoPngPath = path.join(ASSETS_DIR, `logo${stem}.png`);
      writeAsset(logoPngPath, encodePng(512, 512, logo512));
      generated.push(logoPngPath);

      const badgePngPath = path.join(ASSETS_DIR, `badge${stem}.png`);
      writeAsset(badgePngPath, encodePng(520, 44, renderBadgePngBuffer(520, 44, theme, variant.id)));
      generated.push(badgePngPath);

      const sealPngBuf = encodePng(512, 512, renderSealPngBuffer(512, theme, variant.id));
      const sealStems = themeKey === 'light' ? [stem, `${variant.suffix}-light`] : [stem];
      for (const s of sealStems) {
        const sealPngPath = path.join(ASSETS_DIR, `seal${s}.png`);
        const sealSvgPath = path.join(ASSETS_DIR, `seal${s}.svg`);
        writeAsset(sealPngPath, sealPngBuf);
        writeAsset(sealSvgPath, buildSealSvg(theme, variant, sealPngBuf));
        generated.push(sealPngPath, sealSvgPath);
      }
    }
  }

  const makeSizedPng = (master1024, dim) => {
    const rgba = dim === 1024 ? master1024 : downsampleRgba(master1024, 1024, 1024, dim, dim);
    return encodePng(dim, dim, rgba);
  };

  const default1024 = masterLightBuffers.default;
  const ray1024 = masterLightBuffers.ray;
  const rae1024 = masterLightBuffers.rae;

  const fav16 = makeSizedPng(default1024, 16);
  const fav32 = makeSizedPng(default1024, 32);
  const fav48 = makeSizedPng(default1024, 48);
  const defaultIco = encodeIco([
    { width: 16, height: 16, pngBuffer: fav16 },
    { width: 32, height: 32, pngBuffer: fav32 },
    { width: 48, height: 48, pngBuffer: fav48 },
  ]);
  const rayIco = encodeIco([
    { width: 16, height: 16, pngBuffer: makeSizedPng(ray1024, 16) },
    { width: 32, height: 32, pngBuffer: makeSizedPng(ray1024, 32) },
    { width: 48, height: 48, pngBuffer: makeSizedPng(ray1024, 48) },
  ]);
  const raeIco = encodeIco([
    { width: 16, height: 16, pngBuffer: makeSizedPng(rae1024, 16) },
    { width: 32, height: 32, pngBuffer: makeSizedPng(rae1024, 32) },
    { width: 48, height: 48, pngBuffer: makeSizedPng(rae1024, 48) },
  ]);

  const iconWrites = [
    [path.join(ROOT, 'favicon.ico'), defaultIco],
    [path.join(ASSETS_DIR, 'favicon.ico'), defaultIco],
    [path.join(ICONS_DIR, 'favicon-16x16.png'), fav16],
    [path.join(ICONS_DIR, 'favicon-32x32.png'), fav32],
    [path.join(ICONS_DIR, 'favicon-48x48.png'), fav48],
    [path.join(ICONS_DIR, 'apple-touch-icon.png'), makeSizedPng(default1024, 180)],
    [path.join(ICONS_DIR, 'icon-192.png'), makeSizedPng(default1024, 192)],
    [path.join(ICONS_DIR, 'icon-512.png'), makeSizedPng(default1024, 512)],
    [path.join(ICONS_DIR, 'icon-1024.png'), makeSizedPng(default1024, 1024)],
    [path.join(ICONS_DIR, 'icon-ray-1024.png'), makeSizedPng(ray1024, 1024)],
    [path.join(ICONS_DIR, 'icon-rae-1024.png'), makeSizedPng(rae1024, 1024)],
    [path.join(ICONS_DIR, 'favicon-ray.ico'), rayIco],
    [path.join(ICONS_DIR, 'favicon-rae.ico'), raeIco],
  ];

  for (const [dest, buf] of iconWrites) {
    writeAsset(dest, buf);
    generated.push(dest);
  }

  return generated;
}

module.exports = {
  THEMES,
  VARIANTS,
  FONT_SERIF,
  FONT_SANS,
  FONT_MONO,
  escapeXml,
  sanitizeXmlComment,
  buildLogoSvg,
  buildBadgeSvg,
  buildSealSvg,
  crc32,
  encodePng,
  encodeIco,
  buildAllAssets,
};

if (require.main === module) {
  const files = buildAllAssets();
  process.stdout.write(`Generated ${files.length} UserChamp vendored visual brand assets.\n`);
}
