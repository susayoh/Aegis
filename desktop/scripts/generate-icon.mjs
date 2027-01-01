import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const assetsDir = path.resolve(__dirname, '../assets');
fs.mkdirSync(assetsDir, { recursive: true });

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  return Buffer.concat([
    sig,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function insideRoundedRect(x, y, size, pad, radius) {
  const cx = Math.max(pad + radius, Math.min(size - pad - radius, x));
  const cy = Math.max(pad + radius, Math.min(size - pad - radius, y));
  const dx = x - cx;
  const dy = y - cy;
  return dx * dx + dy * dy <= radius * radius;
}

function pointInPolygon(px, py, pts) {
  let inside = false;
  for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
    const [xi, yi] = pts[i];
    const [xj, yj] = pts[j];
    const intersect = yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function blend(dst, r, g, b, a) {
  const alpha = a / 255;
  dst[0] = Math.round(r * alpha + dst[0] * (1 - alpha));
  dst[1] = Math.round(g * alpha + dst[1] * (1 - alpha));
  dst[2] = Math.round(b * alpha + dst[2] * (1 - alpha));
  dst[3] = Math.min(255, Math.round(a + dst[3] * (1 - alpha)));
}

function lerpColor(t, c1, c2) {
  return [
    Math.round(c1[0] * (1 - t) + c2[0] * t),
    Math.round(c1[1] * (1 - t) + c2[1] * t),
    Math.round(c1[2] * (1 - t) + c2[2] * t),
  ];
}

// Normalized coordinates in [-1, 1]
const OUTER_SHIELD = [
  [0, -0.73],
  [0.59, -0.47],
  [0.59, 0.05],
  [0, 0.72],
  [-0.59, 0.05],
  [-0.59, -0.47],
];

const INNER_SHIELD = [
  [0, -0.60],
  [0.48, -0.39],
  [0.48, 0.02],
  [0, 0.57],
  [-0.48, 0.02],
  [-0.48, -0.39],
];

const CHEVRON_A = [
  [0, -0.41],
  [0.30, 0.25],
  [0.15, 0.25],
  [0, -0.09],
  [-0.15, 0.25],
  [-0.30, 0.25],
];

const CORE_DIAMOND = [
  [0, 0.06],
  [0.10, 0.24],
  [-0.10, 0.24],
];

function renderIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const samples = 2;
  const pad = size * 0.03;
  const radius = size * 0.21;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let accR = 0, accG = 0, accB = 0, accA = 0;

      for (let sy = 0; sy < samples; sy++) {
        for (let sx = 0; sx < samples; sx++) {
          const px = x + (sx + 0.5) / samples;
          const py = y + (sy + 0.5) / samples;
          const col = [0, 0, 0, 0];

          if (insideRoundedRect(px, py, size, pad, radius)) {
            const bgT = Math.max(0, Math.min(1, (px + py) / (size * 2)));
            const bg = lerpColor(bgT, [19, 25, 36], [9, 12, 18]);
            blend(col, bg[0], bg[1], bg[2], 255);

            // Subtle crisp outer rim
            if (!insideRoundedRect(px, py, size, pad + size * 0.015, radius * 0.94)) {
              blend(col, 48, 62, 82, 180);
            }

            const nx = (px / size - 0.5) * 2;
            const ny = (py / size - 0.5) * 2;

            // Ambient emerald radial glow behind shield
            const dist = Math.hypot(nx, ny);
            if (dist < 0.85) {
              const glow = (1 - dist / 0.85) * 0.14;
              blend(col, 16, 185, 129, Math.round(glow * 255));
            }

            if (pointInPolygon(nx, ny, OUTER_SHIELD)) {
              const g = Math.max(0, Math.min(1, (nx + ny + 1.3) / 2.6));
              // Precision emerald (#34d399 -> #10b981) to cyan (#06b6d4)
              const sc = g < 0.55
                ? lerpColor(g / 0.55, [52, 211, 153], [16, 185, 129])
                : lerpColor((g - 0.55) / 0.45, [16, 185, 129], [6, 182, 212]);
              blend(col, sc[0], sc[1], sc[2], 255);

              if (pointInPolygon(nx, ny, INNER_SHIELD)) {
                const ic = lerpColor(Math.max(0, Math.min(1, (ny + 0.6) / 1.2)), [20, 28, 40], [11, 15, 23]);
                blend(col, ic[0], ic[1], ic[2], 255);

                if (pointInPolygon(nx, ny, CHEVRON_A)) {
                  blend(col, sc[0], sc[1], sc[2], 255);
                } else if (pointInPolygon(nx, ny, CORE_DIAMOND)) {
                  blend(col, 226, 232, 240, 255);
                }
              }
            }
          }

          accR += col[0];
          accG += col[1];
          accB += col[2];
          accA += col[3];
        }
      }

      const n = samples * samples;
      const idx = (y * size + x) * 4;
      rgba[idx] = Math.round(accR / n);
      rgba[idx + 1] = Math.round(accG / n);
      rgba[idx + 2] = Math.round(accB / n);
      rgba[idx + 3] = Math.round(accA / n);
    }
  }

  return encodePng(size, size, rgba);
}

fs.writeFileSync(path.join(assetsDir, 'icon.png'), renderIcon(256));
fs.writeFileSync(path.join(assetsDir, 'tray-icon.png'), renderIcon(32));
process.stdout.write('Generated Obsidian/Emerald Aegis icon.png (256x256) and tray-icon.png (32x32)\n');
