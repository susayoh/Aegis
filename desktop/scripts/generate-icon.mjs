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
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const compressed = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', compressed),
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

function insideShield(nx, ny) {
  // Normalized coords in [-1, 1]
  if (ny < -0.76 || ny > 0.78) return false;
  let halfWidth;
  if (ny < -0.45) {
    // Sloped top edge
    const t = (ny - -0.76) / 0.31;
    halfWidth = 0.02 + t * 0.62;
  } else if (ny < 0.05) {
    halfWidth = 0.64;
  } else {
    // Curved bottom taper
    const t = (ny - 0.05) / 0.73;
    halfWidth = 0.64 * Math.pow(Math.max(0, 1 - t * t), 0.75);
  }
  return Math.abs(nx) <= halfWidth;
}

function insideLetterA(nx, ny) {
  // Bold geometric "A" centered inside the shield
  if (ny < -0.42 || ny > 0.38) return false;
  const t = (ny - -0.42) / 0.80; // 0 at apex, 1 at baseline
  const outer = 0.06 + t * 0.25;
  const inner = Math.max(0, (t - 0.22) * 0.20);
  const absX = Math.abs(nx);
  if (absX > outer) return false;
  if (ny >= 0.06 && ny <= 0.19 && absX <= outer * 0.82) return true; // crossbar
  return absX >= inner;
}

function blend(dst, r, g, b, a) {
  const alpha = a / 255;
  dst[0] = Math.round(r * alpha + dst[0] * (1 - alpha));
  dst[1] = Math.round(g * alpha + dst[1] * (1 - alpha));
  dst[2] = Math.round(b * alpha + dst[2] * (1 - alpha));
  dst[3] = Math.min(255, Math.round(a + dst[3] * (1 - alpha)));
}

function renderIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const samples = 2; // 2x2 supersampling for crisp edges
  const pad = size * 0.03;
  const radius = size * 0.21;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let accR = 0;
      let accG = 0;
      let accB = 0;
      let accA = 0;

      for (let sy = 0; sy < samples; sy++) {
        for (let sx = 0; sx < samples; sx++) {
          const px = x + (sx + 0.5) / samples;
          const py = y + (sy + 0.5) / samples;
          const col = [0, 0, 0, 0];

          if (insideRoundedRect(px, py, size, pad, radius)) {
            blend(col, 20, 19, 17, 255); // #141311 darkroom charcoal
            const nx = (px / size - 0.5) * 2;
            const ny = (py / size - 0.5) * 2;

            if (insideShield(nx, ny)) {
              const g = Math.max(0, Math.min(1, (nx + ny + 1.4) / 2.8));
              // Terracotta (#e28363 -> #d97757) to warm gold (#d4a853)
              const sr = Math.round(226 * (1 - g) + 212 * g);
              const sg = Math.round(131 * (1 - g) + 168 * g);
              const sb = Math.round(99 * (1 - g) + 83 * g);
              blend(col, sr, sg, sb, 255);

              if (insideShield(nx * 1.24, ny * 1.24)) {
                blend(col, 24, 23, 20, 255); // #181714 inner warm base
                if (insideLetterA(nx, ny)) {
                  blend(col, 236, 234, 228, 255); // #eceae4 warm cream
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
process.stdout.write('Generated desktop/assets/icon.png (256x256) and tray-icon.png (32x32)\n');
