// The home-screen icon, drawn at build time (the repository holds no image): a filled dot on a
// dark square, as a PNG of the wanted size. Plain Node: zlib for the deflate, a CRC table for
// the chunks.
import { deflateSync } from "node:zlib";

const CRC = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});

function chunk(type, data) {
  const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
  let c = 0xffffffff;
  for (const b of body) c = CRC[(c ^ b) & 0xff] ^ (c >>> 8);
  const out = Buffer.alloc(body.length + 8);
  out.writeUInt32BE(data.length, 0);
  body.copy(out, 4);
  out.writeUInt32BE((c ^ 0xffffffff) >>> 0, body.length + 4);
  return out;
}

/** A square RGBA PNG: background `bg`, a centred dot of `dot` with radius 0.3 of the side. */
export function iconPng(size, bg = [0x10, 0x12, 0x16], dot = [0x4c, 0xc2, 0x7e]) {
  const row = size * 4 + 1;
  const raw = Buffer.alloc(row * size);
  const r = size * 0.3;
  const mid = size / 2;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      // Coverage of the dot in this pixel, from 3 x 3 samples: a smooth edge.
      let inside = 0;
      for (let sy = 0; sy < 3; sy++) {
        for (let sx = 0; sx < 3; sx++) {
          const dx = x + (sx + 0.5) / 3 - mid;
          const dy = y + (sy + 0.5) / 3 - mid;
          if (dx * dx + dy * dy <= r * r) inside++;
        }
      }
      const a = inside / 9;
      const o = y * row + 1 + x * 4;
      for (let i = 0; i < 3; i++) raw[o + i] = Math.round(bg[i] * (1 - a) + dot[i] * a);
      raw[o + 3] = 0xff;
    }
  }
  const head = Buffer.alloc(13);
  head.writeUInt32BE(size, 0);
  head.writeUInt32BE(size, 4);
  head.set([8, 6, 0, 0, 0], 8); // 8 bits, RGBA, deflate, no filter, no interlace
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", head),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}
