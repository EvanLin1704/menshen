/* eslint-disable security/detect-object-injection -- All array indices are bounded matrix, bit, or polynomial positions. */
const SYMBOLS = [
  [26, 10, 1], [44, 16, 1], [70, 26, 1], [100, 18, 2], [134, 24, 2],
  [172, 16, 4], [196, 18, 4], [242, 22, 4], [292, 22, 5], [346, 26, 5],
] as const;
const ALIGNMENT = [[], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];

export function gfMultiply(a: number, b: number): number {
  let product = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) product ^= a;
    b >>>= 1; a <<= 1;
    if (a & 256) a ^= 0x11d;
  }
  return product;
}
export function rsGenerator(degree: number): number[] {
  if (!Number.isInteger(degree) || degree < 1 || degree > 255) throw new RangeError('Invalid Reed–Solomon degree');
  let polynomial = [1], root = 1;
  for (let i = 0; i < degree; i++) {
    const next = Array<number>(polynomial.length + 1).fill(0);
    polynomial.forEach((coefficient, j) => { next[j] = (next[j] ?? 0) ^ coefficient; next[j + 1] = (next[j + 1] ?? 0) ^ gfMultiply(coefficient, root); });
    polynomial = next; root = gfMultiply(root, 2);
  }
  return polynomial;
}
export function rsRemainder(data: readonly number[], degree: number): number[] {
  const generator = rsGenerator(degree).slice(1), remainder = Array<number>(degree).fill(0);
  for (const byte of data) {
    const factor = byte ^ (remainder.shift() ?? 0); remainder.push(0);
    generator.forEach((coefficient, i) => { remainder[i] = (remainder[i] ?? 0) ^ gfMultiply(coefficient, factor); });
  }
  return remainder;
}
export function formatBits(mask: number): number {
  if (!Number.isInteger(mask) || mask < 0 || mask > 7) throw new RangeError('Invalid QR mask');
  let remainder = mask << 10;
  for (let bit = 14; bit >= 10; bit--) if ((remainder >>> bit) & 1) remainder ^= 0x537 << (bit - 10);
  return ((mask << 10) | remainder) ^ 0x5412;
}
export function versionBits(version: number): number {
  if (!Number.isInteger(version) || version < 7 || version > 40) throw new RangeError('Invalid QR version information');
  let remainder = version << 12;
  for (let bit = 17; bit >= 12; bit--) if ((remainder >>> bit) & 1) remainder ^= 0x1f25 << (bit - 12);
  return (version << 12) | remainder;
}
export interface QrCode { version: number; mask: number; size: number; modules: boolean[][]; }
const maskAt = (mask: number, x: number, y: number): boolean => {
  switch (mask) {
    case 0: return (x + y) % 2 === 0;
    case 1: return y % 2 === 0;
    case 2: return x % 3 === 0;
    case 3: return (x + y) % 3 === 0;
    case 4: return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
    case 5: return (x * y) % 2 + (x * y) % 3 === 0;
    case 6: return ((x * y) % 2 + (x * y) % 3) % 2 === 0;
    case 7: return ((x + y) % 2 + (x * y) % 3) % 2 === 0;
    default: throw new RangeError('Invalid mask');
  }
};

export function maskPenalty(matrix: readonly (readonly boolean[])[]): number {
  const size = matrix.length;
  let score = 0, dark = 0;
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    if (matrix[y]?.[x]) dark++;
    if (x && y && matrix[y]?.[x] === matrix[y]?.[x - 1] && matrix[y]?.[x] === matrix[y - 1]?.[x] && matrix[y]?.[x] === matrix[y - 1]?.[x - 1]) score += 3;
  }
  for (let axis = 0; axis < 2; axis++) for (let i = 0; i < size; i++) {
    const line = Array.from({ length: size }, (_, j) => axis === 0 ? !!matrix[i]?.[j] : !!matrix[j]?.[i]);
    let run = 1;
    for (let j = 1; j < size; j++) {
      if (line[j] === line[j - 1]) run++;
      else { if (run >= 5) score += run - 2; run = 1; }
    }
    if (run >= 5) score += run - 2;
    const runs: { dark: boolean; length: number }[] = [{ dark: false, length: size }];
    for (const bit of line) {
      const previous = runs.at(-1);
      if (previous?.dark === bit) previous.length++;
      else runs.push({ dark: bit, length: 1 });
    }
    if (runs.at(-1)?.dark === false) runs[runs.length - 1]!.length += size;
    else runs.push({ dark: false, length: size });
    for (let j = 1; j + 5 < runs.length; j += 2) {
      const unit = runs[j]!.length;
      if (runs[j]!.dark && runs[j + 1]!.length === unit && runs[j + 2]!.length === 3 * unit && runs[j + 3]!.length === unit && runs[j + 4]!.length === unit) {
        if (runs[j - 1]!.length >= 4 * unit && runs[j + 5]!.length >= unit) score += 40;
        if (runs[j + 5]!.length >= 4 * unit && runs[j - 1]!.length >= unit) score += 40;
      }
    }
  }
  return score + Math.floor(Math.abs(dark * 20 - size * size * 10) / (size * size)) * 10;
}

export function encodeQr(text: string, minimumVersion = 1): QrCode {
  if (!Number.isInteger(minimumVersion) || minimumVersion < 1 || minimumVersion > 10) throw new RangeError('QR versions must be 1–10');
  const bytes = new TextEncoder().encode(text), utf8 = bytes.some(byte => byte > 127);
  let version = minimumVersion;
  for (; version <= 10; version++) {
    const [total, ecc, blocks] = SYMBOLS[version - 1]!;
    if (4 + (version < 10 ? 8 : 16) + bytes.length * 8 + (utf8 ? 12 : 0) <= (total - ecc * blocks) * 8) break;
  }
  if (version > 10) throw new RangeError('Text exceeds QR version 10-M capacity');
  const [total, ecc, blockCount] = SYMBOLS[version - 1]!, capacity = total - ecc * blockCount;
  const bits: number[] = [];
  const append = (value: number, length: number): void => { for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1); };
  if (utf8) { append(7, 4); append(26, 8); }
  append(4, 4); append(bytes.length, version < 10 ? 8 : 16);
  bytes.forEach(byte => append(byte, 8));
  append(0, Math.min(4, capacity * 8 - bits.length));
  while (bits.length % 8) bits.push(0);
  const data: number[] = [];
  for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((n, bit) => (n << 1) | bit, 0));
  for (let pad = 0; data.length < capacity; pad++) data.push(pad % 2 === 0 ? 0xec : 0x11);
  const shortLength = Math.floor(total / blockCount) - ecc, shortCount = blockCount - total % blockCount;
  const blocks: number[][] = [], parity: number[][] = [];
  let offset = 0;
  for (let i = 0; i < blockCount; i++) {
    const length = shortLength + (i < shortCount ? 0 : 1), block = data.slice(offset, offset + length);
    offset += length; blocks.push(block); parity.push(rsRemainder(block, ecc));
  }
  const codewords: number[] = [];
  for (let i = 0; i <= shortLength; i++) for (const block of blocks) if (i < block.length) codewords.push(block[i]!);
  for (let i = 0; i < ecc; i++) for (const block of parity) codewords.push(block[i]!);

  const size = version * 4 + 17;
  const base = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const reserved = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const set = (x: number, y: number, value: boolean): void => { if (x >= 0 && y >= 0 && x < size && y < size) { base[y]![x] = value; reserved[y]![x] = true; } };
  const finder = (cx: number, cy: number): void => {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const distance = Math.max(Math.abs(dx), Math.abs(dy)); set(cx + dx, cy + dy, distance !== 2 && distance !== 4);
    }
  };
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  for (const y of ALIGNMENT[version - 1]!) for (const x of ALIGNMENT[version - 1]!) {
    if (reserved[y]?.[x]) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }
  for (let i = 8; i < size - 8; i++) { if (!reserved[6]![i]) set(i, 6, i % 2 === 0); if (!reserved[i]![6]) set(6, i, i % 2 === 0); }
  const format = (mask: number, target: boolean[][], reserve = false): void => {
    const value = formatBits(mask);
    const bit = (i: number): boolean => !!((value >>> i) & 1);
    const put = (x: number, y: number, v: boolean): void => { target[y]![x] = v; if (reserve) reserved[y]![x] = true; };
    for (let i = 0; i <= 5; i++) put(8, i, bit(i));
    put(8, 7, bit(6)); put(8, 8, bit(7)); put(7, 8, bit(8));
    for (let i = 9; i < 15; i++) put(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) put(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) put(8, size - 15 + i, bit(i));
    put(8, size - 8, true);
  };
  format(0, base, true);
  if (version >= 7) {
    const value = versionBits(version);
    for (let i = 0; i < 18; i++) { const a = size - 11 + i % 3, b = Math.floor(i / 3); set(a, b, !!((value >>> i) & 1)); set(b, a, !!((value >>> i) & 1)); }
  }
  let bitIndex = 0, upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right--;
    for (let row = 0; row < size; row++) {
      const y = upward ? size - 1 - row : row;
      for (let column = 0; column < 2; column++) {
        const x = right - column;
        if (reserved[y]![x]) continue;
        const byte = codewords[Math.floor(bitIndex / 8)] ?? 0;
        base[y]![x] = !!((byte >>> (7 - bitIndex % 8)) & 1); bitIndex++;
      }
    }
    upward = !upward;
  }
  let best: QrCode | undefined, lowest = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const modules = base.map((row, y) => row.map((value, x) => value !== (!reserved[y]![x] && maskAt(mask, x, y))));
    format(mask, modules);
    const penalty = maskPenalty(modules);
    if (penalty < lowest) { lowest = penalty; best = { version, mask, size, modules }; }
  }
  return best!;
}

export function qrPath(qr: QrCode): string {
  return qr.modules.flatMap((row, y) => row.flatMap((dark, x) => dark ? [`M${x + 4},${y + 4}h1v1h-1z`] : [])).join('');
}
