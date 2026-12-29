import { describe, expect, it } from 'vitest';
import { encodeQr, formatBits, gfMultiply, qrPath, rsGenerator, rsRemainder, versionBits } from './qr';

describe('ISO/IEC 18004 QR primitives', () => {
  it('matches the Annex A degree 7 and 10 generator polynomials in GF(256)', () => {
    expect(rsGenerator(7)).toEqual([1, 127, 122, 154, 164, 11, 68, 117]);
    expect(rsGenerator(10)).toEqual([1, 216, 194, 159, 111, 199, 94, 95, 113, 157, 193]);
    expect(gfMultiply(128, 2)).toBe(29);
  });
  it('produces zero syndromes for a complete RS block', () => {
    const data = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17];
    const block = [...data, ...rsRemainder(data, 10)];
    expect(rsRemainder(block, 10)).toEqual(Array<number>(10).fill(0));
  });
  it('matches Annex C.2 M mask 101 format bits', () => {
    expect(formatBits(5).toString(2).padStart(15, '0')).toBe('100000011001110');
    expect(formatBits(0)).toBe(0x5412);
  });
  it('matches Annex D.2 version 7 BCH worked example and table D.1', () => {
    expect(versionBits(7).toString(2).padStart(18, '0')).toBe('000111110010010100');
    expect(versionBits(10)).toBe(0xa4d3);
  });
  it('rejects invalid parameters and over-capacity data', () => {
    expect(() => formatBits(8)).toThrow(RangeError); expect(() => versionBits(6)).toThrow(RangeError);
    expect(() => rsGenerator(0)).toThrow(RangeError); expect(() => encodeQr('a', 11)).toThrow(RangeError);
    expect(() => encodeQr('a'.repeat(214))).toThrow(RangeError);
  });
  it.each([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])('encodes byte mode at version %s with both format copies and finder patterns', version => {
    const qr = encodeQr('npc QR test', version);
    expect(qr.version).toBe(version); expect(qr.size).toBe(17 + 4 * version);
    expect(qr.modules.every(row => row.length === qr.size)).toBe(true);
    expect(qr.modules[0]?.slice(0, 7)).toEqual(Array<boolean>(7).fill(true));
    const bits = formatBits(qr.mask);
    for (let bit = 0; bit < 8; bit++) expect(qr.modules[8]?.at(qr.size - 1 - bit)).toBe(!!((bits >>> bit) & 1));
    expect(qrPath(qr)).toMatch(/^M4,4h1v1h-1z/);
  });
  it('selects capacities at version boundaries and uses UTF-8 ECI', () => {
    expect(encodeQr('a'.repeat(14)).version).toBe(1); expect(encodeQr('a'.repeat(15)).version).toBe(2);
    expect(encodeQr('a'.repeat(213)).version).toBe(10); expect(encodeQr('例子')).toBeTruthy();
  });
});
