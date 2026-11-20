// X-Wing's BWING.EXE: a Microsoft C 7 program whose code is mostly in .RTLink/Plus overlays ("sections")
// in two external files, BFRONT.OVL (menus, briefings, the film room) and BFLIGHT.OVL (space flight).
// Every section is linked to a fixed address in an area of the load image that is empty in the file
// (0920h-3E3Eh), and the overlay manager (segment 0667h) reads it there when a call goes through one of
// its thunks; sections form a tree, a child sharing its parent's area beyond the parent's end.
//
// Sections overlap, so they can't simply be appended to the image (as wc-decomp does with VROOM's): each
// is analysed as a program of its own, the whole image with that section and its ancestors in place (so
// calls into the resident code and the ancestors are seen), and recompiled at a virtual code address of
// its own. At runtime the game's manager keeps loading them as on DOS; the runtime maps code in the area
// to the section its table says is loaded there.

import { parseMz, buildMz, type MzFile, type Reloc } from "./mz.ts";

/** Where the manager's section records are: 0667:0B1B, 18 bytes each, the count at 0667:0B17. */
const MANAGER_SEG = 0x667;
const RECORDS_OFF = 0xb1b;
const COUNT_OFF = 0xb17;
const RECORD_SIZE = 18;
/** The thunks' call target: the manager's "load the section, then go on" routine. */
const THUNK_HANDLER = 0x558;
/** Recompiled sections' code addresses: VIRT_BASE + index * VIRT_STRIDE + offset in the section. */
export const VIRT_BASE = 0x200000;
export const VIRT_STRIDE = 0x40000;

export interface Section {
  /** index in the manager's table (thunks name sections by it) */
  index: number;
  /** the section's number as the linker gave it (2 ...) */
  number: number;
  file: string;
  /** link segment (relative to the load segment), size in paragraphs */
  seg: number;
  paras: number;
  /** parent section's index, -1 for a root */
  parent: number;
  /** file offset of the relocation table, then the code */
  relocAt: number;
  codeAt: number;
  /** relocated words, as segment:offset at link addresses */
  relocs: Reloc[];
  virt: number;
}

export interface Thunk {
  /** where the thunk is (segment:offset, relative to the load segment), its section and target */
  seg: number;
  off: number;
  section: number;
  targetSeg: number;
  targetOff: number;
}

export interface XwingProgram {
  mz: MzFile;
  sections: Section[];
  thunks: Thunk[];
  /** the area sections are loaded into (segments) */
  areaLo: number;
  areaHi: number;
  /** code ends here in the resident image (segment) */
  residentEnd: number;
}

export function parseXwing(exe: Buffer, readOverlay: (name: string) => Buffer): XwingProgram {
  const mz = parseMz(exe);
  const img = mz.image;
  const mgr = MANAGER_SEG * 16;
  const count = img.readUInt16LE(mgr + COUNT_OFF);
  if (count < 1 || count > 64) throw new Error(`unexpected section count ${count} at ${hex(MANAGER_SEG)}:${hex(COUNT_OFF)}`);
  const files = new Map<string, Buffer>();
  const sections: Section[] = [];
  for (let i = 0; i < count; i++) {
    const r = mgr + RECORDS_OFF + i * RECORD_SIZE;
    const seg = img.readUInt16LE(r);
    const nameAt = img.readUInt16LE(r + 2);
    const fileParas = img.readUInt16LE(r + 4) | img[r + 6]! << 16;
    const paras = img.readUInt16LE(r + 8);
    const relocCount = img.readUInt16LE(r + 0xa);
    const parent = img.readUInt16LE(r + 0xc);
    const number = img.readUInt16LE(r + 0xe);
    // the name record: a byte, then the file name
    const nameStart = mgr + nameAt + 1;
    const file = img.toString("latin1", nameStart, img.indexOf(0, nameStart));
    if (!/^[A-Z0-9_]+\.OVL$/.test(file)) throw new Error(`section ${i}: bad file name "${file}"`);
    if (!files.has(file)) files.set(file, readOverlay(file));
    const data = files.get(file)!;
    const relocAt = fileParas * 16;
    const codeAt = (fileParas + ((relocCount + 3) >> 2)) * 16;
    // the last section in a file may end a few bytes early (the file isn't padded to a paragraph)
    if (codeAt + paras * 16 - 16 > data.length) throw new Error(`section ${i} runs past the end of ${file}`);
    const relocs: Reloc[] = [];
    for (let k = 0; k < relocCount; k++) {
      const off = data.readUInt16LE(relocAt + 4 * k), rs = data.readUInt16LE(relocAt + 4 * k + 2);
      const lin = rs * 16 + off;
      if (lin < seg * 16 || lin + 2 > (seg + paras) * 16) {
        throw new Error(`section ${i}: relocation ${hex(rs)}:${hex(off)} outside it`);
      }
      relocs.push({ seg: rs, off });
    }
    sections.push({ index: i, number, file, seg, paras, parent: parent === 0xffff ? -1 : parent, relocAt, codeAt, relocs,
      virt: VIRT_BASE + i * VIRT_STRIDE });
    if (paras * 16 > VIRT_STRIDE) throw new Error(`section ${i} is larger than ${hex(VIRT_STRIDE)}`);
  }
  for (const s of sections) {
    if (s.parent >= count) throw new Error(`section ${s.index}: bad parent ${s.parent}`);
  }
  const areaLo = Math.min(...sections.map((s) => s.seg));
  const areaHi = Math.max(...sections.map((s) => s.seg + s.paras));

  // Thunks: "call THUNK_HANDLER; jmp far target; dw section index", anywhere in the manager's segment
  const thunks: Thunk[] = [];
  for (let p = mgr; p + 10 <= Math.min(img.length, mgr + 0x10000); p++) {
    if (img[p] !== 0xe8 || img[p + 3] !== 0xea) continue;
    const off = p - mgr;
    if (((off + 3 + img.readInt16LE(p + 1)) & 0xffff) !== THUNK_HANDLER) continue;
    const section = img.readUInt16LE(p + 8);
    const targetOff = img.readUInt16LE(p + 4), targetSeg = img.readUInt16LE(p + 6);
    const s = sections[section];
    if (!s || targetSeg * 16 + targetOff < s.seg * 16 || targetSeg * 16 + targetOff >= (s.seg + s.paras) * 16) {
      throw new Error(`thunk at ${hex(MANAGER_SEG)}:${hex(off)}: target ${hex(targetSeg)}:${hex(targetOff)} not in section ${section}`);
    }
    thunks.push({ seg: MANAGER_SEG, off, section, targetSeg, targetOff });
    p += 9;
  }

  // The resident code ends where the image's zeros before the area start
  let end = areaLo * 16;
  while (end > 0 && img[end - 1] === 0) end--;
  return { mz, sections, thunks, areaLo, areaHi, residentEnd: Math.ceil(end / 16) };
}

/** A section's code as it is in its file (segment words as linked, relative to load segment 0). */
export function sectionCode(s: Section, readOverlay: (name: string) => Buffer): Buffer {
  const code = Buffer.alloc(s.paras * 16);
  readOverlay(s.file).copy(code, 0, s.codeAt, s.codeAt + s.paras * 16);
  return code;
}

/** The section and its ancestors, root first. */
export function lineage(p: XwingProgram, s: Section): Section[] {
  const chain: Section[] = [];
  for (let x: Section | undefined = s; x; x = x.parent >= 0 ? p.sections[x.parent] : undefined) chain.unshift(x);
  return chain;
}

/** An MZ file for analysing a section: the image with the section and its ancestors in place and their
 * relocations added to the EXE's. */
export function sectionExe(p: XwingProgram, s: Section, readOverlay: (name: string) => Buffer): Buffer {
  const image = Buffer.from(p.mz.image);
  const relocs = [...p.mz.relocs];
  for (const x of lineage(p, s)) {
    sectionCode(x, readOverlay).copy(image, x.seg * 16);
    relocs.push(...x.relocs);
  }
  return buildMz(p.mz.header, image, relocs);
}

export const hex = (n: number, w = 4): string => n.toString(16).padStart(w, "0");
