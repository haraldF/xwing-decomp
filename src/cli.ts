// Usage: node src/cli.ts <command> [--exe file] [--out dir] [--seconds n]
//   prepare      check BWING.EXE, read its overlay sections (src/xwing.ts) and write the analysis programs:
//                out/BWING.EXE, out/sections/Snn.EXE (the image with section nn and its ancestors in place)
//                and their manifests in out/manifests/
//   decompile    prepare, then import and analyze them all in a Ghidra project (out/ghidra)
//   recomp       translate the analyzed programs to C (out/recomp/) and build out/bin/xwing; with code
//                addresses (hex, as in entries.txt) after it, only the programs holding them
//                (discover does that after each round: a new entry changes only its own program)
//   build        only (re)build out/bin/xwing from out/recomp/ and runtime/ (CMake, in out/build/)
//   discover     run out/bin/xwing headless (each run for --seconds, default 60; WC_KEYS etc. from the
//                environment); when it reaches code that wasn't recompiled, add that entry point to
//                entries.txt, recompile, repeat; code the game loads at runtime (drivers) is captured
//                to out/loaded/ and recompiled too
//   play         the same in the window, for playing: after each recompile the game starts again
//                (arguments after "play" go to the game)

import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { findGhidra, runHeadless } from "./ghidra.ts";
import { hex, lineage, parseXwing, sectionCode, sectionExe, VIRT_BASE, VIRT_STRIDE, type XwingProgram } from "./xwing.ts";

const root = path.resolve(import.meta.dirname, "..");
const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    exe: { type: "string" },
    out: { type: "string", default: path.join(root, "out") },
    seconds: { type: "string", default: "60" },
  },
});

// The program this project recompiles, the GOG release's (by SHA-256): other releases differ in code
// and data, so the addresses in the entries file and the runtime would be wrong.
// cycles: the default speed (instructions per ms); loadSeg: where the runtime loads it (WC_LOAD_SEG).
const game = {
  exe: "BWING.EXE",
  dir: "../game-xwing/game",
  sha256: "698ffe66c41cab6dfbf1b6e316eb337754a8fa52bbe2f8a913a7a3f550a136ae",
  cycles: 20000,
  loadSeg: 0x200,
  /** Microsoft C's DGROUP: the startup code loads it ("mov di,3f1c" at 0387:0023) */
  dgroup: 0x3f1c,
  /** p-code ops the generator can't translate, by summary, known to be harmless: data decoded as x87
   * instructions (FIADD, FDIVR) in fragments. More means code it can't translate. */
  unhandled: { s16: 2, s19: 18, s21: 2, s22: 2 } as Record<string, number>,
};
const exePath = path.resolve(values.exe ?? path.join(root, game.dir, game.exe));
const gameDir = path.dirname(exePath);

const command = positionals[0];
const out = path.resolve(values.out);
const manifestsDir = path.join(out, "manifests");
const sectionsDir = path.join(out, "sections");
const mainExe = path.join(out, game.exe);
const projectDir = path.join(out, "ghidra");
const scriptPath = path.join(root, "ghidra_scripts");
const projectName = "XW";
const recompDir = path.join(out, "recomp");
const entriesFile = path.join(root, "entries.txt"); // kept in the repository
// Instructions the generated code calls wc_hook() before (cpu.c), hex code addresses: section 23's laser lights
// (48ed:0146), where the friend's view makes its craft's fire-link bytes what the cockpit expects (pc.c xview_hook);
// the flight frame's call of the player's input routine (section 22, 1920:071c), where the friend flies their
// craft and their view forks (pc.c xfly_hook); the start of 1bf1:000e (the stick words from the devices), where
// the friend's view running ahead takes their input (pc.c xview_input_hook).
const hooks = ["7c12e6", "78071c", "782d1e"].join(",");
const bin = path.join(out, "bin", "xwing");

interface ManifestSegment { seg: number; size: number; minOff: number; kind: "code" | "data"; name: string }
interface Manifest {
  source: string;
  entry: { cs: number; ip: number };
  stack: { ss: number; sp: number };
  dgroup: number;
  segments: ManifestSegment[];
  /** VROOM overlays (wc-decomp): none here */
  overlays: never[];
  /** the overlay area (segments) and the manager's section records (segment:offset, 18 bytes each) */
  area: { lo: number; hi: number };
  records: { seg: number; off: number; size: number; count: number };
  /** the size of the load image (bytes) */
  programSize: number;
  /** this program's section (null: the resident program) and the sections whose code is in place */
  section: SectionInfo | null;
  lineage: SectionInfo[];
  sections: SectionInfo[];
  /** (the resident program) its code that sections call or jump to directly */
  calls?: { targetSeg: number; targetOff: number }[];
}
interface SectionInfo {
  index: number; number: number; file: string; seg: number; paras: number; parent: number; virt: number;
  thunks: { seg: number; off: number; targetSeg: number; targetOff: number }[];
  /** code of this section that its descendants call or jump to directly (CALLF/JMPF, relocated segment) */
  calls: { targetSeg: number; targetOff: number }[];
}

const readOverlay = (name: string): Buffer => readFileSync(path.join(gameDir, name));
const sectionName = (i: number): string => `S${String(i).padStart(2, "0")}`;

function readProgram(): XwingProgram {
  const file = readFileSync(exePath);
  const sha = createHash("sha256").update(file).digest("hex");
  if (sha !== game.sha256) {
    throw new Error(`${exePath} is not the expected ${game.exe} (SHA-256 ${sha}, expected ${game.sha256}); ` +
      "this project needs the GOG release's (X-Wing Collector's CD)");
  }
  return parseXwing(file, readOverlay);
}

/** The segments in [lo, hi): the segment values of relocations, and extra ones (the entry's, thunk
 * targets). The generator takes an instruction's segment from this list (its CS, and the return offset a
 * call pushes), so it must hold no value that isn't a segment start there. */
function codeSegments(lo: number, hi: number, relocs: { seg: number; off: number }[], image: Buffer,
  extra: number[]): ManifestSegment[] {
  const segs = new Set<number>(extra);
  for (const r of relocs) {
    const v = image.readUInt16LE(r.seg * 16 + r.off);
    if (v >= lo && v < hi) segs.add(v);
  }
  const sorted = [...segs].sort((a, b) => a - b);
  return sorted.map((seg, i) => ({
    seg, size: ((sorted[i + 1] ?? hi) - seg) * 16, minOff: 0, kind: "code" as const, name: `code_${hex(seg)}`,
  }));
}

function doPrepare(): XwingProgram {
  const p = readProgram();
  mkdirSync(manifestsDir, { recursive: true });
  mkdirSync(sectionsDir, { recursive: true });
  writeFileSync(mainExe, readFileSync(exePath));
  const h = p.mz.header;
  const infos: SectionInfo[] = p.sections.map((s) => ({
    index: s.index, number: s.number, file: s.file, seg: s.seg, paras: s.paras, parent: s.parent, virt: s.virt,
    thunks: p.thunks.filter((t) => t.section === s.index).map((t) => ({ seg: t.seg, off: t.off, targetSeg: t.targetSeg, targetOff: t.targetOff })),
    calls: [],
  }));
  // a section's direct far calls and jumps into an ancestor or the resident code: their own analysis
  // never sees them (798929, a routine of section 22 that only section 23 calls, behind a flag, stopped
  // play; so did 159c0, 159d9 and 159cf, resident stubs `mov ax,n; jmp` that only sections call)
  const residentCalls: { targetSeg: number; targetOff: number }[] = [];
  for (const c of p.sections) {
    const code = sectionCode(c, readOverlay);
    const ancestors = lineage(p, c).slice(0, -1);
    for (const r of c.relocs) {
      const at = r.seg * 16 + r.off - c.seg * 16; // the segment word of `9A/EA off seg`
      if (at < 3 || (code[at - 3] !== 0x9a && code[at - 3] !== 0xea)) continue;
      const targetSeg = code.readUInt16LE(at), targetOff = code.readUInt16LE(at - 2), lin = targetSeg * 16 + targetOff;
      const a = ancestors.find((x) => lin >= x.seg * 16 && lin < (x.seg + x.paras) * 16);
      const calls = a ? infos[a.index]!.calls : lin < p.residentEnd * 16 ? residentCalls : undefined;
      if (calls && !calls.some((t) => t.targetSeg * 16 + t.targetOff === lin)) calls.push({ targetSeg, targetOff });
    }
  }
  const resident = codeSegments(0, p.residentEnd, p.mz.relocs, p.mz.image, [0, h.cs]);
  const base = {
    source: exePath,
    entry: { cs: h.cs, ip: h.ip },
    stack: { ss: h.ss, sp: h.sp },
    dgroup: game.dgroup,
    overlays: [],
    area: { lo: p.areaLo, hi: p.areaHi },
    records: { seg: 0x667, off: 0xb1b, size: 18, count: p.sections.length },
    programSize: p.mz.image.length,
    sections: infos,
  };
  const main: Manifest = { ...base, segments: resident, section: null, lineage: [], calls: residentCalls };
  writeFileSync(path.join(manifestsDir, "BWING.json"), JSON.stringify(main, null, 1));
  for (const s of p.sections) {
    const chain = lineage(p, s);
    const exe = sectionExe(p, s, readOverlay);
    writeFileSync(path.join(sectionsDir, `${sectionName(s.index)}.EXE`), exe);
    const image = exe.subarray(exe.readUInt16LE(8) * 16);
    const segs = [...resident];
    for (const x of chain) {
      const thunkSegs = p.thunks.filter((t) => t.section === x.index).map((t) => t.targetSeg);
      // its own relocations only: the resident program's data holds far pointers into every section, and
      // one into another section at the same address made 3B18h a segment of section 18, whose calls then
      // pushed return offsets relative to it (__chkstk returned into the middle of an instruction)
      segs.push(...codeSegments(x.seg, x.seg + x.paras, x.relocs, image, [x.seg, ...thunkSegs]));
    }
    const m: Manifest = { ...base, segments: segs, section: infos[s.index]!, lineage: chain.map((x) => infos[x.index]!) };
    writeFileSync(path.join(manifestsDir, `${sectionName(s.index)}.json`), JSON.stringify(m, null, 1));
  }
  console.log(`${p.sections.length} sections, ${p.thunks.length} thunks; overlay area ${hex(p.areaLo)}-${hex(p.areaHi)}; ` +
    `${residentCalls.length} resident routines that sections call directly`);
  return p;
}

// Code the game loads at runtime, captured from memory and recompiled at a virtual segment each.
interface Driver { name: string; seg: number; file: string }
const loadedDir = path.join(out, "loaded");
const capturesDir = path.join(loadedDir, "captures");
const driversFile = path.join(loadedDir, "drivers.json");
const readDrivers = (): Driver[] => (existsSync(driversFile) ? JSON.parse(readFileSync(driversFile, "utf8")) : []);
// Which virtual segment each driver gets, by a hash of its first 1 KB (kept in the repository, since the
// driver entry points in entries.txt depend on it, and captures come in any order).
const driverIdsFile = path.join(root, "drivers.txt");
const driverHash = (image: Buffer): string => createHash("sha256").update(image.subarray(0, 1024)).digest("hex").slice(0, 16);
const readDriverIds = (): { name: string; hash: string }[] =>
  (existsSync(driverIdsFile) ? readFileSync(driverIdsFile, "utf8").split("\n") : [])
    .map((l) => l.replace(/#.*/, "").trim().split(/\s+/))
    .filter((w) => w.length >= 2)
    .map(([name, hash]) => ({ name: name!, hash: hash! }));

const importDriver = (d: Driver): Promise<void> =>
  runHeadless(findGhidra(), [
    projectDir, `${projectName}/loaded`,
    "-import", path.join(loadedDir, d.file), "-overwrite",
    "-loader", "BinaryLoader", "-loader-baseAddr", `${hex(d.seg & 0xffff)}:0000`, "-processor", "x86:LE:16:Real Mode",
    "-scriptPath", scriptPath, "-preScript", "WcDriverEntries.java", entriesFile, d.seg.toString(16),
  ]);

/** wc_drivers.c: the runtime's list of recompiled drivers. */
function writeDriverList(drivers: Driver[]): void {
  const lines = ["/* Generated by cli.ts: the recompiled drivers. */", '#include "wc_rt.h"', ""];
  for (const d of drivers) lines.push(`extern const struct wc_driver wc_drv_${d.name};`);
  const items = drivers.map((d) => `&wc_drv_${d.name}`);
  lines.push(`const struct wc_driver *const wc_drivers[${Math.max(drivers.length, 1)}] = { ${items.join(", ") || "0"} };`);
  lines.push(`const uint32_t wc_driver_count = ${drivers.length};`, "");
  writeIfChanged(path.join(recompDir, "wc_drivers.c"), lines.join("\n"));
}

/** wc_sections.c: the recompiled sections and where the overlay manager keeps their state. */
function writeSectionList(m: Manifest): void {
  const lines = ["/* Generated by cli.ts: the recompiled overlay sections. */", '#include "wc_rt.h"', ""];
  const names: string[] = [];
  for (const s of m.sections) {
    if (!existsSync(path.join(recompDir, `sec_${sectionName(s.index).toLowerCase()}_tables.c`))) continue;
    lines.push(`extern const struct wc_section wc_sec_${s.index};`);
    names.push(`&wc_sec_${s.index}`);
  }
  lines.push(`const struct wc_section *const wc_sections[${Math.max(names.length, 1)}] = { ${names.join(", ") || "0"} };`);
  lines.push(`const uint32_t wc_section_count = ${names.length};`);
  lines.push("/* in the image at 1000:0000 */");
  lines.push(`const uint32_t wc_area_lo = 0x${((0x1000 + m.area.lo) * 16).toString(16)}, wc_area_hi = 0x${((0x1000 + m.area.hi) * 16).toString(16)};`);
  lines.push(`const uint32_t wc_section_records = 0x${((0x1000 + m.records.seg) * 16 + m.records.off).toString(16)};`);
  lines.push(`const uint32_t wc_section_record_count = ${m.records.count};`, "");
  writeIfChanged(path.join(recompDir, "wc_sections.c"), lines.join("\n"));
}

function writeIfChanged(file: string, text: string): void {
  if (!existsSync(file) || readFileSync(file, "utf8") !== text) writeFileSync(file, text);
}

/** wc_program.c: what the runtime needs from the program's EXE header and name. */
function writeProgram(): void {
  const m = JSON.parse(readFileSync(path.join(manifestsDir, "BWING.json"), "utf8")) as Manifest;
  const h = (n: number): string => `0x${hex(n)}`;
  writeIfChanged(path.join(recompDir, "wc_program.c"), [
    "/* Generated by cli.ts: the program's start, from its EXE header. */",
    '#include "wc_rt.h"', "",
    `const struct wc_program wc_program = { "${game.exe}", ${h(m.entry.cs)}, ${h(m.entry.ip)}, ${h(m.stack.ss)}, ${h(m.stack.sp)},`,
    `\t0, 0, ${game.cycles}, ${h(game.loadSeg)}, 0 };`,
    "",
  ].join("\n"));
  writeSectionList(m);
}

/** Runs the generator, which writes its summary last: analyzeHeadless succeeds even when the script
 * throws, so without the summary the generator didn't finish. */
async function generate(args: string[], summaries: string[], what: string): Promise<void> {
  for (const f of summaries) rmSync(f, { force: true });
  await runHeadless(findGhidra(), args);
  for (const f of summaries) {
    if (!existsSync(f)) throw new Error(`the generator (WcRecomp.java) didn't finish ${what} (${path.basename(f)}): see Ghidra's output above`);
    const s = JSON.parse(readFileSync(f, "utf8")) as { unhandled: number };
    const known = game.unhandled[path.basename(f).replace(/^summary_?|\.json$/g, "")] ?? 0;
    if (s.unhandled > known) {
      throw new Error(`the generator met ${s.unhandled} p-code ops it can't translate in ${path.basename(f)} ` +
        `(${known} are known): see "unhandled" in the generated C`);
    }
  }
}

/** A program the generator writes C for: the resident program, a section, or a driver. Entry points only
 * change their own program's C (the others reach it through run_code/run, not by name), so discover
 * regenerates just that one (~3 s) instead of all (~25 s). */
type Target = { kind: "main" } | { kind: "section"; index: number } | { kind: "driver"; driver: Driver };

/** The program a code address (as in entries.txt) is in. */
function targetOf(addr: number): Target {
  if (addr >= VIRT_BASE) return { kind: "section", index: Math.floor((addr - VIRT_BASE) / VIRT_STRIDE) };
  const driver = readDrivers().find((d) => addr - d.seg * 16 >= 0 && addr - d.seg * 16 < 0x10000);
  return driver ? { kind: "driver", driver } : { kind: "main" };
}

const targetName = (t: Target): string =>
  t.kind === "main" ? game.exe : t.kind === "section" ? `section ${t.index}` : `driver ${t.driver.name}`;

function generateTarget(t: Target): Promise<void> {
  const recomp = ["-noanalysis", "-readOnly", "-scriptPath", scriptPath, "-postScript", "WcRecomp.java"];
  switch (t.kind) {
    case "main":
      return generate([projectDir, projectName, "-process", game.exe, ...recomp, manifestsDir, recompDir, entriesFile, hooks, "sweep"],
        [path.join(recompDir, "summary.json")], game.exe);
    case "section": {
      const name = sectionName(t.index);
      return generate([projectDir, `${projectName}/sections`, "-process", `${name}.EXE`, ...recomp, manifestsDir, recompDir,
        entriesFile, hooks, "sweep"], [path.join(recompDir, `summary_${name.toLowerCase()}.json`)], targetName(t));
    }
    case "driver":
      return generate([projectDir, `${projectName}/loaded`, "-process", t.driver.file, ...recomp, "driver", recompDir,
        t.driver.name, entriesFile, path.join(loadedDir, `${t.driver.name}.rel`)],
        [path.join(recompDir, `summary_${t.driver.name}.json`)], targetName(t));
  }
}

/** Generates C for the given programs (all of them without), then builds. */
async function doRecomp(targets?: Target[]): Promise<void> {
  mkdirSync(recompDir, { recursive: true });
  if (targets) {
    for (const t of targets) await generateTarget(t);
  }
  else {
    const m = JSON.parse(readFileSync(path.join(manifestsDir, "BWING.json"), "utf8")) as Manifest;
    await generateTarget({ kind: "main" });
    // every section program in one run (the script finds each one's manifest by the program's name)
    await generate([
      projectDir, `${projectName}/sections`,
      "-process", "-noanalysis", "-readOnly",
      "-scriptPath", scriptPath,
      "-postScript", "WcRecomp.java", manifestsDir, recompDir, entriesFile, hooks, "sweep",
    ], m.sections.map((s) => path.join(recompDir, `summary_${sectionName(s.index).toLowerCase()}.json`)), "the sections");
    for (const d of readDrivers()) await generateTarget({ kind: "driver", driver: d });
  }
  await doBuild();
}

async function doBuild(): Promise<void> {
  writeProgram();
  writeDriverList(readDrivers());
  const buildDir = path.join(out, "build");
  const binDir = path.join(out, "bin");
  if (!existsSync(path.join(buildDir, "CMakeCache.txt"))) {
    const ninja = spawnSync("ninja", ["--version"]).status === 0 ? ["-G", "Ninja"] : [];
    await exec("cmake", ["-S", root, "-B", buildDir, ...ninja, `-DWC_RECOMP_DIR=${recompDir}`, `-DWC_BIN_DIR=${binDir}`,
      "-DWC_NAME=xwing"]);
  }
  await exec("cmake", ["--build", buildDir]);
  console.log(`built ${bin}`);
}

async function main(): Promise<void> {
  switch (command) {
    case "prepare":
      doPrepare();
      break;
    case "decompile": {
      doPrepare();
      mkdirSync(projectDir, { recursive: true });
      const scripts = [
        "-scriptPath", scriptPath,
        "-preScript", "WcSetup.java", manifestsDir,
        "-postScript", "WcSwitches.java", manifestsDir,
        "-analysisTimeoutPerFile", "7200",
      ];
      await runHeadless(findGhidra(), [projectDir, projectName, "-import", mainExe, "-overwrite", "-loader", "MzLoader", ...scripts]);
      await runHeadless(findGhidra(), [projectDir, `${projectName}/sections`,
        "-import", ...readdirSync(sectionsDir).filter((f) => f.endsWith(".EXE")).sort().map((f) => path.join(sectionsDir, f)),
        "-overwrite", "-loader", "MzLoader", ...scripts]);
      break;
    }
    case "recomp": {
      // recomp [address...]: only the programs holding those code addresses (as in entries.txt)
      const addrs = positionals.slice(1).map((a) => parseInt(a, 16));
      if (addrs.some((a) => Number.isNaN(a))) throw new Error("recomp takes code addresses in hex, like entries.txt's");
      await doRecomp(addrs.length ? addrs.map(targetOf) : undefined);
      break;
    }
    case "build":
      await doBuild();
      break;
    case "discover":
    case "play":
      await discover(command === "play");
      break;
    default:
      console.error("usage: node src/cli.ts <prepare|decompile|recomp|build|discover|play> [--exe file] [--out dir] [--seconds n]");
      process.exit(2);
  }
}

async function discover(play: boolean): Promise<void> {
  // play: in the window, without a time limit, at the normal speed; the game starts again after each recompile
  mkdirSync(capturesDir, { recursive: true });
  // play: what each start printed goes to out/play.log too (the terminal's copy scrolls away), and a
  // failure saves the memory to out/play-dump.bin (WC_DUMP), for finding out afterwards what happened;
  // a write into a driver's code pointer table to out/play-dump-table.bin
  const playLog = path.join(out, "play.log");
  const tableDump = path.join(out, "play-dump-table.bin");
  if (play) {
    writeFileSync(playLog, "");
    rmSync(tableDump, { force: true });
  }
  for (let round = 1; round <= 50; round++) {
    if (play) backupPilots();
    const env = play ? { WC_DUMP: path.join(out, "play-dump.bin"), ...process.env, WC_LOADED_DIR: capturesDir }
      : { ...process.env, WC_LOADED_DIR: capturesDir, WC_HEADLESS: "1" };
    const started = new Date();
    const res = spawnSync(bin, [gameDir, ...positionals.slice(1)], {
      encoding: "utf8", timeout: play ? undefined : Number(values.seconds) * 1000, env,
      stdio: ["inherit", play ? "inherit" : "pipe", "pipe"], maxBuffer: 1 << 28,
    });
    if (play) {
      process.stderr.write(res.stderr ?? "");
      appendFileSync(playLog, `== round ${round}, started ${started.toLocaleString()}, exit ${res.status ?? res.signal}\n` +
        (res.stderr ?? ""));
    }
    const loaded = /wc: call into code loaded at runtime at ([0-9a-f]{4}):([0-9a-f]{4})/.exec(res.stderr ?? "");
    const capture = /wc: saved loaded code to (.+)/.exec(res.stderr ?? "")?.[1];
    if (res.status === 5 && loaded && capture && parseInt(loaded[1]!, 16) < 0x50) {
      console.log(`round ${round}: a call to ${loaded[1]}:${loaded[2]}, in the interrupt vectors (a null far pointer?), ` +
        "not capturing it:");
      console.log((res.stderr ?? "").split("\n").slice(-8).join("\n"));
      break;
    }
    if (res.status === 5 && loaded && capture) {
      const off = parseInt(loaded[2]!, 16);
      const image = readFileSync(capture);
      // a call into zeroed memory (a far pointer not set yet) is no driver: one captured from play
      // decoded as 31000 "add [bx+si],al", and zeroed memory anywhere then matched it
      if (image.subarray(0, 1024).every((b) => b === 0) || image.subarray(off, off + 16).every((b) => b === 0)) {
        console.log(`round ${round}: a call to ${loaded[1]}:${loaded[2]}, into zeroed memory, not capturing it:`);
        console.log((res.stderr ?? "").split("\n").slice(-8).join("\n"));
        break;
      }
      const drivers = readDrivers();
      // iMUSE's drivers all start with the same C code: compare their first 1 KB, not the entry
      const same = drivers.find((d) => driverHash(readFileSync(path.join(loadedDir, d.file))) === driverHash(image));
      if (same) {
        console.log(`round ${round}: code at ${loaded[1]}:${loaded[2]} looks like driver ${same.name}, but it ` +
          "wasn't recognised (modified in memory?):");
        console.log((res.stderr ?? "").split("\n").slice(-8).join("\n"));
        break;
      }
      const hash = driverHash(image);
      const ids = readDriverIds();
      let name = ids.find((i) => i.hash === hash)?.name;
      if (!name) {
        // drivers get virtual segments past the image (1000:0000 + the load image): from 6000h on
        let seg = 0x6000;
        while (ids.some((i) => i.name === `d${hex(seg)}`)) seg += 0x1000;
        name = `d${hex(seg)}`;
        appendFileSync(driverIdsFile, `${name} ${hash}\n`);
      }
      const seg = parseInt(name.slice(1), 16);
      const d: Driver = { name, seg, file: `${name}.bin` };
      writeFileSync(path.join(loadedDir, d.file), image);
      // a module DOS loaded: the offsets of its relocated words (the image holds them without the factor)
      const rel = capture.replace(/\.bin$/, ".rel");
      writeFileSync(path.join(loadedDir, `${name}.rel`), existsSync(rel) ? readFileSync(rel) : "");
      writeFileSync(driversFile, JSON.stringify([...drivers, d], null, 2));
      appendFileSync(entriesFile, `${(seg * 16 + off).toString(16)}\n`);
      console.log(`round ${round}: new code loaded at runtime (${loaded[1]}:${loaded[2]}), recompiling it as ${d.name}`);
      await importDriver(d);
      await doRecomp([{ kind: "driver", driver: d }]);
      continue;
    }
    const missing = /wc: missing code at ([0-9a-f]+)/.exec(res.stderr ?? "")?.[1];
    if (res.status !== 4 || !missing) {
      if (play) break;
      const timedOut = (res.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT";
      console.log(`round ${round}: ` + (timedOut ? `xwing was still running after ${values.seconds} s, no missing code so far`
        : `xwing stopped (exit ${res.status ?? res.signal}):`));
      console.log((res.stderr ?? "").split("\n").slice(-12).join("\n"));
      break;
    }
    const known = existsSync(entriesFile) ? readFileSync(entriesFile, "utf8").split(/\s+/) : [];
    if (known.includes(missing)) {
      console.log(`round ${round}: missing code at ${missing} again; the generator could not recompile it:`);
      console.log((res.stderr ?? "").split("\n").slice(-12).join("\n"));
      break;
    }
    const target = targetOf(parseInt(missing, 16));
    const inside = instructionAround(target, parseInt(missing, 16));
    if (inside) {
      // not code: a call, return or jump into an instruction recompiled already (IMUSE.ENG's 60808: a call
      // through its command table, overwritten; added as an entry, it decoded as nonsense)
      console.log(`round ${round}: missing code at ${missing} (${targetName(target)}) is inside the instruction at ` +
        `${hex(inside.start)} (${inside.length} bytes): a broken call, return or jump, not adding it:`);
      console.log((res.stderr ?? "").split("\n").slice(-12).join("\n"));
      if (play) {
        console.log(`The run's output is in ${playLog}, its memory in ${path.join(out, "play-dump.bin")}` +
          (existsSync(tableDump) ? `, at the write into a driver's table in ${tableDump}.` : "."));
      }
      break;
    }
    console.log(`round ${round}: missing code at ${missing} (${targetName(target)}), adding it as an entry point`);
    appendFileSync(entriesFile, `${missing}\n`);
    await doRecomp([target]);
  }
}

/**
 * The recompiled instruction that holds addr past its first byte, if any: WcRecomp's instructions*.txt of the
 * program addr belongs to ("start length" a line, start in entries.txt's addresses).
 */
function instructionAround(t: Target, addr: number): { start: number; length: number } | undefined {
  const name = t.kind === "main" ? "instructions.txt"
    : t.kind === "section" ? `instructions_${sectionName(t.index).toLowerCase()}.txt` : `instructions_${t.driver.name}.txt`;
  const file = path.join(recompDir, name);
  if (!existsSync(file)) return undefined;
  for (const line of readFileSync(file, "utf8").split("\n")) {
    const [s, l] = line.split(" ");
    if (!l) continue;
    const start = parseInt(s!, 16), length = Number(l);
    if (start < addr && addr < start + length) return { start, length };
  }
  return undefined;
}

/** a pilot file's status (checked headless in the registration): 0 alive, 1 captured, 2 killed */
const PILOT_STATUS_AT = 2;
const PILOT_ALIVE = 0, PILOT_CAPTURED = 1, PILOT_KILLED = 2;

/**
 * play: before each start, revives the game folder's pilots killed or captured in action (the newest
 * backup in which they are alive goes back: the fatal flight never happened), then copies the pilots
 * (*.PLT) into backups/<date-time>/ next to it, except those identical to a backup already there (a pilot
 * revived from a backup is the same file again).
 */
function backupPilots(): void {
  const backups = path.join(gameDir, "..", "backups");
  const now = new Date(), two = (n: number) => String(n).padStart(2, "0");
  const stamp = `${now.getFullYear()}-${two(now.getMonth() + 1)}-${two(now.getDate())}-` +
    `${two(now.getHours())}${two(now.getMinutes())}${two(now.getSeconds())}`; // local time
  const dirs = existsSync(backups) ? readdirSync(backups).sort().reverse() : []; // newest first
  const backedUp = (name: string, data: Buffer): boolean =>
    dirs.some((dir) => { const f = path.join(backups, dir, name); return existsSync(f) && readFileSync(f).equals(data); });
  const saved: string[] = [];
  for (const name of readdirSync(gameDir).filter((f) => /\.plt$/i.test(f)).sort()) {
    let data = readFileSync(path.join(gameDir, name));
    const status = data[PILOT_STATUS_AT];
    if (status !== PILOT_ALIVE) {
      const what = status === PILOT_KILLED ? "killed" : status === PILOT_CAPTURED ? "captured" : `status ${status}`;
      const alive = dirs.map((dir) => path.join(backups, dir, name))
        .find((f) => existsSync(f) && readFileSync(f)[PILOT_STATUS_AT] === PILOT_ALIVE);
      if (!alive) {
        console.log(`backup: ${name} is ${what} and has no backup alive, left as it is`);
        continue;
      }
      copyFileSync(alive, path.join(gameDir, name));
      console.log(`backup: ${name} was ${what}, revived from ${alive}`);
      data = readFileSync(path.join(gameDir, name));
    }
    if (backedUp(name, data)) continue;
    mkdirSync(path.join(backups, stamp), { recursive: true });
    copyFileSync(path.join(gameDir, name), path.join(backups, stamp, name));
    saved.push(name);
  }
  if (saved.length) console.log(`backup: ${saved.join(", ")} -> ${path.join(backups, stamp)}`);
}

function exec(cmd: string, args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ["ignore", "inherit", "inherit"] });
    child.on("error", reject);
    child.on("exit", (code) => (code === 0 ? resolve() : reject(new Error(`${cmd} ${args.join(" ")} failed (${code})`))));
  });
}

main().catch((err: unknown) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
