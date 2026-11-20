# CLAUDE.md

Notes for working on this project: what was found out the hard way. The README describes the
pipeline and usage; this file records the facts and pitfalls behind it.

## Goal

A native macOS executable of LucasArts' X-Wing (the Collector's CD, 1994: `BWING.EXE`, X-Wing with the
B-Wing expansion on the new TIE Fighter-style engine), made by statically recompiling the DOS program
to C. The user wants to play a native binary, not DOSBox; readable decompilation doesn't matter.

It started as a copy of `../wc-decomp` (Wing Commander 1/2, Secret Missions 2, Privateer): the
generator (`ghidra_scripts/WcRecomp.java`), the runtime (`runtime/`: CPU state, PIC/PIT, DOS, BIOS,
VGA, mouse, joystick, EMS, AdLib, MT-32, Sound Blaster, SDL3 window) and the CLI. Its CLAUDE.md
records the Ghidra real-mode bugs and the runtime's design: read it. Only what differs is here.
Not carried over: Borland's Function ID and runtime naming (WcFid, WcRuntime), the decompiled C
export (WcDecompile is copied but not run), the mission tool, the turrets; `net.c` (WC1's two-player
mode) is still linked but inert without `WC_NET`, and the web page isn't set up for X-Wing yet.

Never commit game files or anything derived from their bytes: `BWING.EXE`, `*.OVL`, `IMUSE.ENG`,
`*.MDR`/`*.WDR`, `*.LFD`, the CD image, captured driver images, `image.bin`/`relocs.bin`, screenshots,
saves. Everything under `out/` is generated and ignored.

## The installer and the game folder

- GOG's Mac package `../game-xwing/star_wars___x_wing_collector_s_cd__1994__enUS_1_0_34021.pkg`
  (DOSBox 0.74). `pkgutil --expand-full` into `../game-xwing/xwing/`; the hard-disk install is in
  `package.pkg/Scripts/payload/Contents/Resources/game/`, with `game.gog`, a raw CD image (2352-byte
  MODE1 sectors, `game.ins` is its cue sheet).
- The CD image as ISO: the 2048 data bytes at offset 16 of each sector (`../game-xwing/cd.iso`), then
  `7z x` (`../game-xwing/cd/`, 76 MB: the same files as the install plus RESOURCE/, CP/, MISSION/,
  CLASSIC/ and two demos).
- The game folder `../game-xwing/game`: the CD's files with the install's `LANDRU.CFG` and
  `SETMUSE.INI` (they differ: GOG's SETMUSE.INI picks FM4.MDR and SB16.WDR). DOS drive letters are
  ignored (dos.c), so `C:` and the CD's `D:` are both that folder. BWING.EXE has `c:\resource\` and
  `c:\mission\` in it.
- GOG's DOSBox: `mount c game`, `imgmount d game.ins -t iso`, `bwing.exe`; machine svga_s3, memsize 16,
  cycles=max, XMS/EMS/UMB on, SB16 at 220h IRQ 7 DMA 1 HDMA 5, MPU-401 intelligent.

## The executable: BWING.EXE

- GOG SHA-256 `698ffe66c41cab6dfbf1b6e316eb337754a8fa52bbe2f8a913a7a3f550a136ae`. Plain 16-bit
  real-mode MZ, no DOS extender. Microsoft C 7 runtime ("MS Run-Time Library - Copyright (c) 1992,
  Microsoft Corp"), far code, DGROUP 3F1Ch (SS = DS: the startup sets SS to it, `mov di,3f1c` at
  0387:0023). 0x45E1F bytes of load image, 1390 relocations, SS:SP 4D83:0C00.
- The entry 0667:0678 is the overlay manager's, which initialises and jumps to the C startup 0387:0016.
- Layout: resident code 0000-0845h (34 KB), then the overlay area 0920h-3E3Eh (224 KB, all zeros in
  the file), far BSS around it (0846h, 3E3Eh), DGROUP 3F1Ch, far data 459Eh.
- Uses EMS (EMMXXXX0); the overlay manager also caches sections in EMS (flag 0Ch, `lcall 07df:0009`).

## Overlays: .RTLink/Plus sections (src/xwing.ts)

- The manager (segment 0667h) is Pocket Soft's .RTLink/Plus ("eov0001: Cannot find overlay file",
  "Commit error - section ... intersects committed section", "$$RTL_TERMINATE"). 28 sections in two
  files, BFRONT.OVL (sections 0-21: the menus, briefings, film room) and BFLIGHT.OVL (22-27: flight).
- Records at 0667:0B1B (count at 0667:0B17), 18 bytes: +0 load segment (relocated), +2 name record
  (DS 0667h: a byte, then the file name), +4 word and +6 byte the file offset in paragraphs, +7 flags
  (04h always; 02h loaded, 10h committed, 08h name indirect, 0Ch cached in EMS), +8 size in paragraphs,
  +0Ah relocation count, +0Ch parent (record index, FFFFh root), +0Eh the linker's overlay number,
  +10h the size again.
- In the file: the relocation table at the record's offset (count x far pointer seg:off at link
  addresses), the code (count+3)/4 paragraphs later. Relocated words get the load segment added. The
  last section of each file is a few bytes short of its paragraphs (the file just ends).
- A tree: section 0 (BFRONT's root) at 0920h-37A7h, its children at 37A7h, 3's children at 3826h;
  section 22 (BFLIGHT's root) at 0920h-37D3h, children at 37D3h and 3A6Fh. Loading one unloads every
  loaded section it overlaps (clears 02h); there are no return thunks: code only calls its own
  section, its ancestors and the resident program directly, and other sections through thunks.
- Thunks (242, in segment 0667h from offset 0E15h): `call 0558h` (the manager: loads section [ret+5]
  if needed, returns), `jmp far target`, `dw record index`.
- Resident far data (459Eh) also holds direct far pointers into the area, valid only while the right
  section is loaded. So sections can't be flattened to their own segments (as wc-decomp does with VROOM):
  that would make such pointers ambiguous, and they don't fit in 1 MB together anyway.

## How sections are recompiled

- Each section is analysed as a program of its own: `out/sections/Snn.EXE` is BWING.EXE's image with
  section nn and its ancestors in place and their relocations added (`sectionExe`), so Ghidra sees its
  calls into the resident code and the ancestors. `out/manifests/Snn.json` has its segments (resident +
  lineage, from relocation values and thunk targets) and its thunks; `BWING.json` is the resident
  program's. Scripts take the manifest folder and pick `<program name>.json`.
- WcSetup removes the parts of the overlay area that aren't the program's from Ghidra's memory, so a
  thunk's `jmp far` into another section doesn't decode zeros, and seeds the section's thunk targets.
- WcRecomp, section mode: emits only the section's code, at virtual code addresses 0x200000 + nn *
  0x40000 + offset (`sectionBiased` rewrites 5-digit addresses in the range, as drivers' `biased`),
  into `sec_snn_<segment>.c` and `sec_snn_tables.c` (`struct wc_section`). Jumps and calls to code in
  the overlay area outside the program (thunks, a child calling its parent) become `run(link address +
  wc_reloc * 16)`; calls into the resident code `run_code` (the same code addresses as in BWING.EXE).
- Runtime (cpu.c): `section_at()` reads the manager's records (flag 02h, load segment, size) to find
  which section is loaded at an address of the area; `run`, `code_addr`, `runtime_addr`, `run_code`
  map between the area and the sections' virtual addresses. Code reads through CS go to real memory:
  the sections are really there, unlike wc-decomp's flattened overlays.
- Missing code in a section is reported at its virtual address (`wc: missing code at 2xxxxx`); `discover`
  adds it to entries.txt and WcRecomp seeds it in that section's program.

## Sound

- iMUSE (LucasArts): IMUSE.ENG (MZ, "Copyright 1993 LucasArts") plus music drivers *.MDR (FM2, FM4,
  ROLAND, GMIDI, AWEMID, SNDSCAPE) and wave drivers *.WDR (SB16, SBPRO, SBCLONE, SB2CLONE, PAS, AWEWAV,
  SNDSCAPE), all small MZ files loaded at runtime; SETMUSE.INI (written by SETMUSE.EXE: driver names and
  port/IRQ/DMA) picks them, SETMUSE.NON is "no sound". How they are loaded is not known yet.

## Conventions

- As in wc-decomp: TypeScript run directly by Node (>= 23.6), ESM, `npm run typecheck`; Java Ghidra
  scripts in `ghidra_scripts/`; C11 runtime in `runtime/`, tab-indented, short comments.
- Environment variables keep wc-decomp's `WC_` names (WC_KEYS, WC_TRACE, WC_SCREENSHOT, ...).
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Don't push.
  Test in a copy of the game folder (the game writes its config and pilots there).
