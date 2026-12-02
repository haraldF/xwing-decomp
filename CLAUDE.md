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
mode) is adapted (see "Two players"), and the web page isn't set up for X-Wing yet.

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
- An entry belongs to exactly one program (the resident code, a section by its virtual address, a driver
  by its segment), so `discover`/`play` regenerate only that one (cli.ts `targetOf`, ~3 s) and rebuild;
  `recomp 2104f8 ...` does the same by hand, plain `recomp` regenerates everything (~45 s). A worker pool
  running all Ghidra programs at once saved only ~25%, the JVM start dominates.
- Missing code inside an instruction already recompiled is a broken call, return or jump, not code: `play`
  stopped twice at 60808, IMUSE.ENG's 0808h, after won missions (the second time in the debriefing, section
  6); added as an entry, it decoded as nonsense (`les cx,[76ff]`). WcRecomp writes each program's emitted
  instructions (`instructions*.txt` in out/recomp/, "start length" in entries.txt's addresses) and
  discover/play refuse such addresses (cli.ts `instructionAround`); none of the 319 entries was one.
  `play` keeps every start's stderr in out/play.log and, on a failure, the memory in out/play-dump.bin
  (WC_DUMP, unless set).
- 60808 in that dump: IMUSE's entry (0000h) calls through its command table (DS:004Ch = 5BACh in the file,
  21 words, `call [bp-68h]` at 01CEh), and command 0Eh's word was 0808h. The engine's data from DS:001Ah
  to 0087h (part of the copyright string, its variables at 32h-49h, the table) was 110 bytes of only 00h and
  08h, DS:0000-0003 changed too; its code and the rest were intact, the 320-byte rows around it weren't
  pixels of the same kind, and no far pointer in memory pointed there. A normal run changes only DS:32h-49h
  and 82h-88h. The writer isn't known. WcRecomp now lists the code pointer tables it reads in drivers' data
  (`wc_driver.tables`, merged ranges; IMUSE's 5BACh, 6004h, 601Eh, 60ACh) and the runtime marks them like
  code: the first write into one prints the instruction, registers and callers and saves the memory to
  WC_DUMP's name with `-table` (play: out/play-dump-table.bin, which the missing code's dump doesn't replace).
  The proving and tod routes, with FM and GM, write none; a write put in by hand was caught.
- The writer, caught by that guard in play (2026-11-30): IMUSE.ENG itself, 6000:4597 (`and [bx+si],ax`
  in 453e, which clears a voice's channel bit in its two 256-byte note bitmaps). Command 0Ch's voice
  steal (28dc) picks a busy slot of a player (DS:2014h, the player list at DS:1FCEh, 20h-byte records from
  player+24h; [slot] the voice), calls 43e0 (only searches), then frees the slot (2a4b, 2ae4) and the
  voice's partner through [[voice+4]+2]. The slot was already empty: the timer handler (0E45h, INT 8
  directly, 291 Hz; its flag DS:89h only stops it re-entering itself, DS:36h is the pause count) had ended
  that note in between. Voice 0 led to DS:0004, from there to F7F7h, and 453e ANDed ~F7F7h = 0808h over
  DS:0000-00FFh with a null bitmap: the 00/08 bytes and the command table's 0808h. The engine has no
  CLI/STI and the game calls it with interrupts on (resident 1143:01d4 etc.), so this race is the
  original's (rare: a tick inside the few hundred instructions of a steal, ending that very note).
  cpu.c now holds IRQ0 (pc.c `wc_irq0_hold`, delivered at the command's return) while the game is inside
  a driver's offset 0 whose segment's 0E45h is INT 8, i.e. an iMUSE command; not during its start, when
  INT 8 is its counting handler 0DA2h and the command waits for ticks. WC_TRACE says so once. The tod
  route ran to its end with music.
- A section's code that only its descendants reach, by a direct CALLF/JMPF (relocated segment word): each
  section is analysed alone, so its own program never saw it. `play` stopped at 798929 (section 22, a
  routine after data that section 23 calls when DGROUP:5F4F is set); 201002 and 20edc0 (section 0, from
  sections 19 and 4) were the same. cli.ts `doPrepare` lists such targets in each section's manifest
  (`calls`, 357 of them) and WcRecomp seeds them like thunk targets; all three are found without entries.
  The same for the resident code (BWING.json's `calls`, 218): sections far-call stubs there (`mov ax,n;
  jmp`, 5 bytes each from 159c0) that no resident code calls; play stopped at 159c0, 159d9 and 159cf, now
  found without entries (a padding byte at 15a01 is no longer decoded over the routine at 15a02).
- Code found up front instead of in play (WcRecomp): every overlay thunk's target (the resident program);
  far pointers whose relocated segment names one of the program's own code segments (`farPointerTargets`);
  and wc-decomp's sweep over undecoded stretches, now for every program. Both seed only bytes that decode
  as ordinary code up to a return or jump (`codeRun`): a far pointer into a zeroed buffer of section 0
  once seeded runs of `00 00` (`add [bx+si],al`), 14 functions of 400000 lines, a 363 MB C file that
  clang worked on for 10 hours.

## Generator fixes found here (they apply to wc-decomp too)

- CALL/CALLF push the return offset Ghidra computes from its fake CS (the address rounded down to 64 KB):
  0387:00B8 pushed 392Dh instead of 00BDh. Harmless while nothing reads return addresses, but MSC's
  `_setargv` returns through the saved address and the overlay thunks find their section at [ret+5].
  WcRecomp now replaces that constant (COPY or STORE of inst_next & FFFFh in a CALL) with the real
  offset ("return offset fixes", ~370 in the resident code). wc-decomp has the same latent bug.
  The offset is computed at runtime: the next instruction's runtime address less CS (for CALLF the word
  just pushed: Ghidra's p-code sets the new CS before pushing the offset). Relative to a segment decided
  statically it went wrong twice: section 0's segment 1514h runs a few bytes past 154D0h (154Dh is a real
  segment, its module's first function lies further on), and code of section 0 is far-called from
  section 19 as 1C3Ah:xxxx, a segment section 0's own relocations never name. realSegment() also takes
  the segment of the function being emitted when the function starts before the instruction's segment.
  The constant has a ULL suffix: sectionBiased() rewrites 5-digit hex numbers as code addresses.
- Every RET/RETF checks the shadow stack (is_return) and runs what it really returns to otherwise:
  the overlay manager's path parser (17df:0303) pushes 0338h, jumps to a handler whose `ret` lands
  there; a plain C return went back to the far caller with 18h bytes left on the stack, the manager
  popped a wrong DS, and the flight section, entered with DS = the manager's segment, ended in its fatal
  error routine (107d2) at the launch into the Proving Ground. Ghidra leaves RET n / RETF n's target as
  the bare offset (RET and RETF: a linear address), so those get CS added. That made it ~14% slower
  headless: code_addr() looks the section up in the manager's records. Calls now also record the return
  address as the CPU pushed it (`push_ret_at`, read from the stack: CS:IP for CALLF, IP and CS for CALL),
  and returns compare with that first (`returns_here`): the lookups went from 7% of a flight profile
  (macOS `sample`) to none, same pictures and instruction counts.
- Microsoft C's `__chkstk` (0387:02BE, called at function entry with the frame size in AX) pops its
  return address, moves SP down and returns with `push dx; push cx; retf`. The push+RETF rule (a jump,
  from Privateer's sound code) ran the rest of the caller nested inside it, then again: SP came out 20h
  off after sprintf. A push+RETF to the address the current call returns to (is_return) is a return.
- 32-bit addressing in real mode (67h prefix, the flight sections' 386 code): Ghidra makes `[EAX]`,
  `ES:[EDX+10h]`, `[EBX*2+2A6Eh]` flat addresses without the segment (FS/GS through a base register
  that is never set), and `jmp word ptr cs:[eax]` a jump to the bare word. WcRecomp adds the segment
  (the override prefix; SS for an EBP/ESP base, not a scaled EBP index; else DS) to every load/store
  address of such an instruction that didn't come through segment(), and CS to indirect near jumps and
  calls ("32-bit addresses given their segment"). Section 22's sprite code jumped into the resident
  program's data (1802e) at the launch into the Proving Ground.
- Self-modifying code in section 22's sprite scaler: nine unrolled runs of 160-190 `mov [bx+disp16],al`
  (7a4cb2-7a64bd). The game sets every displacement at runtime (b0 ff, b1 ff, ... where the file has
  10 27), writes a RET (C3h) over the instruction where a call should end, `call dx` into the one where
  it should start (7a39ec-7a39f3) and puts the byte back. WcRecomp finds runs of at least 32 identical
  instructions (`unrolledRuns`), seeds their starts (every instruction of a function is an entry case)
  and emits each instruction with a check for a written RET and its displacement read from memory.
  Seeding the instructions one by one would have copied the rest of the run into each fragment; discover
  found them one round at a time. Its jump tables (`jmp word ptr cs:[eax]` after 7a1bed and 7a1cdf) are
  patched at runtime too (798be8 `mov cs:[bx],dx`), but they are data, read from memory anyway.
- That is not enough: the area holding the runs (7a4cb2-7a64cd) is a buffer the game *generates* its
  drawing code into, with another layout than the file's: stores `88 87 disp16`, a reload of BX and DS
  (`2e 8b 1e`/`2e 8e 1e` + an address: `mov bx,cs:[d9f8]`, `mov ds,cs:[d9f6]`) moved to where a sprite
  crosses a segment, RETs written in, and calls 2 bytes into a store, whose displacement then executes as
  `mov reg8,imm8` (b0 ff: mov al,0FFh). Seen in a memory dump at a "missing code" (which now writes
  WC_DUMP's file too). WcRecomp records the area in the section's table (`wc_section.dyn_lo/dyn_hi`),
  and run_code() hands addresses there to runtime/dyncode.c, which interprets exactly those instructions
  and stops with their bytes on anything else. Before that, flying with keys pressed ran the recompiled
  stores past their RET into the code after them, and on into pixel data ("driver" dc000, removed).
- Microsoft C's switch: `cmp ax,N; jbe +3; jmp default (or ja default); shl ax,1; xchg ax,bx;
  jmp cs:[bx+table]` (WcSwitches.caseCount follows the XCHG, WcRecomp.mscCaseCount reads the bytes).
  printf's state machine (0387:0E28, `jmp cs:[bx+0dc6]` indexed through XLAT tables) has no bound and
  stays a dynamic jump; its cases came from discover.
- Data decoded as x87 code in some section fragments: `unhandled` in cli.ts lists the known counts.

## DOS and PC additions

- INT 21h AX=4B03h (load overlay): the iMUSE modules. AH=1Bh/1Ch/36h (disk space). INT 2Fh: MSCDEX
  with one CD drive, D: (AX=1500h, 150Bh, 150Ch, 150Dh; the game opens `d:\bwing.exe` to check the CD),
  nothing else installed (AX=1600h: no Windows, which the wave drivers ask).
- EMS: the game opens the device `EMMXXXX0` as a file, then IOCTL 4407h; without it, "Not Enough
  Memory!" (conventional memory alone: 33F1h paragraphs free). dos.c opens /dev/null for it.
- EMS pages are mapped for real (ems.c's shared mmap file) from the start, not only after a JEMM call
  as in wc-decomp: X-Wing slides a window of pages through the frame (7Ch-7Fh into slots 0-3, then
  7Eh/7Fh into 0/1), one page in two slots for a while, and copying pages in and out wrote stale
  copies back. Its screen copier compares the back buffer with a shadow copy in the frame (E060h) and
  writes only changed words to A000h, so the scrolling credits smeared. X-Wing never forks, so the
  reason wc-decomp waits doesn't apply.
- Microsoft C's int86 puts `int n; retf` on the stack (CS = SS): `int_thunk` takes that form too.
- Not emulated yet: the VGA sequencer, CRTC and graphics controller (3C4h/3C5h, 3D4h/3D5h,
  3CEh/3CFh), only the DAC and 3DAh.

## Sound (iMUSE)

- IMUSE.ENG (MZ, "Copyright 1993 LucasArts") plus music drivers *.MDR (FM2, FM4, ROLAND, GMIDI,
  AWEMID, SNDSCAPE) and wave drivers *.WDR (SB16, SBPRO, SBCLONE, SB2CLONE, PAS, AWEWAV, SNDSCAPE), small
  MZ modules (one code segment, a data segment their relocations point to) that the game loads with
  DOS AX=4B03h into memory it allocates, and calls through the engine's entry (resident 0143:0006 is
  init: -1 is "Error in Sound Config! Run setmuse!").
- SETMUSE.INI: the music and wave drivers' names (14 bytes each), then a record per driver of 30 bytes:
  the name, then port, IRQ, DMA, ..., HDMA words (FFFFh unset). GOG's: FM4.MDR and SB16.WDR at 220h,
  IRQ 7, DMA 1, HDMA 5; that works as it is now:
  - sb.c is a Sound Blaster 16: DSP 4.05 (41h rate, Bxh/Cxh 8- and 16-bit mono/stereo DMA, pause,
    continue, exit auto-initialize, E0h/E3h), the mixer (80h IRQ, 81h DMA, 82h which interrupt; 2xEh
    acknowledges 8-bit, 2xFh 16-bit), the second DMA controller (C0h-DEh, channels 4-7 in words, pages
    8Bh/89h/8Ah/8Fh), IRQ 7 / DMA 1 / HDMA 5 by default, or what SETMUSE.INI's record for the wave
    driver names (dos.c `setmuse_ini` -> `sb_configure`: the test folder's SBCLONE.WDR is at IRQ 5, and
    at 7 its sounds never ended, so the registration room's door, which waits for its sound, never
    opened). SB16.WDR sets time constant A5h and plays 8-bit
    stereo auto-initialize (C6h 20h, 512 samples): a time constant is the frame rate for these commands
    (as in DOSBox; 256 - 1000000/11025 is the mono formula), not the byte rate of an SB Pro.
  - Its DMA buffer is 1024 bytes, two blocks of 256 stereo frames (L = R): the channel goes on to the
    second half after the first and starts again only at its terminal count, like an 8237. sb.c reset
    it after every block, so only the first half played and every other block the engine mixed was
    lost: speech (Dodonna's briefing, 3.7 s files) ran in ~1.8 s, twice as fast and garbled, with FM
    and GM alike (SBCLONE.WDR's single blocks were right). Found by comparing the DMA buffer in a
    WC_DUMP with the talk file (TALK/<speaker>/*.Pnn, VOC, TC A5h): consecutive samples, so the
    pace was the fault; then the segments of a recording of the SB alone (sound.c's frames zeroed
    before sb_mix, temporarily) against the files.
  - SB16.WDR's interrupt handler (905cc) reads base + 82h (2A2h: nothing there; it means the mixer's
    register 82h) and calls the sound engine only when bit 0 is set. An empty ISA port reads FFh, so on
    real cards (and in DOSBox) it always does; the runtime read 0 from ports nothing claims, the engine
    never mixed, the DMA buffer stayed silent (80h) and the door waited forever. Empty ports read all
    ones now (pc.c port_in); the intro's picture and instruction count didn't change.
  - Checked by recording (WC_WAV) along the route to the cockpit with and without the card's output: the
    digital part peaks at 8000-13000 in the intro and in flight. Without a card (WC_SB=0) GOG's
    SETMUSE.INI makes the game quit with "Error in Sound Config!", as on DOS.
  - opl.c has OPL3's second register bank at 38Ah/38Bh (FM4.MDR's four-operator voices, in stereo), and
    the SB16's FM ports 2x0h-2x3h/2x8h-2x9h go there too.
  - WC_MT32=ROM folder: dos.c serves SETMUSE.INI with ROLAND.MDR as the music driver (`setmuse_ini`,
    the file stays as it is); munt plays it behind the MPU-401 at 330h. GOG's record for ROLAND.MDR has
    no port (FFFFh): the driver then polled ports FFFFh/0000h for the MPU with interrupts off forever,
    so the served copy sets 330h.
  - WC_MT32 and WC_GM together (WC_MT32 left in the shell, WC_GM=1 on the command line): both devices
    opened the sound, the second took over the stream, and both pushed their frames into it (41 s of
    sound for 20.6 s of game, the MT-32's 32 kHz frames in a 44.1 kHz stream): "the voice too fast, the
    historic briefing garbled". Recordings of one device at a time never showed it. Now WC_GM wins (a
    message says so) and sound_open() refuses a second device.
  - The window reports when its audio queue runs over 0.25 s ahead and is cleared ("dropped"), and with
    WC_TRACE the device format SDL opened. Route to Ackbar's first briefing (speech): in the concourse
    `146000:@240.70` + a click (Tour of Duty desk), `150000:@280.200` + a click starts Tour I (crawl, a
    cutscene), the briefing by 184000.
  - WC_GM=1 (or WC_GM=a .sf2/.dls file): General MIDI (GMIDI.MDR, db000) through Apple's DLS synthesizer
    (runtime/gm.c, AudioToolbox, its built-in Roland GS sound set; macOS builds only), rendered offline on
    the emulation thread like munt, at 0.6 of its level (it plays X-Wing's music near full scale). The
    MPU-401's data go there when the MT-32 isn't on.
- A driver "da000" captured during play was all zeros (a call into zeroed memory): the runtime then took
  any zeroed memory for it, and a discover round decoded 31000 `add [bx+si],al`. discover now refuses
  captures that are zeros at the start or at the called offset.
- The game loads the engine twice (511Dh, then 5E96h) and the first never puts INT 8 back, so the
  second chains to the first's handler, still in memory (as on DOS).
- Drivers with relocations (cpu.c, dos.c, WcRecomp driver mode): dos.c remembers each 4B03h load (seg,
  factor, relocated words); a capture is saved without the factor plus a `.rel` list; the generator emits
  their relocated constants as `value + wc_dreloc_<name>`; the runtime matches a driver at any segment
  by adding the factor to the reference bytes and sets its variable when it registers it. (Two copies of
  one driver at once share that variable: the engine's second copy runs while the first's timer handler
  still does, but that handler has no relocated constants.)
- discover tells drivers apart by the hash of their first 1 KB (iMUSE's all start with the same C code)
  and refuses "drivers" in the interrupt vectors (a call through a null far pointer).
- Each iMUSE driver's entry (offset 0) calls through a table of near function pointers at its data
  segment's offset 0 (`cmp di,N` with N = 10 in the MDRs, 7 in the WDRs; 0 = no function), and IMUSE.ENG
  has command tables in its data (21 entries at 5BACh, 8 at 6004h); the wave drivers also hand the engine
  a far pointer to code (segment word relocated, 0). Ghidra finds none of them: play stopped for them one
  at a time (b005e). WcRecomp reads them now (`driverDataSegment`: the relocated word of `mov r16,seg;
  mov ds,r16`; `driverTableTargets`: words where DS operands `[bx/si/di+disp]` of MOV/CALL/JMP/PUSH point,
  while they are routines' starts, at least two; `driverFarPointers`). The 20 entries were first added
  to entries.txt by hand; regenerated without them, the generator finds all.
- Far code pointers built in two registers (`mov bx,117Eh; mov si,3826h`, the segment relocated, then
  pushed as a callback; or two `push imm`) aren't followed by Ghidra either (30117e, from play).
  `farPointerTargets` takes them too, when the target starts a routine (`routineStart`: a frame
  prologue, or right after a RET/RETF, perhaps with a NOP between; frameless routines and bare `retf`
  callbacks are both there), since most such pairs in the sections point to strings and tables (sections
  keep far data in segments of their own code area). A scan by hand found 31 targets not recompiled
  (entries.txt has them); regenerated without them, the generator finds all. Resident code addresses in
  entries.txt are Ghidra's (10000h + the image offset), sections' virtual.

## Joystick

- X-Wing asks for a calibration after the intro whenever a stick is there (centre, top/left, bottom/right,
  centre again). The emulated stick is now there only when the window has a joystick or controller when
  the game first reads port 201h (`host_has_joystick`; headless always, for WC_KEYS' %x.y/j1);
  WC_JOYSTICK=0/1 forces it. Without one the game goes from the intro straight to registration.
- X-Wing rolls with the stick's x while button 2 is held (button 2 alone does nothing); it has no roll
  keys, and WC1's `,`/`.`, which the hat's left/right pressed, hide the cockpit here (`.` held: cockpit
  gone). The hat's left/right now holds button 2 and the stick's x at full left/right (host_sdl.c).
  Checked headless: `+j2` then `%100.0` rolls, `%100.0` alone turns.
- The flight's stick (section 22): FUN_1bf1_04dc reads it each frame through 10e5:014c (axes, then the
  buttons from port 201h) into DS:703C/703E (x, y, -7Fh..7Fh) and 7040 (buttons); FUN_1bf1_000e makes
  C642 = x * 78h, C64A = y * 32h, C710 = buttons (| the mouse's). FUN_2ac1_058e rolls when C710 & 0Eh
  is 2 (button 2 alone): FUN_2c1b_0c0c then skips the yaw. The rate BFCC moves towards C642 in steps
  and is reset to 0 whenever the mode changes.
- But button 2 is "tap to target, hold to roll": FUN_2ac1_0004 adds each frame's time (C802, ~0.9 per
  tick of the 291 Hz timer) to BFD2 while it is held and clears its bit in C710 until BFD2 reaches 4Eh
  (~0.3 s); a release before that targets the craft in the sights (FUN_2c1b_0aa6). So the hat, which
  pressed button 2 and moved x at once, turned the nose ~10 degrees first ("moves to the side before it
  rolls"; seen in the player's orientation, DS:98C4-98D4: the first vector, the nose, swung for ~18
  frames, then held while the others turned). Now the hat holds button 2 alone for 350 ms (ROLL_WAIT),
  then x; a shorter tap keeps button 2 held that long, so it doesn't retarget. Checked headless with
  `+j2`, then `%100.0` 102 ticks later: the nose moves < 0.5 degree during the roll.
- Button 9 makes the shields even (the user's wish): X-Wing's S cycles the player's craft+BBh, 0 full
  forward, 1 even, 2 full aft, then 0 (2ac1:11a0; only with craft+9Bh bit 0, shields), and choosing even
  splits the front and rear shields' total. The button sends a pseudo key (SHIELDS, 7Fh); the emulation
  thread reads the setting (joystick.c `joystick_shield_taps`: 1 tap from forward, 2 from aft, 3 when even
  already, so it splits again) and taps S that often, 60 ms apart. WC_STICK_KEYS calls it `shields`.
  Checked headless with WC_KEYS `b9` (a stick button as the window sends it) and WC_WATCH on craft+BBh.
- Stick buttons 3-6 press F9, F10, Shift+F9, Shift+F10, buttons 11 and 12 T and Y (next and previous
  target; the Proving Ground has none to cycle, so their effect is untested) (the user's choice; pc.c `stick_keys`,
  `pc_stick_button` presses the left Shift around a key marked SHIFTED; WC_STICK_KEYS takes `shift+f9`).
  X-Wing reads the BIOS buffer, where the BIOS stored Shift+F9 as plain F9: Shift/Ctrl/Alt+F1-F10 now get
  their own codes (54h-5Dh, 5Eh-67h, 68h-71h) as on a PC. Checked headless (WC_KEYS `+shift`): F9
  "lasers recharging at increased rate", Shift+F10 "transferring partial power from lasers to shields".
  `WC_STICK_LOG=1` prints what the host's stick gives the game (x, y, buttons, hat, throttle) at each change.
- X-Wing has no throttle axis of its own (only the keys). The player's craft is at DGROUP:[BFAEh] in
  flight (7046h); its engines' throttles are words at +7Ch, one per engine (DGROUP:[BFB6h], 4 in the
  X-wing), 0 to FFFFh: \ [ ] Backspace write 0/5555h/AAAAh/FFFFh (section 22, 2ac1:0eec and on, then the
  message 51h-54h in [CE28h]), - and = subtract/add (2c1b:047a); +8Ch is derived from it each frame, the
  speed in percent is at DGROUP:E3B0h. Found by diffing WC_DUMPs after each key. joystick.c writes the
  stick's throttle axis there once a frame (from INT 33h AX=0Bh, section 22 loaded): during a flight's
  first ~300 ticks and whenever the lever moves, so the keys still work in between. The axis: 3 on a
  stick with 4 or more (X, Y, twist, slider: the user's Logitech Extreme 3D Pro reads -32768 pushed
  forward), WC_THROTTLE_AXIS=n otherwise; WC_KEYS `^n` sets it to n percent.
- Invincibility (the user's wish): WC_INVINCIBLE=1 or Cmd+I in the window (the title says so). A hit
  (section 22, 1e65:1cb0) comes off the side's shield (craft+B6h front, +B8h rear) while that is larger
  than the damage; the rest goes to the hull's damage (+94h, destroyed at the strength, +96h, checked in
  the same routine) and may clear a system's bit (+9Ah/+9Bh). joystick.c `joystick_invincible`, once a
  frame: shields at least the type's full charge (type table at segment DGROUP:[6AFAh], E0h bytes per
  type, DGROUP:[BFB5h] the player's: +D02h/+D04h; X-wing 2500 each, hull 700; B-wing 5000), the damage
  0, the systems as at the flight's start, the strength FFFFh while on (a hit can be up to 7FFCh).
  Checked headless on the B-wing's Death Star run (`historical 4 5`): destroyed without it, still flying
  at 250000 with it. Tour of Duty mission 1's TIEs never fired at a craft sitting still.
- Invincibility covers the wingmen too (the user's wish: "only wingmen, no one else"). The craft are 28
  records of 170h bytes at DGROUP:7046h (up to the object table at 9886h, 54h bytes per object, +2 the
  craft type + 1, 0 = free slot; slots 0-27 are craft, the class ranges at DGROUP:2602h); object i's
  craft is 7046h + i * 170h, the player's slot is DGROUP:[BFB0h] (section 22, 2722:1492). Craft +0 is the
  type (the type table's index, = [BFB5h] for the player), +5 the flight group (the mission's index,
  [D9F8h] stored at 2722:1588; the .XWI's flight groups are 148 bytes after a 206-byte header, also in
  memory). Wingmen = live slots of the player's group. The AI keeps its shields all in front (X-wing
  5000/0), so a wingman's are topped up in total, into the front. Found in a dump of Tour I mission 1
  (DEFECT.XWI: RED, 2 craft; the player in slot 1, Red 2 in slot 0). Checked headless with all 30
  historical routes: wingmen were hit in ten; without it a wingman died in `historical 0 4`, `1 3`, `1 5`
  (damage past the hull), with it none did.
- Later the user wanted the escorts too ("my A-wings are destroyed way too quickly"): it now covers every
  live starfighter of the player's side instead of the player's group. Object +1 is the class (0
  starfighters: X/Y/A/B-wings and TIEs; 3 transports, containers, freighters; 4 the frigate), +31h the side
  (0 Rebel, 1 Imperial), seen in dumps of several missions. Checked headless on `historical 4 2` (B-wing
  mission 3): without it the A-wing Blue 7 was dead by tick 250000, with it alive; the frigate and the
  TIEs kept their hulls.
- AI skill (found with a temporary read watch over all 28 craft's skill word in combat missions): the
  flight group's AI rank (.XWI +84h) is read once at creation (2722:1198 into DGROUP:E650h) and becomes the
  craft's word +2: 0, 4000h, 8000h, C000h, FFFFh (novice..top ace; the byte +3 is its high half). Nothing
  else in flight looks at the rank. Its readers: section 27's refire countdown (4d02:00b0: a weapon's
  delay, craft+112h + 4n & 7Fh, drops by frame time / 2 at >= AAAAh, / 4 at >= 5555h, else / 6); the turn
  rate towards the wanted heading (78ccd4 with skill/2 + 8000h, some manoeuvres skill/8 + 4000h); the aim's
  lead (section 27, 4d2a:0128-0162: distance * DGROUP:[C948h] >> 14, the bolt's flight in frames, plus a
  random -1..+2 frames, times the skill (fixed-point multiply 7a8736, FFFFh = 1), times the target's last
  frame's motion, object +4.. minus +10h..; the bolt flies at that point, so a novice doesn't lead at
  all); and a tier at DGROUP:E64Ch (788ba0: < 8000h 0, < C000h 1, else 2) selecting per-tier constants:
  DGROUP:1946h (9, 6, 3) * ECh into craft+46h (a delay), ranges for the range test 2000:34d4 (14F4h:
  0.8/1.2/1.4 km around the craft's target craft+3Ch; 1BD8h 0.8/1.1/1.4 km; 1524h 200/300/400 m and
  1530h 25/50/100 m over the objects from slot 28 on, i.e. incoming fire), and (tier + 1) * 1D8h against
  craft+E2h. Ace and top ace differ only in the turn rate and lead (C000h vs FFFFh).
- The frame time DGROUP:C802h (ticks since the last frame, DGROUP:BF46h; the loop waits for at least 4,
  so headless it is always 4) and C948h = ECh / C802h make motion and the lead frame-rate independent
  (bolts 278 units a frame at 4: 69.5 a tick, 16384 / ECh = 69.4). Only the lead's random -1..+2 is in
  frames: the faster the frames, the smaller that error.
- Target shields (the user's wish; WC_TARGET_SHIELDS=0 turns it off): the targeting computer's status field
  says "SHD  76%" (front and rear shields together, of the type's full charge) instead of OK for a craft
  with shields. The target is DGROUP:[BFB8h] (FFFFh none; found by diffing dumps after T). Section 23
  (48c0:0090) picks a status index and redraws the field only when it differs from DGROUP:[E3F8h], the
  index drawn last, printing the index's 9-byte string from a table in section 22's data (Ghidra 47B8:0000:
  "      OK", " STOPPED", "DISABLED", "CAPTURED", ..., "SHLDS DN", "HULL DMG"; found with a temporary read
  watch). joystick.c `joystick_target_shields` rewrites the OK string once a frame and sets [E3F8h] to FFFFh
  when it changed while OK is shown. The font has %.
- Damage to capital ships (B-wing historical mission 3, "Capture the Frigate Priam": the frigate seemed
  invincible): a hit's damage is shifted right 4 for a target of class 4 (object +1; 2 for class 3) before
  the shields (1e65:1c82), so lasers take 44, ions 37, torpedoes 637 off the Priam's 16000 (one pool,
  no recharge). Ions (bolt types 16h/17h) knock out a system bit of +9Bh per 200 damage past the shields;
  all gone is disabled (8 hits there). Bolts are tested against craft in 1e65:0752 (craft slots only;
  objects from 28 on, mines, just explode), big ships (size > AF0h) with the model test in section 27
  (4b55:000e). Fire is the stick's button 1 in WC_KEYS (j1), not Space.
- Mission patches (dos.c `mission_patch`, the user's wish; WC_MISSION_PATCHES=0 turns them off): the
  game reads a changed copy of the .XWI, the file stays as it is. Tour III's list is MISSIONS.LFD's TEXT
  `tour3` (mission 10, "Guard Vital Supply Depot", is MAX19.XWI). Its frigate RETSUB (group 7) has three
  start points (0.6, 1.2 and 2.1 km from the containers), one picked at random from the C runtime's rand
  (seeded with time() at 1000:0182; headless WC_TIME fixes it), and shoots the containers within seconds
  from the near ones; 1995 mission notes advise restarting until it is 2 km away. Its route now moves 14 km
  along X (no point nearer than 10 km); checked headless with MAX19 copied over KEYAN.XWI (`historical 1 5`):
  all 12 containers whole at 300000 for three seeds, 6 without it. The .XWI layout used: header CEh bytes
  (groups at CAh), 94h bytes per group (name +0, cargo +10h, type +32h (1-based), IFF +34h (0: by type),
  craft +38h, points +48h: 7 X, 7 Y, 7 Z, 7 used; 160 = 1 km, 256 units in flight memory each), from
  MikeG621/Platform's Mission_XWING95.txt; in flight the mission is at segment DGROUP:[6AF4h] + 1Ah.

## Two players (runtime/net.c)

- wc-decomp's lockstep: both PCs run the whole game on the instruction clock (WC_CLOCK=instructions, 20000
  a ms, paced to real time), only inputs travel (UDP, blocks of 1/30 s, carried out `WC_NET_DELAY` blocks
  later on both), and a hash of the first 640 KB and the registers is compared every second (WC_NET_LOG=1
  prints them). `WC_NET=host:port` plays, `WC_NET=join:host:port` connects; with `WC_NET_CRAFT="RED 1"` the
  friend flies that craft with their stick, mouse, buttons, throttle lever and the craft's keys, and sees from
  it (steps 1-4: watch, the view from a chosen craft, flying it instead of the AI, its keys); in a craft of
  another type than the host's without a cockpit.
  WC1's friend controls and view (pc.c friend_hook, view_spawn) hang on its frame copy (pc_frame), which
  X-Wing never calls, so they stay idle.
- What would have made the two games differ, now decided once for both: the throttle lever and Cmd+I wrote
  game memory from the local stick and keyboard (they are net events now: E_THROTTLE, E_INVINCIBLE; the
  friend's Cmd+I does nothing); whether the game has a joystick (`host_has_joystick`, the host's goes in the
  welcome packet); DOS's local time (localtime: the host's UTC offset goes in the welcome too,
  `net_localtime`). The handshake compares BWING.EXE, OPTIONS.CFG, SETMUSE.INI, LANDRU.CFG, every *.PLT
  and the settings that change the game (WC_CYCLES, WC_INVINCIBLE, WC_MISSION_PATCHES, WC_TARGET_SHIELDS,
  whether WC_GM/WC_MT32 are on, ...). EMS's mmap file is per process (mkstemp + unlink), the warp is off
  on the instruction clock.
- Checked headless with two processes on one Mac (copies of the test folder, WC_NET_UNPACED=1 runs both as
  fast as they can, WC_NET_MUTE=1): the proving route with throttle moves, 811 hashes alike and the same
  instruction count at the end; again with WC_GM=1 and the friend in TZ=Asia/Tokyo. A pilot more on one
  side is refused at the handshake.
- Step 2, the friend's view: `WC_NET_CRAFT="RED 1"` on the friend's side (also without WC_NET: looking from
  another craft alone, for tests). Each flight frame (first at INT 33h AX=0Bh, now at the hook of step 3)
  pc.c forks; the copy makes that craft the player's (DGROUP:[BFACh] object, [BFAEh] craft record, [BFB0h]
  slot), runs to the next frame, puts VGA memory into the shared picture WC1's view used (vga.c shows it) and
  ends. The
  ship type [BFB5h] stays the host's: the cockpit's pictures are loaded for it at launch, so a friend in an
  A-wing looks through the host's B-wing cockpit. Names as the targeting computer prints them (section 23,
  48cc:0114): the group's name (mission segment DGROUP:[6AF4h], 94h bytes a group from 00E8h), then, when the
  group has more than one craft ([6B18h]:0120h + 94h * group), craft+6Eh + 1. Tour I mission 1: the player is
  RED 2.
- The copy must not write into the game: X-Wing's EMS, upper memory (VGA) and HMA are one shared file
  (ems.c), so the copy first writes it to a new file and maps that in its place (`ems_private`, 8.6 MB).
- Moving only those three pointers drew horizontal bands of garbage over the cockpit (the same with a craft of
  the player's type). Found with WC_WATCH on a garbled pixel (A000h memory, X-Wing draws there; a dump had the
  frame nowhere else): the laser lights (section 23, 48ed:0146) draw each laser from its fire-link byte,
  craft+C3h + n (1 single, 2 dual, 3 quad for the player), which the AI sets to 0 while it isn't firing (its
  per-craft routine 21b8:0180, a handler at 25f8:0a0c); for 0 the routine takes a state from a local never
  set, and a sprite index from it. The garbage, drawn into the cockpit picture, stays. Setting the bytes from
  AX=0Bh doesn't help (the AI runs after it), so cli.ts `hooks` makes the generator call wc_hook() at 7c12e6,
  where pc.c `xview_hook` sets 0s to 1 in the view's copy. WcRecomp compared hooks with Ghidra's link
  addresses; it now takes sections' virtual ones. wc_hook no longer falls through to WC1's friend_hook.
- Checked headless: Tour I mission 1 host and friend (RED 1) in lockstep, 824 hashes alike, 733 views;
  B-wing mission 3 from BLUE 7 (A-wing).
- Step 3, the friend flies: the flight frame (section 22, main loop 1920:06ae..077d) calls the player's input
  routine 2ac1:0004 at 1920:071c (the stick into C642h = x * 78h, C64Ah = y * 32h, C710h the buttons, the key
  into [C63Ch], the flight recorder's record of those, button combinations as keys, the shot, button 2's
  timing, then 2ac1:058e: key commands and the steering, which turns the object's angles at +1Ch/+1Eh/+20h
  through [BFAEh]/[BFB0h]); then the AI loop (1920:0745, 21b8:0180 for each craft: a small script per craft,
  craft+20h its index into DS:18BAh; the player's, 0, ends at once), then the motion of every object
  (1920:0767, 2145:000e) and the drawing. Found by watching the angle words of the player and an AI wingman.
- cli.ts hooks 78071c: pc.c `xfly_hook` runs, before the host's pass, the same for the friend's craft (on both
  PCs, from the friend's block, `net_frame` at that emulated moment): the player's pointers moved to it, the
  friend's stick in C642h/C64Ah/C710h, no key, the player's own variables swapped with the friend's copy
  (`xw_pilot`: BFB7h-BFDBh target, weapon, rates, button timing, cockpit toggles; CC8Ah-CCA7h camera and view;
  CE28h the message), the shot (29e8:04da, when C710h without bit 1 is 1 and [CCA2h] is 0), button 2's timing
  and tap-to-target (2c1b:05e6, 2c1b:0aa6), then 2ac1:058e. The host's own pass right after rewrites its scratch
  values (CE18h.., C2B4h.., 5EC2h, CC7Ch change in the friend's pass); world state the friend changes (bolt
  objects, the per-object words at C650h.., sounds at D34xh) stays. The craft's AI script becomes 0 (the
  original back when the friend watches or leaves) and its fire-link bytes 1 (single): the weapon routine
  29e8:0608 switches on craft+C3h + laser, and the AI's 0 fires nothing. Their throttle lever writes the
  craft's engine words (+7Ch, the count at type * E0h + CFEh in segment DGROUP:[6AF6h]). A new flight (no flight
  frame for 2000 ticks and the slot's craft has a script of its own) takes over afresh.
- Calling game routines from the runtime: pc.c `xw_far_call` pushes a far return to CS:0000 and the same
  linear address on the shadow return stack. WC1's overlay_call pushed none, so the generated RETF, finding
  its return address not on the shadow stack, ran CS:0000 (X-Wing ended with "Error! Not Enough Memory!").
- net.c for X-Wing: the friend's stick as the game reads one (-127..127, not WC1's -8..8, y not inverted),
  button 2 in the block's fire bits (4), their throttle lever (E_THROTTLE) in percent, and the craft's name
  in the hello packet, so that the host flies it too. The view's copy now forks at the same hook and runs a
  whole frame with the friend's stick on the emulated joystick (`joystick_view_set`) and their player
  variables. Without WC_NET, `WC_FLY_IN=x,y,buttons` flies the WC_NET_CRAFT craft with a fixed input (tests).
- Checked headless: Tour I mission 1 in lockstep, the friend flying RED 1 (stick moves, fire, button 2, throttle
  30%: their view showed speed 28), 824 hashes alike; alone, RED 1 turning, climbing and firing (a shot every
  ~19 frames), BLUE 7 (A-wing) in B-wing mission 3. There the host, sitting still, was shot to pieces by TIEs
  the AI's A-wing would have killed: the escort was busy flying circles.
- Step 4, the friend's keys and mouse: the flight reads a key a frame (1bf1:0564, MSC kbhit/getch) into
  [C078h]: the character, else the arrows as 1-4 (left, right, up, down, also with Ctrl), else the scancode +
  80h (F9 C3h, Shift+F9 DCh, Alt+E 92h). 1bf1:000e (called by 2ac1:0004 after 1bf1:04dc read the devices)
  copies it to [C63Ch] and makes the stick words: the mouse's motion ([C2A8h] << 7, [C2B0h] << 6, clamped
  +-BFh/+-7Fh, buttons [7042h]) if there is a mouse ([7032h]), else where it is 0 the stick ([703Ch] * 78h,
  [703Eh] * 32h, buttons [7040h]) if there is one ([703Ah]); Enter fires, the arrows steer with a ramp
  (C7FAh/C7FEh, the last key C720h, now per pilot). The friend's pass fills those sources with theirs and
  calls 1bf1:000e itself. 2ac1:058e's key table (key - 8, D6h words at 2ac1:05f8) holds the craft's commands
  and also Esc (options), H, the map, views, Alt keys and the wingmen's orders (upper case): the friend gets
  only `\ [ ] = + - Backspace w x t y r u o i s ; '` F9 F10 Shift+F9/F10, Enter and the arrows (pc.c
  `pc_xwing_key`, on the friend's side, with the BIOS translation of pc.c `bios_translate` and their own
  shift keys). One key per block (`key`), one a frame; keys while their craft isn't flying are dropped. Their
  mouse's motion per block (`mouse_x`, `mouse_y`), summed per frame; mouse buttons as the stick's.
- Checked headless in lockstep (Tour I mission 1, RED 1 flying from tick ~220100 there): \ ] = throttle 0,
  AAAAh, more; t t y o targets 1, 2, 1, none; s even shields; Esc and h ignored; 824 hashes alike. WC_NET_LOG
  prints each friend key and its effect.
- The player's ship type [BFB5h] and engine count [BFB6h] (set at the flight's start, 2722:1f9e) are read by
  more than the cockpit: the shot (29e8:05d4, type * E0h + the weapon), the shields key (2ac1:11d6, +D02h),
  the throttle keys (the engines) and 2c1b:050f (type * 70h). The friend's pass first ran with the host's:
  an A-wing beside a B-wing fired and set shields as a B-wing. Now pc.c `xw_be_type` makes them the friend
  craft's for their pass and in the view's copy.
- The cockpit's pictures are loaded at the launch for the host's ship, so the friend's view had none when their
  type differs (now only until their own is captured, below): the view mode [CC98h] 13h, what the . key picks (2ac1:0aa2 calls 41da:0002 with 13h or 0; it
  writes CC98h/CC99h and sets the mode up through 1000:7da9), called in the view's copy. What is left: the two
  sensor scopes and the sights. The friend's . switches the cockpit in their view alone (net.c's view keys,
  pc.c `xview_no_cockpit`; WC_VIEW_COCKPIT=0 starts without), never in the game both PCs run. The game's own
  copies can't load another cockpit: drawing it costs other instructions, and on the instruction clock that
  moves the interrupts and splits the two games; only the view's copy could.
- Checked headless: BLUE 7 (A-wing) beside the B-wing host in lockstep, stick, fire and keys (\ ] t s w x),
  796 hashes alike; views from BLUE 7 (no cockpit) and RED 1 (cockpit, and without by WC_VIEW_COCKPIT=0).
- The friend's own cockpit (the user's wish): the launch loads the cockpit from CP\ (2722:08c5 -> thunk 1777Dh
  -> section 23 49c5:008a: the type's cockpit name at type * E0h + D1Eh in segment [6B16h]; <name>.INT, the
  view modes, 1Eh bytes each at DS:DA7Ch, an LFD name and a clock label per view, e.g. XWING12 "12:00",
  XWING6H "6:00 HIGH"; PARTS.PNL; every view's LFD; through Microsoft C's buffered reads, 512 bytes at DS:F48E).
  The panel <name>P.PNL and the view's picture come with the view mode: 41da:0002 (the . key's) -> 1000:7da9 ->
  49e1:00c8, which returns when the mode is DS:[DA02h], the one shown, and loads the panel only when [E661h]
  (the cockpit loader's) differs from [E660h] (loaded); 49e1:00a6 forgets both. No DOS or EMS allocation: the
  game keeps its own heap in one EMS handle. pc.c `xcockpit_capture`: once per flight and friend's type a forked
  copy (its own EMS file, `dos_private_files`) sets their type, calls 49c5:008a, 49e1:00a6 and 41da:0002(0) and
  keeps the bytes of conventional memory, the EMS pages and the video memory that changed, and the palette (8 MB
  of shared memory; ~4.4 million instructions, ~184 KB for the A-wing); every view's copy applies them
  (`xcockpit_apply`) and draws the cockpit itself in its frame. Recording after a frame instead had the frame's
  simulation in it too: every view showed the clock of the moment of the capture.
- Forked copies and files: the game keeps files open in flight and seeks in them (DOS 42h); a fork shares each
  open file's position, so WC1's view ended at any call on a handle opened before the fork (dos.c, silently:
  WC_VIEW_LOG now says at which call; some X-Wing views and the capture did). dos.c `dos_private_files` opens
  every file again for reading at the same place under the same descriptor (macOS F_GETPATH) in the copy; then
  reads, seeks, 43h and 44h AL=0 (asked after each open) are allowed, writes (the flight recorder's) dropped.
  The view copy's 40-million-instruction limit doesn't apply to the capture.
- Checked headless: BLUE 7's view in B-wing mission 3 has the A-wing's cockpit (canopy, panel, the scopes'
  places, its speed and shields; the clock the host's), the host its B-wing's; in lockstep 796 hashes alike,
  the friend's . switching it off. WC_COCKPIT_SHOT=file saves the capture copy's screen, WC_COCKPIT_TRACE=n its
  trace.
- Looking around (the user's wish: the other view directions): the digits pick the view (2ac1:0b6e): the mode
  DS:[1D0Ch + key] + [CC9Ah] (keypad layout: 8 ahead, 2 back, 4/6 the sides, 7/9 and 1/3 the diagonals),
  the camera's yaw [CC96h] = DS:[1CE6h + 2 * key] and pitch [CC94h] = [CC9Ah] << 10; 0 switches [CC9Ah]
  between 0 and 8, the HIGH views (2ac1:0b1c); 5 looks up (mode 10h, pitch 4000h, 2ac1:0bbc). The .INT
  table's first byte per mode: 1 its own picture, C0h + n the mirror of mode n (the left side), 80h + n mode
  n's picture (the A-wing has no AWING6: 6H), 91h none (the B-wing looks neither back nor high back, the
  Y-wing has no HIGH views); 41da:0002 handles all of it. The cockpit loader reads every view's LFD, so the
  captured changes have them all. Looking around would change the game both PCs run (the view mode, the
  pictures loaded, the host's screen), so the friend's digits and . stay on their side (net.c's view keys) and
  every view's copy sets mode, yaw and pitch as those handlers do (pc.c `xview_dir`, `xview_high`;
  WC_VIEW_DIR=2, 8h ... starts so, for tests). Checked: the A-wing ahead, back (its tail, the host behind),
  the sides (wing and gun), up, HIGH ahead and back (the canopy) and the HIGH sides (sky only: its bubble
  canopy); RED 1 back (the X-wing's rear picture); in lockstep with the friend's digits, 796 hashes alike.
- The blue streak from the top of the A-wing's view to its sights (the user asked): not the host's shots (it
  stayed without any). Objects listed near the view's craft showed the camera's object DS:[CC8Ah] = the host's
  slot while the player was the friend's: the drawing leaves the camera's object out, not the player's, so the
  friend's own craft was drawn from inside (the streak) and the host's left out. 2ac1:0004 makes the camera
  the player's only when its object has died (2ac1:0013); the per-pilot copies had the host's. pc.c
  `xw_be_camera` makes it the friend's in their pass and view.
- Watching (the AI flies the friend's craft, without WC_FLY_IN or with WC_NET_WATCH), a captured cockpit had
  bands of garbage: the capture copy drew the laser lights from the AI's fire-link 0s (xview_hook now acts
  there too), and the view's copy now starts from a pilot copy of its own (`xwatch_pilot`, as at a takeover:
  `xw_fresh_pilot`, no target, lasers ...). Then its clock stayed at the capture's time: the cockpit's
  instruments are elements drawn only when their state differs from the one last drawn (49c5:0068, a word an
  element at DS:E386h, 75 elements from the layout at E1C4h, 6 bytes each; the target's status at E3F8h is one),
  partly the game's, partly the capture's there; a view's copy with a captured cockpit sets them all to FFFFh
  and draws every instrument afresh. Checked: BLUE 7 watched and flown, no streak, no garbage, the clock the
  host's; lockstep 796 (mixed) and 824 (same type) hashes alike.
- The friend's view runs ahead (the user's wish: hide the input delay). Their input is carried out WC_NET_DELAY
  blocks later on both PCs (100 ms), so a view of the game as it is answered their stick that late. The view's
  copy now forks before their pass in the frame and runs on frame by frame until the delay has passed (net.c
  `net_ahead_ns`), each frame with their input as the game will take it then: `net_ahead_input` gives the
  block's stick, buttons and throttle and the blocks' mouse motion and first key, from the blocks they sent
  and, past those, what they hold now (`net_ahead_prepare`, which now also keeps X-Wing's pending keys, mouse
  sums, throttle and shift flags as they were). The game's own input routine takes it: cli.ts hooks
  1bf1:000e (782d1e), where pc.c `xview_input_hook` puts it into the routine's sources, so it works even when
  the host has no joystick. Watching (the AI flies it) and without WC_NET the copy still shows one frame;
  WC_VIEW_NOW=1 turns running ahead off (tests). Checked headless in lockstep (Tour I, RED 1): the stick moved
  at tick 222000, the game turns from 222041 (the delay); the view forked at 222031 already showed the state of
  222076, heading 22B6 where the game later had 22B9. A copy runs ~9.5 ms (p90 12 ms) of real time.
- No effect on the game without WC_NET (the user's demand): xfly_hook returns at once without WC_NET and
  WC_NET_CRAFT, the other hooks act only in forked copies, the net capture functions pass everything through,
  `net_localtime` is localtime_r, dos.c's and ems.c's additions run only in copies. Checked on 2026-12-02 by
  building the runtime of 5a5e5b8 (before any of it) in a git worktree against the same generated code with
  the wc_hook lines stripped (the generator changed only for hooks; copy out/recomp, out/manifests and
  out/loaded, link third_party/, build after out/loaded is there or the driver list is empty): the tod route
  (to 340100), B-wing mission 3 with WC_INVINCIBLE=1 and throttle moves (to 304800) and the Proving Ground
  with its film gave the same instruction counts, video writes, 1 MB memory dumps, pictures and DOS output.
- Not yet: the flight recorder records only the host's input (the friend's craft would fly straight in the
  film).

## Mouse (runtime/mouse.c, host_sdl.c)

- The menus use the pointer's position (AX=3, AX=4 to place it); flight steers by its movement: each
  frame section 22 reads the motion counters (AX=0Bh, 799081, called from 783230) into DS:C2A8h/C2B0h,
  clamped to +-BFh/+-7Fh, as that frame's turn. The counters were the clamped pointer's movement, so at
  the top edge further movement counted nothing ("I can move the X-wing up once, never again"); in a
  window the Mac's pointer also leaves the window. Now the counters count the movement itself, and the
  window captures the mouse (SDL relative mode, the Mac pointer hidden) while the game has read them in
  the last 0.3 s (`pc_mouse_wants_motion`), as in full screen. Mouse speed: Cmd+Left/Right.
- WC_KEYS `~dx.dy` moves the mouse by dx, dy (as captured); `@x.y` places it.

## Pitfalls running it

- Headless runs read keys from the terminal: in a shell loop or the background, give stdin
  `</dev/null`, or the process stops at once (no screenshot, nothing printed).
- zsh: `WC_KEYS=$t:quit` is `$t` with the `:q` modifier; write `"${t}:quit"`.
- discover's first round runs the existing binary: `npm run build` after runtime changes.
- Pilot files (`*.PLT`, 1706 bytes): byte 2 is the status, 0 alive, 1 captured, 2 killed ("(Captured)",
  "(Killed)" in the registration; 3 showed the next string, "register.lfd"). Checked headless by
  setting it in copies of a pilot. `play` backs the pilots up before each start (cli.ts `backupPilots`,
  into `backups/<local date-time>/` beside the game folder), skipping any identical to a backup already
  there. Before that it revives every pilot killed or captured: the newest backup in which it is alive goes
  back (the user's wish; the top aces' killed files differed from it only in the status and byte 1704, +1;
  NEMESIS's also in that last flight's results). So a pilot comes back at the next start of `play`, not
  while the game runs.
  The user wants no copies of the killed files kept and no duplicate backups.
- Never rewrite entries.txt or drivers.txt by opening them for writing before reading them (that wiped
  them once and discover renumbered the drivers).

## State

- Headless (instruction clock, 20000 instructions/ms): through the startup, sound init, the intro
  (crawl, the Imperial officers, the fleet, Admiral Ackbar) and the credits by ~tick 80000 (ticks are the
  291 Hz timer iMUSE programs), to "Special Thanks to George Lucas" at ~104000. Space skips a scene
  (`3000:+space,3010:-space`, every 2000 ticks); Esc in the intro opens the Options dialog (its OK at
  @112.171 with WC_MOUSE=1 resumes the intro), with the mouse pointer drawn.
- After the intro (fixed): a section's segment list held a segment (3B18h) that came from the resident
  program's far pointers into another section at the same address; WcRecomp took code of section 18 to
  be in it, so its calls pushed return offsets relative to it, `__chkstk` returned into the middle of an
  instruction, the stack went out of balance and the game freed garbage (the divide error in the pool
  allocator, or a hang). A section's segments now come from its own relocations only (cli.ts
  `codeSegments`). With WC_TIME fixed the run now reaches the joystick calibration after the intro (~tick
  130000) without errors. Debug aids added: `WC_TRACE_AT=n` (instruction trace from the n-th instruction),
  BP in the trace, WC_DUMP on CPU failures, WC_WATCH also reports DOS reads over the address.
- Joystick: with the emulated stick (always present) the game asks for a calibration after the intro:
  centre, top/left, bottom/right, then centre again (a 4th press: section 0, 21ca:0166; it isn't
  starting over). It measures by counting reads like Wing Commander (10e5:0269), so joystick.c fits.
  Headless: `132000:+j1,132100:-j1,133000:%-100.-100,133500:+j1,133600:-j1,134500:%100.100,135000:+j1,
  135100:-j1,136000:%0.0,136500:+j1,136600:-j1` reaches the pilot registration (C-3PO) by 141000.
  `WC_JOYSTICK=0` (none) skips the calibration.
- Headless from the registration room (WC_MOUSE=1, after the calibration keys): NEMESIS `141000:@125.97`
  + a click; the door on the left `143000:@15.60` + a click is the concourse; there `@20.60` the shuttle
  to the Proving Ground (R2-D2's room; Enter only pages the screen), `@240.70` the Tour of Duty desk,
  `@70.120` the tech room, `@210.110` the film room, `@290.170` back to registration. In the Proving
  Ground room the door on the right `170000:@290.60` + a click launches: the X-wing cockpit at the first
  gate by ~178000, no missing code to 215000. (Enter and the officer don't leave registration; a click
  lasts 30 ticks in these scripts.) `180000:+backspace,180030:-backspace` is full throttle (speed 100),
  `186000:%30.0,190000:%0.0` turns with the stick: flown to 220000 without missing code.
- Sound: GOG's configuration (FM4.MDR OPL3 music, SB16.WDR digital), WC_MT32 (ROLAND.MDR) and WC_GM
  (GMIDI.MDR) all run the route to the cockpit headless without missing code (see "Sound").
- A Proving Ground round headless (scratch copy of the test folder, WC_MOUSE=1): the route to the cockpit,
  then throttle, stick moves with the button, Space, the left button, and the keys t y r u i o a s d f g w
  x c m 1-0 [ ] = - tab f1-f10 p p 300 ticks apart, then H (abort): "view your flight recorder film
  (Y/N)?" by ~209900, N at 210000, the hangar, the debriefing by ~224900 (Enter does nothing there), the
  door at 270,100 back to the Proving Ground room: no missing code left. One of v/b/n opens the camera view.
- Also without missing code now: Y (the flight recorder: Play/Rew/Adv and clicks in the picture; Esc
  leaves it), the camera keys v/b/n (Esc back), the Y-wing, A-wing and B-wing (the right arrow by the
  ship's name at 192,165, clicked from 170000; the room comes at ~169000), and the clock running out after
  8 minutes (straight ahead, and weaving at random with fire: the debriefing). Scripts: scratchpad-style
  generators of WC_KEYS, see the session notes; random flying never passed or missed a gate.
- Tour of Duty, mission 1 (headless, WC_MOUSE=1): the briefing by ~184000 (Rewind/Stop/Play at
  110/155/200,155, pages at 105/210,187); the door on the right `186000:@305.120` + a click: the pilot
  assignment (flight groups at 87/232,99, roster pages 87/232,187); the hangar on the right `197000:
  @290.100` + a click launches, the cockpit by ~206000. Four minutes of weaving, firing, targeting and
  weapon keys; Esc: the in-flight options (every toggle twice, the pages, Return to Simulator at 80,185;
  Exit to DOS at 230,185 ends the program with DOS 4Ch, errorlevel 3); alt-E ejects: "The Mission was a
  Failure!" debriefing, its door (270,100) back to the briefing. No missing code left on these paths.
  Alt-Q does nothing.
- `tools/route.ts` prints the WC_KEYS of these routes (concourse, proving [ship] [film], timeout, tod,
  exit, historical <category> <mission>), each starting like a first start (calibration, a new pilot
  ROUTER typed in registration, its door); `tools/sweep.ts route...` runs discover along them, each in a
  fresh copy of the game folder (`historical:all`: 5 categories x 6 missions). After a generator change,
  sweeping the routes shows whether anything went missing. Timings are for the instruction clock.
  `historical:all tod` (31 routes, ~2 hours) found nothing new on 2026-11-21: every historical mission
  flew, ended and returned to the room (B-wing 6, the Death Star run, ends early: the ship crashes).
- Historical combat: in the concourse `146000:@160.50` + a click ("Arriving at the hidden Rebel Combat
  Training Facilities"), the room by ~175000 (category arrows at 110/212,161, mission at 110/212,185;
  left door 15,120 back to the concourse). Its right door (305,120) is the briefing (Dodonna), then as in
  the Tour of Duty: right door, pilot assignment, hangar 290,100, cockpit by ~203000. Scripted: the
  categories Bonus, then four more (X-, Y-, A-, B-wing missions), bonus missions 1, 4 and 6, a minute of
  combat flight each, eject, debriefing, its door back to the room: no missing code left.
- Generator: a seed counted as "recompiled" when Ghidra had an instruction there in any function, even
  an ancestor section's that runs on into this section's code and isn't emitted here: section 5's
  34171e (an epilogue its own function never reached) was dropped every round. Only emitted functions count.
- Not tried yet: passing or missing gates, hitting targets, dying, winning a mission, later missions.

## Conventions

- As in wc-decomp: TypeScript run directly by Node (>= 23.6), ESM, `npm run typecheck`; Java Ghidra
  scripts in `ghidra_scripts/`; C11 runtime in `runtime/`, tab-indented, short comments.
- Environment variables keep wc-decomp's `WC_` names (WC_KEYS, WC_TRACE, WC_SCREENSHOT, ...).
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Don't push.
  Test in a copy of the game folder (the game writes its config and pilots there).
