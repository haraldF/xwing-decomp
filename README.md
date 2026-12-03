# xwing-decomp

Statically recompiles LucasArts' **X-Wing** (the Collector's CD, 1994: `BWING.EXE`, X-Wing with the
Imperial Pursuit and B-Wing expansions on the TIE Fighter-style engine) to C with Ghidra, driven
from TypeScript, and builds it into a native macOS program with an emulated PC around it.

It grew out of [wc-decomp](https://github.com/haraldF/wc-decomp) (Wing Commander I/II, Privateer), whose generator and PC
emulation it reuses: `runtime/` (DOS, BIOS, timer, keyboard, mouse, joystick, VGA, EMS, AdLib,
MT-32, Sound Blaster, the SDL3 window) and `ghidra_scripts/WcRecomp.java`.

## Additions

* `CMD+I` makes you and your other flight groups invincible.
* The HUD shows the shield percentage
* Experimental two-player mode: a friend flies one of your wingmen over the network (see below).

## Building it yourself

This repository contains no game files and nothing derived from them: you need your own copy of the
game, GOG's release ("STAR WARS: X-Wing Collector's CD (1994)"). Everything is worked out on its
`BWING.EXE`, SHA-256 `698ffe66c41cab6dfbf1b6e316eb337754a8fa52bbe2f8a913a7a3f550a136ae`; other
releases are refused.

Prerequisites (Homebrew):

```bash
brew install node ghidra cmake ninja sdl3 sevenzip   # Node 23.6 or later; Ghidra 12.2 brings its JDK
git submodule update --init                          # Nuked-OPL3 and munt, for AdLib and MT-32 sound
npm ci
```

GOG ships the game for the Mac as a DOSBox package. Unpack it and turn its CD image (`game.gog`,
raw 2352-byte sectors) into a folder, by default `../game-xwing/game`:

```bash
pkgutil --expand-full star_wars___x_wing_collector_s_cd__1994__enUS_1_0_34021.pkg xwing
```

```bash
python3 -c "import sys; f=open(sys.argv[1],'rb'); o=open('cd.iso','wb'); [o.write(s[16:2064]) for s in iter(lambda: f.read(2352), b'') if len(s)==2352]" xwing/package.pkg/Scripts/payload/Contents/Resources/game/game.gog
```

```bash
mkdir game && (cd game && 7z x ../cd.iso) && cp xwing/package.pkg/Scripts/payload/Contents/Resources/game/{LANDRU.CFG,SETMUSE.INI} game/
```

Then (with `-- --exe path/to/BWING.EXE` for another folder):

```bash
npm run decompile    # read the overlays, analyze BWING.EXE and its 28 overlay sections with Ghidra (~1 min)
npm run recomp       # generate C from them (out/recomp/) and build out/bin/xwing
npm run discover     # run it headless; code reached only through pointers is added to entries.txt,
                     # sound drivers the game loads are captured and recompiled
out/bin/xwing ../game-xwing/game
```

The game writes into its folder (its options and pilots): test in a copy.

`npm run play` starts the game in a window (recompiling and starting it again when it reaches code that
wasn't recompiled). Before each start it copies the pilots (`*.PLT`) into `backups/<date-time>/` next to
the game folder (`../game-xwing/backups/`), except pilots killed in action and those unchanged since
their last backup. To restore one, copy it back while the game isn't running.

## Two players (experimental)

X-Wing is a single-player game; here a friend can fly another craft of the mission over the network. Both
Macs run the whole game in lockstep and only the players' input travels (UDP), so both need the same game
files and the same pilots (the connection is refused otherwise; copy the host's `*.PLT` over). The host
plays as usual and goes through the menus; the friend sees and hears the host's game until the flight
starts, then flies the craft they named, in its cockpit, and the AI leaves it alone.

```bash
WC_NET=host:47000 npm run play
```

```bash
WC_NET=join:<the host's address>:47000 WC_NET_CRAFT="Red 1" npm run play
```

The craft is named as the targeting computer names it: the flight group, then the craft's number when the
group has more than one (in the Tour of Duty's first mission you are RED 2, your wingman RED 1). The friend
flies with their stick, mouse, throttle lever and the craft's own keys (throttle, weapons and fire link,
targeting, shields, power), looks around with the digit keys and switches the cockpit off with `.`; keys
that act on the whole game (Esc, eject, the map, orders to wingmen) are left to the host. A craft of
another type than the host's gets its own cockpit. If the friend's craft is destroyed they watch the
host's game again.

* `WC_NET_DELAY=n`: input delay in blocks of 1/30 s (default 3). The friend's view runs ahead of it, so
  their own craft answers at once; raise it for a connection over the internet.
* `WC_NET_MUTE=1`: no sound from this side (two windows on one Mac). `WC_NET_LOG=1`: checks that both games
  are still the same, every second.
* Two windows on one Mac work too: the friend needs a game folder of their own (a copy, e.g.
  `../game-xwing/friend`), `WC_NET=join:127.0.0.1:47000` and `npm run play -- --exe ../game-xwing/friend/BWING.EXE`.

Not tried much yet: tested headless on one Mac, not yet over a real network. Over the internet the host's
UDP port must be reachable (port forwarding). A friend can't join a game already running, and the flight
recorder's film shows only the host's flying. Without `WC_NET` none of this changes the game.

## How it works

`BWING.EXE` is a 16-bit real-mode Microsoft C 7 program. Most of its code is in .RTLink/Plus
overlay sections in `BFRONT.OVL` (menus, briefings) and `BFLIGHT.OVL` (flight), loaded at fixed
addresses in an area of the program's memory, several sections sharing an address.

1. `src/xwing.ts` reads the overlay manager's table of sections in `BWING.EXE` and its thunks (the
   stubs through which calls reach a section), and writes one program per section for analysis: the
   EXE's image with that section and its ancestors in place (`out/sections/Snn.EXE`), plus a manifest
   for each (`out/manifests/`).
2. Ghidra analyses `BWING.EXE` and every section program (`WcSetup.java` takes the rest of the overlay
   area out of memory and seeds the section's thunk targets; `WcSwitches.java` recovers Microsoft C's
   switch tables).
3. `WcRecomp.java` turns every instruction's p-code into C on an emulated 8086: the resident program at
   its own addresses, each section at virtual code addresses of its own (0x200000 + 0x40000 per
   section). At runtime the game's own overlay manager loads the sections, as on DOS, and the runtime
   runs the recompiled section that the manager's table says is loaded there.
4. The iMUSE sound engine and drivers (`IMUSE.ENG`, `*.MDR`, `*.WDR`) are loaded by the game at runtime
   (DOS "load overlay"); `discover` captures them from memory and recompiles them like wc-decomp's drivers.

Music: GOG's setup is FM (OPL3) music and Sound Blaster 16 effects. `WC_MT32=folder` (Roland MT-32 ROM
images, played by munt) or `WC_GM=1` (General MIDI through the Mac's built-in synthesizer; `WC_GM=file.sf2`
for a SoundFont of your own) switch the music to those; SETMUSE.INI stays as it is.

To find code before the game stops for it in play: `node tools/sweep.ts historical:all tod proving:0`
runs discover along scripted routes (`tools/route.ts`) in copies of the game folder.

`out/bin/xwing` takes wc-decomp's environment variables: `WC_HEADLESS=1`, `WC_KEYS=tick:key,...`,
`WC_TRACE=1` (DOS calls), `WC_SCREENSHOT=file` (`tools/screenshot.py file out.png`), `WC_CYCLES`, ...

## License

BSD 2-Clause (`LICENSE`), for this repository's code. Nuked-OPL3 (LGPL 2.1) and munt (LGPL 2.1+) are
submodules in `third_party/`. X-Wing itself is not included and remains its owners' property.
