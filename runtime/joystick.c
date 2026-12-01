/* The game port (201h) with joystick A, fed from the host's game controller. On a PC, writing the
 * port starts four one-shots whose time depends on each axis' resistance; a bit reads 1 until its
 * one-shot ends. Wing Commander measures an axis by counting how many of N reads find its bit
 * still 1 (FUN_198a_007c), finds N itself at startup by raising it until the centred stick fits
 * (FUN_1943_0003), and takes the centre from there. So here an axis bit stays 1 for a number of
 * reads, not a time: the centre is CENTRE reads, full deflection RANGE more or fewer, whatever the
 * CPU speed. Joystick B is absent (its bits never fall), the buttons read 0 while pressed.
 * Privateer measures the same way but keeps its calibration in JOYA.DAT (GOG's: 0 to 80h, centre
 * 40h): wc_program.stick is the centre, a program's own (64 there; the range is 15/16 of it).
 * The stick is there when the window had a joystick or controller at the game's first look (headless
 * always), centred and still unless a controller moves it: the game only acts on a stick that is off
 * centre or a button that changes, and it detects the stick once, at startup. WC_JOYSTICK=0: no
 * joystick, =1: always one (a controller plugged in later then works too).
 * A twist (roll) has no place on the game port: in flight, it sets the roll rate (like the Ins and
 * Del keys, -9..9) right where the game turns its rates into turning speeds (wc_hook). */
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "host.h"
#include "net.h"
#include "wc_rt.h"

enum { CENTRE = 256, RANGE = 240 };

static _Atomic int stick_x, stick_y, stick_roll, stick_buttons; /* -1000..1000, bit 0/1: buttons 1/2 */
static int present = -1;
static int reads, left_x, left_y; /* reads since the last write; one-shot lengths in reads */
static int rolling; /* the twist set the roll rate last time */

static int clamp(int v)
{
	return v < -1000 ? -1000 : v > 1000 ? 1000 : v;
}

void pc_joystick(int x, int y, int roll, int buttons)
{
	if (net_capture_joystick(x, y, roll, buttons)) return;
	atomic_store(&stick_x, clamp(x));
	atomic_store(&stick_y, clamp(y));
	atomic_store(&stick_roll, clamp(roll));
	atomic_store(&stick_buttons, buttons);
}

/* The friend's view (pc.c): the commander's stick stays out of it. */
void joystick_view_reset(void)
{
	atomic_store(&stick_x, 0);
	atomic_store(&stick_y, 0);
	atomic_store(&stick_roll, 0);
	atomic_store(&stick_buttons, 0);
}

/* X-Wing's friend view (pc.c): their stick (-1000..1000) and buttons, not the host's. */
void joystick_view_set(int x, int y, int buttons)
{
	atomic_store(&stick_x, clamp(x));
	atomic_store(&stick_y, clamp(y));
	atomic_store(&stick_roll, 0);
	atomic_store(&stick_buttons, buttons);
}

/* Decided when the game first reads the port: WC_JOYSTICK=0 none, =1 always; otherwise when the host
 * has a joystick or controller then (headless: always, for WC_KEYS). X-Wing asks for a calibration after
 * the intro whenever a stick is there, so without one the emulated stick stays away. */
static int is_present(void)
{
	if (present < 0) {
		const char *e = getenv("WC_JOYSTICK");
		present = e && *e ? strcmp(e, "0") != 0 : host_has_joystick();
		if (wc_trace) fprintf(stderr, "wc: joystick: %s\n", present ? "there" : "none");
	}
	return present;
}

int joystick_present(void)
{
	return is_present();
}

/* With a friend, the host's decision (net.c). */
void joystick_set_present(int on)
{
	present = on;
}

void joystick_out(void)
{
	reads = 0;
	int centre = wc_program.stick ? wc_program.stick : CENTRE, range = centre * RANGE / CENTRE;
	left_x = centre + atomic_load(&stick_x) * range / 1000;
	left_y = centre + atomic_load(&stick_y) * range / 1000;
}

uint8_t joystick_in(void)
{
	if (!is_present()) return 0xff; /* axes never time out, buttons up */
	uint8_t v = 0xfc; /* joystick B's axes and buttons: absent */
	if (reads < left_x) v |= 1;
	if (reads < left_y) v |= 2;
	if (reads < 0x7fff) reads++;
	int b = atomic_load(&stick_buttons);
	if (b & 1) v &= (uint8_t)~0x10;
	if (b & 2) v &= (uint8_t)~0x20;
	return v;
}

/* In flight, before the rates become turning speeds: a twisted stick sets the roll rate at DS:var,
 * 1..9 either way (any twist rolls); untwisting stops the roll once, the keys roll as before. */
void joystick_roll(uint16_t var)
{
	int r = atomic_load(&stick_roll);
	if (!is_present() || (!r && !rolling)) return;
	rolling = r != 0;
	int rate = r > 0 ? (r * 9 + 999) / 1000 : -((-r * 9 + 999) / 1000);
	mwr(lin(rd(R_DS, 2), var), 2, (uint16_t)rate);
}

/* X-Wing's throttle from a flight stick's throttle axis (pc_throttle, 0..1000; -1: none). In flight
 * (section 22, BFLIGHT.OVL's root) the player's craft is at DGROUP:[BFAEh]; its engines' throttles are
 * the words at +7Ch, one per engine (DGROUP:[BFB6h] of them), 0 (stop) to FFFFh (full): the keys \, [, ]
 * and Backspace write 0, 5555h, AAAAh, FFFFh there (section 22, 2ac1:0eec and on), - and = take from and
 * add to them (2c1b:047a). Called once a frame in flight (the mouse's motion counters, mouse.c): the axis
 * sets the throttle during a flight's first second (a new flight, or back from a pause) and whenever it
 * moves; the keys work in between. */
enum { FLIGHT_SECTION = 22, DGROUP = 0x3f1c, PLAYER_CRAFT = 0xbfae, ENGINES = 0xbfb6, THROTTLES = 0x7c,
	NEW_FLIGHT_TICKS = 300 /* ~1 s of the 291 Hz timer */, THROTTLE_MOVED = 8 };

static _Atomic int throttle_level = -1;

void pc_throttle(int level)
{
	if (net_capture_throttle(level)) return;
	atomic_store(&throttle_level, level < 0 ? -1 : level > 1000 ? 1000 : level);
}

uint64_t pc_ticks(void);

void joystick_throttle(void)
{
	static int applied = -1;
	static uint64_t last_frame, flight_from;
	int t = atomic_load(&throttle_level);
	if (t < 0 || !wc_section_loaded(FLIGHT_SECTION)) return;
	uint32_t ds = (uint32_t)(wc_reloc + 0x1000 + DGROUP) * 16;
	uint16_t craft = (uint16_t)mrd(ds + PLAYER_CRAFT, 2);
	uint8_t engines = M[ds + ENGINES];
	if (!craft || !engines || engines > 4) return;
	uint64_t now = pc_ticks();
	if (now - last_frame > NEW_FLIGHT_TICKS) flight_from = now;
	last_frame = now;
	if (now - flight_from > NEW_FLIGHT_TICKS && abs(t - applied) < THROTTLE_MOVED) return;
	if (wc_trace && t != applied) fprintf(stderr, "wc: throttle %d/1000 on %u engines\n", t, engines);
	applied = t;
	for (unsigned i = 0; i < engines; i++) mwr(ds + craft + THROTTLES + 2 * i, 2, (uint16_t)(t * 0xffff / 1000));
}

/* How many presses of S (X-Wing's shield key) make the shields even: it cycles the player's craft+BBh,
 * 0 full forward, 1 even, 2 full aft, and choosing even splits the front and rear shields' total. So 3
 * when they are even already (split again), 0 outside a flight or in a craft without shields (craft+9Bh
 * bit 0 clear: the key does nothing there). Found by watching craft+BBh as S was pressed (2ac1:11a0). */
enum { SHIELDS_CAPABLE = 0x9b, SHIELD_SETTING = 0xbb, SHIELDS_EVEN = 1 };

int joystick_shield_taps(void)
{
	if (!wc_section_loaded(FLIGHT_SECTION)) return 0;
	uint32_t ds = (uint32_t)(wc_reloc + 0x1000 + DGROUP) * 16;
	uint16_t craft = (uint16_t)mrd(ds + PLAYER_CRAFT, 2);
	if (!craft || !(M[ds + craft + SHIELDS_CAPABLE] & 1)) return 0;
	uint8_t setting = M[ds + craft + SHIELD_SETTING];
	if (setting > 2) return 0;
	return setting == SHIELDS_EVEN ? 3 : (SHIELDS_EVEN - setting + 3) % 3;
}

/* Invincibility (WC_INVINCIBLE=1, Cmd+I in the window), for the player and friendly starfighters. In flight the
 * craft are 28 records of 170h bytes at DGROUP:7046h, one per slot of the object table at DGROUP:9886h
 * (54h bytes, +2 the craft type plus one, 0: free; slots 0-27 are craft, the class ranges at DGROUP:2602h);
 * the player's is DGROUP:[BFAEh], slot [BFB0h] (section 22, 2722:1492). A craft's +0 is its type, +5 its
 * flight group (the mission's, [D9F8h] when it is created, 2722:1588). Protected besides the player: every
 * live starfighter of the player's side (the user's wish, first only the wingmen, then the escorts too):
 * object +1 is the class (0 starfighters, X/Y/A/B-wings and TIEs; 3 transports, containers; 4 the
 * frigate), +31h the side (0 Rebel, 1 Imperial). A hit (section 22, 1e65:1cb0) comes off the shield of the side hit
 * (craft+B6h front, +B8h rear) while that is larger than the damage; the rest goes to the hull's damage
 * (+94h; destroyed at the hull's strength, +96h), and may knock out a system (a bit of +9Ah or +9Bh
 * cleared). So once a frame in flight their shields are topped up to their type's full charge (the type
 * table at segment DGROUP:[6AFAh], E0h bytes per type: +D02h front, +D04h rear; 2500 each in an X-wing,
 * whose hull is 700): the player's each side, another's in total (the AI keeps it all in front, X-wing
 * 5000/0); the hull's damage at 0 and the systems as they were when first seen (switched on later, it
 * repairs them). A single hit can be larger than a shield (damage up to 7FFCh), and the hull is checked
 * right after it: the hull's strength is FFFFh meanwhile (put back when switched off). */
enum { CRAFT_SLOTS = 28, CRAFTS = 0x7046, CRAFT_SIZE = 0x170, OBJECTS = 0x9886, OBJECT_SIZE = 0x54,
	OBJECT_TYPE = 2, OBJECT_CLASS = 1, OBJECT_SIDE = 0x31, STARFIGHTER = 0, CRAFT_TYPE = 0,
	CRAFT_TYPES = 0x6afa, TYPE_SIZE = 0xe0,
	TYPE_SHIELDS = 0xd02, HULL_DAMAGE = 0x94, HULL = 0x96, SYSTEMS = 0x9a, SHIELDS = 0xb6 };

static _Atomic int invincible = -1; /* -1: WC_INVINCIBLE not read yet */

int pc_invincible(int toggle)
{
	int on = atomic_load(&invincible);
	if (on < 0) {
		const char *e = getenv("WC_INVINCIBLE");
		on = e && *e && strcmp(e, "0");
	}
	if (toggle && net_capture_invincible()) toggle = 0; /* with a friend: when it is due on both PCs */
	if (toggle) {
		on = !on;
		fprintf(stderr, "wc: invincible %s (WC_INVINCIBLE)\n", on ? "on" : "off");
	}
	atomic_store(&invincible, on);
	return on;
}

/* A protected craft's hull strength (0: not raised) and its systems when first seen. */
static struct { uint16_t hull, systems; uint8_t seen; } slot_saved[CRAFT_SLOTS];

static void protect(uint32_t ds, unsigned slot, int player, int on)
{
	uint32_t craft = ds + CRAFTS + slot * CRAFT_SIZE;
	uint16_t strength = (uint16_t)mrd(craft + HULL, 2);
	if (!slot_saved[slot].seen) {
		slot_saved[slot].seen = 1;
		slot_saved[slot].systems = (uint16_t)mrd(craft + SYSTEMS, 2);
	}
	if (!on) {
		if (slot_saved[slot].hull && strength == 0xffff) mwr(craft + HULL, 2, slot_saved[slot].hull);
		return;
	}
	if (strength != 0xffff) {
		slot_saved[slot].hull = strength;
		mwr(craft + HULL, 2, 0xffff);
	}
	uint32_t type = (uint32_t)mrd(ds + CRAFT_TYPES, 2) * 16 + M[craft + CRAFT_TYPE] * TYPE_SIZE + TYPE_SHIELDS;
	int16_t full[2], now[2];
	for (int side = 0; side < 2; side++) {
		full[side] = (int16_t)mrd(type + 2 * side, 2);
		now[side] = (int16_t)mrd(craft + SHIELDS + 2 * side, 2);
	}
	if (player) {
		for (int side = 0; side < 2; side++)
			if (now[side] < full[side]) mwr(craft + SHIELDS + 2 * side, 2, (uint16_t)full[side]);
	} else if (now[0] + now[1] < full[0] + full[1]) {
		int front = full[0] + full[1] - (now[1] > 0 ? now[1] : 0);
		mwr(craft + SHIELDS, 2, (uint16_t)(front < 0x7fff ? front : 0x7fff));
	}
	if (mrd(craft + HULL_DAMAGE, 2)) mwr(craft + HULL_DAMAGE, 2, 0);
	uint16_t s = (uint16_t)mrd(craft + SYSTEMS, 2);
	if ((s | slot_saved[slot].systems) != s) mwr(craft + SYSTEMS, 2, s | slot_saved[slot].systems);
}

void joystick_invincible(void)
{
	static uint64_t last_frame;
	static uint16_t last_craft;
	if (!wc_section_loaded(FLIGHT_SECTION)) return;
	uint32_t ds = (uint32_t)(wc_reloc + 0x1000 + DGROUP) * 16;
	uint16_t craft = (uint16_t)mrd(ds + PLAYER_CRAFT, 2);
	if (craft < CRAFTS || (craft - CRAFTS) % CRAFT_SIZE || (craft - CRAFTS) / CRAFT_SIZE >= CRAFT_SLOTS) return;
	unsigned player = (unsigned)(craft - CRAFTS) / CRAFT_SIZE;
	uint64_t now = pc_ticks();
	if (now - last_frame > NEW_FLIGHT_TICKS || craft != last_craft) /* a new flight */
		memset(slot_saved, 0, sizeof slot_saved);
	last_frame = now;
	last_craft = craft;
	int on = pc_invincible(0);
	uint8_t side = M[ds + OBJECTS + player * OBJECT_SIZE + OBJECT_SIDE];
	for (unsigned slot = 0; slot < CRAFT_SLOTS; slot++) {
		uint32_t c = ds + CRAFTS + slot * CRAFT_SIZE;
		uint32_t o = ds + OBJECTS + slot * OBJECT_SIZE;
		int friend = M[o + OBJECT_TYPE] && M[o + OBJECT_CLASS] == STARFIGHTER && M[o + OBJECT_SIDE] == side;
		if (slot != player && !friend) {
			if (slot_saved[slot].seen) { /* gone (hyperspace, landed), or another craft in the slot */
				if (slot_saved[slot].hull && mrd(c + HULL, 2) == 0xffff) mwr(c + HULL, 2, slot_saved[slot].hull);
				memset(&slot_saved[slot], 0, sizeof slot_saved[slot]);
			}
			continue;
		}
		protect(ds, slot, slot == player, on);
	}
}

/* The targeting computer's status field shows the target's shields in percent ("SHD  76%") where it
 * would say OK (the user's wish; WC_TARGET_SHIELDS=0: as it is). Section 23 (48c0:0090) picks a status
 * index for the target, DGROUP:[BFB8h] (FFFFh: none), and redraws the field only when the index differs
 * from the last one drawn, DGROUP:[E3F8h]; it prints the index's 9-byte string from a table in section
 * 22's data, Ghidra's 47B8:0000 ("      OK", " STOPPED", "DISABLED", "CAPTURED", ..., "SHLDS DN",
 * "HULL DMG"). So once a frame the OK string becomes the target's shields (front and rear together, of
 * its type's full charge) and the field is redrawn when that changes. Craft without shields (TIEs) and
 * other objects keep OK. */
enum { TARGET = 0xbfb8, STATUS_DRAWN = 0xe3f8, STATUS_SEG = 0x47b8, STATUS_LEN = 9 };

void joystick_target_shields(void)
{
	static int on = -1;
	if (on < 0) {
		const char *e = getenv("WC_TARGET_SHIELDS");
		on = !e || strcmp(e, "0");
	}
	if (!on || !wc_section_loaded(FLIGHT_SECTION)) return;
	uint32_t ds = (uint32_t)(wc_reloc + 0x1000 + DGROUP) * 16;
	uint8_t *ok = M + (uint32_t)(wc_reloc + STATUS_SEG) * 16;
	if (memcmp(ok + STATUS_LEN, " STOPPED", STATUS_LEN)) return; /* not the table */
	char text[STATUS_LEN + 1] = "      OK";
	uint16_t target = (uint16_t)mrd(ds + TARGET, 2);
	if (target < CRAFT_SLOTS && M[ds + OBJECTS + target * OBJECT_SIZE + OBJECT_TYPE]) {
		uint32_t craft = ds + CRAFTS + target * CRAFT_SIZE;
		uint32_t type = (uint32_t)mrd(ds + CRAFT_TYPES, 2) * 16 + M[craft + CRAFT_TYPE] * TYPE_SIZE + TYPE_SHIELDS;
		int full = (int16_t)mrd(type, 2) + (int16_t)mrd(type + 2, 2), now = 0;
		for (int side = 0; side < 2; side++) {
			int s = (int16_t)mrd(craft + SHIELDS + 2 * side, 2);
			now += s > 0 ? s : 0;
		}
		if (full > 0) {
			int pct = now >= full ? 100 : now * 100 / full;
			if (!pct && now) pct = 1; /* not 0 while anything is left */
			snprintf(text, sizeof text, "SHD %3d%%", pct);
		}
	}
	if (memcmp(ok, text, STATUS_LEN)) {
		memcpy(ok, text, STATUS_LEN);
		if (!mrd(ds + STATUS_DRAWN, 2)) mwr(ds + STATUS_DRAWN, 2, 0xffff); /* OK is shown: draw it again */
	}
}
