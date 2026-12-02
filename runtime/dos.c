/* Software interrupts: a small DOS (INT 21h) on top of the host file system, plus BIOS stubs.
 * Anything not implemented stops the program with the function number, so the next piece of
 * work is obvious. */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "host.h"
#include "net.h"
#include "wc_rt.h"

void cpu_report(FILE *f);
int ems_enabled(void);

const char *wc_game_dir = ".";
uint16_t wc_psp_seg;

#define MAX_HANDLES 64
static int handles[MAX_HANDLES] = { 0, 1, 2, -1, -1 }; /* DOS handle -> host fd; 3 = AUX, 4 = PRN */
/* The host path of each open file and whether it was changed, for host_file_saved() on close. */
static char handle_path[MAX_HANDLES][1024];
static uint8_t handle_changed[MAX_HANDLES];
static uint8_t handle_device[MAX_HANDLES]; /* the EMS driver's device (EMMXXXX0) */
static uint32_t dta;
static char cwd[128]; /* current directory below the game folder, DOS style, no leading backslash */

static void init_handles(void)
{
	static int done;
	if (!done) {
		for (int i = 5; i < MAX_HANDLES; i++) {
			handles[i] = -1;
		}
		done = 1;
	}
}

static void fail_dos(int code)
{
	wr(R_AX, 2, code);
	set_cf(1);
}

static void ok(void)
{
	set_cf(0);
}

/* Read a NUL-terminated string at seg:off. */
static void get_string(uint64_t seg, uint64_t off, char *buf, size_t size)
{
	size_t i = 0;
	for (; i + 1 < size; i++) {
		buf[i] = (char)M[lin(seg, off + i)];
		if (!buf[i]) {
			break;
		}
	}
	buf[i] = 0;
}

/* Absolute DOS path (no drive, no leading backslash, no "." or "..") from a path relative to cwd. */
static void dos_absolute(const char *dos, char *out, size_t size)
{
	char joined[256];
	if (dos[0] && dos[1] == ':') {
		dos += 2;
	}
	if (dos[0] == '\\' || dos[0] == '/') {
		snprintf(joined, sizeof joined, "%s", dos);
	}
	else {
		snprintf(joined, sizeof joined, "%s\\%s", cwd, dos);
	}
	out[0] = 0;
	for (char *part = strtok(joined, "\\/"); part; part = strtok(NULL, "\\/")) {
		if (!strcmp(part, ".")) {
			continue;
		}
		if (!strcmp(part, "..")) {
			char *slash = strrchr(out, '\\');
			*(slash ? slash : out) = 0;
			continue;
		}
		size_t len = strlen(out);
		snprintf(out + len, size - len, "%s%s", len ? "\\" : "", part);
	}
}

/* DOS path -> host path under the game folder, matching each component case-insensitively. */
static void host_path(const char *rel, char *out, size_t size)
{
	char dos[256];
	dos_absolute(rel, dos, sizeof dos);
	snprintf(out, size, "%s", wc_game_dir);
	const char *p = dos;
	while (*p) {
		while (*p == '\\' || *p == '/') {
			p++;
		}
		const char *start = p;
		while (*p && *p != '\\' && *p != '/') {
			p++;
		}
		if (p == start) {
			break;
		}
		char part[256];
		snprintf(part, sizeof part, "%.*s", (int)(p - start), start);
		if (!strcmp(part, ".")) {
			continue;
		}
		DIR *d = opendir(out);
		struct dirent *e;
		if (d) {
			while ((e = readdir(d))) {
				if (!strcasecmp(e->d_name, part)) {
					snprintf(part, sizeof part, "%s", e->d_name);
					break;
				}
			}
			closedir(d);
		}
		size_t len = strlen(out);
		snprintf(out + len, size - len, "/%s", part);
	}
}

/* Whether the game folder has this file (a DOS path) */
int dos_file_exists(const char *dos)
{
	char path[1024];
	host_path(dos, path, sizeof path);
	return !access(path, R_OK);
}

static int dos_error(void)
{
	switch (errno) {
	case ENOENT: return 2;
	case ENOTDIR: return 3;
	case EMFILE: return 4;
	case EACCES: case EPERM: return 5;
	default: return 0x1f;
	}
}

static int new_handle(int fd)
{
	init_handles();
	for (int i = 5; i < MAX_HANDLES; i++) {
		if (handles[i] < 0) {
			handles[i] = fd;
			return i;
		}
	}
	close(fd);
	return -1;
}

static int host_fd(uint64_t h)
{
	init_handles();
	return h < MAX_HANDLES ? handles[h] : -1;
}

/* Privateer's SOUND.CFG is "music effects", then a line "port irq dma -1" for each card. Music 1 is
 * the Roland MT-32, 2 the AdLib, 3 General MIDI (GOG's, which its DOSBox sends to the host's
 * synthesizer), all but the AdLib at 330h (816). There is no General MIDI synth here, and GOG's data
 * has no MT-32 music (COMBAT.ROL...; only .ADL and .GEN): without WC_MT32 (which takes the MIDI as it
 * is) the game reads the AdLib at 388h (904; it refuses the AdLib at 330h). The file stays as it is.
 * Returns an unlinked copy to read, or -1 for the file itself. */
static int sound_cfg(const char *dos, const char *path, int flags)
{
	const char *base = strrchr(dos, '\\') ? strrchr(dos, '\\') + 1 : strchr(dos, ':') ? strchr(dos, ':') + 1 : dos;
	if (strcmp(wc_program.exe, "PRCD.EXE") || strcasecmp(base, "SOUND.CFG") || (flags & O_ACCMODE) != O_RDONLY) {
		return -1;
	}
	FILE *f = fopen(path, "rb");
	if (!f) return -1;
	char text[2048];
	size_t n = fread(text, 1, sizeof text - 1, f);
	fclose(f);
	text[n] = 0;
	int music, effects, used;
	if (sscanf(text, "%d %d%n", &music, &effects, &used) != 2 || (music != 1 && music != 3)) {
		return -1;
	}
	if (getenv("WC_MT32")) return -1;
	char *line2 = strchr(text, '\n'), *rest = line2 ? strchr(line2 + 1, '\n') : NULL;
	int port, more;
	if (!rest || sscanf(line2 + 1, "%d%n", &port, &more) != 1) return -1;
	static int told;
	if (!told++) {
		fprintf(stderr, "wc: SOUND.CFG's music %d read as 2, the AdLib: no %s here (WC_MT32 for the MT-32)\n",
			music, music == 3 ? "General MIDI synthesizer" : "MT-32");
	}
	char out[2200];
	int len = snprintf(out, sizeof out, "2 %d%.*s\n904%s", effects, (int)(line2 - text - used), text + used,
		line2 + 1 + more);
	char tmp[] = "/tmp/wc-sound-XXXXXX";
	int fd = mkstemp(tmp);
	if (fd < 0) return -1;
	unlink(tmp);
	if (len >= (int)sizeof out || write(fd, out, len) != len || lseek(fd, 0, SEEK_SET) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* X-Wing's SETMUSE.INI begins with the music driver's file name (14 bytes): with WC_MT32 the game reads
 * ROLAND.MDR there, with WC_GM GMIDI.MDR, and 330h in its record, the wave driver and the rest as they
 * are. The file stays as it is. Returns an unlinked copy to read, or -1 for the file itself. */
int mt32_active(void);
int gm_active(void);
void sb_configure(int irq, int dma, int hdma);

static int setmuse_ini(const char *dos, const char *path, int flags)
{
	const char *base = strrchr(dos, '\\') ? strrchr(dos, '\\') + 1 : strchr(dos, ':') ? strchr(dos, ':') + 1 : dos;
	if (strcmp(wc_program.exe, "BWING.EXE") || strcasecmp(base, "SETMUSE.INI") || (flags & O_ACCMODE) != O_RDONLY) {
		return -1;
	}
	FILE *f = fopen(path, "rb");
	if (!f) return -1;
	char data[4096];
	size_t n = fread(data, 1, sizeof data, f);
	fclose(f);
	if (n < 28) return -1;
	/* the wave driver's record (name, then port, IRQ, DMA, ..., high DMA words): the Sound Blaster takes
	 * its IRQ and DMA channels (GOG's SB16.WDR: 7, 1, 5; an SBCLONE.WDR at IRQ 5 got no interrupts at 7,
	 * its sounds never ended and the registration room's door never opened) */
	char wave[15] = { 0 };
	memcpy(wave, data + 14, 14);
	for (size_t i = 28; wave[0] && i + 30 <= n; i++) {
		if (!strcasecmp(data + i, wave) && (i == 28 || data[i - 1] != '.')) {
			const uint8_t *w = (const uint8_t *)data + i + 14;
			int irq = w[2] | w[3] << 8, dma = w[4] | w[5] << 8, hdma = w[10] | w[11] << 8;
			if (irq != 0xffff) sb_configure(irq, dma, hdma == 0xffff ? -1 : hdma);
			break;
		}
	}
	const char *music = mt32_active() ? "ROLAND.MDR" : gm_active() ? "GMIDI.MDR" : NULL; /* WC_MT32, WC_GM */
	if (!music) return -1;
	memset(data, 0, 14);
	memcpy(data, music, strlen(music));
	/* its record: the name (14 bytes), then port, IRQ, DMA... words, FFFFh where SETMUSE didn't set them
	 * (GOG's): the driver then talked to ports FFFFh/0000h and waited for them with interrupts off */
	for (size_t i = 28; i + 16 <= n; i++) {
		if (!memcmp(data + i, music, strlen(music) + 1)) {
			if ((uint8_t)data[i + 14] == 0xff && (uint8_t)data[i + 15] == 0xff) {
				data[i + 14] = 0x30;
				data[i + 15] = 0x03;
			}
			break;
		}
	}
	char tmp[] = "/tmp/wc-setmuse-XXXXXX";
	int fd = mkstemp(tmp);
	if (fd < 0) return -1;
	unlink(tmp);
	if (write(fd, data, n) != (ssize_t)n || lseek(fd, 0, SEEK_SET) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* Missions changed as the user wished (WC_MISSION_PATCHES=0: none). An .XWI file (X-Wing's mission, the
 * format of MikeG621/Platform's Mission_XWING95.txt) has a header of CEh bytes, then 94h bytes per flight
 * group: the name at +0, the craft type at +32h, and its points from +48h, seven X, then seven Y, Z and
 * whether each is used (start 1, waypoints 1-3, starts 2 and 3, hyperspace; 160 = 1 km). A flight group
 * with several start points arrives at one picked at random.
 * MAX19.XWI, Tour III mission 10 ("Guard Vital Supply Depot"): the frigate RETSUB (group 7) arrives at one
 * of three starts 0.6, 1.2 and 2.1 km from the containers at (0.4, -0.4) km and shoots them (1995 mission
 * notes: restart until it is 2 km away). Its whole route moves 14 km along X: no point nearer than 10 km. */
static const struct { const char *file; int group; const char *name; int16_t type, dx; } mission_moves[] = {
	{ "MAX19.XWI", 7, "RETSUB", 14, 14 * 160 },
};

static int mission_patch(const char *dos, const char *path, int flags)
{
	const char *base = strrchr(dos, '\\') ? strrchr(dos, '\\') + 1 : strchr(dos, ':') ? strchr(dos, ':') + 1 : dos;
	const char *e = getenv("WC_MISSION_PATCHES");
	if (strcmp(wc_program.exe, "BWING.EXE") || (flags & O_ACCMODE) != O_RDONLY || (e && !strcmp(e, "0"))) return -1;
	enum { HEADER = 0xce, GROUP = 0x94, TYPE = 0x32, X = 0x48, USED = 0x72 };
	for (size_t m = 0; m < sizeof mission_moves / sizeof mission_moves[0]; m++) {
		if (strcasecmp(base, mission_moves[m].file)) continue;
		FILE *f = fopen(path, "rb");
		if (!f) return -1;
		uint8_t data[16384];
		size_t n = fread(data, 1, sizeof data, f);
		fclose(f);
		size_t g = HEADER + (size_t)mission_moves[m].group * GROUP;
		if (n == sizeof data || n < g + GROUP || strncmp((char *)data + g, mission_moves[m].name, 16)
			|| (data[g + TYPE] | data[g + TYPE + 1] << 8) != mission_moves[m].type) {
			fprintf(stderr, "wc: %s isn't as expected, not changed\n", mission_moves[m].file);
			return -1;
		}
		for (int i = 0; i < 7; i++) {
			uint8_t *x = data + g + X + 2 * i;
			if (!(data[g + USED + 2 * i] | data[g + USED + 2 * i + 1])) continue;
			uint16_t v = (uint16_t)((int16_t)(x[0] | x[1] << 8) + mission_moves[m].dx);
			x[0] = (uint8_t)v;
			x[1] = (uint8_t)(v >> 8);
		}
		static int told;
		if (!told++)
			fprintf(stderr, "wc: %s: %s's route moved %d km away (WC_MISSION_PATCHES=0: as it is)\n",
				mission_moves[m].file, mission_moves[m].name, mission_moves[m].dx / 160);
		char tmp[] = "/tmp/wc-mission-XXXXXX";
		int fd = mkstemp(tmp);
		if (fd < 0) return -1;
		unlink(tmp);
		if (write(fd, data, n) != (ssize_t)n || lseek(fd, 0, SEEK_SET) != 0) {
			close(fd);
			return -1;
		}
		return fd;
	}
	return -1;
}

static void open_file(int flags, const char *what)
{
	char dos[128], path[1024];
	get_string(DS, DX, dos, sizeof dos);
	host_path(dos, path, sizeof path);
	struct stat st;
	/* the EMS driver's device (X-Wing checks for EMS by opening it): an empty file stands in */
	const char *base = strrchr(dos, '\\') ? strrchr(dos, '\\') + 1 : strrchr(dos, ':') ? strrchr(dos, ':') + 1 : dos;
	int ems_dev = !strcasecmp(base, "EMMXXXX0") && ems_enabled();
	if (ems_dev) snprintf(path, sizeof path, "/dev/null");
	int cfg = dos[0] && !ems_dev ? sound_cfg(dos, path, flags) : -1;
	if (cfg < 0 && dos[0] && !ems_dev) cfg = setmuse_ini(dos, path, flags);
	if (cfg < 0 && dos[0] && !ems_dev) cfg = mission_patch(dos, path, flags);
	int fd = cfg >= 0 ? cfg
		: !dos[0] ? (errno = ENOENT, -1)
		: stat(path, &st) == 0 && S_ISDIR(st.st_mode) ? (errno = EACCES, -1) /* DOS can't open folders */
		: open(path, flags, 0644);
	if (wc_trace) {
		fprintf(stderr, "wc: %s \"%s\" -> %s%s\n", what, dos, path, fd < 0 ? " (failed)" : "");
	}
	if (fd < 0) {
		fail_dos(dos_error());
		return;
	}
	int h = new_handle(fd);
	if (h < 0) {
		fail_dos(4);
		return;
	}
	snprintf(handle_path[h], sizeof handle_path[h], "%s", path);
	handle_changed[h] = (flags & O_TRUNC) != 0 && !ems_dev;
	handle_device[h] = ems_dev;
	wr(R_AX, 2, h);
	ok();
}

int bios_key_peek(uint16_t *key);
uint16_t bios_key_get(uint32_t at);
void pc_delay(uint32_t at, uint32_t ms);
void bios_key_flush(void);

/* Console input: the character of the next key; for keys without one (arrows, F1, ...) 0 first,
 * then the scancode on the next call. */
/* ---- find first/next: 8.3 names in one folder, matched like DOS against an 11-character pattern ---- */

static char find_dir[1024];

/* "SAVEGAME.WC2", "*.*" -> "SAVEGAMEWC2", "???????????" (upper case, '?' matches anything) */
static void to_fcb(const char *name, char fcb[11])
{
	memset(fcb, ' ', 11);
	for (int field = 0, i = 0; *name; name++) {
		if (*name == '.') {
			if (field) return;
			field = 1;
			i = 8;
			continue;
		}
		if (i >= (field ? 11 : 8)) continue;
		if (*name == '*') {
			while (i < (field ? 11 : 8)) fcb[i++] = '?';
			continue;
		}
		fcb[i++] = (char)toupper((unsigned char)*name);
	}
}

static int fcb_match(const char *pattern, const char *fcb)
{
	for (int i = 0; i < 11; i++) {
		if (pattern[i] != '?' && pattern[i] != fcb[i]) return 0;
	}
	return 1;
}

/* A DOS read into, or write from, the buffer at DS:DX (up to 64 KB): past 1 MB it goes on at 0, as
 * with the A20 line off (reported once; WC_STRICT stops there), not past M. With A20 on it can't
 * run past FFFF:FFFF. */
static ssize_t transfer(int fd, uint32_t base, uint32_t n, int writing)
{
	uint32_t first = n;
	if (wc_amask != 0xfffff) { /* A20 on: no further than the HMA's end */
		if (base + n > MEM_A20) n = first = MEM_A20 - base;
	}
	else if (base + n > MEM_SIZE) {
		static int reported;
		if (wc_strict) cpu_fail("a DOS read or write whose buffer runs past 1 MB, after instruction", wc_last_ins);
		if (!reported++) {
			fprintf(stderr, "wc: a DOS %s of %u bytes at %05x runs past 1 MB: it goes on at 0 (A20 off)\n",
				writing ? "write" : "read", n, base);
		}
		first = MEM_SIZE - base;
	}
	if (!writing && wc_watch && wc_watch - base < n) { /* WC_WATCH: a file read over it */
		fprintf(stderr, "wc: DOS read of %u bytes at %05x covers the watch %05x, after instruction %05x\n", n, base,
			wc_watch, wc_last_ins);
	}
	ssize_t r = writing ? write(fd, M + base, first) : read(fd, M + base, first);
	if (r < 0 || (uint32_t)r < first || first == n) return r;
	ssize_t rest = writing ? write(fd, M, n - first) : read(fd, M, n - first);
	return rest < 0 ? r : r + rest;
}

/* Fills the DTA with the next match from the index kept there (CF and error 12h when there is none). */
static void find_next(void)
{
	char pattern[11];
	for (int i = 0; i < 11; i++) pattern[i] = (char)mrd(dta + 1 + (uint32_t)i, 1);
	uint8_t attr = (uint8_t)mrd(dta, 1);
	uint32_t index = (uint32_t)mrd(dta + 12, 4);
	DIR *d = opendir(find_dir);
	struct dirent *e;
	for (uint32_t n = 0; d && (e = readdir(d)); n++) {
		if (n < index || e->d_name[0] == '.') continue;
		const char *dot = strchr(e->d_name, '.');
		size_t base = dot ? (size_t)(dot - e->d_name) : strlen(e->d_name);
		if (base < 1 || base > 8 || (dot && (strlen(dot + 1) > 3 || strchr(dot + 1, '.')))) continue; /* not 8.3 */
		char fcb[11];
		to_fcb(e->d_name, fcb);
		char path[1200];
		struct stat st;
		snprintf(path, sizeof path, "%s/%s", find_dir, e->d_name);
		if (!fcb_match(pattern, fcb) || stat(path, &st) < 0) continue;
		if (S_ISDIR(st.st_mode) && !(attr & 0x10)) continue;
		struct tm tm;
		net_localtime(wc_net_on ? net_time() : st.st_mtime, &tm);
		mwr(dta + 0x15, 1, S_ISDIR(st.st_mode) ? 0x10 : 0x20);
		mwr(dta + 0x16, 2, tm.tm_hour << 11 | tm.tm_min << 5 | tm.tm_sec / 2);
		mwr(dta + 0x18, 2, (tm.tm_year - 80) << 9 | (tm.tm_mon + 1) << 5 | tm.tm_mday);
		mwr(dta + 0x1a, 4, (uint32_t)st.st_size);
		int i = 0;
		for (const char *c = e->d_name; *c && i < 12; c++) mwr(dta + 0x1e + (uint32_t)i++, 1, (uint8_t)toupper((unsigned char)*c));
		mwr(dta + 0x1e + (uint32_t)i, 1, 0);
		mwr(dta + 12, 4, n + 1);
		closedir(d);
		ok();
		return;
	}
	if (d) closedir(d);
	fail_dos(0x12);
}

static int extended_scan = -1;

static uint8_t console_char(uint32_t at)
{
	if (extended_scan >= 0) {
		uint8_t scan = (uint8_t)extended_scan;
		extended_scan = -1;
		return scan;
	}
	uint16_t key = bios_key_get(at);
	if ((key & 0xff) == 0) {
		extended_scan = key >> 8;
	}
	return (uint8_t)key;
}

/* DOS memory (AH=48h, 49h, 4Ah) below A000:0000: the program's block (at its PSP) and the blocks it
 * allocates, each after a paragraph for DOS's memory control block (not written: nothing reads it). */
enum { MEM_TOP = 0xa000, MAX_BLOCKS = 64 };
static struct { uint16_t seg, paras; } blocks[MAX_BLOCKS]; /* blocks[0]: the program's */
static int nblocks;

static int block_of(uint16_t seg)
{
	if (!nblocks) { /* the program's block: all memory, as DOS gives an EXE */
		blocks[0].seg = wc_psp_seg;
		blocks[0].paras = (uint16_t)(MEM_TOP - wc_psp_seg);
		nblocks = 1;
	}
	for (int i = 0; i < nblocks; i++) {
		if (blocks[i].seg == seg) return i;
	}
	return -1;
}

/* Paragraphs free from seg on, up to the next block (its control block) or the end of memory. */
static uint32_t free_from(uint32_t seg, int except)
{
	uint32_t end = MEM_TOP;
	for (int i = 0; i < nblocks; i++) {
		uint32_t start = blocks[i].seg - (i ? 1u : 0u);
		if (i != except && start >= seg && start < end) end = start;
	}
	return end > seg ? end - seg : 0;
}

static void dos_memory(uint8_t ah)
{
	uint16_t es = (uint16_t)ES, bx = (uint16_t)BX;
	block_of(wc_psp_seg);
	if (ah == 0x48) { /* allocate BX paragraphs: the first gap that fits, else BX = the largest */
		uint32_t best = 0;
		for (int i = 0; i < nblocks; i++) {
			uint32_t after = (uint32_t)blocks[i].seg + blocks[i].paras;
			uint32_t room = free_from(after, -1);
			if (room > 1 && room - 1 >= bx && nblocks < MAX_BLOCKS) {
				blocks[nblocks].seg = (uint16_t)(after + 1);
				blocks[nblocks++].paras = bx;
				wr(R_AX, 2, after + 1);
				ok();
				return;
			}
			if (room > 1 && room - 1 > best) best = room - 1;
		}
		wr(R_BX, 2, best);
		fail_dos(8);
		return;
	}
	int i = block_of(es);
	if (i < 0) {
		fail_dos(9);
		return;
	}
	if (ah == 0x49) { /* free */
		if (i == 0) { fail_dos(9); return; }
		blocks[i] = blocks[--nblocks];
		ok();
		return;
	}
	uint32_t room = free_from(blocks[i].seg, i); /* 4Ah: resize */
	if (bx > room) {
		if (nblocks == 1) { /* the program's block alone: as before, always fits */
			ok();
			return;
		}
		wr(R_BX, 2, room);
		fail_dos(8);
		return;
	}
	blocks[i].paras = bx;
	ok();
}

/* Modules loaded with AX=4B03h (X-Wing's iMUSE engine and drivers), the latest at each segment: their
 * relocation factor and the relocated words (offsets from seg:0000), for capturing and recognising them
 * as drivers wherever they are loaded (cpu.c). */
#define MAX_MODULES 16
static struct { uint16_t seg, factor; uint32_t n; uint16_t off[1024]; } modules[MAX_MODULES];
static int nmodules;

/* The module loaded at seg: its factor and relocated words; 0 if none. */
int dos_module(uint16_t seg, uint16_t *factor, const uint16_t **off, uint32_t *n)
{
	for (int i = 0; i < nmodules; i++) {
		if (modules[i].seg != seg) continue;
		*factor = modules[i].factor;
		*off = modules[i].off;
		*n = modules[i].n;
		return 1;
	}
	return 0;
}

/* INT 21h AX=4B03h: DS:DX the file, ES:BX { load segment, relocation factor }. An MZ file's load image
 * with its relocations applied; anything else as it is. */
static void load_overlay(void)
{
	char dos[128], path[1024];
	get_string(DS, DX, dos, sizeof dos);
	host_path(dos, path, sizeof path);
	uint16_t seg = (uint16_t)mrd(lin(ES, BX), 2), factor = (uint16_t)mrd(lin(ES, BX) + 2, 2);
	FILE *f = fopen(path, "rb");
	if (!f) {
		fail_dos(2);
		return;
	}
	static uint8_t file[0x40000];
	size_t n = fread(file, 1, sizeof file, f);
	fclose(f);
	size_t start = 0, end = n;
	int m = 0;
	while (m < nmodules && modules[m].seg != seg) m++;
	if (m == MAX_MODULES) m = MAX_MODULES - 1;
	if (m == nmodules && nmodules < MAX_MODULES) nmodules++;
	modules[m].seg = seg;
	modules[m].factor = factor;
	modules[m].n = 0;
	if (n >= 0x1c && file[0] == 'M' && file[1] == 'Z') {
		uint16_t last = (uint16_t)(file[2] | file[3] << 8), pages = (uint16_t)(file[4] | file[5] << 8);
		uint16_t nrel = (uint16_t)(file[6] | file[7] << 8), hdr = (uint16_t)(file[8] | file[9] << 8);
		uint16_t reloff = (uint16_t)(file[0x18] | file[0x19] << 8);
		start = hdr * 16u;
		end = (pages - (last ? 1u : 0u)) * 512u + last;
		if (end > n) end = n;
		if (start > end) start = end;
		for (uint32_t i = 0; i < nrel && reloff + 4 * i + 4 <= n; i++) {
			const uint8_t *r = file + reloff + 4 * i;
			uint32_t at = start + (uint32_t)(r[2] | r[3] << 8) * 16 + (uint32_t)(r[0] | r[1] << 8);
			if (at + 2 > end) continue;
			uint16_t w = (uint16_t)(file[at] | file[at + 1] << 8) + factor;
			file[at] = (uint8_t)w;
			file[at + 1] = (uint8_t)(w >> 8);
			if (at - start < 0x10000 && modules[m].n < sizeof modules[m].off / sizeof modules[m].off[0]) {
				modules[m].off[modules[m].n++] = (uint16_t)(at - start);
			}
		}
	}
	for (size_t i = start; i < end; i++) mwr((uint32_t)seg * 16 + (i - start), 1, file[i]);
	if (wc_trace) fprintf(stderr, "wc: loaded overlay \"%s\" (%zu bytes) at %04x, relocated by %04x\n", dos,
		end - start, seg, factor);
	ok();
}

static void dos(uint32_t at)
{
	uint8_t ah = (uint8_t)AH;
	if (wc_trace) {
		fprintf(stderr, "wc: INT 21h AH=%02x AL=%02llx BX=%04llx CX=%04llx DX=%04llx DS=%04llx at %05x\n", ah, AL, BX,
			CX, DX, DS, at);
	}
	switch (ah) {
	case 0x02: /* write character */
		putchar((int)rd(R_DL, 1));
		break;
	case 0x09: { /* write $-terminated string */
		for (uint64_t off = DX; M[lin(DS, off)] != '$'; off++) {
			putchar(M[lin(DS, off)]);
		}
		break;
	}
	case 0x01: /* read a character with echo */
		wr(R_AL, 1, console_char(at));
		putchar((int)AL);
		fflush(stdout);
		break;
	case 0x06: /* direct console I/O: DL = FF reads without waiting (ZF set if none) */
		if (DL == 0xff) {
			uint16_t key;
			int have = extended_scan >= 0 || bios_key_peek(&key);
			wr(R_ZF, 1, !have);
			wr(R_AL, 1, have ? console_char(at) : 0);
		}
		else {
			putchar((int)DL);
		}
		break;
	case 0x07: case 0x08: /* read a character without echo */
		wr(R_AL, 1, console_char(at));
		break;
	case 0x0b: /* input status: FF if a key is waiting */
		{
			uint16_t key;
			wr(R_AL, 1, extended_scan >= 0 || bios_key_peek(&key) ? 0xff : 0);
		}
		break;
	case 0x0c: /* flush the input, then read with function AL */
		bios_key_flush();
		extended_scan = -1;
		if (AL == 0x01 || AL == 0x06 || AL == 0x07 || AL == 0x08) {
			wr(R_AH, 1, AL);
			dos(at);
			wr(R_AH, 1, 0x0c);
		}
		break;
	case 0x0e: /* select disk */
		wr(R_AL, 1, 26);
		break;
	case 0x1b: case 0x1c: /* allocation information (default drive, drive DL): 64 x 512-byte sectors per cluster,
		* 65535 clusters, DS:BX the media byte (F8h, a hard disk; at F000:E7F0) */
		mwr(0xfe7f0, 1, 0xf8);
		wr(R_AL, 1, 64);
		wr(R_CX, 2, 512);
		wr(R_DX, 2, 0xffff);
		wr(R_DS, 2, 0xf000);
		wr(R_BX, 2, 0xe7f0);
		break;
	case 0x36: /* free disk space: half of the 2 GB above free */
		wr(R_AX, 2, 64);
		wr(R_BX, 2, 0x8000);
		wr(R_CX, 2, 512);
		wr(R_DX, 2, 0xffff);
		break;
	case 0x19: /* current disk: C: */
		wr(R_AL, 1, 2);
		break;
	case 0x1a: /* set DTA */
		dta = (uint32_t)lin(DS, DX);
		break;
	case 0x25: /* set interrupt vector */
		mwr(AL * 4, 2, DX);
		mwr(AL * 4 + 2, 2, DS);
		break;
	case 0x2a: { /* get date */
		struct tm tm_buf, *tm = net_localtime(net_time(), &tm_buf);
		wr(R_CX, 2, tm->tm_year + 1900);
		wr(R_DH, 1, tm->tm_mon + 1);
		wr(R_DL, 1, tm->tm_mday);
		wr(R_AL, 1, tm->tm_wday);
		break;
	}
	case 0x2c: { /* get time */
		struct tm tm_buf, *tm = net_localtime(net_time(), &tm_buf);
		wr(R_CH, 1, tm->tm_hour);
		wr(R_CL, 1, tm->tm_min);
		wr(R_DH, 1, tm->tm_sec);
		wr(R_DL, 1, 0);
		break;
	}
	case 0x2b: case 0x2d: /* set date, set time (Privateer, after its timer ran fast): the host's stays */
		wr(R_AL, 1, 0);
		break;
	case 0x2f: /* get DTA */
		wr(R_ES, 2, dta >> 4);
		wr(R_BX, 2, dta & 0xf);
		break;
	case 0x30: /* DOS version: 5.0 */
		wr(R_AX, 2, 0x0005);
		wr(R_BX, 2, 0);
		wr(R_CX, 2, 0);
		break;
	case 0x33: /* Ctrl-Break checking: off */
		wr(R_DL, 1, 0);
		break;
	case 0x35: /* get interrupt vector */
		wr(R_BX, 2, mrd(AL * 4, 2));
		wr(R_ES, 2, mrd(AL * 4 + 2, 2));
		break;
	case 0x3b: { /* change directory */
		char dos[128], abs[256], path[1024];
		struct stat st;
		get_string(DS, DX, dos, sizeof dos);
		dos_absolute(dos, abs, sizeof abs);
		host_path(dos, path, sizeof path);
		if (stat(path, &st) < 0 || !S_ISDIR(st.st_mode)) {
			fail_dos(3);
			break;
		}
		snprintf(cwd, sizeof cwd, "%s", abs);
		if (wc_trace) {
			fprintf(stderr, "wc: chdir \"%s\" -> \\%s\n", dos, cwd);
		}
		ok();
		break;
	}
	case 0x3c: /* create */
		open_file(O_RDWR | O_CREAT | O_TRUNC, "create");
		break;
	case 0x3d: /* open */
		open_file((AL & 3) == 0 ? O_RDONLY : (AL & 3) == 1 ? O_WRONLY : O_RDWR, "open");
		break;
	case 0x3e: { /* close */
		int fd = host_fd(BX);
		if (fd < 0) {
			fail_dos(6);
			break;
		}
		if (BX >= 5) {
			close(fd);
			handles[BX] = -1;
			handle_device[BX] = 0;
			if (handle_changed[BX]) {
				handle_changed[BX] = 0;
				host_file_saved(handle_path[BX]);
			}
		}
		ok();
		break;
	}
	case 0x3f: { /* read */
		int fd = host_fd(BX);
		if (fd < 0) {
			fail_dos(6);
			break;
		}
		ssize_t got = transfer(fd, (uint32_t)lin(DS, DX), CX, 0);
		if (got < 0) {
			fail_dos(5);
			break;
		}
		wr(R_AX, 2, got);
		ok();
		break;
	}
	case 0x40: { /* write */
		int fd = host_fd(BX);
		if (fd < 0) {
			fail_dos(6);
			break;
		}
		if (fd <= 2) {
			fflush(stdout);
		}
		ssize_t put = transfer(fd, (uint32_t)lin(DS, DX), CX, 1);
		if (put < 0) {
			fail_dos(5);
			break;
		}
		if (BX < MAX_HANDLES) {
			handle_changed[BX] = 1;
		}
		wr(R_AX, 2, put);
		ok();
		break;
	}
	case 0x41: { /* delete */
		char dos[128], path[1024];
		get_string(DS, DX, dos, sizeof dos);
		host_path(dos, path, sizeof path);
		if (unlink(path) < 0) {
			fail_dos(dos_error());
		}
		else {
			host_file_saved(path);
			ok();
		}
		break;
	}
	case 0x42: { /* seek */
		int fd = host_fd(BX);
		if (fd < 0) {
			fail_dos(6);
			break;
		}
		off_t off = (off_t)(int32_t)((CX << 16) | DX);
		off_t pos = lseek(fd, off, AL == 0 ? SEEK_SET : AL == 1 ? SEEK_CUR : SEEK_END);
		if (pos < 0) {
			fail_dos(0x19);
			break;
		}
		wr(R_AX, 2, pos & 0xffff);
		wr(R_DX, 2, (pos >> 16) & 0xffff);
		ok();
		break;
	}
	case 0x43: { /* get/set attributes */
		char dos[128], path[1024];
		struct stat st;
		get_string(DS, DX, dos, sizeof dos);
		host_path(dos, path, sizeof path);
		if (stat(path, &st) < 0) {
			fail_dos(dos_error());
			break;
		}
		wr(R_CX, 2, S_ISDIR(st.st_mode) ? 0x10 : 0x20);
		ok();
		break;
	}
	case 0x44: /* IOCTL */
		if (AL == 0) { /* device information */
			int fd = host_fd(BX);
			if (fd < 0) {
				fail_dos(6);
				break;
			}
			wr(R_DX, 2, BX <= 4 ? 0x80d3 : BX < MAX_HANDLES && handle_device[BX] ? 0x0080 : 0x0002);
			ok();
		}
		else if (AL == 1) {
			ok();
		}
		else if (AL == 7 && BX < MAX_HANDLES && host_fd(BX) >= 0) { /* output status: ready */
			wr(R_AL, 1, 0xff);
			ok();
		}
		else {
			fail_dos(1);
		}
		break;
	case 0x47: /* current directory */
		for (size_t i = 0; i <= strlen(cwd); i++) {
			M[lin(DS, rd(R_SI, 2) + i)] = (uint8_t)cwd[i];
		}
		ok();
		break;
	case 0x48: case 0x49: case 0x4a: /* allocate, free, resize memory */
		dos_memory(ah);
		if (wc_trace) fprintf(stderr, "wc: -> CF=%llu AX=%04llx BX=%04llx\n", rd(R_CF, 1), AX, BX);
		break;
	case 0x4b: /* EXEC: only AL=03h, load overlay (X-Wing's iMUSE engine and sound drivers): the file's
		* load image at the parameter block's segment (ES:BX), relocated by its second word */
		if (AL != 3) {
			fflush(stdout);
			fprintf(stderr, "wc: unimplemented DOS EXEC AL=%02llx at %05x\n", AL, at);
			cpu_report(stderr);
			host_exit(2);
		}
		load_overlay();
		break;
	case 0x4c: /* exit */
		fflush(stdout);
		if (wc_trace) {
			fprintf(stderr, "wc: program exited with code %llu\n", AL);
			cpu_report(stderr);
		}
		host_exit((int)AL);
	case 0x4e: { /* find first: the search goes into the DTA's reserved bytes */
		char dos[128];
		get_string(DS, DX, dos, sizeof dos);
		char *name = dos;
		for (char *p = dos; *p; p++) {
			if (*p == '\\' || *p == '/' || *p == ':') name = p + 1;
		}
		/* Only WC2's pilot transfer searches another folder, right after Enter ended the path. Enter
		 * is also a mouse click there: still held in the pilot list, which comes up at once here, it
		 * cancels the list. On a real disk the key was up by then. */
		if (name != dos) pc_delay(at, 300);
		char fcb[11];
		to_fcb(name, fcb);
		*name = 0;
		host_path(dos, find_dir, sizeof find_dir); /* one search folder at a time */
		mwr(dta, 1, (uint8_t)CX);
		for (int i = 0; i < 11; i++) mwr(dta + 1 + (uint32_t)i, 1, (uint8_t)fcb[i]);
		mwr(dta + 12, 4, 0);
		find_next();
		if (wc_trace) fprintf(stderr, "wc: find first \"%.11s\" in %s -> %s\n", fcb, find_dir, (rd(R_CF, 1) ? "nothing" : (char *)M + dta + 0x1e));
		break;
	}
	case 0x4f: /* find next */
		find_next();
		break;
	case 0x62: /* get PSP */
		wr(R_BX, 2, wc_psp_seg);
		break;
	default:
		fflush(stdout);
		fprintf(stderr, "wc: unimplemented DOS function INT 21h AH=%02x at %05x\n", ah, at);
		cpu_report(stderr);
		host_exit(2);
	}
}

static uint64_t bios_ticks(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	if (wc_net_on) {
		ts.tv_sec = net_time();
		ts.tv_nsec = 0;
	}
	struct tm tm_buf, *tm = net_localtime(ts.tv_sec, &tm_buf);
	double secs = tm->tm_hour * 3600 + tm->tm_min * 60 + tm->tm_sec + ts.tv_nsec / 1e9;
	return (uint64_t)(secs * 1193180.0 / 65536.0);
}

int pc_view_child(void);

/* The BIOS and DOS services behind the vectors' initial F000:nn entries. */
void vga_bios(uint32_t at);
void mouse_int(uint32_t at);
void ems_int(uint32_t at);

/* The friend's view has no files but those it opens itself to read (DISK.004, which only its side needs):
 * those have their own place in the file, where one opened before the fork would move the game's. Unless
 * dos_private_files() gave the copy its own (X-Wing's view: the flight reads on in files it keeps open). */
static uint32_t view_handles;
static int private_files;

/* In a forked copy of the machine: every file the game has open, opened again for reading at the same
 * place under the same descriptor, so that the copy's reads and seeks don't move the game's. */
void dos_private_files(void)
{
#ifdef F_GETPATH
	for (int h = 5; h < MAX_HANDLES; h++) {
		const int fd = handles[h];
		char path[PATH_MAX];
		if (fd < 0 || fcntl(fd, F_GETPATH, path) < 0) continue;
		const off_t at = lseek(fd, 0, SEEK_CUR);
		const int own = open(path, O_RDONLY);
		if (own < 0) continue;
		lseek(own, at, SEEK_SET);
		dup2(own, fd);
		close(own);
	}
	private_files = 1;
#endif
}

static int view_file_call(void)
{
	const unsigned ah = (unsigned)rd(R_AH, 1), bx = (unsigned)rd(R_BX, 2);
	if (ah < 0x3c || ah > 0x4c) return 1;
	if (ah == 0x3d) { /* the game asks for read and write, and only reads */
		wr(R_AX, 1, AL & ~3u);
		return 1;
	}
	if (ah == 0x43 && !AL) return 1; /* a file's attributes (X-Wing's cockpit loader asks, pc.c xcockpit_capture) */
	if (ah != 0x3e && ah != 0x3f && ah != 0x42 && !(ah == 0x44 && !AL) && !(ah == 0x40 && private_files)) return 0; /* (44h AL=0: is it a device) */
	if (!private_files && (bx >= 32 || !(view_handles >> bx & 1))) return 0;
	if (ah == 0x40) { /* (taken, not written) */
		wr(R_AX, 2, CX);
		wr(R_CF, 1, 0);
		return 2;
	}
	if (ah == 0x3e) view_handles &= ~(1u << bx);
	return 1;
}

void dos_int(uint64_t n, uint32_t at)
{
	const int view_open = n == 0x21 && pc_view_child() && rd(R_AH, 1) == 0x3d;
	const int view_call = n == 0x21 && pc_view_child() ? view_file_call() : 1;
	if (!view_call) { /* the game is leaving flight */
		if (getenv("WC_VIEW_LOG")) fprintf(stderr, "wc: view: ends at DOS AH=%02llx\n", rd(R_AH, 1));
		_exit(0);
	}
	if (view_call == 2) return; /* done there */
	switch (n) {
	case 0x21:
		dos(at);
		if (view_open && !rd(R_CF, 1) && rd(R_AX, 2) < 32) view_handles |= 1u << rd(R_AX, 2);
		return;
	case 0x10:
		vga_bios(at);
		return;
	case 0x11: /* equipment list */
		wr(R_AX, 2, 0x0021);
		return;
	case 0x12: /* conventional memory in KB */
		wr(R_AX, 2, 640);
		return;
	case 0x15: /* system services: the configuration (pc.c), the keyboard intercept (the key goes on) */
		if (jemm_int15(at)) {
			/* Privateer's EMS driver */
		}
		else if (AH == 0xc0) {
			wr(R_ES, 2, 0xf000);
			wr(R_BX, 2, 0xe6f5);
			wr(R_AH, 1, 0);
			wr(R_CF, 1, 0);
		}
		else if (AH == 0x4f) {
			wr(R_CF, 1, 1);
		}
		else {
			wr(R_AH, 1, 0x86); /* not supported */
			wr(R_CF, 1, 1);
		}
		return;
	case 0x16: { /* keyboard */
		uint16_t key;
		if (wc_trace) {
			fprintf(stderr, "wc: INT 16h AH=%02llx (keyboard) at %05x\n", AH, at);
		}
		switch (AH) {
		case 0x00: case 0x10: /* read */
			wr(R_AX, 2, bios_key_get(at));
			break;
		case 0x01: case 0x11: /* status: ZF clear and the key if there is one */
			if (bios_key_peek(&key)) {
				wr(R_AX, 2, key);
				wr(R_ZF, 1, 0);
			}
			else {
				wr(R_ZF, 1, 1);
			}
			break;
		case 0x02: case 0x12: /* shift flags */
			wr(R_AL, 1, M[0x417]);
			break;
		}
		return;
	}
	case 0x1a: /* timer ticks */
		if (AH == 0) {
			uint64_t t = bios_ticks();
			wr(R_CX, 2, t >> 16);
			wr(R_DX, 2, t & 0xffff);
			wr(R_AL, 1, 0);
		}
		return;
	case 0x2f: /* multiplex */
		if (AH == 0x15) { /* MSCDEX: one CD drive, D: (X-Wing's CD; drive letters all mean the game folder) */
			switch (AL) {
			case 0x00: wr(R_BX, 2, 1); wr(R_CX, 2, 3); break;        /* installed: 1 drive from D: */
			case 0x0b: wr(R_AX, 2, CX == 3 ? 0x5ad8 : 0); wr(R_BX, 2, 0xadad); break; /* drive check */
			case 0x0c: wr(R_BX, 2, 0x0215); break;                    /* version 2.21 */
			case 0x0d: mwr(lin(ES, BX), 1, 3); break;                  /* drive letters */
			default:
				fflush(stdout);
				fprintf(stderr, "wc: unimplemented MSCDEX function INT 2Fh AX=%04llx at %05x\n", AX, at);
				cpu_report(stderr);
				host_exit(2);
			}
			if (wc_trace) fprintf(stderr, "wc: MSCDEX AX=%04llx at %05x\n", AX, at);
			return;
		}
		/* nothing else installed (AL stays 0: no Windows (1600h, the iMUSE sound drivers ask), XMS (4300h)) */
		if (wc_trace) fprintf(stderr, "wc: INT 2Fh AX=%04llx at %05x: not installed\n", AX, at);
		return;
	case 0x33:
		mouse_int(at);
		return;
	case 0x67:
		ems_int(at);
		return;
	default:
		fflush(stdout);
		fprintf(stderr, "wc: unimplemented interrupt INT %02llxh AX=%04llx at %05x\n", n, AX, at);
		cpu_report(stderr);
		host_exit(2);
	}
}
