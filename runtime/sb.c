/* Sound Blaster 16 digital sound: the DSP at ports 220h-22Fh, played through the DMA controllers (the
 * 8237s: 8-bit channels 0-3 at ports 00h-0Fh, 16-bit channels 4-7 at C0h-DFh, and their page
 * registers). IRQ 7, DMA 1 and high DMA 5 as GOG's DOSBox has it for X-Wing, or what the game's
 * SETMUSE.INI names for its wave driver (sb_configure), settable through the mixer's registers 80h/81h
 * like a real SB16. The DSP is version 4.05: the original
 * Sound Blaster's commands (reset, 8-bit mono single-cycle 14h, auto-initialize 1Ch, direct 10h, the
 * time constant 40h) and the SB16's: the rate in Hz (41h), 8- and 16-bit DMA in mono or stereo,
 * single-cycle or auto-initialize (Bxh, Cxh), pause, continue, exit auto-initialize. A block plays in
 * emulated time, its end raises the IRQ (mixer register 82h says which DMA), and sound.c mixes the
 * samples into whatever has the output (AdLib or MT-32), by time: sb_mix. WC_SB=0 removes the card.
 * The card's FM chip (2x0h-2x3h, 2x8h/2x9h) is the AdLib's (opl.c). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wc_rt.h"

uint64_t pc_now_ns(void);
void opl_poll(uint64_t now);
void mt32_poll(uint64_t now);
void gm_poll(uint64_t now);
uint64_t opl_in(uint64_t port);
void opl_out(uint64_t port, uint64_t value);
extern int wc_irq_pending;

#define SB_BASE 0x220

static int present = 1;

/* ---- DMA controllers ---- */

/* addresses and counts as programmed: bytes for channels 0-3, words for 4-7 */
static struct { uint16_t base_addr, base_count, addr, count; uint8_t page, mode; } dma[8];
static uint8_t dma_mask = 0xff, dma_status, dma_flipflop[2];

static int dma_page_channel(uint64_t port)
{
	switch (port) {
	case 0x87: return 0;
	case 0x83: return 1;
	case 0x81: return 2;
	case 0x82: return 3;
	case 0x8f: return 4;
	case 0x8b: return 5;
	case 0x89: return 6;
	case 0x8a: return 7;
	}
	return -1;
}

/* The second controller's registers (C0h-DEh, every other port) as the first's (00h-0Fh). */
static int dma_high(uint64_t port) { return port >= 0xc0 && port <= 0xdf; }

/* The physical address of byte i of channel c's transfer, from its current address. Past the terminal
 * count an auto-initializing channel goes on from its base address (a block may be longer than the
 * buffer's rest). */
static uint32_t dma_byte(int c, uint32_t i)
{
	uint32_t unit = c < 4 ? i : i / 2, addr = dma[c].addr, left = (uint32_t)dma[c].count + 1;
	if (unit >= left && (dma[c].mode & 0x10)) {
		unit = (unit - left) % ((uint32_t)dma[c].base_count + 1);
		addr = dma[c].base_addr;
	}
	if (c < 4) return (uint32_t)dma[c].page << 16 | (uint16_t)(addr + unit);
	/* 16-bit channels count words within a 128 KB page */
	return (uint32_t)(dma[c].page & 0xfe) << 16 | (uint32_t)(uint16_t)(addr + unit) << 1 | (i & 1);
}

/* ---- mixer ---- */

static uint8_t mixer_index, mixer[256];
static uint8_t configured[2] = { 0x04, 0x22 }; /* IRQ 7; DMA 1, high DMA 5 (sb_configure) */

static void mixer_reset(void)
{
	memset(mixer, 0, sizeof mixer);
	mixer[0x80] = configured[0];
	mixer[0x81] = configured[1];
}

/* The IRQ and DMA channels the program's configuration names (X-Wing's SETMUSE.INI, dos.c): the card
 * follows it, as its jumpers would have been set. Other values stay at the default. */
void sb_configure(int irq, int dma, int hdma)
{
	if (irq == 2 || irq == 9) mixer[0x80] = 1;
	else if (irq == 5) mixer[0x80] = 2;
	else if (irq == 7) mixer[0x80] = 4;
	uint8_t d = mixer[0x81];
	if (dma == 0 || dma == 1 || dma == 3) d = (uint8_t)((d & 0xf0) | 1 << dma);
	if (hdma >= 5 && hdma <= 7) d = (uint8_t)((d & 0x0f) | 1 << hdma);
	mixer[0x81] = d;
	configured[0] = mixer[0x80];
	configured[1] = mixer[0x81];
}

static int sb_irq(void)
{
	uint8_t m = mixer[0x80];
	return m & 2 ? 5 : m & 4 ? 7 : m & 1 ? 2 : 7; /* IRQ 10 isn't on the first PIC: 7 */
}

static int dma8(void)
{
	uint8_t m = mixer[0x81];
	return m & 2 ? 1 : m & 1 ? 0 : m & 8 ? 3 : 1;
}

static int dma16(void)
{
	uint8_t m = mixer[0x81];
	return m & 0x20 ? 5 : m & 0x40 ? 6 : m & 0x80 ? 7 : dma8(); /* none: 16-bit over the 8-bit channel */
}

/* ---- DSP ---- */

static uint8_t replies[64];
static unsigned replies_len;
static uint8_t cmd, args[3];
static unsigned args_have, args_need;
static uint8_t time_constant = 0xa5;   /* about 11 kHz */
static uint32_t dsp_rate;              /* the rate set by 41h, 0: by the time constant */
static int speaker;

/* the block being played */
static int playing, paused, auto_init;
static int bits16, stereo, is_signed, channel;
static uint32_t rate, frames;           /* the block's length in sample frames */
static uint32_t block_len = 0x800;      /* 48h's block size (bytes) for 1Ch */
static uint32_t next_len;               /* the SB16 commands' block length (samples) for auto-initialize */
static int legacy;                      /* started by 14h/1Ch: auto-initialize goes on with 48h's size */
static uint64_t start_ns, paused_at_ns;
static int16_t direct;                  /* the last sample of 10h */
/* After a DMA block the DAC holds its last sample; the output is AC-coupled, so it fades (over
 * TAIL_NS here). Dropping to 0 clicked at every block in Privateer, whose interrupt handler starts the
 * next one; holding it for good left the driver's test block's level as an offset. */
static int tail[2];
static uint64_t tail_ns;
enum { TAIL_NS = 20000000 };

static void reply(uint8_t v)
{
	if (replies_len < sizeof replies) replies[replies_len++] = v;
}

/* The samples up to now are mixed with the state they were played with. */
static void flush(uint64_t now)
{
	opl_poll(now);
	mt32_poll(now);
	gm_poll(now);
}

static uint64_t block_end_ns(void)
{
	return start_ns + (uint64_t)frames * 1000000000u / rate;
}

static unsigned frame_bytes(void) { return (bits16 ? 2u : 1u) * (stereo ? 2u : 1u); }

/* A block of n samples (both channels' counted) in the current format. */
static void start_block(uint64_t now, uint32_t samples)
{
	/* a time constant is the rate of the frames (as DOSBox has it for the SB16's commands: X-Wing's
	 * SB16.WDR sets A5h, 11 kHz, for stereo), not of the bytes as on the Sound Blaster Pro */
	rate = dsp_rate ? dsp_rate : 1000000u / (256u - time_constant);
	if (!rate) rate = 11025;
	frames = stereo ? (samples + 1) / 2 : samples;
	channel = bits16 ? dma16() : dma8();
	start_ns = now;
	playing = 1;
	paused = 0;
	if (wc_trace) fprintf(stderr, "wc: sb: %u %s%s frames at %u Hz from %05x (DMA %d, %u left of %u)%s\n", frames,
		bits16 ? "16-bit" : "8-bit", stereo ? " stereo" : "", rate, dma_byte(channel, 0), channel,
		(unsigned)dma[channel].count + 1, (unsigned)dma[channel].base_count + 1, auto_init ? ", auto-initialize" : "");
}

/* The DMA channel's address and count after a block (the program may read them back). */
static void dma_advance(int c, uint32_t bytes)
{
	uint32_t n = c < 4 ? bytes : bytes / 2, left = (uint32_t)dma[c].count + 1;
	if (n < left) {
		dma[c].addr += (uint16_t)n;
		dma[c].count -= (uint16_t)n;
		return;
	}
	if (c < 4) dma_status |= (uint8_t)(1 << c); /* terminal count */
	if (dma[c].mode & 0x10) { /* auto-initialize: from the start again, as far as the block went */
		uint32_t rest = (n - left) % ((uint32_t)dma[c].base_count + 1);
		dma[c].addr = (uint16_t)(dma[c].base_addr + rest);
		dma[c].count = (uint16_t)(dma[c].base_count - rest);
	}
	else {
		dma[c].addr += (uint16_t)left;
		dma[c].count = 0xffff;
	}
}

static void raise_irq(int sixteen)
{
	mixer[0x82] |= sixteen ? 2 : 1;
	wc_irq_pending |= 1 << sb_irq();
}

static void command(uint64_t now)
{
	if (wc_trace >= 2 || (wc_trace && cmd != 0xd4 && cmd != 0xd0)) {
		fprintf(stderr, "wc: sb: DSP command %02x", cmd);
		for (unsigned i = 0; i < args_have; i++) fprintf(stderr, " %02x", args[i]);
		fprintf(stderr, "\n");
	}
	if (cmd >= 0xb0 && cmd <= 0xcf) { /* Bxh 16-bit, Cxh 8-bit: mode, length - 1 */
		if (cmd & 0x08) { /* recording: nothing comes in */
			return;
		}
		bits16 = cmd < 0xc0;
		stereo = (args[0] & 0x20) != 0;
		is_signed = (args[0] & 0x10) != 0;
		auto_init = (cmd & 0x04) != 0;
		next_len = (uint32_t)(args[1] | args[2] << 8) + 1;
		legacy = 0;
		start_block(now, next_len);
		return;
	}
	switch (cmd) {
	case 0x10: /* direct output: one sample */
		direct = (int16_t)((args[0] - 128) << 7);
		break;
	case 0x14: /* 8-bit single-cycle DMA output, length - 1 */
	case 0x1c: /* 8-bit auto-initialize DMA output, the block size of 48h */
		bits16 = stereo = is_signed = 0;
		auto_init = cmd == 0x1c;
		next_len = cmd == 0x1c ? block_len : (uint32_t)(args[0] | args[1] << 8) + 1;
		legacy = 1;
		start_block(now, next_len);
		break;
	case 0x48: /* block size for auto-initialize */
		block_len = (uint32_t)(args[0] | args[1] << 8) + 1;
		break;
	case 0x20: /* direct input: silence */
		reply(0x80);
		break;
	case 0x40: time_constant = args[0]; dsp_rate = 0; break;
	case 0x41: case 0x42: dsp_rate = (uint32_t)(args[0] << 8 | args[1]); break; /* output, input rate */
	case 0xd0: case 0xd5: /* pause (8-bit, 16-bit) */
		if (playing && !paused) {
			paused = 1;
			paused_at_ns = now;
		}
		break;
	case 0xd4: case 0xd6: /* continue */
		if (playing && paused) {
			start_ns += now - paused_at_ns;
			paused = 0;
		}
		break;
	case 0x45: case 0x47: auto_init = 1; break; /* continue auto-initialize */
	case 0xd9: case 0xda: auto_init = 0; break; /* exit auto-initialize after this block */
	case 0xd1: speaker = 1; break;
	case 0xd3: speaker = 0; break;
	case 0xd8: reply(speaker ? 0xff : 0x00); break;
	case 0xe0: reply((uint8_t)~args[0]); break; /* identification */
	case 0xe1: reply(4); reply(5); break; /* version 4.05: a Sound Blaster 16 */
	case 0xe3: { /* copyright */
		const char *c = "COPYRIGHT (C) CREATIVE TECHNOLOGY LTD, 1992.";
		for (const char *p = c; ; p++) {
			reply((uint8_t)*p);
			if (!*p) break;
		}
		break;
	}
	case 0xf2: raise_irq(0); break; /* raise the interrupt */
	case 0xf3: raise_irq(1); break;
	}
}

static unsigned arg_count(uint8_t c)
{
	if (c >= 0xb0 && c <= 0xcf) return 3;
	switch (c) {
	case 0x10: case 0x40: case 0x38: case 0xe0: case 0xe4: return 1;
	case 0x14: case 0x16: case 0x17: case 0x24: case 0x41: case 0x42: case 0x48: case 0x74: case 0x75: case 0x76:
	case 0x77: return 2;
	}
	return 0;
}

static void dsp_write(uint8_t v)
{
	uint64_t now = pc_now_ns();
	flush(now);
	if (args_need) {
		args[args_have++] = v;
		if (args_have == args_need) {
			args_need = 0;
			command(now);
		}
		return;
	}
	cmd = v;
	args_have = 0;
	args_need = arg_count(v);
	if (!args_need) command(now);
}

static void dsp_reset(void)
{
	flush(pc_now_ns());
	playing = paused = auto_init = 0;
	speaker = 0;
	args_need = 0;
	direct = 0;
	dsp_rate = 0;
	replies_len = 0;
	reply(0xaa);
}

/* ---- the program's side ---- */

static int fm_port(uint64_t port)
{
	uint64_t p = port - SB_BASE;
	return p <= 3 || p == 8 || p == 9;
}

int sb_port(uint64_t port)
{
	return present && ((port >= SB_BASE && port <= SB_BASE + 0xf) || port <= 0x0f || dma_high(port) ||
		dma_page_channel(port) >= 0);
}

/* The current address or count of a channel: where the block is now, when it plays from it. */
static uint16_t dma_reg(int c, int count)
{
	uint16_t v = count ? dma[c].count : dma[c].addr;
	uint64_t now = pc_now_ns();
	if (c == channel && playing && !paused && now < block_end_ns()) {
		uint32_t bytes = (uint32_t)((now - start_ns) * rate / 1000000000u) * frame_bytes();
		uint16_t done = (uint16_t)(c < 4 ? bytes : bytes / 2);
		v = count ? (uint16_t)(v - done) : (uint16_t)(v + done);
	}
	return v;
}

uint64_t sb_in(uint64_t port)
{
	if (port <= 0x07 || (dma_high(port) && port <= 0xce)) { /* address and count, low byte then high byte */
		int hi = port >= 0xc0;
		int r = hi ? (int)(port - 0xc0) / 2 : (int)port;
		int c = r / 2 + (hi ? 4 : 0);
		uint16_t v = dma_reg(c, r & 1);
		uint8_t b = dma_flipflop[hi] ? v >> 8 : v & 0xff;
		dma_flipflop[hi] ^= 1;
		return b;
	}
	if (port == 0x08 || port == 0xd0) {
		uint8_t s = port == 0x08 ? dma_status : 0;
		if (port == 0x08) dma_status &= 0xf0; /* reading clears the terminal counts */
		return s;
	}
	if (port <= 0x0f || dma_high(port) || dma_page_channel(port) >= 0) return 0xff;
	if (fm_port(port)) {
		uint64_t p = port - SB_BASE;
		return opl_in(p == 2 ? 0x38a : p == 3 ? 0x38b : p & 1 ? 0x389 : 0x388);
	}
	switch (port - SB_BASE) {
	case 0x5: /* mixer data */
		return mixer[mixer_index];
	case 0xa: /* read data */
		if (!replies_len) return 0xff;
		{
			uint8_t v = replies[0];
			memmove(replies, replies + 1, --replies_len);
			return v;
		}
	case 0xc: return 0x7f; /* write status: never busy */
	case 0xe: /* read status (data waiting); acknowledges the 8-bit interrupt */
		mixer[0x82] &= (uint8_t)~1;
		return replies_len ? 0xff : 0x7f;
	case 0xf: /* acknowledges the 16-bit interrupt */
		mixer[0x82] &= (uint8_t)~2;
		return 0xff;
	}
	return 0xff;
}

static void dma_controller_out(int hi, int r, uint8_t v)
{
	int first = hi ? 4 : 0;
	if (r < 8) {
		int c = first + r / 2;
		uint16_t *base = r & 1 ? &dma[c].base_count : &dma[c].base_addr;
		*base = dma_flipflop[hi] ? (uint16_t)((*base & 0x00ff) | v << 8) : (uint16_t)((*base & 0xff00) | v);
		if (r & 1) dma[c].count = *base;
		else dma[c].addr = *base;
		dma_flipflop[hi] ^= 1;
		return;
	}
	switch (r) {
	case 0x0a: /* single mask bit */
		if (v & 4) dma_mask |= (uint8_t)(1 << (first + (v & 3)));
		else dma_mask &= (uint8_t)~(1 << (first + (v & 3)));
		return;
	case 0x0b: dma[first + (v & 3)].mode = v; return;
	case 0x0c: dma_flipflop[hi] = 0; return;
	case 0x0d: dma_mask |= (uint8_t)(0x0f << first); dma_flipflop[hi] = 0; if (!hi) dma_status = 0; return;
	case 0x0e: dma_mask &= (uint8_t)~(0x0f << first); return;
	case 0x0f: dma_mask = (uint8_t)((dma_mask & ~(0x0f << first)) | (v & 0x0f) << first); return;
	}
}

void sb_out(uint64_t port, uint64_t value)
{
	uint8_t v = (uint8_t)value;
	if (port <= 0x0f) {
		dma_controller_out(0, (int)port, v);
		return;
	}
	if (dma_high(port)) {
		dma_controller_out(1, (int)(port - 0xc0) / 2, v);
		return;
	}
	int page = dma_page_channel(port);
	if (page >= 0) {
		dma[page].page = v;
		return;
	}
	if (fm_port(port)) {
		uint64_t p = port - SB_BASE;
		opl_out(p == 2 ? 0x38a : p == 3 ? 0x38b : p & 1 ? 0x389 : 0x388, value);
		return;
	}
	switch (port - SB_BASE) {
	case 0x4: mixer_index = v; break;
	case 0x5:
		if (mixer_index == 0x00) mixer_reset();
		else if (mixer_index != 0x82) mixer[mixer_index] = v; /* 82h, the interrupt status, is read-only */
		break;
	case 0x6:
		if (v & 1) dsp_reset();
		break;
	case 0xc: dsp_write(v); break;
	}
}

/* Sample s (0 left, 1 right) of frame i, full scale +-16384 (the AdLib is far quieter). */
static int frame_sample(uint32_t i, int s)
{
	uint32_t b = i * frame_bytes() + (stereo && s ? frame_bytes() / 2 : 0);
	if (bits16) {
		int v = ems_phys_byte(dma_byte(channel, b)) | ems_phys_byte(dma_byte(channel, b + 1)) << 8;
		return (is_signed ? (int16_t)v : v - 32768) >> 1;
	}
	int v = ems_phys_byte(dma_byte(channel, b));
	return (is_signed ? (int8_t)v : v - 128) << 7;
}

/* At the end of a block: advance the DMA channel, raise the interrupt, go on if auto-initialize. */
void sb_poll(uint64_t now)
{
	if (!playing || paused || now < block_end_ns()) return;
	uint64_t end = block_end_ns();
	uint32_t bytes = frames * frame_bytes();
	if (frames && !(dma_mask & (1 << channel))) { /* the last frame stays on the DAC for a moment */
		for (int s = 0; s < 2; s++) tail[s] = frame_sample(frames - 1, stereo ? s : 0);
		tail_ns = end;
	}
	dma_advance(channel, bytes);
	raise_irq(bits16);
	if (auto_init) start_block(end, legacy ? block_len : next_len);
	else playing = 0;
}

/* The left and right samples at time t, linearly between the DMA's frames. */
static void sample_at(uint64_t t, int out[2])
{
	out[0] = out[1] = 0;
	if (!speaker) return;
	if (!playing || paused || t < start_ns) {
		int v = direct;
		for (int s = 0; s < 2; s++) {
			out[s] = v;
			if (tail[s] && t >= tail_ns && t - tail_ns < TAIL_NS) {
				out[s] += (int)(tail[s] * (int64_t)(TAIL_NS - (t - tail_ns)) / TAIL_NS);
			}
		}
		return;
	}
	if (dma_mask & (1 << channel)) return;
	uint64_t pos = (t - start_ns) * rate * 256u / 1000000000u; /* in 1/256 frames */
	uint32_t i = (uint32_t)(pos >> 8);
	if (i >= frames) i = frames ? frames - 1 : 0; /* past the end until sb_poll sees it: the last frame */
	int f = (int)(pos & 0xff);
	for (int s = 0; s < 2; s++) {
		int s0 = frame_sample(i, stereo ? s : 0);
		int s1 = i + 1 < frames ? frame_sample(i + 1, stereo ? s : 0) : s0;
		out[s] = (s0 * (256 - f) + s1 * f) >> 8;
	}
}

/* Adds the card's output to n stereo frames at rate, the first one at time t0. */
void sb_mix(int16_t *out, unsigned n, unsigned out_rate, uint64_t t0)
{
	if (!present || (!playing && !direct && !tail[0] && !tail[1])) return;
	for (unsigned i = 0; i < n; i++) {
		int s[2];
		sample_at(t0 + (uint64_t)i * 1000000000u / out_rate, s);
		for (int c = 0; c < 2; c++) {
			int v = out[2 * i + c] + s[c];
			out[2 * i + c] = (int16_t)(v > 32767 ? 32767 : v < -32768 ? -32768 : v);
		}
	}
}

void sb_init(void)
{
	const char *on = getenv("WC_SB");
	present = !on || strcmp(on, "0");
	mixer_reset();
}
