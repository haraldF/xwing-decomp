/* AdLib: the OPL2 at ports 388h (index, status) and 389h (data), emulated by Nuked-OPL3
 * (third_party/Nuked-OPL3, LGPL 2.1), which runs in OPL2 mode until a program enables OPL3; its
 * second register bank is at 38Ah/38Bh (X-Wing's FM4.MDR: four-operator voices, stereo). The Sound
 * Blaster 16 has the same chip at 2x0h-2x3h and 2x8h/2x9h (sb.c passes them on).
 * Samples are made on the emulation's thread up to the current real time whenever devices are
 * polled, so register writes land at about the right moment; the host plays them. */
#include "host.h"
#include "opl3.h"
#include "wc_rt.h"

uint64_t pc_now_ns(void);
int pc_warping(void);
int sound_open(unsigned rate);
void sound_out(int16_t *frames, unsigned count, uint64_t t0);
void sound_skipped(uint64_t behind_ms, uint64_t kept_ms);
int mt32_active(void);
int gm_active(void);

#define OPL_RATE 49716u /* the chip's own sample rate (14.31818 MHz / 288) */

static opl3_chip chip;
static uint16_t index_reg;   /* 100h + the index for the second bank */
static int playing;          /* there is somewhere for the samples to go */
static uint64_t start_ns, frames_done;

/* ---- timers: status bits 7 (any), 6 (timer 1, 80 us steps), 5 (timer 2, 320 us steps) ---- */

static uint8_t timer_value[2], timer_control, status;
static uint64_t timer_start_ns[2];
/* A read of the status port takes ~1 us on the ISA bus, and drivers wait by reading it: Miles's AdLib
 * driver (Privateer) starts timer 1 (80 us) and expects it run out after 200 reads. The emulated reads
 * take a few instructions, so each one moves the timers' clock on by 1 us. */
static uint64_t io_ns;

static void timers(uint64_t now)
{
	for (int t = 0; t < 2; t++) {
		if (!(timer_control & (1 << t)) || (timer_control & (0x40 >> t))) continue; /* stopped or masked */
		uint64_t period = (256u - timer_value[t]) * (t ? 320000u : 80000u);
		if (now - timer_start_ns[t] >= period) status |= (uint8_t)(0x40 >> t) | 0x80;
	}
}

/* ---- sound ---- */

/* Make the samples from where we left off up to now (at most 0.1 s at once). */
void opl_poll(uint64_t now)
{
	timers(now + io_ns);
	if (!playing) return;
	uint64_t due = (now - start_ns) * OPL_RATE / 1000000000u;
	if (pc_warping()) frames_done = due; /* the quick start (pc.c): no sound to make yet, none to queue */
	if (due > frames_done + OPL_RATE / 10) { /* stalled: skip */
		sound_skipped((due - frames_done) * 1000 / OPL_RATE, 100);
		frames_done = due - OPL_RATE / 10;
	}
	int16_t buf[2 * 512];
	while (frames_done < due) {
		uint32_t n = due - frames_done > 512 ? 512 : (uint32_t)(due - frames_done);
		for (uint32_t i = 0; i < n; i++) OPL3_Generate(&chip, buf + 2 * i);
		sound_out(buf, n, start_ns + frames_done * 1000000000u / OPL_RATE);
		frames_done += n;
	}
}

uint64_t opl_in(uint64_t port)
{
	if (port == 0x388 || port == 0x38a) {
		io_ns += 1000;
		timers(pc_now_ns() + io_ns);
		return status;
	}
	return 0xff;
}

void opl_out(uint64_t port, uint64_t value)
{
	if (port == 0x388 || port == 0x38a) {
		index_reg = (uint16_t)((uint8_t)value | (port == 0x38a ? 0x100 : 0));
		return;
	}
	uint8_t v = (uint8_t)value;
	switch (index_reg) {
	case 0x02: timer_value[0] = v; break;
	case 0x03: timer_value[1] = v; break;
	case 0x04:
		if (v & 0x80) { /* reset the flags */
			status = 0;
			break;
		}
		for (int t = 0; t < 2; t++) {
			if ((v & (1 << t)) && !(timer_control & (1 << t))) timer_start_ns[t] = pc_now_ns() + io_ns;
		}
		timer_control = v;
		break;
	default:
		opl_poll(pc_now_ns()); /* the sound up to this moment is made with the old registers */
		OPL3_WriteReg(&chip, index_reg, v);
		break;
	}
}

void opl_init(void)
{
	OPL3_Reset(&chip, OPL_RATE);
	playing = !mt32_active() && !gm_active() && sound_open(OPL_RATE); /* the MT-32 or General MIDI has it otherwise */
	start_ns = pc_now_ns();
}
