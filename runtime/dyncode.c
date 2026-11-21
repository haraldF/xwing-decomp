/* Code a program generates at runtime, interpreted: X-Wing's sprite scaler (section 22) writes its
 * drawing code into an area of the section (where the file has nine unrolled runs of `mov [bx+disp],al`):
 * a store for every pixel, a reload of BX and DS where the sprite crosses into the next segment, a RET
 * where a call should end, and calls it at the pixel where it should start, sometimes 2 bytes into a
 * store, whose displacement then reads as `mov reg8,imm8`. The recompiled code can't follow that, so
 * run_code() hands the area (wc_section.dyn_lo/dyn_hi, from WcRecomp's unrolledRuns) to this. Only those
 * instructions are known; anything else stops the program with its bytes, to be added here. */
#include <stdio.h>
#include <stdlib.h>

#include "host.h"
#include "wc_rt.h"

static uint16_t pop16(void)
{
	uint16_t sp = (uint16_t)rd(R_SP, 2);
	uint16_t v = (uint16_t)mrd(lin(rd(R_SS, 2), sp), 2);
	wr(R_SP, 2, (uint16_t)(sp + 2));
	return v;
}

void dyn_run(const struct wc_section *s, uint32_t code)
{
	static const uint16_t reg8[8] = { R_AL, R_CL, R_DL, R_BL, R_AH, R_CH, R_DH, R_BH };
	uint32_t cs = (uint32_t)rd(R_CS, 2);
	uint32_t at = s->lo + (uint32_t)(wc_reloc * 16) + (code - s->virt); /* the runtime linear address */
	for (;;) {
		uint32_t here = code_addr(at);
		TRACE_INS(here);
		uint8_t b0 = (uint8_t)mrd(at, 1), b1 = (uint8_t)mrd(at + 1, 1), b2 = (uint8_t)mrd(at + 2, 1);
		if (b0 == 0x88 && b1 == 0x87) { /* mov [bx+disp16],al */
			uint16_t disp = (uint16_t)mrd(at + 2, 2);
			mwr(lin(rd(R_DS, 2), (uint16_t)(rd(R_BX, 2) + disp)), 1, rd(R_AL, 1));
			at += 4;
		}
		else if (b0 == 0x2e && (b1 == 0x8b || b1 == 0x8e) && b2 == 0x1e) { /* mov bx / ds, cs:[disp16] */
			uint16_t v = (uint16_t)mrd(lin(cs, (uint16_t)mrd(at + 3, 2)), 2);
			wr(b1 == 0x8b ? R_BX : R_DS, 2, v);
			at += 5;
		}
		else if (b0 >= 0xb0 && b0 <= 0xb7) { /* mov reg8,imm8 */
			wr(reg8[b0 - 0xb0], 1, b1);
			at += 2;
		}
		else if (b0 == 0xc3) { /* ret */
			uint32_t target = (uint32_t)lin(cs, pop16());
			if (!is_return(code_addr(target))) run(target);
			return;
		}
		else {
			fflush(stdout);
			fprintf(stderr, "wc: generated code at %05x (code address %06x): %02x %02x %02x %02x %02x is not interpreted "
				"(dyncode.c)\n", at, here, b0, b1, b2, (unsigned)mrd(at + 3, 1), (unsigned)mrd(at + 4, 1));
			cpu_report(stderr);
			host_exit(3);
		}
	}
}
