/* General MIDI: the MIDI behind the MPU-401 (mt32.c's ports 330h/331h) to Apple's DLS synthesizer
 * (AudioToolbox, macOS only; its built-in sound set is Roland's GS one). WC_GM=1 turns it on,
 * WC_GM=file a SoundFont (.sf2) or DLS bank of one's own instead. Rendered on the emulation's thread
 * up to the current emulated time, as the MT-32 is (mt32.c), never connected to an output of its own:
 * sound.c has the output and WC_WAV. X-Wing plays it with GMIDI.MDR (dos.c names it in SETMUSE.INI). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "wc_rt.h"

uint64_t pc_now_ns(void);
int pc_warping(void);
int sound_open(unsigned rate);
void sound_out(int16_t *frames, unsigned count, uint64_t t0);
void sound_skipped(uint64_t behind_ms, uint64_t kept_ms);

#if defined(__APPLE__) && !defined(__EMSCRIPTEN__)
#include <AudioToolbox/AudioToolbox.h>

enum { RATE = 44100, CHUNK = 512 };
/* Apple's synthesizer plays X-Wing's music near full scale (99.9% of the samples under 28000, 0.02%
 * clipped): 0.6 of it leaves room for the Sound Blaster mixed on top, about as loud as the MT-32 */
#define GAIN (0.6f * 32767.0f)

static AudioUnit unit;
static int playing;
static uint64_t start_ns, frames_done;
static Float64 sample_time;

/* the MIDI stream: running status, the bytes of the message so far, SysEx */
static uint8_t status, msg[2];
static unsigned have;
static uint8_t sysex[4096];
static unsigned sysex_len;
static int in_sysex;

static uint64_t mono_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* WC_TRACE: a call into the synthesizer that took long (the emulation stands still meanwhile) */
static void slow(const char *what, uint64_t t0)
{
	uint64_t took = mono_ns() - t0;
	if (took > 5000000 && wc_trace) fprintf(stderr, "wc: General MIDI: %s took %.1f ms\n", what, took / 1e6);
}

int gm_active(void)
{
	return unit != NULL;
}

void gm_poll(uint64_t now)
{
	if (!unit) return;
	uint64_t due = (now - start_ns) * RATE / 1000000000u;
	if (due > frames_done + RATE / 10) { /* stalled: skip */
		if (!pc_warping()) sound_skipped((due - frames_done) * 1000 / RATE, 100);
		frames_done = due - RATE / 10;
	}
	int out = playing && !pc_warping();
	float left[CHUNK], right[CHUNK];
	int16_t buf[2 * CHUNK];
	while (frames_done < due) {
		UInt32 n = due - frames_done > CHUNK ? CHUNK : (UInt32)(due - frames_done);
		struct { AudioBufferList list; AudioBuffer second; } bl;
		bl.list.mNumberBuffers = 2;
		bl.list.mBuffers[0] = (AudioBuffer){ 1, n * 4, left };
		bl.second = (AudioBuffer){ 1, n * 4, right };
		AudioUnitRenderActionFlags flags = 0;
		AudioTimeStamp ts = { 0 };
		ts.mSampleTime = sample_time;
		ts.mFlags = kAudioTimeStampSampleTimeValid;
		struct timespec r0, r1;
		clock_gettime(CLOCK_MONOTONIC, &r0);
		OSStatus rs = AudioUnitRender(unit, &flags, &ts, 0, n, &bl.list);
		clock_gettime(CLOCK_MONOTONIC, &r1);
		uint64_t took = (uint64_t)(r1.tv_sec - r0.tv_sec) * 1000000000u + (uint64_t)r1.tv_nsec - (uint64_t)r0.tv_nsec;
		if (took > 5000000 && wc_trace) fprintf(stderr, "wc: General MIDI: rendering %u frames took %.1f ms\n", (unsigned)n, took / 1e6);
		if (rs != noErr) {
			memset(left, 0, sizeof left);
			memset(right, 0, sizeof right);
		}
		sample_time += n;
		for (UInt32 i = 0; i < n; i++) {
			float l = left[i] * GAIN, r = right[i] * GAIN;
			buf[2 * i] = (int16_t)(l > 32767 ? 32767 : l < -32768 ? -32768 : l);
			buf[2 * i + 1] = (int16_t)(r > 32767 ? 32767 : r < -32768 ? -32768 : r);
		}
		if (out) sound_out(buf, n, start_ns + frames_done * 1000000000u / RATE);
		frames_done += n;
	}
}

static unsigned data_bytes(uint8_t s)
{
	switch (s & 0xf0) {
	case 0xc0: case 0xd0: return 1;
	case 0xf0: return s == 0xf1 || s == 0xf3 ? 1 : s == 0xf2 ? 2 : 0;
	}
	return 2;
}

/* A byte of MIDI from the program: complete messages go to the synthesizer. */
void gm_midi(uint8_t b)
{
	if (!unit) return;
	if (b >= 0xf8) return; /* real time: clock, active sensing, ... */
	if (in_sysex) {
		if (sysex_len < sizeof sysex) sysex[sysex_len++] = b;
		if (b == 0xf7 || (b & 0x80)) {
			in_sysex = 0;
			gm_poll(pc_now_ns());
			if (b == 0xf7) {
				uint64_t t0 = mono_ns();
				MusicDeviceSysEx(unit, sysex, sysex_len);
				slow("a SysEx", t0);
			}
			if (b == 0xf7) return;
		}
		else return;
	}
	if (b == 0xf0) {
		in_sysex = 1;
		sysex_len = 0;
		sysex[sysex_len++] = b;
		return;
	}
	if (b & 0x80) {
		status = b;
		have = 0;
		if (data_bytes(b) == 0) status = 0; /* system common without data: nothing to send */
		return;
	}
	if (!status) return;
	msg[have++] = b;
	if (have < data_bytes(status)) return;
	have = 0;
	if (status >= 0xf0) { /* system common: done with it */
		status = 0;
		return;
	}
	gm_poll(pc_now_ns()); /* the sound up to this moment, before the message */
	uint64_t t0 = mono_ns();
	MusicDeviceMIDIEvent(unit, status, msg[0], data_bytes(status) > 1 ? msg[1] : 0, 0);
	if (wc_trace) {
		char what[32];
		snprintf(what, sizeof what, "MIDI %02x %02x", status, msg[0]);
		slow(what, t0);
	}
}

static int check(OSStatus s, const char *what)
{
	if (s != noErr) fprintf(stderr, "wc: WC_GM: %s failed (%d)\n", what, (int)s);
	return s == noErr;
}

void gm_init(void)
{
	const char *gm = getenv("WC_GM");
	if (!gm || !*gm || !strcmp(gm, "0")) return;
	AudioComponentDescription d = { kAudioUnitType_MusicDevice, kAudioUnitSubType_DLSSynth, kAudioUnitManufacturer_Apple, 0, 0 };
	AudioComponent c = AudioComponentFindNext(NULL, &d);
	if (!c || !check(AudioComponentInstanceNew(c, &unit), "opening Apple's DLS synthesizer")) {
		unit = NULL;
		exit(1);
	}
	if (strcmp(gm, "1")) { /* a sound bank of one's own */
		CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)gm, (CFIndex)strlen(gm), false);
		OSStatus s = AudioUnitSetProperty(unit, kMusicDeviceProperty_SoundBankURL, kAudioUnitScope_Global, 0, &url, sizeof url);
		CFRelease(url);
		if (!check(s, "loading the sound bank")) exit(1);
	}
	AudioStreamBasicDescription f = { 0 };
	f.mSampleRate = RATE;
	f.mFormatID = kAudioFormatLinearPCM;
	f.mFormatFlags = kAudioFormatFlagsNativeFloatPacked | kAudioFormatFlagIsNonInterleaved;
	f.mBytesPerPacket = 4;
	f.mFramesPerPacket = 1;
	f.mBytesPerFrame = 4;
	f.mChannelsPerFrame = 2;
	f.mBitsPerChannel = 32;
	UInt32 max = CHUNK;
	Float64 rate = RATE;
	if (!check(AudioUnitSetProperty(unit, kAudioUnitProperty_SampleRate, kAudioUnitScope_Output, 0, &rate, sizeof rate), "the rate") ||
		!check(AudioUnitSetProperty(unit, kAudioUnitProperty_StreamFormat, kAudioUnitScope_Output, 0, &f, sizeof f), "the format") ||
		!check(AudioUnitSetProperty(unit, kAudioUnitProperty_MaximumFramesPerSlice, kAudioUnitScope_Global, 0, &max, sizeof max), "the slice") ||
		!check(AudioUnitInitialize(unit), "starting the synthesizer")) {
		exit(1);
	}
	fprintf(stderr, "wc: General MIDI: Apple's DLS synthesizer%s%s\n", strcmp(gm, "1") ? " with " : "", strcmp(gm, "1") ? gm : "");
	playing = sound_open(RATE);
	start_ns = pc_now_ns();
}

#else /* no General MIDI synthesizer here */

int gm_active(void) { return 0; }
void gm_poll(uint64_t now) { (void)now; }
void gm_midi(uint8_t b) { (void)b; }
void gm_init(void)
{
	const char *gm = getenv("WC_GM");
	if (gm && *gm && strcmp(gm, "0")) fprintf(stderr, "wc: WC_GM: no General MIDI synthesizer in this build (macOS only)\n");
}

#endif
