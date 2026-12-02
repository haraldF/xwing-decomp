/* Two players over UDP. Both PCs run the whole game on the emulated clock (WC_CLOCK=instructions),
 * so the same inputs at the same instruction make the same game; only inputs travel.
 *   WC_NET=host:port        the host: plays the game, waits for the friend
 *   WC_NET=join:host:port   the friend: with WC_NET_CRAFT="RED 2" flies that craft (pc.c xfly_hook: stick,
 *                           mouse, throttle lever, the craft's keys), else watches the host's game
 *   WC_NET_DELAY=n          input delay in blocks of 1/30 s (default 3)
 *   WC_NET_LOSS=percent     drop this share of the packets sent, for testing
 *   WC_NET_UNPACED=1        both run as fast as they can instead of in real time, for testing
 *   WC_NET_LOG=1            print the machine's hash once a second, to compare two runs
 *   WC_NET_MUTE=1           no sound from this one, with both on one PC
 *   WC_NET_PREDICT=0        the friend's view doesn't run ahead of the game (see pc.c)
 * Time is cut into blocks of 1/30 s of emulated time. What a player does during block B is carried
 * out in block B + delay, on both PCs, and neither enters a block before it holds the other's
 * inputs for it. Packets are unreliable and repeat everything the other side hasn't acknowledged,
 * so a lost one costs nothing but the wait for the next. The game (and a save) must be the same on
 * both sides, which the handshake checks. */
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include "host.h"
#include "net.h"
#include "wc_rt.h"

enum {
	BLOCK_NS = 33333333,
	RING = 512,            /* blocks kept */
	MAX_EVENTS = 12,       /* per block; more wait for the next one */
	MAX_PACKET = 1200,
	HASH_EVERY = 30,       /* blocks */
	SEND_NS = 5000000,     /* repeat at most this often */
	PEER_GONE_NS = 5000000000u,
	MAGIC = 0x324e4357,    /* "WCN2" */
};

enum { P_HELLO = 1, P_WELCOME, P_BLOCKS };
enum { E_KEY = 1, E_MOUSE, E_MOUSE_MOVE, E_JOYSTICK, E_THROTTLE, E_INVINCIBLE };

struct event { uint8_t type, code; int16_t a, b, c; };

struct block {
	uint32_t number;       /* valid when it matches the slot's block */
	int valid;
	int8_t x, y, roll, throttle;
	uint8_t fire, count, keys;
	int8_t target; /* the friend's, which only their view knows: for their missiles */
	uint16_t key;          /* X-Wing: a key of the friend's, as the game's key reader makes it (0: none) */
	int16_t mouse_x, mouse_y; /* X-Wing: their mouse's motion in this block */
	uint32_t hash_block;   /* which block hash is of (0: none) */
	uint64_t hash;
	struct event events[MAX_EVENTS];
};

int wc_net_on, wc_net_join;
static int sock, delay_blocks = 3, loss, net_log;
static struct sockaddr_storage peer;
static socklen_t peer_len;
static int have_peer, peer_gone;
static struct block local[RING], remote[RING];
static uint32_t next_block, local_top; /* the next block to enter; local blocks exist up to here */
static uint32_t peer_next;             /* the next block we hold nothing of */
static uint32_t peer_acked;            /* the peer holds our blocks below this */
static uint64_t next_block_ns, last_send_ns, last_heard_ns;
static time_t time_base;
static uint64_t hashes[RING];
static int desyncs;

static pthread_mutex_t pending_lock = PTHREAD_MUTEX_INITIALIZER;
static struct event pending[256];
static int pending_count;
static _Thread_local int applying;

/* the friend's controls: what they hold now, and what is in force in this block */
static uint8_t held[128];
static int stick_x, stick_y, stick_roll, stick_fire;
static int friend_throttle = -1; /* their throttle lever, 0..1000, -1: none */
static uint16_t friend_keys[16];  /* X-Wing: their keys, one into each block */
static int friend_key_count, friend_mouse_x, friend_mouse_y;
static uint8_t friend_flags;      /* their shift keys, as the BIOS keeps them */
static char friend_craft[17];    /* WC_NET_CRAFT on the friend's side: both PCs know it */
static struct { int x, y, roll, throttle, fire, watch, burn, keys, target, mouse_x, mouse_y; } in_frame; /* what this frame goes by */
static uint16_t frame_keys[32]; /* X-Wing: the friend's keys due, one a frame */
static int frame_key_count;
static uint32_t frame_block; /* the block it goes by */
static int watch_wanted;
static int steer_seen; /* a tap shorter than a block still counts */
/* The friend's mouse: a stick and buttons, as the game's own in flight (FUN_13be_0d0d). A key steering
 * sets it aside until it moves again. */
static struct mouse { int x, y, moved, buttons, burn; uint64_t right_ns; } mouse = { .x = 160, .y = 52 }, ahead_mouse;
enum { DOUBLE_NS = 500000000 };
static uint8_t view_keys[16], view_down[128]; /* T and L, for the friend's view alone */
static int view_keys_count;
static struct block ahead_now; /* the controls as they are this moment, not in a block yet (net_ahead) */
static int ahead_saving;

static uint64_t mono_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static uint64_t fnv(uint64_t h, const void *data, size_t n)
{
	const uint8_t *p = data;
	while (n--) h = (h ^ *p++) * 0x100000001b3u;
	return h;
}

static uint64_t file_hash(uint64_t h, const char *name)
{
	extern const char *wc_game_dir;
	char path[1100], buf[65536];
	snprintf(path, sizeof path, "%s/%s", wc_game_dir, name);
	FILE *f = fopen(path, "rb");
	size_t n;
	h = fnv(h, f ? "+" : "-", 1);
	while (f && (n = fread(buf, 1, sizeof buf, f)) > 0) h = fnv(h, buf, n);
	if (f) fclose(f);
	return h;
}

static int by_name(const void *a, const void *b)
{
	return strcasecmp(*(char *const *)a, *(char *const *)b);
}

/* The game, its settings, the pilots and the settings here that change what the game does. Values
 * that are paths (a sound font, the MT-32's ROMs) count only as set or not. */
static uint64_t setup_hash(void)
{
	extern const char *wc_game_dir;
	static const char *const env[] = { "WC_CYCLES", "WC_SB", "WC_EMS", "WC_JOYSTICK", "WC_LOAD_SEG", "WC_INVINCIBLE",
		"WC_MISSION_PATCHES", "WC_TARGET_SHIELDS" };
	static const char *const set[] = { "WC_MT32", "WC_GM" };
	const char *files[] = { wc_program.exe, "OPTIONS.CFG", "SETMUSE.INI", "LANDRU.CFG" };
	uint64_t h = 0xcbf29ce484222325u;
	for (size_t i = 0; i < sizeof files / sizeof *files; i++) h = file_hash(h, files[i]);
	DIR *d = opendir(wc_game_dir); /* every pilot: the registration lists them */
	char *pilots[256];
	size_t count = 0;
	for (struct dirent *e; d && (e = readdir(d)) && count < sizeof pilots / sizeof *pilots;) {
		size_t len = strlen(e->d_name);
		if (len > 4 && !strcasecmp(e->d_name + len - 4, ".plt")) pilots[count++] = strdup(e->d_name);
	}
	if (d) closedir(d);
	qsort(pilots, count, sizeof *pilots, by_name);
	for (size_t i = 0; i < count; i++) {
		char upper[256];
		size_t j = 0;
		for (; pilots[i][j] && j < sizeof upper - 1; j++) upper[j] = (char)toupper((unsigned char)pilots[i][j]);
		upper[j] = 0;
		h = file_hash(fnv(h, upper, j + 1), pilots[i]);
		free(pilots[i]);
	}
	for (size_t i = 0; i < sizeof env / sizeof *env; i++) {
		const char *e = getenv(env[i]);
		h = fnv(h, e ? e : "-", strlen(e ? e : "-") + 1);
	}
	for (size_t i = 0; i < sizeof set / sizeof *set; i++) {
		const char *e = getenv(set[i]);
		h = fnv(h, e && *e && strcmp(e, "0") ? "+" : "-", 1);
	}
	return h;
}

static void fail(const char *what)
{
	fprintf(stderr, "wc: net: %s\n", what);
	host_exit(6);
}

void net_init(void)
{
	const char *spec = getenv("WC_NET");
	if (!spec) return;
	wc_net_on = 1;
	setenv("WC_CLOCK", "instructions", 1);
	const char *d = getenv("WC_NET_DELAY");
	if (d) delay_blocks = atoi(d);
	if (delay_blocks < 1) delay_blocks = 1;
	if (delay_blocks > 60) delay_blocks = 60;
	const char *l = getenv("WC_NET_LOSS");
	if (l) loss = atoi(l);
	net_log = getenv("WC_NET_LOG") != NULL;
	watch_wanted = getenv("WC_NET_WATCH") != NULL;

	char host[256] = "";
	int port = 0;
	if (sscanf(spec, "host:%d", &port) == 1) wc_net_join = 0;
	else if (sscanf(spec, "join:%255[^:]:%d", host, &port) == 2) wc_net_join = 1;
	else fail("WC_NET must be host:port or join:host:port");

	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0) fail("no socket");
	fcntl(sock, F_SETFL, fcntl(sock, F_GETFL) | O_NONBLOCK);
	if (wc_net_join) {
		struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_DGRAM }, *res;
		char service[16];
		snprintf(service, sizeof service, "%d", port);
		if (getaddrinfo(host, service, &hints, &res) || !res) fail("can't find the host");
		memcpy(&peer, res->ai_addr, res->ai_addrlen);
		peer_len = res->ai_addrlen;
		freeaddrinfo(res);
		have_peer = 1;
	} else {
		struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_ANY) };
		if (bind(sock, (struct sockaddr *)&a, sizeof a) < 0) fail("can't use that port");
	}
}

static void send_packet(const void *data, size_t n)
{
	if (!have_peer || (loss && rand() % 100 < loss)) return;
	sendto(sock, data, n, 0, (struct sockaddr *)&peer, peer_len);
}

static void send_small(uint8_t type, uint64_t a, uint64_t b, uint64_t c)
{
	uint8_t p[29];
	uint32_t magic = MAGIC;
	memcpy(p, &magic, 4);
	p[4] = type;
	memcpy(p + 5, &a, 8);
	memcpy(p + 13, &b, 8);
	memcpy(p + 21, &c, 8);
	send_packet(p, sizeof p);
}

/* What the host decides for both: its time zone (DOS's clock is local time) and whether the game has a
 * joystick (the window's, when it first looks). */
static long utc_offset;
enum { WELCOME_STICK = 1 };

static uint64_t welcome_flags(void)
{
	int joystick_present(void);
	return (uint64_t)(int64_t)utc_offset << 8 | (joystick_present() ? WELCOME_STICK : 0);
}

static void welcome(void)
{
	send_small(P_WELCOME, (uint64_t)time_base, setup_hash(), welcome_flags());
}

/* Handshake: the friend says hello with their setup's hash; the host answers with the time. */
void net_connect(void)
{
	if (!wc_net_on) return;
	const uint64_t mine = setup_hash();
	uint8_t p[MAX_PACKET];
	uint64_t last = 0;
	if (wc_net_join) {
		const char *craft = getenv("WC_NET_CRAFT");
		if (craft) snprintf(friend_craft, sizeof friend_craft, "%s", craft);
	}
	fprintf(stderr, wc_net_join ? "wc: net: joining\n" : "wc: net: waiting for your friend\n");
	for (;;) {
		struct sockaddr_storage from;
		socklen_t from_len = sizeof from;
		ssize_t n = recvfrom(sock, p, sizeof p, 0, (struct sockaddr *)&from, &from_len);
		uint32_t magic = 0;
		if (n >= 29) memcpy(&magic, p, 4);
		if (magic == MAGIC) {
			uint64_t a, b, c;
			memcpy(&a, p + 5, 8);
			memcpy(&b, p + 13, 8);
			memcpy(&c, p + 21, 8);
			if (!wc_net_join && p[4] == P_HELLO) {
				memcpy(friend_craft, &b, 8);
				memcpy(friend_craft + 8, &c, 8);
				friend_craft[16] = 0;
				memcpy(&peer, &from, from_len);
				peer_len = from_len;
				have_peer = 1;
				if (!time_base) {
					time_base = time(NULL);
					struct tm tm;
					localtime_r(&time_base, &tm);
					utc_offset = tm.tm_gmtoff;
				}
				welcome();
				if (a != mine) fail("your friend's game, pilots or settings differ from yours");
				break;
			}
			if (wc_net_join && p[4] == P_WELCOME) {
				if (b != mine) fail("the host's game, pilots or settings differ from yours");
				time_base = (time_t)a;
				utc_offset = (long)((int64_t)c >> 8);
				void joystick_set_present(int on);
				joystick_set_present((c & WELCOME_STICK) != 0);
				break;
			}
		}
		uint64_t now = mono_ns();
		if (wc_net_join && now - last > 100000000u) {
			uint64_t name[2];
			memcpy(name, friend_craft, sizeof name);
			send_small(P_HELLO, mine, name[0], name[1]);
			last = now;
		}
		usleep(1000);
	}
	fprintf(stderr, "wc: net: connected, %s, input delay %d ms\n", wc_net_join ? "you are the friend" : "you are the host",
		delay_blocks * 1000 / 30);
	if (*friend_craft) fprintf(stderr, "wc: net: the friend flies %s\n", friend_craft);
	last_heard_ns = mono_ns();
	for (uint32_t b = 0; b < (uint32_t)delay_blocks; b++) { /* nobody can have done anything by then */
		local[b].number = b;
		local[b].valid = 1;
		remote[b].number = b;
		remote[b].valid = 1;
	}
	local_top = peer_next = peer_acked = (uint32_t)delay_blocks;
}

static void send_blocks(void)
{
	uint8_t p[MAX_PACKET];
	uint32_t magic = MAGIC;
	memcpy(p, &magic, 4);
	p[4] = P_BLOCKS;
	memcpy(p + 5, &peer_next, 4); /* acknowledges everything below */
	size_t at = 11;
	uint16_t count = 0;
	for (uint32_t b = peer_acked; b < local_top; b++) {
		const struct block *s = &local[b % RING];
		size_t size = offsetof(struct block, events) + s->count * sizeof(struct event);
		if (at + size > sizeof p) break;
		memcpy(p + at, s, size);
		at += size;
		count++;
	}
	memcpy(p + 9, &count, 2);
	send_packet(p, at);
}

static uint32_t pending_hash_block[RING];
static uint64_t pending_hash[RING];

static void receive(void)
{
	uint8_t p[MAX_PACKET];
	ssize_t n;
	while ((n = recvfrom(sock, p, sizeof p, 0, NULL, NULL)) >= 11) {
		uint32_t magic;
		memcpy(&magic, p, 4);
		if (magic != MAGIC) continue;
		if (p[4] == P_HELLO) { /* our welcome got lost: it is sent again */
			welcome();
			continue;
		}
		if (p[4] != P_BLOCKS) continue;
		last_heard_ns = mono_ns();
		uint32_t acked;
		uint16_t count;
		memcpy(&acked, p + 5, 4);
		memcpy(&count, p + 9, 2);
		if (acked > peer_acked && acked <= local_top) peer_acked = acked;
		size_t at = 11;
		for (uint16_t i = 0; i < count; i++) {
			struct block s;
			size_t head = offsetof(struct block, events);
			if (at + head > (size_t)n) break;
			memcpy(&s, p + at, head);
			size_t size = head + s.count * sizeof(struct event);
			if (s.count > MAX_EVENTS || at + size > (size_t)n) break;
			if (s.number == peer_next) {
				struct block *d = &remote[s.number % RING];
				memcpy(d, p + at, size);
				d->valid = 1;
				peer_next++;
				if (s.hash_block) {
					pending_hash_block[s.hash_block % RING] = s.hash_block;
					pending_hash[s.hash_block % RING] = s.hash;
				}
			}
			at += size;
		}
	}
}

static void pump(void)
{
	uint64_t now = mono_ns();
	receive();
	if (now - last_send_ns >= SEND_NS) {
		last_send_ns = now;
		send_blocks();
	}
}

static int clamp127(int v)
{
	return v < -127 ? -127 : v > 127 ? 127 : v;
}

/* The keys down, or pressed since the last block, that go by the frame, as NET_KEY_* bits. */
static int steer_bits(uint8_t code)
{
	switch (code) {
	case 0x47: return NET_KEY_UP | NET_KEY_LEFT;
	case 0x48: return NET_KEY_UP;
	case 0x49: return NET_KEY_UP | NET_KEY_RIGHT;
	case 0x4b: return NET_KEY_LEFT;
	case 0x4d: return NET_KEY_RIGHT;
	case 0x4f: return NET_KEY_DOWN | NET_KEY_LEFT;
	case 0x50: return NET_KEY_DOWN;
	case 0x51: return NET_KEY_DOWN | NET_KEY_RIGHT;
	case 0x33: case 0x52: return NET_KEY_ROLL_LEFT;
	case 0x34: case 0x53: return NET_KEY_ROLL_RIGHT;
	case 0x2a: case 0x36: return NET_KEY_SHIFT;
	case 0x1c: return NET_KEY_MISSILE;
	}
	return 0;
}

static void mouse_event(int x, int y, int buttons)
{
	if (x < 0) x = 0;
	if (x > 319) x = 319;
	if (y < 0) y = 0;
	if (y > 199) y = 199;
	if (x != mouse.x || y != mouse.y) mouse.moved = 1;
	mouse.x = x;
	mouse.y = y;
	if ((buttons & 2) && !(mouse.buttons & 2)) { /* the right button, tapped and then held: the afterburner */
		const uint64_t now = mono_ns();
		mouse.burn = now - mouse.right_ns < DOUBLE_NS;
		mouse.right_ns = now;
	}
	if (!(buttons & 2)) mouse.burn = 0;
	if ((buttons & 3) == 3 && (mouse.buttons & 3) != 3) steer_seen |= NET_KEY_MISSILE; /* both */
	mouse.buttons = buttons;
}

/* The friend's input: their keys and stick become the wingman's controls. */
static void friend_event(const struct event *e)
{
	switch (e->type) {
	case E_KEY:
		held[e->code & 0x7f] = !(e->code & 0x80);
		{
			uint16_t pc_xwing_key(uint8_t scan, uint8_t *flags);
			const uint16_t k = pc_xwing_key(e->code, &friend_flags);
			if (k && friend_key_count < (int)(sizeof friend_keys / sizeof *friend_keys)) friend_keys[friend_key_count++] = k;
		}
		if (!(e->code & 0x80)) {
			steer_seen |= steer_bits(e->code);
			if (steer_bits(e->code) & ~NET_KEY_MISSILE) mouse.moved = 0;
		}
		break;
	case E_MOUSE:
		mouse_event(e->a, e->b, e->code);
		break;
	case E_MOUSE_MOVE:
		mouse_event(mouse.x + e->a, mouse.y + e->b, e->code);
		friend_mouse_x += e->a;
		friend_mouse_y += e->b;
		break;
	case E_JOYSTICK:
		stick_x = e->a * 127 / 1000; /* X-Wing's stick, -7Fh..7Fh as the game reads it (DS:703C/703E) */
		stick_y = e->b * 127 / 1000;
		stick_roll = e->c * 127 / 1000;
		stick_fire = e->code & 3; /* both buttons */
		break;
	case E_THROTTLE:
		friend_throttle = e->a;
		break;
	}
}

static void friend_controls(struct block *s)
{
	s->x = (int8_t)clamp127(stick_x);
	s->y = (int8_t)clamp127(stick_y);
	s->roll = (int8_t)clamp127(stick_roll);
	int keys = steer_seen;
	for (int code = 0; code < 128; code++) if (held[code]) keys |= steer_bits((uint8_t)code);
	s->keys = (uint8_t)keys;
	s->target = (int8_t)pc_view_target();
	s->throttle = (int8_t)(friend_throttle < 0 ? -1 : friend_throttle / 10); /* percent */
	const int fire = (stick_fire & 1) || (mouse.buttons & 1);
	s->fire = (uint8_t)(fire | (watch_wanted ? 2 : 0) | ((stick_fire | mouse.buttons) & 2 ? 4 : 0)); /* 4: button 2 */
	if (friend_key_count) {
		s->key = friend_keys[0];
		memmove(friend_keys, friend_keys + 1, (size_t)--friend_key_count * sizeof *friend_keys);
	}
	s->mouse_x = (int16_t)(friend_mouse_x < -32000 ? -32000 : friend_mouse_x > 32000 ? 32000 : friend_mouse_x);
	s->mouse_y = (int16_t)(friend_mouse_y < -32000 ? -32000 : friend_mouse_y > 32000 ? 32000 : friend_mouse_y);
	friend_mouse_x = friend_mouse_y = 0;
}

static void commit_local(uint32_t number, uint64_t hash, uint32_t hash_block)
{
	struct block *s = &local[number % RING];
	memset(s, 0, sizeof *s);
	s->number = number;
	s->valid = 1;
	s->hash = hash;
	s->hash_block = hash_block;
	pthread_mutex_lock(&pending_lock);
	int used = 0;
	if (wc_net_join) {
		for (; used < pending_count; used++) friend_event(&pending[used]);
	} else {
		for (; used < pending_count && s->count < MAX_EVENTS; used++) s->events[s->count++] = pending[used];
	}
	memmove(pending, pending + used, (size_t)(pending_count - used) * sizeof *pending);
	pending_count -= used;
	pthread_mutex_unlock(&pending_lock);
	if (wc_net_join) {
		friend_controls(s);
		steer_seen = 0;
	}
	local_top = number + 1;
}

static void apply(const struct block *commander)
{
	applying = 1;
	for (int i = 0; i < commander->count; i++) {
		const struct event *e = &commander->events[i];
		switch (e->type) {
		case E_KEY: pc_net_key(e->code); break;
		case E_MOUSE: pc_mouse(e->a, e->b, e->code); break;
		case E_MOUSE_MOVE: pc_mouse_move(e->a, e->b, e->code); break;
		case E_JOYSTICK: pc_joystick(e->a, e->b, e->c, e->code); break;
		case E_THROTTLE: pc_throttle(e->a); break;
		case E_INVINCIBLE: pc_invincible(1); break;
		}
	}
	applying = 0;
}

/* The machine as both PCs must have it. Video memory is left out: the friend's isn't shown anyway. */
static uint64_t machine_hash(void)
{
	return fnv(fnv(0xcbf29ce484222325u, M, 0xa0000), R, sizeof R);
}

void net_poll(void)
{
	if (!wc_net_on) return;
	uint64_t now = pc_now_ns();
	if (now < next_block_ns) {
		static uint64_t last_pump;
		uint64_t real = mono_ns();
		if (real - last_pump >= 2000000u) {
			last_pump = real;
			pump();
		}
		return;
	}
	while (now >= next_block_ns) {
		const uint32_t b = next_block;
		/* Wait for the friend's or the commander's inputs for this block. */
		while (!peer_gone && remote[b % RING].number != b) {
			pump();
			if (remote[b % RING].number == b && remote[b % RING].valid) break;
			if (mono_ns() - last_heard_ns > PEER_GONE_NS) {
				if (wc_net_join) fail("the host has gone");
				fprintf(stderr, "wc: net: your friend has gone\n");
				peer_gone = 1;
				break;
			}
			usleep(500);
		}
		uint64_t hash = 0;
		uint32_t hash_block = 0;
		if (b && !(b % HASH_EVERY)) {
			hash = machine_hash();
			hash_block = b;
			hashes[b % RING] = hash;
			if (net_log) fprintf(stderr, "wc: net: block %u hash %016llx\n", b, (unsigned long long)hash);
		}
		/* Compare with theirs, which may have come before or after ours. */
		for (uint32_t h = b / HASH_EVERY * HASH_EVERY, i = 0; h && i < RING / HASH_EVERY - 1; i++, h -= HASH_EVERY) {
			if (pending_hash_block[h % RING] != h) continue;
			if (hashes[h % RING] != pending_hash[h % RING] && !desyncs++)
				fprintf(stderr, "wc: net: the two games differ from block %u on\n", h);
			if (net_log) fprintf(stderr, "wc: net: block %u compared\n", h);
			pending_hash_block[h % RING] = 0;
			if (h < HASH_EVERY) break;
		}
		const struct block empty = { 0 };
		const struct block *mine = &local[b % RING], *theirs = peer_gone ? &empty : &remote[b % RING];
		apply(wc_net_join ? theirs : mine);
		commit_local(b + (uint32_t)delay_blocks, hash, hash_block);
		next_block = b + 1;
		next_block_ns += BLOCK_NS;
	}
	pump();
}

void net_local_key(uint8_t code)
{
	if (getenv("WC_VIEW_PRED")) fprintf(stderr, "wc: pred key real %llu code %x\n", (unsigned long long)(mono_ns() / 1000), code);
	pthread_mutex_lock(&pending_lock);
	if (pending_count < 256) pending[pending_count++] = (struct event){ .type = E_KEY, .code = code };
	const uint8_t key = code & 0x7f;
	if (wc_net_join && (key == 0x34 || (key >= 0x02 && key <= 0x0b))) { /* X-Wing: . and the digits, in their view alone (pc.c) */
		if (!(code & 0x80) && !view_down[key] && view_keys_count < (int)sizeof view_keys) view_keys[view_keys_count++] = key;
		view_down[key] = !(code & 0x80);
	}
	pthread_mutex_unlock(&pending_lock);
}

static void local_event(struct event e, int merge)
{
	pthread_mutex_lock(&pending_lock);
	struct event *last = pending_count ? &pending[pending_count - 1] : NULL;
	if (merge && last && last->type == e.type && last->code == e.code) {
		if (e.type == E_MOUSE_MOVE) {
			last->a += e.a;
			last->b += e.b;
		} else {
			*last = e;
		}
	} else if (pending_count < 256) {
		pending[pending_count++] = e;
	}
	pthread_mutex_unlock(&pending_lock);
}

int net_capture_mouse(int relative, int x, int y, int buttons)
{
	if (!wc_net_on || applying) return 0;
	local_event((struct event){ .type = relative ? E_MOUSE_MOVE : E_MOUSE, .code = (uint8_t)buttons, .a = (int16_t)x, .b = (int16_t)y }, 1);
	return 1;
}

int net_capture_joystick(int x, int y, int roll, int buttons)
{
	if (!wc_net_on || applying) return 0;
	local_event((struct event){ .type = E_JOYSTICK, .code = (uint8_t)buttons, .a = (int16_t)x, .b = (int16_t)y, .c = (int16_t)roll }, 1);
	return 1;
}

int net_capture_throttle(int level)
{
	if (!wc_net_on || applying) return 0;
	local_event((struct event){ .type = E_THROTTLE, .a = (int16_t)level }, 1);
	return 1;
}

int net_capture_invincible(void)
{
	if (!wc_net_on || applying) return 0;
	if (wc_net_join) fprintf(stderr, "wc: net: only the host switches invincibility\n");
	else local_event((struct event){ .type = E_INVINCIBLE }, 0);
	return 1;
}

/* DOS's local time, on both PCs the host's. */
struct tm *net_localtime(time_t t, struct tm *tm)
{
	if (!wc_net_on) return localtime_r(&t, tm);
	t += utc_offset;
	return gmtime_r(&t, tm);
}

/* At each frame's slot. The frame goes by the friend's block at that time: not whatever was in force
 * when the game read it, since the blocks and the frames meet within a millisecond here and interrupts
 * decide on which side. By its number, the friend's view can work out the same (net_ahead). */
void net_frame(uint64_t slot)
{
	if (!wc_net_on) return;
	uint32_t b = (uint32_t)(slot / BLOCK_NS);
	if (b >= next_block) b = next_block - 1; /* (not there yet) */
	if (b == frame_block) {
		in_frame.keys = 0;
		in_frame.mouse_x = in_frame.mouse_y = 0; /* (counted in the frame before) */
		return;
	}
	const struct block *blocks = wc_net_join ? local : remote;
	const struct block *s = &blocks[b % RING];
	in_frame.x = s->x;
	in_frame.y = s->y;
	in_frame.roll = s->roll;
	in_frame.throttle = s->throttle;
	in_frame.fire = (s->fire & 1) | (s->fire & 4 ? 2 : 0); /* the buttons, as X-Wing's DS:C710h */
	in_frame.watch = (s->fire & 2) != 0;
	in_frame.burn = (s->fire & 4) != 0;
	in_frame.target = s->target;
	in_frame.keys = 0;
	in_frame.mouse_x = in_frame.mouse_y = 0;
	for (uint32_t k = frame_block + 1; k <= b; k++) {
		const struct block *t = &blocks[k % RING];
		in_frame.keys |= t->keys;
		in_frame.mouse_x += t->mouse_x;
		in_frame.mouse_y += t->mouse_y;
		if (t->key && frame_key_count < (int)(sizeof frame_keys / sizeof *frame_keys)) frame_keys[frame_key_count++] = t->key;
	}
	frame_block = b;
}

int net_friend(int *x, int *y, int *roll, int *throttle, int *fire)
{
	if (!wc_net_on || peer_gone || in_frame.watch) return 0;
	*x = in_frame.x;
	*y = in_frame.y;
	*roll = in_frame.roll;
	*throttle = in_frame.throttle;
	*fire = in_frame.fire;
	return 1;
}

uint64_t net_ahead_ns(void)
{
	return (uint64_t)(delay_blocks + 1) * BLOCK_NS;
}

/* Before the fork: another thread may hold the lock then, for good in the child. */
void net_ahead_prepare(void)
{
	uint8_t was_held[sizeof held];
	const int was_seen = steer_seen;
	const struct mouse was_mouse = mouse;
	const int x = stick_x, y = stick_y, roll = stick_roll, fire = stick_fire, watch = watch_wanted;
	/* (X-Wing's: friend_controls takes a key and the mouse's motion, friend_event adds to them) */
	uint16_t was_keys[sizeof friend_keys / sizeof *friend_keys];
	const int was_key_count = friend_key_count, was_mouse_x = friend_mouse_x, was_mouse_y = friend_mouse_y;
	const int was_throttle = friend_throttle;
	const uint8_t was_flags = friend_flags;
	memcpy(was_keys, friend_keys, sizeof friend_keys);
	memcpy(was_held, held, sizeof held);
	pthread_mutex_lock(&pending_lock);
	ahead_saving = 1;
	for (int i = 0; i < pending_count; i++) friend_event(&pending[i]);
	ahead_saving = 0;
	pthread_mutex_unlock(&pending_lock);
	friend_controls(&ahead_now);
	ahead_mouse = mouse;
	memcpy(held, was_held, sizeof held);
	steer_seen = was_seen;
	mouse = was_mouse;
	stick_x = x;
	stick_y = y;
	stick_roll = roll;
	stick_fire = fire;
	watch_wanted = watch;
	memcpy(friend_keys, was_keys, sizeof friend_keys);
	friend_key_count = was_key_count;
	friend_mouse_x = was_mouse_x;
	friend_mouse_y = was_mouse_y;
	friend_throttle = was_throttle;
	friend_flags = was_flags;
}

/* X-Wing's friend view running ahead (pc.c): their input for a frame of its own from emulated time from
 * to to, as the game will carry it out: the stick, buttons and throttle of the block at to, the mouse's
 * motion and the first key of the blocks after from's up to to's; past the blocks sent, what they hold now
 * (net_ahead_prepare first). */
void net_ahead_input(uint64_t from, uint64_t to, struct net_input *in)
{
	const uint32_t first = (uint32_t)(from / BLOCK_NS) + 1, last = (uint32_t)(to / BLOCK_NS);
	const struct block *s = last < local_top ? &local[last % RING] : &ahead_now;
	in->x = s->x;
	in->y = s->y;
	in->throttle = s->throttle;
	in->buttons = (s->fire & 1) | (s->fire & 4 ? 2 : 0);
	in->mouse_x = in->mouse_y = in->key = 0;
	for (uint32_t b = first; b <= last && b < first + RING; b++) {
		const struct block *t = b < local_top ? &local[b % RING] : &ahead_now;
		in->mouse_x += t->mouse_x;
		in->mouse_y += t->mouse_y;
		if (!in->key) in->key = t->key;
		if (b >= local_top) break; /* (what they hold now counts once) */
	}
}

int net_view_pointer(int *x, int *y)
{
	*x = ahead_mouse.x;
	*y = ahead_mouse.y;
	return ahead_mouse.moved;
}

int net_view_key(void)
{
	pthread_mutex_lock(&pending_lock);
	int key = 0;
	if (view_keys_count) {
		key = view_keys[0];
		memmove(view_keys, view_keys + 1, (size_t)--view_keys_count);
	}
	pthread_mutex_unlock(&pending_lock);
	return key;
}

/* The craft the friend flies (WC_NET_CRAFT on their side), "" for none. */
const char *net_friend_craft(void)
{
	if (!wc_net_on) {
		const char *e = getenv("WC_NET_CRAFT");
		return e ? e : "";
	}
	return friend_craft;
}

/* X-Wing: the friend's next key due (0 none), one a frame, and their mouse's motion in this frame. */
int net_friend_key(void)
{
	if (!frame_key_count) return 0;
	const int k = frame_keys[0];
	memmove(frame_keys, frame_keys + 1, (size_t)--frame_key_count * sizeof *frame_keys);
	return k;
}

void net_friend_mouse(int *x, int *y)
{
	*x = in_frame.mouse_x;
	*y = in_frame.mouse_y;
}

int net_friend_burn(void)
{
	return in_frame.burn;
}

int net_friend_keys(void)
{
	return in_frame.keys;
}

int net_friend_target(void)
{
	return in_frame.target;
}

/* Like net_friend_keys for a frame with its slot at that time: the blocks since the frame before. */
int net_ahead_keys(uint64_t at)
{
	const uint32_t last = (uint32_t)(at / BLOCK_NS);
	int keys = 0;
	for (; frame_block < last; frame_block++) {
		const uint32_t k = frame_block + 1;
		keys |= k < local_top ? local[k % RING].keys : ahead_now.keys;
	}
	return keys;
}

int net_ahead(uint64_t at, int *x, int *y, int *roll, int *throttle, int *fire, int *burn)
{
	const uint32_t b = (uint32_t)(at / BLOCK_NS);
	const struct block *s = b < local_top ? &local[b % RING] : &ahead_now;
	*x = s->x;
	*y = s->y;
	*roll = s->roll;
	*throttle = s->throttle;
	*fire = s->fire & 1;
	*burn = (s->fire & 4) != 0;
	return b >= local_top;
}

/* WC_TIME=seconds since 1970 starts DOS's clock there and runs it on emulated time: with the
   instruction clock, runs of games that seed their randomness from the time repeat exactly. */
time_t net_time(void)
{
	static int fixed = -1;
	static time_t fixed_base;
	if (fixed < 0) {
		const char *s = getenv("WC_TIME");
		fixed = s && *s;
		if (fixed) fixed_base = (time_t)strtoll(s, NULL, 10);
	}
	if (wc_net_on) return time_base + (time_t)(pc_now_ns() / 1000000000u);
	return fixed ? fixed_base + (time_t)(pc_now_ns() / 1000000000u) : time(NULL);
}
