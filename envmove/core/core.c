/*
 * envmove-core: the part of EnvMap Move that runs while the system is frozen.
 *
 * Why it is separate, and why it is C with no C library:
 * after the freeze this program is the only thing running, and of its threads
 * only the one that asked for the freeze. A program with a runtime (Go, or a
 * C library with its own locks) has helper threads or shared locks; one of
 * them frozen, or a lock copied into a forked child while another thread held
 * it, can stop this program for good while the whole system waits on it. This
 * one has one thread, no locks, no allocator but a fixed arena, and talks to
 * the kernel with plain system calls. The Go program prepares everything
 * beforehand and hands it a plan; this program only carries it out.
 *
 *   envmove-core leave     fd 3 /dev/snapshot (read), fd 4 the plan, fd 5 a gate
 *   envmove-core restore   fd 3 /dev/snapshot (write), fd 4 the plan, fd 5 a gate,
 *                          fd 6 the connection the image arrives on
 *   envmove-core selftest  checks its own pieces and prints what it finds
 *
 * The gate: the parent holds its own copy of /dev/snapshot until this program
 * runs, then closes it and the gate. Only then does this program start, so it
 * is the only holder: if it dies for any reason, the kernel closes the device
 * and thaws the system by itself.
 */
#include <stdarg.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;

#define PAGE 4096

/* ---------------------------------------------------------------- system calls */

static inline long sys6(long n, long a, long b, long c, long d, long e, long f)
{
	register long r10 __asm__("r10") = d;
	register long r8 __asm__("r8") = e;
	register long r9 __asm__("r9") = f;
	long ret;
	__asm__ volatile("syscall"
			 : "=a"(ret)
			 : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
			 : "rcx", "r11", "memory");
	return ret;
}
#define SYS(n, a, b, c) sys6(n, (long)(a), (long)(b), (long)(c), 0, 0, 0)

enum {
	NR_read = 0, NR_write = 1, NR_open = 2, NR_close = 3, NR_ioctl = 16, NR_pread = 17,
	NR_nanosleep = 35, NR_getpid = 39, NR_socket = 41, NR_connect = 42, NR_fork = 57,
	NR_execve = 59, NR_wait4 = 61, NR_kill = 62, NR_uname = 63, NR_chdir = 80,
	NR_readlink = 89, NR_mlockall = 151, NR_mount = 165, NR_umount2 = 166, NR_reboot = 169,
	NR_getdents64 = 217, NR_clock_gettime = 228, NR_exit_group = 231, NR_dup3 = 292, NR_fcntl = 72,
};

#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_NONBLOCK 0x800
#define O_DIRECTORY 0x10000
#define O_CLOEXEC 0x80000

#define EINTR 4
#define EBUSY 16
#define EEXIST 17
#define EINVAL 22

#define MS_RDONLY 1
#define MS_REMOUNT 32
#define MS_BIND 4096

static long sread(int fd, void *b, u64 n) { return SYS(NR_read, fd, b, n); }
static long swrite(int fd, const void *b, u64 n) { return SYS(NR_write, fd, b, n); }
static long sopen(const char *p, int fl) { return SYS(NR_open, p, fl, 0); }
static long sclose(int fd) { return SYS(NR_close, fd, 0, 0); }
static long sioctl(int fd, u64 req, void *arg) { return SYS(NR_ioctl, fd, req, arg); }
static long spread(int fd, void *b, u64 n, u64 off) { return sys6(NR_pread, fd, (long)b, n, off, 0, 0); }

static __attribute__((noreturn)) void sexit(int code)
{
	for (;;)
		SYS(NR_exit_group, code, 0, 0);
}

static void nap(int ms)
{
	long ts[2] = {ms / 1000, (long)(ms % 1000) * 1000000};
	while (SYS(NR_nanosleep, ts, ts, 0) == -EINTR)
		;
}

static u64 now_ms(void)
{
	long ts[2];
	SYS(NR_clock_gettime, 1, ts, 0); /* CLOCK_MONOTONIC */
	return (u64)ts[0] * 1000 + (u64)ts[1] / 1000000;
}

/* the wall clock, in nanoseconds since 1970 */
static u64 now_real_ns(void)
{
	long ts[2];
	SYS(NR_clock_gettime, 0, ts, 0); /* CLOCK_REALTIME */
	return (u64)ts[0] * 1000000000ULL + (u64)ts[1];
}
static long set_real_ns(u64 ns)
{
	long ts[2] = {(long)(ns / 1000000000ULL), (long)(ns % 1000000000ULL)};
	return SYS(227, 0, ts, 0); /* clock_settime(CLOCK_REALTIME) */
}

/* --------------------------------------------- what the compiler may call itself */

void *memcpy(void *d, const void *s, u64 n)
{
	u8 *a = d;
	const u8 *b = s;
	while (n--)
		*a++ = *b++;
	return d;
}
void *memmove(void *d, const void *s, u64 n)
{
	u8 *a = d;
	const u8 *b = s;
	if (a < b) {
		while (n--)
			*a++ = *b++;
	} else {
		a += n;
		b += n;
		while (n--)
			*--a = *--b;
	}
	return d;
}
void *memset(void *d, int c, u64 n)
{
	u8 *a = d;
	while (n--)
		*a++ = (u8)c;
	return d;
}
int memcmp(const void *x, const void *y, u64 n)
{
	const u8 *a = x, *b = y;
	for (; n; n--, a++, b++)
		if (*a != *b)
			return *a - *b;
	return 0;
}

/* --------------------------------------------------------------------- strings */

static int strstr_(const char *h, const char *n);
static u64 slen(const char *s)
{
	u64 n = 0;
	while (s[n])
		n++;
	return n;
}
static int scmp(const char *a, const char *b)
{
	while (*a && *a == *b)
		a++, b++;
	return (u8)*a - (u8)*b;
}
static int seq(const char *a, const char *b) { return scmp(a, b) == 0; }
static int spre(const char *s, const char *p)
{
	while (*p)
		if (*s++ != *p++)
			return 0;
	return 1;
}
/* scpy copies at most n-1 bytes and always ends the string. */
static void scpy(char *d, const char *s, u64 n)
{
	u64 i = 0;
	for (; s[i] && i + 1 < n; i++)
		d[i] = s[i];
	d[i] = 0;
}
/* join builds a path from up to four pieces into d (size n). */
static char *join(char *d, u64 n, const char *a, const char *b, const char *c, const char *e)
{
	u64 o = 0;
	const char *p[4] = {a, b, c, e};
	for (int i = 0; i < 4; i++)
		for (const char *s = p[i]; s && *s && o + 1 < n; s++)
			d[o++] = *s;
	d[o] = 0;
	return d;
}
static const char *base(const char *p)
{
	const char *b = p;
	for (; *p; p++)
		if (*p == '/')
			b = p + 1;
	return b;
}
static void trim(char *s)
{
	u64 n = slen(s);
	while (n && (s[n - 1] == '\n' || s[n - 1] == ' ' || s[n - 1] == '\r' || s[n - 1] == '\t'))
		s[--n] = 0;
}
static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}
static u64 pnum(const char *s)
{
	u64 v = 0;
	if (s[0] == '0' && s[1] == 'x') {
		for (s += 2; hexval(*s) >= 0; s++)
			v = v * 16 + (u64)hexval(*s);
		return v;
	}
	for (; *s >= '0' && *s <= '9'; s++)
		v = v * 10 + (u64)(*s - '0');
	return v;
}
static long unhex(const char *s, u8 *out, u64 max)
{
	u64 n = 0;
	for (; s[0] && s[1] && n < max; s += 2) {
		int a = hexval(s[0]), b = hexval(s[1]);
		if (a < 0 || b < 0)
			return -1;
		out[n++] = (u8)(a * 16 + b);
	}
	return (long)n;
}

/* ---------------------------------------------------------------------- output */

static char obuf[8192];
static int olen;

/* Every message also goes to the kernel's log, so it reaches the console as it
 * is written: while the system is frozen nothing reads this program's output,
 * and a system that never thaws never showed what it said (real ESXi hosts,
 * 29 November 2026). -1 until opened. */
static int kmsg = -1;

static void oflush(void)
{
	if (kmsg >= 0 && olen > 0) {
		static char kb[600];
		int n = 0;
		const char *pre = "<5>envmove-core: ";
		for (const char *q = pre; *q && n < (int)sizeof kb - 1; q++)
			kb[n++] = *q;
		for (int i = 0; i < olen && n < (int)sizeof kb - 1; i++)
			kb[n++] = obuf[i];
		swrite(kmsg, kb, (u64)n);
	}
	int o = 0;
	while (o < olen) {
		long k = swrite(1, obuf + o, (u64)(olen - o));
		if (k == -EINTR)
			continue;
		if (k <= 0)
			break;
		o += (int)k;
	}
	olen = 0;
}
static void oc(char c)
{
	if (olen >= (int)sizeof obuf)
		oflush();
	obuf[olen++] = c;
}
static void os_(const char *s)
{
	while (*s)
		oc(*s++);
}
static void ou(u64 v)
{
	char b[24];
	int i = 0;
	do
		b[i++] = (char)('0' + v % 10);
	while (v /= 10);
	while (i)
		oc(b[--i]);
}
static void ox(u64 v, int w)
{
	char b[20];
	int i = 0;
	do
		b[i++] = "0123456789abcdef"[v & 15];
	while (v >>= 4);
	while (i < w)
		b[i++] = '0';
	while (i)
		oc(b[--i]);
}

static const char *errname(long e)
{
	switch (-e) {
	case 1: return "operation not permitted";
	case 2: return "no such file or directory";
	case 4: return "interrupted";
	case 5: return "input/output error";
	case 6: return "no such device or address";
	case 9: return "bad file descriptor";
	case 11: return "resource temporarily unavailable";
	case 12: return "cannot allocate memory";
	case 13: return "permission denied";
	case 16: return "device or resource busy";
	case 17: return "file exists";
	case 19: return "no such device";
	case 22: return "invalid argument";
	case 28: return "no space left on device";
	case 32: return "broken pipe";
	case 101: return "network is unreachable";
	case 104: return "connection reset by peer";
	case 110: return "connection timed out";
	case 111: return "connection refused";
	case 113: return "no route to host";
	}
	return "error";
}

/*
 * pr prints one message with one write, so it is never mixed with the
 * kernel's own lines. %s string, %u unsigned, %U 64-bit unsigned, %d int,
 * %x hex, %X 64-bit hex, %b a byte as two hex digits, %e an error number.
 */
static void pr(const char *f, ...)
{
	va_list ap;
	va_start(ap, f);
	for (; *f; f++) {
		if (*f != '%') {
			oc(*f);
			continue;
		}
		switch (*++f) {
		case 's': os_(va_arg(ap, const char *)); break;
		case 'u': ou(va_arg(ap, unsigned)); break;
		case 'U': ou(va_arg(ap, u64)); break;
		case 'd': {
			int v = va_arg(ap, int);
			if (v < 0) {
				oc('-');
				v = -v;
			}
			ou((u64)v);
			break;
		}
		case 'x': ox(va_arg(ap, unsigned), 0); break;
		case 'X': ox(va_arg(ap, u64), 0); break;
		case 'b': ox(va_arg(ap, unsigned) & 0xff, 2); break;
		case 'e': os_(errname(va_arg(ap, long))); break;
		case '%': oc('%'); break;
		default: oc('?');
		}
	}
	va_end(ap);
	oflush();
}

/* ------------------------------------------------------------ the log aside */

/* While this system is frozen, nothing this program says goes into its log
 * file. The log is on tmpfs (/run/envmove.log), and a tmpfs page can be in
 * swap: the image's preallocation pushes such pages out, and the swap is on
 * the storage the move holds still. The next line then waited for ever on a
 * page that could neither be read back nor finish being written (a real
 * Proxmox host, 9 December 2026: stopped right after "image taken", in
 * shmem_swapin_folio, until the guest's TCO watchdog reset the VM 60 s later;
 * very likely the stall of the ESXi to Proxmox runs of 1 December, whose
 * forked watchdog never ran: it wrote to the same log). So fd 1 and 2 become
 * a pipe, whose buffer is the kernel's own memory and never swapped, and
 * which every helper this program forks inherits. It does not wait: a full
 * pipe drops a line, which is in the kernel's log as well. The lines go into
 * the file once the storage runs again (logback). The pipe is part of the
 * image, so on arrival they come along. */
static int logfile = -1, logpipe = -1, storageheld;

static void logdrain(int to)
{
	static char b[4096];
	for (;;) {
		long n = sread(logpipe, b, sizeof b);
		if (n == -EINTR)
			continue;
		if (n <= 0)
			return; /* empty (EAGAIN): nothing is waited for */
		for (long o = 0; o < n;) {
			long k = swrite(to, b + o, (u64)(n - o));
			if (k == -EINTR)
				continue;
			if (k <= 0)
				return;
			o += k;
		}
	}
}

static void logaside(void)
{
	if (logfile >= 0)
		return;
	int fd[2];
	if (SYS(293, fd, O_CLOEXEC | O_NONBLOCK, 0) < 0) /* pipe2 */
		return;
	SYS(NR_fcntl, fd[1], 1031, 1 << 20); /* F_SETPIPE_SZ: 1 MiB, else the 64 KiB it has */
	long f = SYS(NR_fcntl, 1, 1030, 10); /* F_DUPFD_CLOEXEC */
	if (f < 0) {
		sclose(fd[0]);
		sclose(fd[1]);
		return;
	}
	if (logpipe >= 0)
		sclose(logpipe);
	SYS(NR_dup3, fd[1], 1, 0);
	SYS(NR_dup3, fd[1], 2, 0);
	sclose(fd[1]);
	logfile = (int)f;
	logpipe = fd[0];
}

/* logback puts the log file back as fd 1 and 2, with what was said meanwhile,
 * once nothing is held. The pipe's reading end stays open: a helper forked
 * meanwhile may still write into the pipe, and with no reader its next line
 * would end it (SIGPIPE), half-way through resetting a disk controller. */
static void logback(void)
{
	if (logfile < 0 || storageheld)
		return;
	logdrain(logfile);
	SYS(NR_dup3, logfile, 1, 0);
	SYS(NR_dup3, logfile, 2, 0);
	sclose(logfile);
	logfile = -1;
}

static int strstr_(const char *h, const char *n)
{
	for (; *h; h++) {
		const char *a = h, *b = n;
		while (*a && *b && *a == *b)
			a++, b++;
		if (!*b)
			return 1;
	}
	return 0;
}

/* ----------------------------------------------------------------------- arena */

static u8 arena[12 << 20] __attribute__((aligned(4096)));
static u64 atop;

static void *alloc(u64 n)
{
	n = (n + 15) & ~15UL;
	if (atop + n > sizeof arena) {
		pr("envmove: the frozen part ran out of its fixed memory\n");
		sexit(4); /* the kernel thaws the system when this process ends */
	}
	void *p = arena + atop;
	atop += n;
	return p;
}
static char *sdup(const char *s)
{
	u64 n = slen(s) + 1;
	char *d = alloc(n);
	memcpy(d, s, n);
	return d;
}

/* -------------------------------------------------------------- files and dirs */

static long rdall(int fd, u8 *b, u64 n)
{
	u64 got = 0;
	while (got < n) {
		long k = sread(fd, b + got, n - got);
		if (k == -EINTR)
			continue;
		if (k < 0)
			return k;
		if (k == 0)
			break;
		got += (u64)k;
	}
	return (long)got;
}
static long wrall(int fd, const u8 *b, u64 n)
{
	while (n) {
		long k = swrite(fd, b, n);
		if (k == -EINTR)
			continue;
		if (k < 0)
			return k;
		if (k == 0)
			return -5;
		b += k;
		n -= (u64)k;
	}
	return 0;
}
/* readfile reads a small file into b (size n), ends it, and trims the newline. */
static long readfile(const char *path, char *b, u64 n)
{
	long fd = sopen(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		b[0] = 0;
		return fd;
	}
	long k = rdall((int)fd, (u8 *)b, n - 1);
	sclose((int)fd);
	if (k < 0) {
		b[0] = 0;
		return k;
	}
	b[k] = 0;
	trim(b);
	return k;
}
static long writefile(const char *path, const char *s)
{
	long fd = sopen(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return fd;
	long r = wrall((int)fd, (const u8 *)s, slen(s));
	sclose((int)fd);
	return r;
}
static u64 readu(const char *path)
{
	char b[64];
	readfile(path, b, sizeof b);
	return pnum(b);
}
static int exists(const char *path)
{
	long fd = sopen(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return fd != -2;
	sclose((int)fd);
	return 1;
}
static long rlink(const char *path, char *b, u64 n)
{
	long k = SYS(NR_readlink, path, b, n - 1);
	if (k < 0) {
		b[0] = 0;
		return k;
	}
	b[k] = 0;
	return k;
}

/* dirlist returns the names in a directory, sorted, skipping "." and "..". */
static int dirlist(const char *path, char ***names)
{
	long fd = sopen(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	*names = 0;
	if (fd < 0)
		return 0;
	int cap = 64, n = 0;
	char **v = alloc(sizeof(char *) * (u64)cap);
	static u8 buf[16384];
	for (;;) {
		long k = SYS(NR_getdents64, fd, buf, sizeof buf);
		if (k <= 0)
			break;
		for (long o = 0; o < k;) {
			u16 reclen = *(u16 *)(buf + o + 16);
			const char *nm = (const char *)(buf + o + 19);
			if (!seq(nm, ".") && !seq(nm, "..")) {
				if (n == cap) {
					char **w = alloc(sizeof(char *) * (u64)cap * 2);
					memcpy(w, v, sizeof(char *) * (u64)cap);
					v = w;
					cap *= 2;
				}
				v[n++] = sdup(nm);
			}
			o += reclen;
		}
	}
	sclose((int)fd);
	for (int i = 1; i < n; i++)
		for (int j = i; j > 0 && scmp(v[j - 1], v[j]) > 0; j--) {
			char *t = v[j];
			v[j] = v[j - 1];
			v[j - 1] = t;
		}
	*names = v;
	return n;
}

/* ---------------------------------------------------------------------- SHA-256 */

static const u32 K256[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(u32 h[8], const u8 *p)
{
	u32 w[64];
	for (int i = 0; i < 16; i++)
		w[i] = (u32)p[4 * i] << 24 | (u32)p[4 * i + 1] << 16 | (u32)p[4 * i + 2] << 8 | p[4 * i + 3];
	for (int i = 16; i < 64; i++) {
		u32 s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
		u32 s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
	for (int i = 0; i < 64; i++) {
		u32 t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
		u32 t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
		hh = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}
	h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += hh;
}

static void sha256(const u8 *p, u64 n, u8 out[32])
{
	u32 h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
	u64 i = 0;
	for (; i + 64 <= n; i += 64)
		sha256_block(h, p + i);
	u8 t[128];
	u64 r = n - i;
	memset(t, 0, sizeof t);
	memcpy(t, p + i, r);
	t[r] = 0x80;
	u64 blocks = r + 9 > 64 ? 2 : 1;
	u64 bits = n * 8;
	for (int k = 0; k < 8; k++)
		t[blocks * 64 - 1 - k] = (u8)(bits >> (8 * k));
	for (u64 k = 0; k < blocks; k++)
		sha256_block(h, t + 64 * k);
	for (int k = 0; k < 8; k++)
		out[4 * k] = (u8)(h[k] >> 24), out[4 * k + 1] = (u8)(h[k] >> 16), out[4 * k + 2] = (u8)(h[k] >> 8), out[4 * k + 3] = (u8)h[k];
}

/* ------------------------------------------------------------- fingerprints */

#define P1 0x9E3779B185EBCA87UL
#define P2 0xC2B2AE3D27D4EB4FUL
#define P3 0x165667B19E3779F9UL
#define P4 0x85EBCA77C2B2AE63UL
#define ROL64(x, r) (((x) << (r)) | ((x) >> (64 - (r))))

static u64 xxround(u64 acc, u64 in) { return ROL64(acc + in * P2, 31) * P1; }
static u64 xxmerge(u64 acc, u64 v) { return (acc ^ xxround(0, v)) * P1 + P4; }

/* XXH64 of one page (the same as the Go part's). */
static u64 xxh64page(const u8 *b, u64 seed)
{
	u64 v1 = seed + P1 + P2, v2 = seed + P2, v3 = seed, v4 = seed - P1;
	for (int i = 0; i < PAGE; i += 32) {
		v1 = xxround(v1, *(const u64 *)(b + i));
		v2 = xxround(v2, *(const u64 *)(b + i + 8));
		v3 = xxround(v3, *(const u64 *)(b + i + 16));
		v4 = xxround(v4, *(const u64 *)(b + i + 24));
	}
	u64 h = ROL64(v1, 1) + ROL64(v2, 7) + ROL64(v3, 12) + ROL64(v4, 18);
	h = xxmerge(h, v1);
	h = xxmerge(h, v2);
	h = xxmerge(h, v3);
	h = xxmerge(h, v4);
	h += PAGE;
	h ^= h >> 33;
	h *= P2;
	h ^= h >> 29;
	h *= P3;
	h ^= h >> 32;
	return h;
}

static void *smmap(int fd, u64 len, int write)
{
	long r = sys6(9, 0, (long)len, write ? 3 : 1, 1, fd, 0); /* MAP_SHARED */
	return r < 0 && r > -4096 ? 0 : (void *)r;
}

/* ------------------------------------------------------------------ PCI devices */

#define PCIROOT "/sys/bus/pci/devices"

struct pcidev {
	char addr[16];
	char rem[12]; /* vendor:device the kernel holds */
	char live[12]; /* vendor:device the hardware answers now */
	char drv[40];
};

static int pcilist(struct pcidev **out)
{
	char **names;
	int n = dirlist(PCIROOT, &names);
	struct pcidev *d = alloc(sizeof(struct pcidev) * (u64)(n ? n : 1));
	for (int i = 0; i < n; i++) {
		char p[256], v[32], dv[32];
		struct pcidev *x = &d[i];
		scpy(x->addr, names[i], sizeof x->addr);
		readfile(join(p, sizeof p, PCIROOT "/", names[i], "/vendor", 0), v, sizeof v);
		readfile(join(p, sizeof p, PCIROOT "/", names[i], "/device", 0), dv, sizeof dv);
		join(x->rem, sizeof x->rem, spre(v, "0x") ? v + 2 : v, ":", spre(dv, "0x") ? dv + 2 : dv, 0);
		scpy(x->live, "none", sizeof x->live);
		long fd = sopen(join(p, sizeof p, PCIROOT "/", names[i], "/config", 0), O_RDONLY | O_CLOEXEC);
		if (fd >= 0) {
			u8 id[4];
			if (spread((int)fd, id, 4, 0) == 4) {
				const char *hx = "0123456789abcdef";
				char *l = x->live;
				l[0] = hx[id[1] >> 4], l[1] = hx[id[1] & 15], l[2] = hx[id[0] >> 4], l[3] = hx[id[0] & 15], l[4] = ':';
				l[5] = hx[id[3] >> 4], l[6] = hx[id[3] & 15], l[7] = hx[id[2] >> 4], l[8] = hx[id[2] & 15], l[9] = 0;
			}
			sclose((int)fd);
		}
		char lk[256];
		x->drv[0] = 0;
		if (rlink(join(p, sizeof p, PCIROOT "/", names[i], "/driver", 0), lk, sizeof lk) > 0)
			scpy(x->drv, base(lk), sizeof x->drv);
	}
	*out = d;
	return n;
}

static void pciprint(struct pcidev *d, int n)
{
	for (int i = 0; i < n; i++)
		pr("%s %s %s %s%s\n", d[i].addr, d[i].rem, d[i].live, d[i].drv, seq(d[i].rem, d[i].live) ? "" : "  <- changed");
}

static long pciremove(const char *addr)
{
	char p[256];
	return writefile(join(p, sizeof p, PCIROOT "/", addr, "/remove", 0), "1");
}

static int inlist(const char *s, char **v, int n)
{
	for (int i = 0; i < n; i++)
		if (seq(s, v[i]))
			return 1;
	return 0;
}

/* behindof says whether the device at `addr` is on the way to a kept device:
 * a bridge whose removal would take that device with it. On VMware the disk
 * controller the system keeps sits behind a root port (00:15.0, bus 03); a
 * "let go" that removed the port removed the controller and the root
 * filesystem with it (real ESXi 8.0.3 hosts, 29 November 2026). */
static int behindof(const char *addr, char **keep, int nkeep)
{
	u64 la = slen(addr);
	for (int k = 0; k < nkeep; k++) {
		char p[256], lk[256];
		long n = rlink(join(p, sizeof p, PCIROOT "/", keep[k], 0, 0), lk, sizeof lk);
		for (long i = 0; n > 0 && i + (long)la < n; i++)
			if (lk[i] == '/' && memcmp(lk + i + 1, addr, la) == 0 && lk[i + 1 + la] == '/')
				return 1;
	}
	return 0;
}

/* display: a display controller is not detached unless its driver is known
 * to let go of it safely. VMware's display driver takes the kernel down when
 * it is unloaded (vmw_du_cleanup, AlmaLinux 10.2, 29 November 2026), and a
 * console holds nothing a move must carry over. QEMU's display adapters go
 * like any device (F33, 9 December 2026): one left attached has the settings
 * saved at the freeze written by the kernel's restore into whatever device is
 * at its slot on arrival, and Proxmox's display came back from ESXi with
 * VMware's AGP bridge's settings in it, its frame buffer unmapped. Every
 * screen its driver copied there then trapped into the hypervisor, about 20
 * seconds each. pcitree.go's detachableDisplays names the same drivers. */
static int display(const char *addr, const char *drv)
{
	/* VMware's VMCI driver goes down the same way (qp_guest_endpoint_destroy),
	 * even with nothing using it: a source crashed so in the middle of a move
	 * (real ESXi 8.0.3 hosts, 29 November 2026). It is never detached. */
	if (seq(drv, "vmwgfx") || seq(drv, "vmw_vmci"))
		return 1;
	if (seq(drv, "bochs-drm") || seq(drv, "virtio-pci") || seq(drv, "qxl") || seq(drv, "cirrus") || seq(drv, "cirrus-qemu"))
		return 0;
	char p[256], c[32];
	if (readfile(join(p, sizeof p, PCIROOT "/", addr, "/class", 0), c, sizeof c) <= 0)
		return 0;
	const char *v = spre(c, "0x") ? c + 2 : c;
	return v[0] == '0' && v[1] == '3';
}

/* letgo detaches every device that has a driver, except the ones to keep, the
 * bridges on the way to them and display controllers, and waits until they are
 * really gone. Kernels before 3.14 remove a PCI device
 * later, in a worker, and answer "try again" to a second request for one whose
 * removal is already on its way; the memory image must not be taken with a
 * device half removed. */
static long letgo_(char **keep, int nkeep, int keepself);
static long letgo(char **keep, int nkeep) { return letgo_(keep, nkeep, 1); }

/* bridgesonly: the receiver's last let-go before the system arrives. Every
 * device goes, so that no driver of this machine's kernel still drives it,
 * the kept disk controllers included; the bridges that lead to those stay. A
 * bridge that is detached stops passing its devices' memory requests on, and
 * the arriving system's kept controller behind it could no longer reach
 * memory (real ESXi 8.0.3 hosts, 29 November 2026: the arriving system spun
 * at once; the lab's machines had no bridge there). */
static long bridgesonly(char **keep, int nkeep) { return letgo_(keep, nkeep, 1); }
/* (Released by its driver instead, the kept controller's hot-plug slot still
 * reported no card for a moment on arrival, and the arriving system dropped
 * its disk: left entirely alone, idle after the last sync, it is reset by the
 * arriving system as its first act.) */

static long letgo_(char **keep, int nkeep, int keepself)
{
	u64 mark = atop;
	struct pcidev *d;
	int n = pcilist(&d);
	char msg[2048];
	u64 m = 0;
	msg[0] = 0;
	char **gone = alloc(sizeof(char *) * (u64)(n ? n : 1));
	int ng = 0;
	for (int i = n - 1; i >= 0; i--) {
		if (!d[i].drv[0] || (keepself && inlist(d[i].addr, keep, nkeep)) || behindof(d[i].addr, keep, nkeep))
			continue;
		if (display(d[i].addr, d[i].drv)) {
			pr("left attached: %s (%s): its driver cannot be unloaded safely\n", d[i].addr, d[i].drv);
			continue;
		}
		if (!keepself && inlist(d[i].addr, keep, nkeep)) {
			/* A device the arriving system keeps is released by this kernel's
			 * driver, which stops it, and stays in the machine. Removed, it
			 * was taken out of the VM: on VMware it sits in a hot-plug slot,
			 * and a device removed from under a bridge that stays is an unplug
			 * (real ESXi 8.0.3 hosts, 29 November 2026: the arriving system
			 * found no disk controller, and the new VM had none either). */
			char up[256];
			long r = writefile(join(up, sizeof up, PCIROOT "/", d[i].addr, "/driver/unbind", 0), d[i].addr);
			if (r < 0) {
				pr("envmove: %s (%s): release: %e\n", d[i].addr, d[i].drv, r);
				atop = mark;
				return r;
			}
			char item[96];
			join(item, sizeof item, m ? ", " : "", d[i].addr, " ", d[i].drv);
			for (const char *q = item; *q && m + 1 < sizeof msg; q++)
				msg[m++] = *q;
			for (const char *q = " (released, kept)"; *q && m + 1 < sizeof msg; q++)
				msg[m++] = *q;
			msg[m] = 0;
			continue;
		}
		long r = pciremove(d[i].addr);
		if (r < 0 && r != -11) { /* EAGAIN: its removal is already on its way */
			pr("envmove: %s (%s): %e\n", d[i].addr, d[i].drv, r);
			atop = mark;
			return r;
		}
		gone[ng++] = d[i].addr;
		char item[96];
		join(item, sizeof item, m ? ", " : "", d[i].addr, " ", d[i].drv);
		for (const char *s = item; *s && m + 1 < sizeof msg; s++)
			msg[m++] = *s;
		msg[m] = 0;
	}
	for (int waited = 0;; waited++) {
		int left = 0;
		for (int i = 0; i < ng; i++) {
			char p[256];
			if (exists(join(p, sizeof p, PCIROOT "/", gone[i], 0, 0)))
				left++;
		}
		if (!left)
			break;
		if (waited >= 200) {
			pr("envmove: %d device(s) did not finish leaving in 20 s\n", left);
			atop = mark;
			return -16;
		}
		nap(100);
	}
	pr("let go of: %s\n", msg);
	atop = mark;
	return 0;
}

static long rescan(void) { return writefile("/sys/bus/pci/rescan", "1"); }

/* irqroute switches the chipset's PCI interrupt routing back on (F35,
 * envmove/pcihp.go). The arriving system runs no ACPI program here, so a
 * device whose interrupt is a PCI pin gets the line the firmware wrote into
 * it, and the receiving kernel's ACPI program had switched the chipset's
 * routing to those lines off. Done before a driver sees a device found now: a
 * driver that starts with its interrupt going nowhere waits for it for ever
 * (the USB tablet's "device not accepting address"). The receiver planned it
 * and checked it against its own ACPI program's answers. */
static struct {
	char addr[16]; /* the chipset whose PCI interrupt routing is switched back on, "" for none */
	char id[12];   /* its vendor:device, checked before anything is written to it */
	u8 reg[8], val[8];
	int n;
} IR;

static void irqroute(void)
{
	char p[256], live[12], said[64];
	long fd = sopen(join(p, sizeof p, PCIROOT "/", IR.addr, "/config", 0), O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		pr("interrupts: %s is not here (%e); the PCI interrupt routing is left as it is\n", IR.addr, fd);
		return;
	}
	u8 id[4];
	live[0] = 0;
	if (spread((int)fd, id, 4, 0) == 4) {
		const char *hx = "0123456789abcdef";
		live[0] = hx[id[1] >> 4], live[1] = hx[id[1] & 15], live[2] = hx[id[0] >> 4], live[3] = hx[id[0] & 15], live[4] = ':';
		live[5] = hx[id[3] >> 4], live[6] = hx[id[3] & 15], live[7] = hx[id[2] >> 4], live[8] = hx[id[2] & 15], live[9] = 0;
	}
	if (!seq(live, IR.id)) {
		pr("interrupts: %s is %s, not the chipset planned (%s); the PCI interrupt routing is left as it is\n", IR.addr, live, IR.id);
		sclose((int)fd);
		return;
	}
	int n = 0, bad = 0;
	for (int i = 0; i < IR.n; i++) {
		u8 v = IR.val[i], back = 0xff;
		long r = sys6(18, fd, (long)&v, 1, IR.reg[i], 0, 0); /* pwrite64 */
		if (r != 1 || spread((int)fd, &back, 1, IR.reg[i]) != 1 || back != v) {
			bad++;
			continue;
		}
		if (n + 6 < (int)sizeof said) {
			const char *hx = "0123456789abcdef";
			said[n++] = ' ', said[n++] = hx[IR.reg[i] >> 4], said[n++] = hx[IR.reg[i] & 15], said[n++] = '=';
			said[n++] = hx[v >> 4], said[n++] = hx[v & 15];
		}
	}
	said[n] = 0;
	sclose((int)fd);
	pr("interrupts: the chipset's PCI interrupt routing switched on (%s:%s)%s\n", IR.addr, said, bad ? "; some registers did not take it" : "");
}

/* refresh drops every device that is no longer what the kernel remembers,
 * then asks the kernel to look at the bus again. */
static long refresh(void)
{
	u64 mark = atop;
	struct pcidev *d;
	int n = pcilist(&d);
	for (int i = n - 1; i >= 0; i--) {
		if (seq(d[i].rem, d[i].live))
			continue;
		char p[256];
		u8 c[12];
		long fd = sopen(join(p, sizeof p, PCIROOT "/", d[i].addr, "/config", 0), O_RDONLY | O_CLOEXEC);
		int got = fd >= 0 && spread((int)fd, c, 12, 0) == 12;
		if (fd >= 0)
			sclose((int)fd);
		if (got && c[0x0b] == 1 && ((seq(d[i].drv, "nvme") && c[0x0a] == 8) || (seq(d[i].drv, "ahci") && c[0x0a] == 6))) {
			/* NVMe and SATA drivers talk to a standard interface, whoever made
			 * the controller: another maker's controller of the same kind at the
			 * same address is still theirs to drive. */
			pr("kept %s (%s, now %s): %s drives it by its standard interface\n", d[i].addr, d[i].rem, d[i].live, d[i].drv);
			continue;
		}
		if (d[i].drv[0] && display(d[i].addr, d[i].drv)) {
			/* left attached on purpose before the move: its teardown is the danger, not the device */
			pr("left as it is: %s (%s, now %s, %s)\n", d[i].addr, d[i].rem, d[i].live, d[i].drv);
			continue;
		}
		if (d[i].drv[0]) {
			pr("refresh: %s changed from %s to %s while %s is still attached; detach it before the move\n",
			   d[i].addr, d[i].rem, d[i].live, d[i].drv);
			atop = mark;
			return -22;
		}
		long r = pciremove(d[i].addr);
		if (r < 0) {
			pr("refresh: %s: %e\n", d[i].addr, r);
			atop = mark;
			return r;
		}
		pr("forgot %s (%s, now %s)\n", d[i].addr, d[i].rem, d[i].live);
	}
	if (!IR.addr[0]) {
		rescan();
		n = pcilist(&d);
		pciprint(d, n);
		atop = mark;
		return 0;
	}
	/* The routing goes on between the kernel finding the new devices and
	 * their drivers starting: found with probing off, then routed, then
	 * probed. Probing is switched on again whatever happened. */
	struct pcidev *was;
	int nwas = pcilist(&was);
	long off = writefile("/sys/bus/pci/drivers_autoprobe", "0");
	rescan();
	if (IR.addr[0])
		irqroute();
	if (off >= 0)
		writefile("/sys/bus/pci/drivers_autoprobe", "1");
	n = pcilist(&d);
	for (int i = 0; off >= 0 && i < n; i++) {
		int seen = 0;
		for (int j = 0; j < nwas && !seen; j++)
			seen = seq(d[i].addr, was[j].addr);
		if (!seen)
			writefile("/sys/bus/pci/drivers_probe", d[i].addr);
	}
	n = pcilist(&d);
	pciprint(d, n);
	atop = mark;
	return 0;
}

/* kick tells every disk controller still attached to reset itself and set its
 * queues up again (a controller kept through a move is, on the new machine, a
 * fresh device that knows nothing of the queues its driver believes in). */
static void kick(void)
{
	char **hosts;
	int nh = dirlist("/sys/class/scsi_host", &hosts), done = 0;
	for (int i = 0; i < nh; i++) {
		char p[256], disk[64] = "";
		char **tg;
		char sg[64] = "";
		int nt = dirlist(join(p, sizeof p, "/sys/class/scsi_host/", hosts[i], "/device", 0), &tg);
		for (int t = 0; t < nt && !disk[0]; t++) {
			if (!spre(tg[t], "target"))
				continue;
			char tp[256];
			char **lu;
			int nl = dirlist(join(tp, sizeof tp, p, "/", tg[t], 0), &lu);
			for (int l = 0; l < nl && !disk[0]; l++) {
				char bp[320];
				char **bl;
				join(bp, sizeof bp, tp, "/", lu[l], "/block");
				if (dirlist(bp, &bl) > 0) {
					scpy(disk, bl[0], sizeof disk);
					/* its generic device: opening it sends nothing to the disk */
					join(bp, sizeof bp, tp, "/", lu[l], "/scsi_generic");
					if (dirlist(bp, &bl) > 0)
						scpy(sg, bl[0], sizeof sg);
				}
			}
		}
		if (!disk[0])
			continue;
		char drv[64];
		readfile(join(p, sizeof p, "/sys/class/scsi_host/", hosts[i], "/proc_name", 0), drv, sizeof drv);
		/* Opening the disk itself can wait for the disk, which waits for this
		 * reset (real ESXi hosts, 29 November 2026: the arrival stopped
		 * there); the generic device does not. */
		pr("%s (%s, %s): resetting through %s\n", hosts[i], drv, disk, sg[0] ? sg : disk);
		long fd = sopen(join(p, sizeof p, "/dev/", sg[0] ? sg : disk, 0, 0), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0) {
			pr("%s (%s, %s): cannot open: %e\n", hosts[i], drv, disk, fd);
			continue;
		}
		int val = 3; /* SG_SCSI_RESET_HOST */
		long r = sioctl((int)fd, 0x2284, &val);
		sclose((int)fd);
		if (r < 0) {
			pr("%s (%s, %s): reset not done: %e\n", hosts[i], drv, disk, r);
			continue;
		}
		pr("%s (%s, %s): controller reset and set up again\n", hosts[i], drv, disk);
		done++;
	}
	char **ctrl;
	int nc = dirlist("/sys/class/nvme", &ctrl);
	for (int i = 0; i < nc; i++) {
		char p[256];
		long r = writefile(join(p, sizeof p, "/sys/class/nvme/", ctrl[i], "/reset_controller", 0), "1");
		if (r < 0) {
			pr("%s (nvme): reset not done: %e\n", ctrl[i], r);
			continue;
		}
		pr("%s (nvme): controller reset and set up again\n", ctrl[i]);
		done++;
	}
	if (!done)
		pr("no disk controller was reset\n");
}

/* ------------------------------------------------------------- network cards */

struct netid {
	char name[16];
	u8 mac[6];
	u8 ip[4], mask[4], gw[4];
};

static int ctlsock(void) { return (int)SYS(NR_socket, 2, 2, 0); } /* AF_INET, SOCK_DGRAM */

static int ifnameat(int s, int idx, char *name)
{
	u8 r[40];
	memset(r, 0, sizeof r);
	*(int *)(r + 16) = idx;
	if (sioctl(s, 0x8910, r) < 0)
		return 0;
	scpy(name, (char *)r, 16);
	return 1;
}
static int ifmac(int s, const char *name, u8 mac[6])
{
	u8 r[40];
	memset(r, 0, sizeof r);
	scpy((char *)r, name, 16);
	if (sioctl(s, 0x8927, r) < 0)
		return 0;
	memcpy(mac, r + 18, 6);
	return 1;
}
static int ifbymac(int s, const u8 mac[6], char *name)
{
	for (int i = 1; i <= 256; i++) {
		char n[16];
		u8 m[6];
		if (ifnameat(s, i, n) && !seq(n, "lo") && ifmac(s, n, m) && memcmp(m, mac, 6) == 0) {
			scpy(name, n, 16);
			return 1;
		}
	}
	return 0;
}
static long ifflags_up(int s, const char *name)
{
	u8 r[40];
	memset(r, 0, sizeof r);
	scpy((char *)r, name, 16);
	long e = sioctl(s, 0x8913, r);
	if (e < 0)
		return e;
	*(u16 *)(r + 16) |= 1;
	return sioctl(s, 0x8914, r);
}
static long ifset(int s, const char *name, u64 req, const u8 a[4])
{
	u8 r[40];
	memset(r, 0, sizeof r);
	scpy((char *)r, name, 16);
	*(u16 *)(r + 16) = 2; /* AF_INET */
	memcpy(r + 20, a, 4);
	return sioctl(s, req, r);
}
static long ifrename(int s, const char *from, const char *to)
{
	u8 r[40];
	memset(r, 0, sizeof r);
	scpy((char *)r, from, 16);
	scpy((char *)r + 16, to, 16);
	return sioctl(s, 0x8923, r);
}
static long routedefault(int s, const u8 gw[4])
{
	u8 rt[120];
	memset(rt, 0, sizeof rt);
	*(u16 *)(rt + 8) = 2;
	*(u16 *)(rt + 24) = 2;
	memcpy(rt + 28, gw, 4);
	*(u16 *)(rt + 40) = 2;
	*(u16 *)(rt + 56) = 1 | 2;
	return sioctl(s, 0x890B, rt);
}
static long ifconfigure(int s, const char *name, const struct netid *id)
{
	long e;
	if ((e = ifset(s, name, 0x8916, id->ip)) < 0)
		return e;
	if ((e = ifset(s, name, 0x891c, id->mask)) < 0)
		return e;
	if ((e = ifflags_up(s, name)) < 0)
		return e;
	if (id->gw[0] | id->gw[1] | id->gw[2] | id->gw[3]) {
		e = routedefault(s, id->gw);
		if (e < 0 && e != -EEXIST)
			return e;
	}
	return 0;
}
static long routehost(int s, const u8 dst[4], const u8 gw[4], int add)
{
	u8 rt[120];
	memset(rt, 0, sizeof rt);
	*(u16 *)(rt + 8) = 2;
	memcpy(rt + 12, dst, 4);
	*(u16 *)(rt + 24) = 2;
	memcpy(rt + 28, gw, 4);
	*(u16 *)(rt + 40) = 2;
	memset(rt + 44, 0xff, 4);
	*(u16 *)(rt + 56) = 1 | 2 | 4; /* up, via a gateway, one host */
	return sioctl(s, add ? 0x890B : 0x890C, rt);
}
static long ifflags_down(int s, const char *name)
{
	u8 r[40];
	memset(r, 0, sizeof r);
	scpy((char *)r, name, 16);
	long e = sioctl(s, 0x8913, r);
	if (e < 0)
		return e;
	*(u16 *)(r + 16) &= (u16)~1;
	return sioctl(s, 0x8914, r);
}
static void parseip(const char *s, u8 a[4])
{
	for (int i = 0; i < 4; i++) {
		a[i] = (u8)pnum(s);
		while (*s >= '0' && *s <= '9')
			s++;
		if (*s == '.')
			s++;
	}
}
static void parsemac(const char *s, u8 m[6])
{
	for (int i = 0; i < 6 && s[0] && s[1]; i++, s += 3)
		m[i] = (u8)(hexval(s[0]) * 16 + hexval(s[1]));
}
static void fmtmac(const u8 m[6], char *b)
{
	const char *hx = "0123456789abcdef";
	for (int i = 0; i < 6; i++) {
		b[3 * i] = hx[m[i] >> 4];
		b[3 * i + 1] = hx[m[i] & 15];
		b[3 * i + 2] = i < 5 ? ':' : 0;
	}
}

/* -------------------------------------------------------------- device-mapper */

#define DMHDR 312

static long dmcall(int fd, u64 cmd, const char *name, u32 flags, const u8 *payload, u64 plen, u32 targets)
{
	u64 size = 16384;
	while (size < DMHDR + plen + 8)
		size *= 4;
	u64 mark = atop;
	u8 *b = alloc(size);
	memset(b, 0, size);
	*(u32 *)(b + 0) = 4;
	*(u32 *)(b + 12) = (u32)size;
	*(u32 *)(b + 16) = DMHDR;
	*(u32 *)(b + 20) = targets;
	*(u32 *)(b + 28) = flags;
	scpy((char *)b + 48, name, 128);
	memcpy(b + DMHDR, payload, plen);
	long r = sioctl(fd, cmd, b);
	atop = mark;
	return r;
}

struct dmtarget {
	u64 start, len;
	char type[16];
	char *params;
};

static long dmload(int fd, const char *name, struct dmtarget *t, int n)
{
	u64 mark = atop;
	u64 cap = 0;
	for (int i = 0; i < n; i++)
		cap += 40 + slen(t[i].params) + 16;
	u8 *p = alloc(cap + 16);
	u64 o = 0;
	for (int i = 0; i < n; i++) {
		u8 *spec = p + o;
		memset(spec, 0, 40);
		*(u64 *)(spec + 0) = t[i].start;
		*(u64 *)(spec + 8) = t[i].len;
		scpy((char *)spec + 24, t[i].type, 16);
		u64 pl = slen(t[i].params) + 1;
		memcpy(spec + 40, t[i].params, pl);
		u64 tot = 40 + pl;
		while (tot % 8)
			spec[tot++] = 0;
		*(u32 *)(spec + 20) = (u32)tot;
		o += tot;
	}
	long r = dmcall(fd, 0xC138FD09, name, 0, p, o, (u32)n);
	atop = mark;
	return r;
}
static long dmsuspend(int fd, const char *name, int suspend)
{
	return dmcall(fd, 0xC138FD06, name, suspend ? 2 : 0, 0, 0, 0);
}

/* a disk being copied: see "disk copy" below */
struct cdisk {
	int idx, devfd, nf;
	char name[40], dir[192], slot[16];
	u64 bytes, drops;
	int tf[128];
	u8 *tail[128];
	u32 tlen[128];
};
static struct cdisk cd[16];
/* Each tracer's unread end: less than one record, kept between looks. It
 * lives here, not in the arena, because dpass hands the arena back after every
 * round. */
#define TAILMAX 1024
static u8 tailbuf[16][128][TAILMAX];
static int ncd;

/* ---------------------------------------------------------------- the plan */

struct patch {
	u64 pfn;
	u32 off, kind, len;
	u8 *data;
};
struct leaf {
	char was[24], disk[40];
	u64 sectors, part, start, size;
	u8 hash[32];
	char now[24];
};
struct mapping {
	char name[128];
	struct dmtarget t[64];
	int nt;
};
struct mnt {
	char was[24], type[32], dir[256];
	int ro;
	/* how it goes back (F72): mount(2)'s flags, the filesystem's options,
	 * and for a mount of part of a filesystem, the place it is bound from */
	int opts;
	u64 flags;
	char data[1024], bind[256];
};

static struct {
	u8 to_ip[4];
	u16 to_port;
	struct netid id;
	struct netid nics[16]; /* every card the system had: found again by address on arrival */
	int nnics;
	struct netid after; /* the new machine's transfer card, used once on arrival to tell the old copy to go */
	char dropmod[4][32]; /* drivers of devices the new machine does not have, unloaded on arrival */
	int ndropmod;
	int hasafter;
	char *stay[64];
	int nstay;
	char *where[512]; /* every PCI device's path under /sys/devices, before anything was let go of */
	int nwhere;
	char cardpci[16]; /* the transfer card's PCI address */
	u64 rmlo[16], rmhi[16]; /* sender: page frames taken out of use, left out of the image */
	int nrm;
	u64 carrypfn[64]; /* sender: pages the kernel leaves out of its image, read by probes (F105) */
	int ncarry;
	char carrytrace[256]; /* where the probes write what they read */
	struct patch *patch;
	int npatch;
	struct mapping maps[32];
	int nmaps;
	struct leaf leaves[32];
	int nleaves;
	struct mnt mounts[32];
	int nmounts;
	int debug, crash, die, deadcpu, stuck;
	int letgo; /* the core lets go of the devices itself (all but the ones to stay) */
	int conwait; /* the text console stays off the screen on arrival; the Go part puts it on one (F53) */
	int dconn; /* the disk copy's connection, or -1 */
	u32 vport; /* a verdict may also come over the network, here */
	char vtoken[96];
	int vfd;   /* the verdict listener, opened before the freeze by the Go side, or -1 */
	int pfd;   /* where the disks' fingerprints taken while frozen go to the Go side, or -1 */
	char rxtoken[96]; /* what every connection to the receiver starts with */
	int pre;   /* memory sent ahead: the fingerprints (sender) or the index (receiver), or -1 */
	int preslots; /* receiver: the pages sent ahead */
	u64 premax, seed_a, seed_b;
	int format; /* receiver: 2 when the image comes as fingerprints and changed pages */
	u64 pvpfn[256];
	u32 pvoff[256];
	int npv;
	u32 pvmul;
	int pvshift;
	u64 total;
	int hold;
	u8 *header;
} P;

/* plan lines are "word arg arg ..."; the last field of some runs to the end of the line. */
static char *field(char **s)
{
	while (**s == ' ')
		(*s)++;
	char *b = *s;
	while (**s && **s != ' ')
		(*s)++;
	if (**s)
		*(*s)++ = 0;
	return b;
}

static int readplan(int fd)
{
	u64 cap = 1 << 20, n = 0;
	char *b = alloc(cap);
	for (;;) {
		if (n + 1 >= cap) {
			char *c = alloc(cap * 2);
			memcpy(c, b, n);
			b = c;
			cap *= 2;
		}
		long k = sread(fd, b + n, cap - 1 - n);
		if (k == -EINTR)
			continue;
		if (k < 0)
			return (int)k;
		if (k == 0)
			break;
		n += (u64)k;
	}
	b[n] = 0;
	int maxp = 1;
	for (u64 i = 0; i < n; i++)
		if (b[i] == '\n')
			maxp++;
	P.patch = alloc(sizeof(struct patch) * (u64)(maxp + 1)); /* + whereabouts' */
	for (char *line = b; *line;) {
		char *e = line;
		while (*e && *e != '\n')
			e++;
		char *next = *e ? e + 1 : e;
		*e = 0;
		char *s = line;
		char *w = field(&s);
		if (seq(w, "to")) {
			parseip(field(&s), P.to_ip);
			P.to_port = (u16)pnum(field(&s));
		} else if (seq(w, "net")) {
			scpy(P.id.name, field(&s), 16);
			parsemac(field(&s), P.id.mac);
			parseip(field(&s), P.id.ip);
			parseip(field(&s), P.id.mask);
			parseip(field(&s), P.id.gw);
		} else if (seq(w, "nic") && P.nnics < 16) {
			scpy(P.nics[P.nnics].name, field(&s), 16);
			parsemac(field(&s), P.nics[P.nnics].mac);
			P.nnics++;
		} else if (seq(w, "after")) {
			parsemac(field(&s), P.after.mac);
			parseip(field(&s), P.after.ip);
			parseip(field(&s), P.after.mask);
			parseip(field(&s), P.after.gw);
			P.hasafter = 1;
		} else if (seq(w, "dropmod") && P.ndropmod < 4) {
			scpy(P.dropmod[P.ndropmod++], field(&s), 32);
		} else if (seq(w, "carry") && P.ncarry < 64) {
			P.carrypfn[P.ncarry++] = pnum(field(&s));
		} else if (seq(w, "carrytrace")) {
			scpy(P.carrytrace, field(&s), sizeof P.carrytrace);
		} else if (seq(w, "removed") && P.nrm < 16) {
			P.rmlo[P.nrm] = pnum(field(&s));
			P.rmhi[P.nrm++] = pnum(field(&s));
		} else if (seq(w, "stay") && P.nstay < 64) {
			P.stay[P.nstay++] = sdup(field(&s));
		} else if (seq(w, "where") && P.nwhere < 512) {
			P.where[P.nwhere++] = sdup(field(&s));
		} else if (seq(w, "cardpci")) {
			scpy(P.cardpci, field(&s), 16);
		} else if (seq(w, "irqroute")) {
			scpy(IR.addr, field(&s), 16);
			scpy(IR.id, field(&s), 12);
			for (char *f = field(&s); *f; f = field(&s)) {
				/* reg=value, two hex digits each: a routing register (0x60-0x6b) and a line, switched on */
				int a = hexval(f[0]), b = hexval(f[1]), c = slen(f) == 5 ? hexval(f[3]) : -1, e = slen(f) == 5 ? hexval(f[4]) : -1;
				u8 reg = (u8)(a * 16 + b), val = (u8)(c * 16 + e);
				if (IR.n >= 8 || a < 0 || b < 0 || c < 0 || e < 0 || f[2] != '=' || reg < 0x60 || reg > 0x6b || val > 15)
					return -22;
				IR.reg[IR.n] = reg;
				IR.val[IR.n++] = val;
			}
		} else if (seq(w, "patch")) {
			struct patch *p = &P.patch[P.npatch++];
			p->pfn = pnum(field(&s));
			p->off = (u32)pnum(field(&s));
			p->kind = (u32)pnum(field(&s));
			char *h = field(&s);
			p->data = alloc(slen(h) / 2 + 1);
			p->len = (u32)unhex(h, p->data, slen(h) / 2);
			/* kind 2 carries the bytes expected there, then the bytes to put */
			if ((p->kind == 2 && (p->len & 1)) || p->off + (p->kind == 2 ? p->len / 2 : p->len) > PAGE)
				return -22;
		} else if (seq(w, "map") && P.nmaps < 32) {
			scpy(P.maps[P.nmaps++].name, field(&s), 128);
		} else if (seq(w, "target")) {
			char *mn = field(&s);
			struct mapping *m = 0;
			for (int i = 0; i < P.nmaps; i++)
				if (seq(P.maps[i].name, mn))
					m = &P.maps[i];
			if (!m || m->nt >= 64)
				return -22;
			struct dmtarget *t = &m->t[m->nt++];
			t->start = pnum(field(&s));
			t->len = pnum(field(&s));
			scpy(t->type, field(&s), 16);
			while (*s == ' ')
				s++;
			t->params = sdup(s);
		} else if (seq(w, "leaf") && P.nleaves < 32) {
			struct leaf *l = &P.leaves[P.nleaves++];
			scpy(l->was, field(&s), sizeof l->was);
			scpy(l->disk, field(&s), sizeof l->disk);
			l->sectors = pnum(field(&s));
			if (unhex(field(&s), l->hash, 32) != 32)
				return -22;
			l->part = pnum(field(&s));
			l->start = pnum(field(&s));
			l->size = pnum(field(&s));
		} else if (seq(w, "mount") && P.nmounts < 32) {
			struct mnt *m = &P.mounts[P.nmounts++];
			scpy(m->was, field(&s), sizeof m->was);
			scpy(m->type, field(&s), sizeof m->type);
			m->ro = (int)pnum(field(&s));
			while (*s == ' ')
				s++;
			scpy(m->dir, s, sizeof m->dir);
		} else if (seq(w, "mountopt") && P.nmounts > 0) {
			struct mnt *m = &P.mounts[P.nmounts - 1];
			m->opts = 1;
			m->flags = pnum(field(&s));
			char *d = field(&s);
			scpy(m->data, seq(d, "-") ? "" : d, sizeof m->data);
			while (*s == ' ')
				s++;
			scpy(m->bind, s, sizeof m->bind);
		} else if (seq(w, "flag")) {
			char *f = field(&s);
			if (seq(f, "debug"))
				P.debug = 1;
			if (seq(f, "crash"))
				P.crash = 1;
			if (seq(f, "die"))
				P.die = 1;
			if (seq(f, "deadcpu")) /* tests: silent at the check before the old copy is told */
				P.deadcpu = 1;
			if (seq(f, "deadcpu-arrival")) /* tests: silent at the first check */
				P.deadcpu = 2;
			if (seq(f, "letgo-stuck")) /* tests: letting go of the devices never returns */
				P.stuck = 1;
		} else if (seq(w, "verdict")) {
			P.vport = (u32)pnum(field(&s));
			scpy(P.vtoken, field(&s), sizeof P.vtoken);
		} else if (seq(w, "vfd")) {
			P.vfd = (int)pnum(field(&s));
		} else if (seq(w, "prints")) {
			P.pfd = (int)pnum(field(&s));
		} else if (seq(w, "rxtoken")) {
			scpy(P.rxtoken, field(&s), sizeof P.rxtoken);
		} else if (seq(w, "letgo")) {
			P.letgo = 1;
		} else if (seq(w, "console")) {
			P.conwait = seq(field(&s), "wait");
		} else if (seq(w, "dcopy")) {
			P.dconn = (int)pnum(field(&s));
		} else if (seq(w, "disk") && ncd < 16) {
			struct cdisk *d = &cd[ncd++];
			d->idx = (int)pnum(field(&s));
			scpy(d->name, field(&s), sizeof d->name);
			d->bytes = pnum(field(&s));
			scpy(d->dir, field(&s), sizeof d->dir);
			d->drops = pnum(field(&s));
			scpy(d->slot, field(&s), sizeof d->slot);
		} else if (seq(w, "dtail")) {
			u64 di = pnum(field(&s)), cpu = pnum(field(&s));
			char *h = field(&s);
			for (int i = 0; i < ncd; i++)
				if ((u64)cd[i].idx == di && cpu < 128) {
					long got = slen(h) / 2 <= TAILMAX ? unhex(h, tailbuf[i][cpu], TAILMAX) : -1;
					cd[i].tail[cpu] = tailbuf[i][cpu];
					cd[i].tlen[cpu] = got > 0 ? (u32)got : 0;
				}
		} else if (seq(w, "presend")) {
			P.pre = (int)pnum(field(&s));
			char *x = field(&s);
			if (seq(w, "presend") && *s && s[0] >= '0' && s[0] <= '9') {
				/* sender: presend <fd> <maxpfn> <seedA> <seedB> */
				P.premax = pnum(x);
				P.seed_a = pnum(field(&s));
				P.seed_b = pnum(field(&s));
			} else {
				P.premax = pnum(x);
			}
		} else if (seq(w, "pvclock") && P.npv < 256) {
			P.pvpfn[P.npv] = pnum(field(&s));
			P.pvoff[P.npv++] = (u32)pnum(field(&s));
		} else if (seq(w, "pvtime")) {
			P.pvmul = (u32)pnum(field(&s));
			P.pvshift = (int)pnum(field(&s)) - 128;
		} else if (seq(w, "preslots")) {
			P.preslots = (int)pnum(field(&s));
		} else if (seq(w, "format")) {
			P.format = (int)pnum(field(&s));
		} else if (seq(w, "total")) {
			P.total = pnum(field(&s));
		} else if (seq(w, "hold")) {
			P.hold = (int)pnum(field(&s));
		} else if (seq(w, "header")) {
			P.header = alloc(PAGE);
			if (unhex(field(&s), P.header, PAGE) != PAGE)
				return -22;
		}
		line = next;
	}
	/* patches sorted by page frame, so the stream can walk them in order */
	for (int i = 1; i < P.npatch; i++)
		for (int j = i; j > 0 && P.patch[j - 1].pfn > P.patch[j].pfn; j--) {
			struct patch t = P.patch[j];
			P.patch[j] = P.patch[j - 1];
			P.patch[j - 1] = t;
		}
	return 0;
}

static int wanted(u64 pfn)
{
	int lo = 0, hi = P.npatch;
	while (lo < hi) {
		int m = (lo + hi) / 2;
		if (P.patch[m].pfn < pfn)
			lo = m + 1;
		else
			hi = m;
	}
	return lo < P.npatch && P.patch[lo].pfn == pfn ? lo : -1;
}

static const u8 endbr64[4] = {0xf3, 0x0f, 0x1e, 0xfa};

static int apply(u64 pfn, u8 *pg)
{
	int n = 0;
	for (int i = wanted(pfn); i >= 0 && i < P.npatch && P.patch[i].pfn == pfn; i++) {
		struct patch *p = &P.patch[i];
		u32 off = p->off;
		if (p->kind == 2) {
			/* only where the image holds what the edit was made for (gfpcount, patch.go) */
			u32 h = p->len / 2;
			if (memcmp(pg + off, p->data, h) == 0) {
				memcpy(pg + off, p->data + h, h);
				n++;
			}
			continue;
		}
		if (p->kind == 1 && off + 4 + p->len <= PAGE && memcmp(pg + off, endbr64, 4) == 0)
			off += 4; /* a function entry marked for indirect branch tracking: keep the mark */
		memcpy(pg + off, p->data, p->len);
		n++;
	}
	return n;
}

/* ------------------------------------------------------------- storage plan */

/* Where the disks are looked for: "" on a real system, a folder in tests. */
static const char *blkroot = "";

/* plaindisk: a disk a leaf can be on, not a mapping, a loop or a CD. */
static int plaindisk(const char *nm)
{
	return !(spre(nm, "dm-") || spre(nm, "loop") || spre(nm, "ram") || spre(nm, "sr") || spre(nm, "zram"));
}

/* hashdisk hashes the first megabyte of a disk, read from the disk itself.
 * Through the page cache it may be what was read there long ago: XFS writes
 * its metadata past that cache, so a disk read at boot still shows its old
 * superblock there. */
static int hashdisk(const char *name, u8 out[32])
{
	char p[160];
	join(p, sizeof p, blkroot, "/dev/", name, 0);
	long fd = sopen(p, O_RDONLY | 0x4000 | O_CLOEXEC); /* O_DIRECT */
	if (fd == -22)
		fd = sopen(p, O_RDONLY | O_CLOEXEC); /* no direct reads here (a file in a test) */
	if (fd < 0)
		return 0;
	u64 mark = atop;
	u8 *b = (u8 *)(((u64)alloc((1 << 20) + 4096) + 4095) & ~4095UL); /* direct reads want it aligned */
	long n = 0;
	while (n < (1 << 20)) {
		long k = spread((int)fd, b + n, (u64)((1 << 20) - n), (u64)n);
		if (k == -EINTR)
			continue;
		if (k <= 0)
			break;
		n += k;
	}
	sclose((int)fd);
	if (n >= 4096)
		sha256(b, (u64)n, out);
	atop = mark;
	return n >= 4096;
}

/* findleaf looks for the device that is now what l was. */
static int findleaf(struct leaf *l)
{
	u64 mark = atop;
	char **d, p[256];
	int n = dirlist(join(p, sizeof p, blkroot, "/sys/block", 0, 0), &d);
	for (int i = 0; i < n; i++) {
		const char *nm = d[i];
		if (!plaindisk(nm))
			continue;
		if (readu(join(p, sizeof p, blkroot, "/sys/block/", nm, "/size")) != l->sectors)
			continue;
		u8 h[32];
		if (!hashdisk(nm, h) || memcmp(h, l->hash, 32) != 0)
			continue;
		char dir[256];
		join(dir, sizeof dir, blkroot, "/sys/block/", nm, 0);
		if (l->part > 0) {
			char **q;
			int nq = dirlist(dir, &q);
			int found = 0;
			for (int k = 0; k < nq && !found; k++) {
				char pd[320], f[360];
				join(pd, sizeof pd, dir, "/", q[k], 0);
				if (readu(join(f, sizeof f, pd, "/partition", 0, 0)) == l->part &&
				    readu(join(f, sizeof f, pd, "/start", 0, 0)) == l->start &&
				    readu(join(f, sizeof f, pd, "/size", 0, 0)) == l->size) {
					scpy(dir, pd, sizeof dir);
					found = 1;
				}
			}
			if (!found)
				continue;
		}
		char f[360], dev[32];
		if (readfile(join(f, sizeof f, dir, "/dev", 0, 0), dev, sizeof dev) > 0) {
			scpy(l->now, dev, sizeof l->now);
			atop = mark;
			return 1;
		}
	}
	atop = mark;
	return 0;
}

/* swapdev rewrites every "major:minor" in s that names a leaf to where it is now. */
static char *swapdev(const char *s, int *moved)
{
	char *o = alloc(slen(s) * 2 + 64);
	u64 n = 0;
	for (u64 i = 0; s[i];) {
		int edge = i == 0 || !((s[i - 1] >= '0' && s[i - 1] <= '9') || (s[i - 1] >= 'a' && s[i - 1] <= 'z') || (s[i - 1] >= 'A' && s[i - 1] <= 'Z') || s[i - 1] == '_');
		if (edge && s[i] >= '0' && s[i] <= '9') {
			u64 j = i;
			while (s[j] >= '0' && s[j] <= '9')
				j++;
			if (s[j] == ':' && s[j + 1] >= '0' && s[j + 1] <= '9') {
				u64 k = j + 1;
				while (s[k] >= '0' && s[k] <= '9')
					k++;
				int after = !((s[k] >= 'a' && s[k] <= 'z') || (s[k] >= 'A' && s[k] <= 'Z') || s[k] == '_');
				if (after) {
					char tok[32];
					u64 tl = k - i < sizeof tok ? k - i : sizeof tok - 1;
					memcpy(tok, s + i, tl);
					tok[tl] = 0;
					const char *rep = 0;
					for (int q = 0; q < P.nleaves; q++)
						if (seq(P.leaves[q].was, tok) && P.leaves[q].now[0])
							rep = P.leaves[q].now;
					if (rep && !seq(rep, tok))
						*moved = 1;
					for (const char *r = rep ? rep : tok; *r; r++)
						o[n++] = *r;
					i = k;
					continue;
				}
			}
			while (i < j)
				o[n++] = s[i++];
			continue;
		}
		o[n++] = s[i++];
	}
	o[n] = 0;
	return o;
}

static int dmctl = -1;

static long hold(void)
{
	storageheld = 1; /* from the first mapping on: see logaside */
	for (int i = 0; i < P.nmaps; i++) {
		long r = dmsuspend(dmctl, P.maps[i].name, 1);
		if (r < 0) {
			pr("envmove: cannot hold mapping %s: %e\n", P.maps[i].name, r);
			return r;
		}
	}
	return 0;
}

static long unmountplain(void)
{
	for (int i = P.nmounts - 1; i >= 0; i--) {
		long r = SYS(NR_umount2, P.mounts[i].dir, 0, 0);
		if (r < 0) {
			pr("envmove: cannot unmount %s: %e\n", P.mounts[i].dir, r);
			return r;
		}
	}
	return 0;
}

/* Set just before the first device is let go of. Until then every disk is
 * where it was, and a way back finds it there without looking: looked for by
 * a fingerprint, a disk can be missed (refingerprint) or, alike another, taken
 * for it. In the image it is set, so an arrival looks. */
static int letgone;

/* placeall says where each leaf is now; the name of one not found, or 0. */
static const char *placeall(void)
{
	const char *missing = 0;
	for (int i = 0; i < P.nleaves; i++) {
		struct leaf *l = &P.leaves[i];
		if (!letgone)
			scpy(l->now, l->was, sizeof l->now);
		else if (!l->now[0] && !findleaf(l))
			missing = l->disk;
	}
	return missing;
}

/* refingerprint takes each disk's fingerprint again once nothing can write to
 * it: the mappings held, the plain mounts unmounted. The plan's was taken
 * while the system ran, and unmounting a filesystem that starts at the disk's
 * first sector rewrites that disk's first megabyte (XFS: its superblock and
 * its first group's headers). On 9 December 2026 a 4 GiB disk carrying XFS
 * whole was then found nowhere after "Bring it back", and the system thawed
 * with its storage held: everything that touched a disk hung. An arrival
 * looks for the disks the same way. The new fingerprint must still tell each
 * disk apart from every other one, or nothing is let go of. The Go side gets
 * them too (prints), for its own way back if this program dies. */
static int refingerprint(void)
{
	u64 mark = atop;
	for (int i = 0; i < P.nleaves; i++)
		if (!hashdisk(P.leaves[i].disk, P.leaves[i].hash)) {
			pr("storage: cannot read the start of %s again\n", P.leaves[i].disk);
			return -5;
		}
	char **d, p[256];
	int n = dirlist(join(p, sizeof p, blkroot, "/sys/block", 0, 0), &d);
	for (int i = 0; i < P.nleaves; i++) {
		struct leaf *l = &P.leaves[i];
		int alike = 0;
		for (int k = 0; k < n; k++) {
			u8 h[32];
			if (plaindisk(d[k]) && readu(join(p, sizeof p, blkroot, "/sys/block/", d[k], "/size")) == l->sectors &&
			    hashdisk(d[k], h) && memcmp(h, l->hash, 32) == 0)
				alike++;
		}
		if (alike != 1) {
			pr("storage: %s cannot be told apart from another disk of its size: their first megabytes are the same\n", l->disk);
			atop = mark;
			return -22;
		}
	}
	for (int i = 0; P.pfd >= 0 && i < P.nleaves; i++) {
		char line[128];
		int o = 0;
		for (const char *s = "leaf "; *s; s++)
			line[o++] = *s;
		for (const char *s = P.leaves[i].was; *s && o < 40; s++)
			line[o++] = *s;
		line[o++] = ' ';
		for (int k = 0; k < 32; k++) {
			line[o++] = "0123456789abcdef"[P.leaves[i].hash[k] >> 4];
			line[o++] = "0123456789abcdef"[P.leaves[i].hash[k] & 15];
		}
		line[o++] = '\n';
		swrite(P.pfd, line, (u64)o);
	}
	atop = mark;
	return 0;
}

/* release points every mapping at where its disks are now, lets the
 * filesystems go on, and puts the plain mounts back. On arrival and on undo. */
static long release(void)
{
	for (int i = 0; i < P.nleaves; i++)
		P.leaves[i].now[0] = 0;
	for (int tries = 0;; tries++) {
		const char *missing = placeall();
		if (!missing)
			break;
		if (tries >= 300) {
			pr("storage: the disk that was %s has not appeared on this machine; the mappings stay held\n", missing);
			return -19;
		}
		nap(100);
	}
	for (int i = P.nmaps - 1; i >= 0; i--) { /* lowest first */
		struct mapping *m = &P.maps[i];
		u64 mark = atop;
		struct dmtarget t[64];
		int moved = 0;
		for (int k = 0; k < m->nt; k++) {
			t[k] = m->t[k];
			t[k].params = swapdev(m->t[k].params, &moved);
		}
		if (moved) {
			long r = dmload(dmctl, m->name, t, m->nt);
			if (r < 0) {
				pr("storage: cannot re-point mapping %s: %e\n", m->name, r);
				atop = mark;
				return r;
			}
		}
		long r = dmsuspend(dmctl, m->name, 0);
		atop = mark;
		if (r < 0) {
			pr("storage: cannot release mapping %s: %e\n", m->name, r);
			return r;
		}
		if (moved)
			pr("storage: %s re-pointed and running\n", m->name);
	}
	for (int i = 0; i < P.nmounts; i++) {
		struct mnt *m = &P.mounts[i];
		const char *now = 0;
		for (int q = 0; q < P.nleaves; q++)
			if (seq(P.leaves[q].was, m->was))
				now = P.leaves[q].now;
		if (!now || !now[0]) {
			pr("storage: mounting %s again: its disk is not known here\n", m->dir);
			return -2;
		}
		char p[128], lk[256], dev[128];
		if (rlink(join(p, sizeof p, "/sys/dev/block/", now, 0, 0), lk, sizeof lk) < 0) {
			pr("storage: mounting %s again: no device %s\n", m->dir, now);
			return -2;
		}
		join(dev, sizeof dev, "/dev/", base(lk), 0, 0);
		/* As it was mounted (F72): with only MS_RDONLY, /tmp lost noexec and
		 * /boot/efi its umask=0077, and a bind came back as its whole filesystem. */
		long fl = m->opts ? (long)m->flags : 0;
		if (m->ro)
			fl |= MS_RDONLY;
		long r;
		if (m->bind[0]) {
			r = sys6(NR_mount, (long)m->bind, (long)m->dir, 0, MS_BIND, 0, 0);
			if (r == -EBUSY)
				continue;
			if (r < 0) {
				pr("storage: binding %s again from %s: %e\n", m->dir, m->bind, r);
				return r;
			}
			long r2 = fl ? sys6(NR_mount, 0, (long)m->dir, 0, MS_REMOUNT | MS_BIND | fl, 0, 0) : 0;
			if (r2 < 0)
				pr("storage: %s bound again from %s, without its own flags: %e\n", m->dir, m->bind, r2);
			else
				pr("storage: %s bound again from %s\n", m->dir, m->bind);
			continue;
		}
		r = sys6(NR_mount, (long)dev, (long)m->dir, (long)m->type, fl, m->data[0] ? (long)m->data : 0, 0);
		if (r == -EINVAL && m->data[0]) {
			r = sys6(NR_mount, (long)dev, (long)m->dir, (long)m->type, fl, 0, 0);
			if (r >= 0) {
				pr("storage: %s mounted again from %s without its own options (%s): this kernel refused them\n", m->dir, base(lk), m->data);
				continue;
			}
		}
		if (r == -EBUSY)
			continue; /* it never left, or is already back */
		if (r < 0) {
			pr("storage: mounting %s again from %s: %e\n", m->dir, base(lk), r);
			return r;
		}
		pr("storage: %s mounted again from %s\n", m->dir, base(lk));
	}
	storageheld = 0; /* the log comes back at the thaw (logback), not here: on
			  * arrival the disks may still be being reset */
	return 0;
}

/* ------------------------------------------------------------- disk copy */

/* The Go part copied the disks while the system ran and followed every write
 * with the kernel's block-I/O tracer. What was written since its last pass is
 * still in the tracer's buffers; it is read and sent from here, while nothing
 * but the kernel can write. */

static u64 dsent, dzero;

struct ext {
	u64 disk, start, end;
};

static int dopen(void)
{
	for (int i = 0; i < ncd; i++) {
		char p[256];
		long fd = sopen(join(p, sizeof p, "/dev/", cd[i].name, 0, 0), O_RDONLY | 0x4000 | O_CLOEXEC); /* O_DIRECT */
		if (fd < 0) {
			pr("envmove: disk copy: cannot open %s: %e\n", cd[i].name, fd);
			return -1;
		}
		cd[i].devfd = (int)fd;
		char **names;
		int n = dirlist(cd[i].dir, &names);
		for (int k = 0; k < n && cd[i].nf < 128; k++) {
			if (!spre(names[k], "trace"))
				continue;
			int cpu = (int)pnum(names[k] + 5);
			if (cpu < 0 || cpu >= 128)
				continue;
			long t = sopen(join(p, sizeof p, cd[i].dir, "/", names[k], 0), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
			if (t < 0) {
				pr("envmove: disk copy: cannot read the write tracer of %s: %e\n", cd[i].name, t);
				return -1;
			}
			cd[i].tf[cpu] = (int)t;
			if (cpu + 1 > cd[i].nf)
				cd[i].nf = cpu + 1;
		}
	}
	return 0;
}

/* ddrain collects the places written since the last look.
 *
 * Each read of a tracer is taken apart as it comes, with what was left of the
 * one before in front of it. It used to put every read behind all the ones
 * before it in a new piece of the arena, which grows with the square of what
 * the tracer holds: on a real ESXi host the frozen part ran out of its 12 MiB
 * right after the image was taken (29 November 2026). */
static long ddrain(struct ext **out)
{
	static u8 rb[1 << 20];
	static u8 wb[(1 << 20) + TAILMAX];
	u64 cap = 4096, n = 0;
	struct ext *e = alloc(sizeof(struct ext) * cap);
	for (int i = 0; i < ncd; i++) {
		if (cd[i].devfd < 0)
			continue; /* let go: nothing can be written to it any more */
		for (int c = 0; c < cd[i].nf; c++) {
			if (cd[i].tf[c] <= 0)
				continue;
			for (;;) {
				long k = sread(cd[i].tf[c], rb, sizeof rb);
				if (k == -EINTR)
					continue;
				if (k <= 0)
					break;
				u32 tl = cd[i].tlen[c];
				memcpy(wb, cd[i].tail[c], tl);
				memcpy(wb + tl, rb, (u64)k);
				u8 *b = wb;
				u32 len = tl + (u32)k, o = 0;
				while (len - o >= 48) {
					if ((*(u32 *)(b + o) & 0xffffff00) != 0x65617400) {
						pr("envmove: disk copy: the write tracer of %s returned something unreadable\n", cd[i].name);
						return -5;
					}
					u32 pdu = *(u16 *)(b + o + 46);
					if (len - o < 48 + pdu)
						break;
					u32 action = *(u32 *)(b + o + 28), bytes = *(u32 *)(b + o + 24);
					u32 cat = action >> 16;
					if ((cat & (1 << 1 | 1 << 13)) && !(cat & (1 << 10)) && bytes) {
						if (n == cap) {
							struct ext *w = alloc(sizeof(struct ext) * cap * 2);
							memcpy(w, e, sizeof(struct ext) * cap);
							e = w;
							cap *= 2;
						}
						u64 st = *(u64 *)(b + o + 16) * 512;
						e[n].disk = (u64)i;
						e[n].start = st & ~4095UL;
						e[n].end = (st + bytes + 4095) & ~4095UL;
						n++;
					}
					o += 48 + pdu;
				}
				if (len - o > TAILMAX) {
					pr("envmove: disk copy: a record of the write tracer of %s is larger than expected\n", cd[i].name);
					return -5;
				}
				memcpy(tailbuf[i][c], b + o, len - o);
				cd[i].tail[c] = tailbuf[i][c];
				cd[i].tlen[c] = len - o;
			}
		}
		char p[256], v[32];
		if (cd[i].devfd < 0)
			continue;
		readfile(join(p, sizeof p, cd[i].dir, "/dropped", 0, 0), v, sizeof v);
		if (pnum(v) != cd[i].drops) {
			pr("envmove: disk copy: the write tracer of %s lost track of writes\n", cd[i].name);
			return -5;
		}
	}
	/* sort by disk and place, then merge */
	for (u64 a = 1; a < n; a++)
		for (u64 j = a; j > 0 && (e[j - 1].disk > e[j].disk || (e[j - 1].disk == e[j].disk && e[j - 1].start > e[j].start)); j--) {
			struct ext t = e[j];
			e[j] = e[j - 1];
			e[j - 1] = t;
		}
	u64 m = 0;
	for (u64 a = 0; a < n; a++) {
		if (m && e[m - 1].disk == e[a].disk && e[a].start <= e[m - 1].end) {
			if (e[a].end > e[m - 1].end)
				e[m - 1].end = e[a].end;
			continue;
		}
		e[m++] = e[a];
	}
	*out = e;
	return (long)m;
}

static long dchunk(u32 kind, u32 disk, u64 off, u64 n, const u8 *data)
{
	u8 h[24];
	*(u32 *)(h + 0) = kind;
	*(u32 *)(h + 4) = disk;
	*(u64 *)(h + 8) = off;
	*(u64 *)(h + 16) = n;
	long r = wrall(P.dconn, h, 24);
	if (r < 0 || !data)
		return r;
	return wrall(P.dconn, data, n);
}

static long dsend(struct ext *e, long n)
{
	static u8 buf[1 << 20] __attribute__((aligned(4096)));
	for (long i = 0; i < n; i++) {
		struct cdisk *d = &cd[e[i].disk];
		for (u64 off = e[i].start; off < e[i].end && off < d->bytes;) {
			u64 len = e[i].end - off;
			if (len > sizeof buf)
				len = sizeof buf;
			if (off + len > d->bytes)
				len = d->bytes - off;
			long k = spread(d->devfd, buf, len, off);
			if (k < 0) {
				pr("envmove: disk copy: reading %s: %e\n", d->name, k);
				return k;
			}
			if (k == 0)
				break;
			int zero = 1;
			for (long z = 0; z < k && zero; z += 8)
				zero = *(u64 *)(buf + z) == 0;
			long r = zero ? dchunk(2, (u32)d->idx, off, (u64)k, 0) : dchunk(1, (u32)d->idx, off, (u64)k, buf);
			if (r < 0) {
				pr("envmove: disk copy: sending: %e\n", r);
				return r;
			}
			if (zero)
				dzero += (u64)k;
			else
				dsent += (u64)k;
			off += (u64)k;
		}
	}
	return 0;
}

/* dclose stops following and closes every disk whose controller is about to
 * be let go: nothing of ours may hold a disk open when its controller goes
 * (old kernels free the host a second time on the last close). Disks on
 * controllers that stay keep being followed until the image is taken. */
static void dclose(void)
{
	for (int i = 0; i < ncd; i++) {
		if (cd[i].devfd < 0 || (cd[i].slot[0] && inlist(cd[i].slot, P.stay, P.nstay)))
			continue;
		sioctl(cd[i].devfd, 0x1275, 0); /* BLKTRACESTOP */
		sioctl(cd[i].devfd, 0x1276, 0); /* BLKTRACETEARDOWN */
		for (int c = 0; c < cd[i].nf; c++)
			if (cd[i].tf[c] > 0) {
				sclose(cd[i].tf[c]);
				cd[i].tf[c] = 0;
			}
		cd[i].nf = 0;
		sclose(cd[i].devfd);
		cd[i].devfd = -1;
	}
}

/* dpass sends whatever was written, again and again, until nothing new shows. */
static long dpass(void)
{
	for (int round = 0; round < 50; round++) {
		u64 mark = atop;
		struct ext *e;
		long n = ddrain(&e);
		if (n < 0)
			return n;
		if (n == 0) {
			atop = mark;
			return 0;
		}
		long r = dsend(e, n);
		atop = mark;
		if (r < 0)
			return r;
		nap(20);
	}
	pr("envmove: disk copy: the disks kept changing while frozen\n");
	return -16;
}

/* dsync asks the receiver to put everything on its disks (final: and to take
 * no more), and waits until it has. */
static long dsync(int final)
{
	long r = dchunk(final ? 4 : 3, 0, 0, 0, 0);
	if (r < 0)
		return r;
	char line[16];
	int n = 0;
	while (n < 15) {
		long k = sread(P.dconn, line + n, 1);
		if (k == -EINTR)
			continue;
		if (k != 1)
			return -104;
		if (line[n++] == '\n')
			break;
	}
	line[n] = 0;
	return seq(line, "SYNCED\n") ? 0 : -5;
}

/* ------------------------------------------------------------- KVM clock */

static u64 rdtsc(void)
{
	u32 lo, hi;
	__asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
	return (u64)hi << 32 | lo;
}

/* A KVM clock record: version, pad, tsc_timestamp, system_time, mul, shift, flags. */
static u64 pvnow(const u8 *r, u64 tsc)
{
	u64 stamp = *(const u64 *)(r + 8), sys = *(const u64 *)(r + 16);
	u32 mul = *(const u32 *)(r + 24);
	int shift = (signed char)r[28];
	u64 d = tsc - stamp;
	if (shift < 0)
		d >>= -shift;
	else
		d <<= shift;
	return sys + (u64)(((unsigned __int128)d * mul) >> 32);
}

/* Where this program is when the image ioctl returns: on the machine it left,
 * or on the new one. The kernel's answer (its in_suspend, through
 * SNAP_CREATE_IMAGE) cannot be taken on its word, for two reasons seen on a
 * real host (AlmaLinux 10.2, 6.12.0-211, 9 December 2026):
 *  - when a processor will not stop for the image, create_image() lets
 *    arch_resume_nosmt() overwrite the error, so the ioctl succeeds and says
 *    "restored" with no image taken. Believing it, this program ran the
 *    arrival on the machine it never left: it switched the guest tools over
 *    to the new hypervisor's, thawed, and the move sat stuck with the
 *    system running and answering nobody;
 *  - in_suspend is kept in a page no image holds, so on the new machine it
 *    is whatever the receiver left there.
 * So the system says it for itself. This page says HERE in memory; the copy
 * of it sent in the image says MOVED (a correction in transit, like any
 * other: P.patch). Only a system restored from that image can read MOVED.
 * The magic keeps the page out of the image's zero pages, which carry no
 * contents to correct. */
#define WHERE_MAGIC 0x4552454857564d45ULL /* "EMVWHERE" */
#define WHERE_HERE 0x45524548ULL
#define WHERE_MOVED 0x4445564f4d455645ULL
static volatile u64 whereabouts[PAGE / 8] __attribute__((aligned(PAGE))) = {WHERE_MAGIC, WHERE_HERE};
static u64 markpfn;     /* sender: the page frame of whereabouts, once the image exists */
static int saidsource;  /* the kernel's own answer, for the arrival to mention */

/* framenum: the page frame under this program's page at p, from
 * /proc/self/pagemap (the frame number is shown to root only); 0 if unknown.
 * Nothing can move the page between the image and this read: every task is
 * frozen, the kernel's threads too, and this program's memory is locked. */
static u64 framenum(const volatile void *p)
{
	long fd = sopen("/proc/self/pagemap", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	u64 e = 0;
	long k = spread((int)fd, &e, 8, ((u64)p / PAGE) * 8);
	sclose((int)fd);
	if (k != 8 || !(e >> 63))
		return 0;
	return e & ((1ULL << 55) - 1);
}

static int pvhas(u64 pfn)
{
	for (int i = 0; i < P.npv; i++)
		if (P.pvpfn[i] == pfn)
			return 1;
	return 0;
}

/* sender: the records in this page now hold the time it is by this machine's
 * clock, and wait for the receiver to give them its own counter. */
static int pvsend(u64 pfn, u8 *pg)
{
	u64 tsc = rdtsc(), s = 0;
	int n = 0;
	for (int i = 0; i < P.npv; i++)
		if (P.pvpfn[i] == pfn) {
			u64 v = pvnow(pg + P.pvoff[i], tsc);
			if (v > s)
				s = v;
		}
	for (int i = 0; i < P.npv; i++)
		if (P.pvpfn[i] == pfn) {
			u8 *r = pg + P.pvoff[i];
			*(u32 *)r &= ~1U; /* an even version: not being updated */
			*(u64 *)(r + 8) = 0;
			*(u64 *)(r + 16) = s;
			n++;
		}
	return n;
}

/* receiver: the records go on from that time, by this machine's counter. */
static void pvrecv(u64 pfn, u8 *pg)
{
	u64 tsc = rdtsc();
	for (int i = 0; i < P.npv; i++)
		if (P.pvpfn[i] == pfn) {
			u8 *r = pg + P.pvoff[i];
			*(u64 *)(r + 8) = tsc;
			*(u32 *)(r + 24) = P.pvmul;
			r[28] = (u8)(signed char)P.pvshift;
		}
}

/* ------------------------------------------------ the wall clock across the image */

/* F66. The kernel's thaw after the image (and its restore on the new machine)
 * can set the wall clock to the hardware clock, which on ESXi and Proxmox is
 * the host's time. On x86 the CMOS clock is the "persistent clock", so
 * rtc_suspend() records nothing (drivers/rtc/class.c: old_rtc and old_system
 * stay 0); when timekeeping_resume() then injects nothing (the CMOS clock is
 * read in whole seconds and did not tick while the image was made, or the new
 * host's clock is behind), rtc_resume() injects the hardware clock minus the
 * wall clock: the wall clock becomes the host's, forward only. Seen on real
 * ESXi 8.0.3 hosts on 10 December 2026: a Debian 12 kept 700 s behind its host
 * was 700 s ahead after the move, twice from one host and not from the other,
 * and this copy's time is the one the moved system takes (arrive(), "clock:").
 * So the clock is read before the image and set back after it, here on the
 * machine it was read on: the processor's counter runs while the kernel makes
 * the image, the monotonic clock does not. */
static struct {
	u64 real, mono, tsc; /* just before the image */
	u64 mono0, tsc0;     /* when this program started: the counter's rate is measured from there */
	long moved;          /* ms the kernel moved the clock by while it made the image, 0 if it did not */
	int setback;         /* and whether it was set back */
} CK;

static u64 now_mono_ns(void)
{
	long ts[2];
	SYS(NR_clock_gettime, 1, ts, 0); /* CLOCK_MONOTONIC: stands still while the kernel makes the image */
	return (u64)ts[0] * 1000000000ULL + (u64)ts[1];
}

/* clockwant: what the wall clock should read now (at monow, tscw), from its
 * reading real at mono and tsc, and the counter's rate measured before (rtsc
 * counts over rmono ns). The counter is believed only when it says at least
 * as long as the monotonic clock and at most a minute more, and when its rate
 * was measured over 20 ms or longer; *bytsc says which was used. Pure: the
 * test compiles it on its own (TestClockWant). */
/* BEGIN clockwant */
static u64 clockwant(u64 real, u64 mono, u64 tsc, u64 rmono, u64 rtsc, u64 monow, u64 tscw, int *bytsc)
{
	u64 dm = monow - mono, el = dm;
	*bytsc = 0;
	if (rmono >= 20000000ULL && tscw > tsc) {
		/* nanoseconds per count in 32.32 fixed point: no 128-bit division here */
		while (rmono > (1ULL << 31))
			rmono >>= 1, rtsc >>= 1;
		if (rtsc > 0) {
			u64 q = (rmono << 32) / rtsc;
			u64 e = (u64)(((unsigned __int128)(tscw - tsc) * q) >> 32);
			if (e >= dm && e - dm <= 60000000000ULL)
				el = e, *bytsc = 1;
		}
	}
	return real + el;
}
/* END clockwant */

static void clockmark(void)
{
	CK.tsc = rdtsc();
	CK.mono = now_mono_ns();
	CK.real = now_real_ns();
}

/* clockkeep: after the image, on the machine the clock was read on. */
static void clockkeep(void)
{
	if (!CK.real)
		return;
	u64 tscw = rdtsc(), monow = now_mono_ns(), real = now_real_ns();
	int bytsc;
	u64 want = clockwant(CK.real, CK.mono, CK.tsc, CK.mono - CK.mono0, CK.tsc - CK.tsc0, monow, tscw, &bytsc);
	long off = (long)(real / 1000000) - (long)(want / 1000000); /* ms the kernel moved it by */
	if (off <= 50 && off >= -50)
		return;
	u64 by = (u64)(off < 0 ? -off : off);
	long sr = set_real_ns(want + (now_mono_ns() - monow));
	CK.moved = off;
	CK.setback = sr >= 0;
	if (sr < 0)
		pr("clock: the kernel moved this system's clock %s by %U ms while it made the image, and it could not be set back: %e\n",
		   off < 0 ? "back" : "on", by, sr);
	else
		pr("clock: the kernel moved this system's clock %s by %U ms while it made the image (it reads the hardware clock, which is the host's); set back to its own time by the %s\n",
		   off < 0 ? "back" : "on", by, bytsc ? "processor's counter" : "monotonic clock (without the time the image took)");
}

/* ------------------------------------------------------------------ snapshot */

#define SNAP_FREEZE 0x3301
#define SNAP_UNFREEZE 0x3302
#define SNAP_ATOMIC_RESTORE 0x3304
#define SNAP_FREE 0x3305
#define SNAP_CREATE_IMAGE 0x40043311
#define SNAP_GET_IMAGE_SIZE 0x8008330E

#define OFF_IMAGE_PAGES 416
#define OFF_PAGES 424
#define ZERO_PAGE_FLAG (1UL << 63)
#define END_OF_LIST (~0UL)

/* carry: begin
 * F105 (envmove/carry.go). A kernel before Linux 6.15 leaves out of its image
 * every page that two entries of its memory map share mid-page, although such
 * a page is memory in use: on an AlmaLinux 8 guest on Proxmox the per-processor
 * allocator's own records shared one with the end of a PCI card's ROM, and
 * every running move of it to ESXi failed after arriving (10 December 2026).
 * The Go part reads those pages with return probes on swsusp_save, 64 values
 * an event; here they are read back out of the trace and put into the image.
 * This part is compiled on its own by carry_test.go: plain C, no calls. */

/* carryparse fills page n of pages (npages of them) from the trace text t of
 * len bytes: event c<n>_<part> holds the values a0..a63 from byte part*512 on,
 * in hex (0x...) or in decimal. A part counts only when all 64 values of one
 * line were read, and a later line wins: a snapshot asked for again fires the
 * probes again. got[n] has bit part set for each part read. Returns how many
 * pages were read whole. */
static int carryparse(const char *t, u64 len, int npages, u8 *pages, u8 *got)
{
	for (int n = 0; n < npages; n++)
		got[n] = 0;
	u64 at = 0;
	while (at < len) {
		u64 end = at;
		while (end < len && t[end] != '\n')
			end++;
		u64 p = at;
		at = end + 1;
		/* "<task>-<pid> [cpu] ... <time>: c3_5: (create_image+0x5b/0x1d0 <- swsusp_save) a0=0x1 a1=0x2 ..." */
		int found = 0;
		while (p + 3 < end && !found) {
			if (t[p] == ':' && t[p + 1] == ' ' && t[p + 2] == 'c' && t[p + 3] >= '0' && t[p + 3] <= '9')
				found = 1;
			else
				p++;
		}
		if (!found)
			continue;
		p += 3;
		u64 n = 0, part = 0;
		while (p < end && t[p] >= '0' && t[p] <= '9')
			n = n * 10 + (u64)(t[p++] - '0');
		if (p >= end || t[p] != '_')
			continue;
		p++;
		if (p >= end || t[p] < '0' || t[p] > '9')
			continue;
		while (p < end && t[p] >= '0' && t[p] <= '9')
			part = part * 10 + (u64)(t[p++] - '0');
		if (p + 2 >= end || t[p] != ':' || t[p + 1] != ' ' || t[p + 2] != '(' || n >= (u64)npages || part >= 8)
			continue;
		while (p < end && t[p] != ')')
			p++;
		u64 vals[64], seen = 0;
		while (p < end) {
			while (p < end && t[p] != 'a')
				p++;
			if (p >= end)
				break;
			p++;
			u64 k = 0;
			int kd = 0;
			while (p < end && t[p] >= '0' && t[p] <= '9')
				k = k * 10 + (u64)(t[p++] - '0'), kd++;
			if (!kd || p >= end || t[p] != '=' || k >= 64)
				continue;
			p++;
			u64 v = 0;
			int vd = 0;
			if (p + 1 < end && t[p] == '0' && t[p + 1] == 'x') {
				for (p += 2; p < end; p++, vd++) {
					char c = t[p];
					if (c >= '0' && c <= '9')
						v = v << 4 | (u64)(c - '0');
					else if (c >= 'a' && c <= 'f')
						v = v << 4 | (u64)(c - 'a' + 10);
					else
						break;
				}
			} else
				for (; p < end && t[p] >= '0' && t[p] <= '9'; p++, vd++)
					v = v * 10 + (u64)(t[p] - '0');
			if (!vd)
				continue;
			vals[k] = v;
			seen |= 1UL << k;
		}
		if (seen != ~0UL)
			continue;
		u8 *dst = pages + n * 4096 + part * 512;
		for (int k = 0; k < 64; k++)
			for (int b = 0; b < 8; b++)
				dst[k * 8 + b] = (u8)(vals[k] >> (8 * b));
		got[n] |= (u8)(1u << part);
	}
	int whole = 0;
	for (int n = 0; n < npages; n++)
		whole += got[n] == 0xff;
	return whole;
}

/* carrymerge puts the page frames c[0..nc) (ascending) into the image's page
 * list l[0..n) as pages with contents, into m, keeping the list in ascending
 * order of frame (the kernel takes the contents in that order); a frame the
 * list already has, with contents or as a page of zeros, is left as it is.
 * For the k-th frame put in, where[k] is its place among the pages with
 * contents and which[k] its index in c. Returns the length of m and sets *nin,
 * or returns -1 when either list is out of order. */
static long carrymerge(const u64 *l, u64 n, const u64 *c, int nc, u64 *m, u64 *where, int *which, int *nin)
{
	u64 a = 0, o = 0, d = 0;
	int b = 0, k = 0;
	for (int x = 1; x < nc; x++)
		if (c[x] <= c[x - 1])
			return -1;
	while (a < n || b < nc) {
		u64 f = a < n ? l[a] & ~ZERO_PAGE_FLAG : ~0UL;
		if (a > 0 && a < n && f <= (l[a - 1] & ~ZERO_PAGE_FLAG))
			return -1;
		if (b < nc && c[b] < f) {
			m[o++] = c[b];
			where[k] = d++;
			which[k++] = b++;
			continue;
		}
		if (b < nc && c[b] == f)
			b++; /* already in the image */
		m[o++] = l[a];
		if (!(l[a] & ZERO_PAGE_FLAG))
			d++;
		a++;
	}
	*nin = k;
	return (long)o;
}
/* carry: end */

/* carryclear empties the probes' trace before the image is taken, so what is
 * read afterwards is what this image's swsusp_save saw. */
static void carryclear(void)
{
	if (!P.ncarry)
		return;
	long fd = sopen(P.carrytrace, O_WRONLY | 01000); /* O_TRUNC: tracing's way of emptying it */
	if (fd >= 0)
		sclose((int)fd);
}

/* carryread reads the whole trace into memory of its own (the arena is kept
 * for the rest). Returns 0 with *len set to the error. */
static char *carryread(long *len)
{
	long fd = sopen(P.carrytrace, O_RDONLY);
	if (fd < 0) {
		*len = fd;
		return 0;
	}
	u64 cap = ((u64)P.ncarry * 8 + 16) * 4096, n = 0; /* a line of 64 values is under 1.5 KiB */
	char *b = (char *)sys6(9, 0, (long)cap, 3, 0x22, -1, 0); /* anonymous, private */
	if ((long)b < 0 && (long)b > -4096) {
		sclose((int)fd);
		*len = (long)b;
		return 0;
	}
	for (;;) {
		long k = sread((int)fd, b + n, cap - n);
		if (k < 0 || (k > 0 && n + (u64)k == cap)) {
			sclose((int)fd);
			*len = k < 0 ? k : -27; /* EFBIG: more than the probes write */
			return 0;
		}
		if (k == 0)
			break;
		n += (u64)k;
	}
	sclose((int)fd);
	*len = (long)n;
	return b;
}

static const int SNAP = 3, PLAN = 4, GATE = 5, CONN = 6;
/* Every child this program forked while the system was frozen carries the
 * freezer's mark (fork does not clear PF_SUSPEND_TASK), and the kernel warns
 * at the thaw for each one still in its task list, a zombie too, which taints
 * the kernel (seen on real ESXi hosts, 9 December 2026: the arrival's
 * processor check had read its children's answers and not yet reaped them).
 * They are reaped first; one that does not end within 2 s is left and said. */
static long unfreeze(void)
{
	u64 t0 = now_ms();
	for (;;) {
		int st;
		long r = SYS(NR_wait4, -1, &st, 1); /* WNOHANG */
		if (r > 0)
			continue;
		if (r < 0)
			break; /* no child left */
		if (now_ms() - t0 > 2000) {
			pr("envmove: a helper of this program had not ended at the thaw\n");
			break;
		}
		nap(20);
	}
	logback(); /* nothing if the storage is still held */
	return sioctl(SNAP, SNAP_UNFREEZE, 0);
}

static int pciaddr(const char *s) { return slen(s) == 12 && s[4] == ':' && s[7] == ':' && s[10] == '.'; }

/* comeback has the kernel find again the devices let go of (all, or the one
 * at `only`) where they were: on the deepest bus still there on each one's way
 * down (P.where), deepest first, and the whole tree last, for a device on a
 * root bus or whose bridges all left with it, or one still missing. The same
 * as comeBackPlan in pcitree.go, which says why: looked for in the whole tree,
 * a card behind Proxmox's q35 DMI-to-PCI bridge came back at addresses that
 * bridge does not pass on, and did not work (real host, 9 December 2026).
 * Returns a failed rescan's error, or how many are still missing. */
static long comeback(const char *only)
{
	if (!P.nwhere)
		return rescan();
	u64 mark = atop;
	char(*bus)[8] = alloc(8 * (u64)P.nwhere);
	int *deep = alloc(sizeof(int) * (u64)P.nwhere);
	int nb = 0, whole = 0, named = !only;
	long err = 0;
	for (int pass = 0; pass < 2; pass++) {
		int missing = 0;
		for (int i = 0; i < P.nwhere; i++) {
			char w[256], p[256], *part[32];
			int k = 0;
			scpy(w, P.where[i], sizeof w);
			for (char *c = w; *c && k < 32;) {
				part[k++] = c;
				while (*c && *c != '/')
					c++;
				if (*c)
					*c++ = 0;
			}
			if (k < 2 || !spre(part[0], "pci") || (only && !seq(part[k - 1], only)))
				continue;
			named = 1;
			if (exists(join(p, sizeof p, PCIROOT "/", part[k - 1], 0, 0)))
				continue;
			missing++;
			if (pass)
				continue;
			int found = 0;
			/* part[j] sits on bus part[j][:7], which is there while part[j-1] is */
			for (int j = k - 1; j >= 2 && !found && pciaddr(part[j]); j--) {
				char b[8];
				memcpy(b, part[j], 7);
				b[7] = 0;
				if (!exists(join(p, sizeof p, "/sys/class/pci_bus/", b, 0, 0)))
					continue;
				found = 1;
				int have = 0;
				for (int x = 0; x < nb; x++)
					have |= seq(bus[x], b);
				if (!have) {
					scpy(bus[nb], b, 8);
					deep[nb++] = j;
				}
			}
			if (!found)
				whole = 1;
		}
		if (!named) { /* a device the plan did not place: looked for everywhere, as before */
			char p[256];
			missing += !exists(join(p, sizeof p, PCIROOT "/", only, 0, 0));
		}
		if (pass) {
			if (missing && !whole) {
				long r = rescan();
				if (r < 0 && !err)
					err = r;
				pr("devices: %d still missing after looking at their buses again; looked at the whole tree\n", missing);
			}
			break;
		}
		for (int x = 1; x < nb; x++) /* deepest first */
			for (int y = x; y > 0 && deep[y] > deep[y - 1]; y--) {
				char t[8];
				int d = deep[y];
				scpy(t, bus[y], 8), scpy(bus[y], bus[y - 1], 8), scpy(bus[y - 1], t, 8);
				deep[y] = deep[y - 1], deep[y - 1] = d;
			}
		for (int x = 0; x < nb; x++) {
			char p[64];
			long r = writefile(join(p, sizeof p, "/sys/class/pci_bus/", bus[x], "/rescan", 0), "1");
			if (r < 0 && !err)
				err = r;
			pr("devices: looked again at bus %s\n", bus[x]);
		}
		if (whole) {
			long r = rescan();
			if (r < 0 && !err)
				err = r;
			pr("devices: looked again at the whole tree\n");
		}
	}
	long left = 0;
	for (int i = 0; i < P.nwhere; i++) {
		char p[256];
		const char *a = base(P.where[i]);
		if ((!only || seq(a, only)) && pciaddr(a) && !exists(join(p, sizeof p, PCIROOT "/", a, 0, 0)))
			left++;
	}
	atop = mark;
	return err < 0 ? err : left;
}

/* back puts the storage where it was; used by every way out that stays here.
 * Letting go of the image memory first wakes the kernel's own worker threads,
 * which putting a filesystem back needs. */
static void back(void)
{
	sioctl(SNAP, SNAP_FREE, 0);
	/* Devices let go of before a failure come back too (a network card let go
	 * of while frozen would otherwise stay gone after the thaw), where they were. */
	comeback(0);
	if (P.nleaves || P.nmaps || P.nmounts)
		release();
	logback();
}

static int thawfail(const char *why, long e)
{
	back();
	unfreeze();
	if (e)
		pr("THAWED: %s: %e\n", why, e);
	else
		pr("THAWED: %s\n", why);
	return 1;
}

/* loaddrivers asks the module loader for a driver for every device without one. */
static void loaddrivers(char **envp)
{
	const char *mp = exists("/usr/sbin/modprobe") ? "/usr/sbin/modprobe" : "/sbin/modprobe";
	for (int pass = 0; pass < 2; pass++) {
		u64 mark = atop;
		int pids[256], np = 0;
		const char *buses[2] = {"pci", "virtio"};
		for (int b = 0; b < 2; b++) {
			char root[64], **d;
			join(root, sizeof root, "/sys/bus/", buses[b], "/devices", 0);
			int n = dirlist(root, &d);
			for (int i = 0; i < n && np < 256; i++) {
				char p[256], alias[256];
				if (exists(join(p, sizeof p, root, "/", d[i], "/driver")))
					continue;
				if (readfile(join(p, sizeof p, root, "/", d[i], "/modalias"), alias, sizeof alias) <= 1)
					continue;
				long pid = SYS(NR_fork, 0, 0, 0);
				if (pid == 0) {
					char *argv[] = {"modprobe", "-q", "-b", alias, 0};
					SYS(NR_execve, mp, argv, envp);
					sexit(127);
				}
				if (pid > 0)
					pids[np++] = (int)pid;
			}
		}
		/* wait, but not for ever: a driver stuck on hardware it cannot talk to
		 * must not keep the whole system frozen */
		for (int waited = 0; np > 0 && waited < 150; waited++) {
			int left = 0;
			for (int i = 0; i < np; i++) {
				int st;
				if (SYS(NR_wait4, pids[i], &st, 1) != pids[i]) /* WNOHANG */
					pids[left++] = pids[i];
			}
			np = left;
			if (np)
				nap(100);
		}
		atop = mark;
		if (np) {
			pr("a driver did not finish loading in 15 s; going on without waiting for it\n");
			return;
		}
		nap(300);
	}
}

/* kickaside resets the kept disk controllers from a side process and does not
 * wait for it: after a reset the kernel holds the caller for a fixed settle
 * time, and the whole system is still frozen. */
static long kickpid;

/* dmaon turns memory access and bus mastering back on for a kept device:
 * the receiver's driver turned them off when it released the device, and the
 * arriving system's driver, which never stopped believing in it, does not turn
 * them on again. */
static void dmaon(const char *addr)
{
	char p[256];
	long fd = sopen(join(p, sizeof p, PCIROOT "/", addr, "/config", 0), O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		pr("%s: its settings cannot be opened: %e\n", addr, fd);
		return;
	}
	u8 c[2];
	if (spread((int)fd, c, 2, 4) == 2) {
		u8 was = c[0];
		c[0] |= 0x06; /* memory space, bus master */
		if (c[0] != was) {
			long r = sys6(18, fd, (long)c, 2, 4, 0, 0); /* pwrite64 */
			pr("%s: memory access and bus mastering on again%s\n", addr, r == 2 ? "" : " (refused)");
		}
	}
	sclose((int)fd);
}

/* answers says whether the device at addr answers its configuration space
 * (all ones while its link is down). */
static int answers(const char *addr)
{
	char p[256];
	u8 v[2];
	long fd = sopen(join(p, sizeof p, PCIROOT "/", addr, "/config", 0), O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	long k = spread((int)fd, v, 2, 0);
	sclose((int)fd);
	return k == 2 && !(v[0] == 0xff && v[1] == 0xff);
}

static void kickaside(void)
{
	long pid = SYS(NR_fork, 0, 0, 0);
	if (pid < 0) {
		pr("reset of kept disk controllers could not be started: %e\n", pid);
		return;
	}
	kickpid = pid;
	if (pid == 0) {
		sclose(SNAP); /* only the main process may hold the system frozen */
		long null = sopen("/dev/null", O_WRONLY);
		if (null >= 0) {
			SYS(NR_dup3, null, 1, 0);
			SYS(NR_dup3, null, 2, 0);
		}
		/* The kept controllers' links come back a moment after the restore.
		 * Here, beside the main process: reading a device's settings can wait
		 * for the kernel's worker threads, which stay frozen until the main
		 * process lets go of the image (a wait there stopped the arrival
		 * outright, real ESXi hosts, 29 November 2026). */
		for (int i = 0; i < P.nstay; i++) {
			int w = 0;
			pr("waiting for %s to answer\n", P.stay[i]);
			while (!answers(P.stay[i]) && w++ < 100)
				nap(100);
			pr("%s %s after %d ms\n", P.stay[i], w > 100 ? "still does not answer" : "answers", w * 100);
			dmaon(P.stay[i]);
		}
		kick();
		sexit(0);
	}
	nap(300);
	pr("kept disk controllers told to reset\n");
}

/* arrive runs on the receiving machine, in the first moment of the restored
 * system, while everything else is still frozen. */
/* findcard gives the card with this address its old name. A card of this
 * machine that holds the name already (the kernel numbers cards in the order
 * they answer) steps aside first. */
static void findcard(int s, const struct netid *c)
{
	char name[16] = "", mac[18];
	fmtmac(c->mac, mac);
	for (int i = 0; i < 100 && !ifbymac(s, c->mac, name); i++)
		nap(100);
	if (!name[0]) {
		pr("network: no card with address %s on this machine\n", mac);
		return;
	}
	if (seq(name, c->name)) {
		pr("network: %s is %s, as before\n", mac, name);
		return;
	}
	long r = ifrename(s, name, c->name);
	if (r == -EEXIST) {
		char aside[16];
		u8 m[6];
		scpy(aside, "envmv0", 16);
		for (int k = 0; k < 10; k++) {
			aside[5] = (char)('0' + k);
			if (!ifmac(s, aside, m))
				break;
		}
		if (ifrename(s, c->name, aside) == 0)
			r = ifrename(s, name, c->name);
	}
	if (r < 0)
		pr("network: %s is %s here and could not be given its old name %s: %e\n", mac, name, c->name, r);
	else
		pr("network: %s came up as %s and was given its old name %s\n", mac, name, c->name);
}

/* letgoagain: F99 (CentOS 7 on Proxmox, M025h and M025j, 10 December 2026).
 * The transfer card's bridges are let go of with it, so it comes back by a
 * rescan of the bus above them (comeback), and every device let go of behind
 * those bridges comes back too. The system's own card was probed first and
 * took the first free kernel name, eth0, which was the transfer card's: a
 * card added while the move runs keeps the kernel's name where nothing
 * renames it. So the transfer card could not have its name back ("file
 * exists"), the firewall rule naming it turned away every call to the verdict
 * port (read from the old copy's memory), and the old copy could be told
 * neither to power off nor to carry on. A card holding the name that this
 * program let go of before the image is there by accident: it is let go of
 * again, and comes back with everything else if the system carries on here.
 * Its PCI address is the last one on its way down (a virtio card's own device
 * is virtioN, under the PCI function). Returns 1 once the name is free. */
static int letgoagain(const char *nm)
{
	char p[128], l[256], a[16] = "";
	if (rlink(join(p, sizeof p, "/sys/class/net/", nm, 0, 0), l, sizeof l) <= 0)
		return 0;
	for (char *c = l; *c;) {
		char *e = c;
		while (*e && *e != '/')
			e++;
		char k = *e;
		*e = 0;
		if (pciaddr(c))
			scpy(a, c, sizeof a);
		*e = k;
		c = *e ? e + 1 : e;
	}
	if (!a[0] || (P.cardpci[0] && seq(a, P.cardpci)))
		return 0;
	int ours = 0;
	for (int i = 0; i < P.nwhere && !ours; i++)
		ours = seq(base(P.where[i]), a);
	if (!ours)
		return 0;
	long r = pciremove(a);
	for (int i = 0; i < 50 && r >= 0 && exists(join(p, sizeof p, "/sys/class/net/", nm, 0, 0)); i++)
		nap(100);
	if (r >= 0 && exists(p))
		r = -EEXIST;
	if (r < 0) {
		pr("network: %s (%s), let go of before the image, came back with the card and holds its name; it could not be let go of again: %e\n", nm, a, r);
		return 0;
	}
	pr("network: %s (%s), let go of before the image, came back with the card and held its name; let go of again\n", nm, a);
	return 1;
}

/* netlook: what a card shows (state, carrier, packets each way) and what
 * the kernel knows of its neighbours: said when the old copy cannot be
 * reached, so the cause can be read in the log. */
static void netlook(const char *name, const char *when)
{
	char path[96], st[24], ca[8], tx[24], rx[24];
	const char *f[4] = {"operstate", "carrier", "statistics/tx_packets", "statistics/rx_packets"};
	char *o[4] = {st, ca, tx, rx};
	u64 sz[4] = {sizeof st, sizeof ca, sizeof tx, sizeof rx};
	for (int i = 0; i < 4; i++) {
		scpy(path, "/sys/class/net/", sizeof path);
		u64 n = slen(path);
		scpy(path + n, name, sizeof path - n);
		n = slen(path);
		scpy(path + n, "/", sizeof path - n);
		n = slen(path);
		scpy(path + n, f[i], sizeof path - n);
		if (readfile(path, o[i], sz[i]) < 0)
			scpy(o[i], "?", sz[i]);
	}
	pr("OLD COPY: %s, card %s: state %s, carrier %s, %s packets out, %s in\n", when, name, st, ca, tx, rx);
	static char snmp[4096];
	if (readfile("/proc/net/snmp", snmp, sizeof snmp) > 0) {
		/* the second Icmp: line and the second Tcp: line hold the numbers */
		char *ln = snmp;
		int ic = 0, tc = 0;
		while (*ln) {
			char *e = ln;
			while (*e && *e != '\n')
				e++;
			char keep = *e;
			*e = 0;
			if (ln[0] == 'I' && ln[1] == 'c' && ln[2] == 'm' && ln[3] == 'p' && ln[4] == ':' && ++ic == 2)
				pr("OLD COPY: icmp (in msgs, in errors, csum, dest unreach, ...): %s\n", ln + 5);
			if (ln[0] == 'T' && ln[1] == 'c' && ln[2] == 'p' && ln[3] == ':' && ++tc == 2)
				pr("OLD COPY: tcp (rto alg/min/max, maxconn, active opens, passive, attempt fails, ...): %s\n", ln + 4);
			*e = keep;
			ln = *e ? e + 1 : e;
		}
	}
	static char arp[1024];
	if (readfile("/proc/net/arp", arp, sizeof arp) > 0) {
		for (char *c = arp; *c; c++)
			if (*c == '\n')
				*c = ';';
		pr("OLD COPY: neighbours: %s\n", arp);
	}
}

/* tellverdict: tells the copy left behind, frozen and waiting for its verdict,
 * what to do: "die" once the system runs here (tellold), or "thaw <why>" when
 * this machine is not fit to run it after all. Over this machine's own transfer
 * card, configured for this alone and taken down again, while every program is
 * still frozen: nothing here can interfere. `alone`: every other card here is
 * taken down first, so that the old copy, which gets its cards back when it
 * carries on, is never answered for on the network by this one too. Says
 * whether the old copy took the verdict. */
static int tellverdict(int s, const char *word, int alone)
{
	int die = seq(word, "die");
	char name[16] = "", mac[18];
	fmtmac(P.after.mac, mac);
	for (int i = 0; i < 100 && !ifbymac(s, P.after.mac, name); i++)
		nap(100);
	if (!name[0]) {
		pr("OLD COPY: no transfer card %s on this machine; the old copy stays frozen until it is powered off from outside\n", mac);
		return 0;
	}
	if (alone)
		for (int i = 1; i <= 256; i++) {
			char n[16];
			if (ifnameat(s, i, n) && !seq(n, "lo") && !seq(n, name))
				ifflags_down(s, n);
		}
	struct netid c = P.after;
	u8 none[4] = {0, 0, 0, 0};
	/* The restored system is the old copy: it still holds the old copy's own
	 * transfer address on the card it sent the image from. A call to that
	 * address stays inside this machine and never reaches the old copy (run
	 * 25, real ESXi 8.0.3 hosts, 29 November 2026: the old copy waited on its
	 * verdict port and no call came). That address goes first. */
	for (int i = 1; i <= 256; i++) {
		char n[16];
		u8 r[40];
		if (!ifnameat(s, i, n) || seq(n, "lo") || seq(n, name))
			continue;
		memset(r, 0, sizeof r);
		scpy((char *)r, n, 16);
		if (sioctl(s, 0x8915, r) < 0 || memcmp(r + 20, P.id.ip, 4) != 0) /* SIOCGIFADDR */
			continue;
		long e = ifset(s, n, 0x8916, none);
		if (e < 0)
			pr("OLD COPY: the old copy's transfer address is still on %s here and could not be taken off: %e\n", n, e);
		else
			pr("OLD COPY: the old copy's transfer address was still on %s here; taken off\n", n);
		ifflags_down(s, n);
	}
	memcpy(c.gw, none, 4); /* a route to the old copy alone, never a default route */
	long r = ifconfigure(s, name, &c);
	if (r < 0) {
		pr("OLD COPY: cannot configure the transfer card %s: %e\n", name, r);
		return 0;
	}
	if (P.after.gw[0] | P.after.gw[1] | P.after.gw[2] | P.after.gw[3])
		routehost(s, P.id.ip, P.after.gw, 1);
	{
		/* a card just started sends nothing until the kernel has seen its
		 * link come up: wait for that (at most ten seconds) */
		char path[64], st[16];
		scpy(path, "/sys/class/net/", sizeof path);
		u64 n = slen(path);
		scpy(path + n, name, sizeof path - n);
		n = slen(path);
		scpy(path + n, "/operstate", sizeof path - n);
		for (int i = 0; i < 100; i++) {
			if (readfile(path, st, sizeof st) > 0 && seq(st, "up"))
				break;
			nap(100);
		}
		netlook(name, "before the call");
	}
	char line[256];
	u64 tl = slen(P.vtoken), wl = slen(word);
	if (tl + wl + 2 > sizeof line) {
		pr("OLD COPY: verdict too long\n");
		return 0;
	}
	memcpy(line, P.vtoken, tl);
	line[tl] = ' ';
	memcpy(line + tl + 1, word, wl);
	line[tl + 1 + wl] = '\n';
	u64 ll = tl + wl + 2;
	int told = 0;
	long lasterr = 0;
	unsigned ncalls = 0;
	u64 t0 = now_ms();
	while (!told && now_ms() - t0 < 30000) {
		long t = SYS(NR_socket, 2, 1, 0);
		u8 sa[16];
		memset(sa, 0, sizeof sa);
		*(u16 *)sa = 2;
		sa[2] = (u8)(P.vport >> 8), sa[3] = (u8)P.vport;
		memcpy(sa + 4, P.id.ip, 4);
		long ce = t >= 0 ? SYS(NR_connect, t, sa, 16) : t;
		if (ce != lasterr || !ncalls)
			ce ? pr("OLD COPY: call %u at %U ms: %e\n", (unsigned)ncalls, now_ms() - t0, ce)
			   : pr("OLD COPY: call %u at %U ms: connected\n", (unsigned)ncalls, now_ms() - t0);
		ncalls++;
		if (ce < 0)
			lasterr = ce;
		u64 asked = now_ms();
		if (ce == 0 && wrall((int)t, (const u8 *)line, ll) >= 0) {
			char ans[48];
			int got = 0;
			struct {
				int fd;
				short events, revents;
			} pf = {(int)t, 1, 0};
			while (got < 47 && sys6(7, (long)&pf, 1, 5000, 0, 0, 0) > 0) {
				long k = sread((int)t, ans + got, 1);
				if (k != 1 || ans[got] == '\n')
					break;
				got++;
			}
			ans[got] = 0;
			told = got >= 5 && memcmp(ans, "TAKEN", 5) == 0;
			if (told && die && got > 6 && ans[5] == ' ') {
				/* The wall clock: the kernel's resume adds the frozen time from
				 * the two hosts' hardware clocks, which need not agree (two test
				 * hosts 8 minutes apart left a moved system 37 s behind, and
				 * without NTP nothing set it right). The old copy's clock ran
				 * on through the move: taken back here, before anything runs. */
				u64 theirs = pnum(ans + 6), rtt = now_ms() - asked, mine = now_real_ns();
				const char *mv = ans + 6;
				while (*mv >= '0' && *mv <= '9')
					mv++;
				if (mv[0] == ' ' && (mv[1] == '+' || mv[1] == '-') && mv[2] >= '0' && mv[2] <= '9')
					pr("clock: the old copy's kernel moved its clock %s by %U ms while it made the image (it reads the hardware clock, which is the host's); its own time was kept, and is the one taken here\n",
					   mv[1] == '-' ? "back" : "on", pnum(mv + 2));
				if (theirs > 1500000000ULL * 1000000000ULL) { /* a time after 2017, not a word */
					u64 want = theirs + rtt * 500000ULL; /* half the round trip */
					long sr = set_real_ns(want);
					long ms = (long)(want / 1000000) - (long)(mine / 1000000);
					if (sr < 0)
						pr("clock: could not be set from the old copy's: %e\n", sr);
					else
						pr("clock: set from the old copy's (this one was %s%U ms %s, call %U ms)\n", "",
						   (u64)(ms < 0 ? -ms : ms), ms < 0 ? "ahead" : "behind", rtt);
				}
				ans[5] = 0;
			}
			pr("OLD COPY: asked to %s; it answered %s\n", die ? "power off" : "carry on where it was",
			   got ? ans : "nothing");
			if (!told && got)
				t0 = 0; /* refused: asking again will not change that */
		}
		if (t >= 0)
			sclose((int)t);
		if (!told && now_ms() - t0 < 30000)
			nap(500);
	}
	if (!told)
		netlook(name, "after 30 s of calls");
	if (!told && die && lasterr)
		pr("OLD COPY: not reached over the transfer network (%e); it stays frozen until it is powered off from outside\n", lasterr);
	else if (!told && die)
		pr("OLD COPY: not reached over the transfer network; it stays frozen until it is powered off from outside\n");
	else if (!told)
		pr("OLD COPY: not reached over the transfer network; this VM's receiver tells it once this VM has started again\n");
	if (P.after.gw[0] | P.after.gw[1] | P.after.gw[2] | P.after.gw[3])
		routehost(s, P.id.ip, P.after.gw, 0);
	ifset(s, name, 0x8916, none); /* an address of 0.0.0.0 removes the address */
	ifflags_down(s, name);
	return told;
}

/* tellold: the system runs here now, so the copy left behind is told to power
 * off, before anything of the system runs again. */
static void tellold(int s)
{
	tellverdict(s, "die", 0);
}

static int cpusanswer(int fake);
static __attribute__((noreturn)) void restartsoon(void);

/* soundorback: carry on only if every processor answers. Otherwise the old
 * copy, still frozen and told nothing, carries on where it was: told so here,
 * with the reason, when this machine's network is up (`s`, else -1), and in any
 * case by this VM's receiver once this VM has started again. */
static void soundorback(int s, const char *when)
{
	int dead = cpusanswer(P.deadcpu == (s >= 0 ? 1 : 2));
	if (dead < 0) {
		/* Only the processors the kernel counts as online are asked. One the
		 * restore could not bring up (F27: "Error taking CPU1 up: -5") is
		 * not among them, and this said "every processor" about the rest (9
		 * December 2026, F32): it is named here, and brought up once the
		 * system runs (kvm_linux.go, cpusBack). */
		char on[256], pres[256];
		long a = readfile("/sys/devices/system/cpu/online", on, sizeof on - 1);
		long b = readfile("/sys/devices/system/cpu/present", pres, sizeof pres - 1);
		on[a > 0 ? a : 0] = 0;
		pres[b > 0 ? b : 0] = 0;
		for (long i = a > 0 ? a : 0; i > 0 && (on[i - 1] == '\n' || on[i - 1] == ' '); i--)
			on[i - 1] = 0;
		for (long i = b > 0 ? b : 0; i > 0 && (pres[i - 1] == '\n' || pres[i - 1] == ' '); i--)
			pres[i - 1] = 0;
		if (a > 0 && b > 0 && scmp(on, pres) != 0)
			pr("arrival: the processors online (%s) answer (checked %s); of those present (%s) the rest did not come "
			   "up in the restore, and are brought up once the system runs\n", on, when, pres);
		else
			pr("arrival: every processor answers (checked %s)\n", when);
		return;
	}
	pr("ARRIVAL FAILED: processor %d of this machine does not answer (checked %s). Nothing of the system "
	   "ran here; the old copy carries on where it was\n", dead, when);
	if (s >= 0 && P.hasafter && P.vport) {
		/* "thaw processor 1 of the new VM did not answer ...": the old copy
		 * writes it on its THAWED line, which is the move's own log */
		char why[128], num[8];
		int n = 0;
		unsigned v = (unsigned)dead;
		do
			num[n++] = (char)('0' + v % 10);
		while ((v /= 10) && n < 7);
		char *w = why;
		const char *a = "thaw processor ";
		while (*a)
			*w++ = *a++;
		while (n)
			*w++ = num[--n];
		a = " of the new VM did not answer once the system had arrived; nothing of the system ran there";
		while (*a)
			*w++ = *a++;
		*w = 0;
		tellverdict(s, why, 1);
	}
	restartsoon();
}

/* BEGIN fbany */
/* fbany: /proc/fb names a frame buffer ("0 bochs-drmdrmfb", one per line). */
static int fbany(const char *t)
{
	for (int sol = 1; *t; t++) {
		if (sol && *t >= '0' && *t <= '9')
			return 1;
		sol = *t == '\n';
	}
	return 0;
}
/* END fbany */

static int arrive(char **envp)
{
	/* First of all, before even a message: writing one may need a page of
	 * memory, and none is free until the memory set aside for the image is
	 * let go (the arrival stopped at its first message, real ESXi hosts). */
	sioctl(SNAP, SNAP_FREE, 0);
	/* This program's output is the engine's log file, on the system's own
	 * disk, and the disk does not work until its controller is reset below:
	 * a write there held the arrival up for good (real ESXi hosts, 29
	 * November 2026). Until the disk works, messages go to the kernel's log
	 * only; the output is put back before the system thaws. */
	long saved1 = -1;
	if (logfile < 0) { /* set aside at the freeze (logaside) it is a pipe already */
		saved1 = SYS(32, 1, 0, 0); /* dup(1) */
		long nul = sopen("/dev/null", O_WRONLY | O_CLOEXEC);
		if (nul >= 0) {
			SYS(NR_dup3, nul, 1, 0);
			sclose((int)nul);
		}
	}
	/* The console goes back on the screen at once (the Go part took it off
	 * the frame buffer for the image): what the arrival says is seen there.
	 * Not when the Go part said "console wait": the frame buffer is VMware's
	 * display driver's, whose device is not here or which no longer wakes it,
	 * and the first redraw on it (somebody signing in at the console) faulted
	 * the kernel (F53, real hosts, 10 December 2026). The Go part puts the
	 * console on this machine's own screen once the system runs. */
	char fbs[256];
	if (P.conwait) {
		pr("arrival: the text console stays off the screen for now: it was on VMware's display, which cannot show it here\n");
	} else if (readfile("/proc/fb", fbs, sizeof fbs) <= 0 || !fbany(fbs)) {
		/* The old machine's display was let go of with its frame buffer (F33),
		 * and the frame buffer console, bound to none, faults the kernel at its
		 * first redraw: Ubuntu 24.04 (6.8), Proxmox to ESXi, 10 December 2026,
		 * fbcon_init's warning and then hide_cursor's NULL pointer; this
		 * program died with the storage held, the system half arrived (F69).
		 * The kernel puts the console on this machine's own frame buffer by
		 * itself when its display driver registers one. */
		pr("arrival: the text console stays off the screen for now: this machine has no frame buffer yet; it goes onto the screen when the display driver starts\n");
	} else {
		char **vt;
		int nv = dirlist("/sys/class/vtconsole", &vt);
		for (int i = 0; i < nv; i++) {
			char p[128], nm[64], bd[8];
			join(p, sizeof p, "/sys/class/vtconsole/", vt[i], "/name", 0);
			if (readfile(p, nm, sizeof nm) <= 0 || !strstr_(nm, "frame buffer"))
				continue;
			join(p, sizeof p, "/sys/class/vtconsole/", vt[i], "/bind", 0);
			if (readfile(p, bd, sizeof bd) > 0 && bd[0] == '0')
				writefile(p, "1");
		}
	}
	pr("arrived on the other machine; everything else is still frozen\n");
	if (saidsource)
		pr("arrival: the kernel answered as if this were still the old machine; this system's memory came here in the image, which is what counts\n");
	if (P.dconn >= 0) {
		/* that connection lived on the machine that was left: dropped at once */
		int lg[2] = {1, 0};
		sys6(54, P.dconn, 1, 13, (long)lg, 8, 0); /* SO_LINGER {on, 0 s} */
		sclose(P.dconn);
	}
	/* Before any driver or disk is touched: loading a driver waits on every
	 * processor, and with one gone silent it would wait for ever, the check
	 * below never reached. */
	soundorback(-1, "on arrival");
	pr("arrival: resetting the kept disk controllers\n");
	/* The kernel froze its own worker threads for the snapshot and they are
	 * still frozen. Mounting XFS and setting up new devices needs them. Letting
	 * go of the image memory is the kernel's own way to wake them while every
	 * program stays frozen. It comes first: until then the memory the kernel
	 * set aside to build the image on the old machine is still taken, and the
	 * reset helper below could not even be started (real ESXi hosts, 29
	 * November 2026: the arrival stopped at its first step, with no memory to
	 * spare and the threads that free some still frozen). Done above, first. */
	kickaside();
	refresh();
	if (P.nleaves || P.nmaps || P.nmounts)
		release();
	loaddrivers(envp);
	/* A device on no bus the kernel looks at again (a floppy controller) stays
	 * known after the move; its driver goes before anything can read it. */
	for (int i = 0; i < P.ndropmod; i++) {
		long r = SYS(176, P.dropmod[i], 04000, 0); /* delete_module, O_NONBLOCK */
		if (r < 0)
			pr("devices: the driver %s of a device this machine does not have could not be unloaded: %e\n", P.dropmod[i], r);
		else
			pr("devices: the old machine had a device this one has not; its driver %s was unloaded\n", P.dropmod[i]);
	}
	int s = ctlsock();
	if (P.nnics)
		for (int i = 0; i < P.nnics; i++)
			findcard(s, &P.nics[i]);
	else
		findcard(s, &P.id);
	/* The last moment the move can still be undone: the old copy is frozen
	 * and nothing has been told to it. The system here must be sound first. */
	soundorback(s, "before the old copy is told");
	if (P.hasafter && P.vport)
		tellold(s);
	sclose(s);
	/* The reset helper was forked while frozen and carries the freezer's mark;
	 * the kernel warns if it is still about at the thaw. With the settle time
	 * shortened it is long done; wait a little in case it is not. */
	for (int i = 0; kickpid > 0 && i < 30; i++) {
		int st;
		if (SYS(NR_wait4, kickpid, &st, 1) == kickpid) /* WNOHANG */
			break;
		nap(100);
	}
	if (saved1 >= 0) {
		SYS(NR_dup3, saved1, 1, 0);
		sclose((int)saved1);
	}
	long r = unfreeze();
	if (r < 0) {
		pr("envmove: thaw on arrival: %e\n", r);
		return 1;
	}
	sclose(SNAP);
	pr("ARRIVED: thawed and running here\n");
	return 0;
}

static int verdictwait(void);
static int undecided(int sock, long e);

/* cpusanswer: every processor the arrived kernel counts as online runs a task
 * when asked. Returns the first one that does not within five seconds, or -1.
 *
 * A processor that came up in the restore but takes no wake-ups would hang the
 * system on the new VM once the old copy is gone: nothing in the arrival needs
 * it, the first module load or memory change afterwards waits on it for ever.
 * The hangs of 30 November 2026 looked like that and were not (a processor
 * spinning in the VMCI driver: devices.go, quietVMCI); no silent processor has
 * been seen. This is the last moment the move can still be undone, so the
 * arrival makes sure before it lets the old copy go. Five seconds, because an
 * idle processor that missed its wake-up may still run at its next timer tick;
 * it costs nothing when every processor answers.
 *
 * Each processor is asked by moving a short-lived child onto it: the move needs
 * that processor's scheduler, through an interrupt from this one, which is
 * the same path a memory-protection change takes. A child that never gets
 * there is left behind; on a failure this machine restarts anyway. */
static int cpusanswer(int fake)
{
	char on[256];
	long n = readfile("/sys/devices/system/cpu/online", on, sizeof on - 1);
	if (n <= 0)
		return -1; /* nothing to check against: not a reason to stop a move */
	on[n] = 0;
	int cpus[1024], nc = 0;
	for (char *p = on; *p && nc < 1024;) {
		int a = 0, b;
		while (*p >= '0' && *p <= '9')
			a = a * 10 + (*p++ - '0');
		b = a;
		if (*p == '-') {
			p++;
			b = 0;
			while (*p >= '0' && *p <= '9')
				b = b * 10 + (*p++ - '0');
		}
		for (int c = a; c <= b && nc < 1024; c++)
			cpus[nc++] = c;
		while (*p && (*p < '0' || *p > '9'))
			p++;
	}
	if (nc < 2)
		return -1;
	int fd[2];
	if (SYS(293, fd, O_CLOEXEC, 0) < 0) /* pipe2 */
		return -1;
	u8 seen[1024];
	memset(seen, 0, sizeof seen);
	for (int i = 0; i < nc; i++) {
		long pid = SYS(NR_fork, 0, 0, 0);
		if (pid == 0) {
			u64 mask[16];
			memset(mask, 0, sizeof mask);
			mask[cpus[i] / 64] |= 1ULL << (cpus[i] % 64);
			/* For tests of the way back only: the last processor stays silent. */
			if (fake && i == nc - 1)
				for (;;)
					nap(1000);
			u16 c = (u16)cpus[i];
			/* sched_setaffinity returns once this child runs there. A
			 * processor this program may not use (a CPU set) cannot be
			 * asked: that is said, never taken for silence. */
			if (SYS(203, 0, sizeof mask, mask) < 0)
				c |= 0x8000;
			swrite(fd[1], &c, 2);
			sexit(0);
		}
	}
	sclose(fd[1]);
	u64 t0 = now_ms();
	int answered = 0;
	while (answered < nc && now_ms() - t0 < 5000) {
		struct {
			int fd;
			short events, revents;
		} pf = {fd[0], 1, 0};
		if (sys6(7, (long)&pf, 1, 200, 0, 0, 0) <= 0) /* poll */
			continue;
		u16 c;
		if (sread(fd[0], &c, 2) != 2)
			break; /* every child is gone */
		if (c & 0x8000)
			pr("arrival: processor %d is not this program's to use, so it is not checked\n", c & 0x7fff);
		c &= 0x7fff;
		if (c < 1024 && !seen[c]) {
			seen[c] = 1;
			answered++;
		}
	}
	sclose(fd[0]);
	for (int i = 0; i < nc; i++) { /* reap who finished; a stuck one stays */
		int st;
		while (SYS(NR_wait4, -1, &st, 1) > 0) /* WNOHANG */
			;
	}
	for (int i = 0; i < nc; i++)
		if (!seen[cpus[i]])
			return cpus[i];
	return -1;
}

/* restartsoon: this VM starts again from its receiver CD, which finds the
 * old copy still waiting and tells it to carry on where it was (boot.go,
 * bringBack). An immediate reset, not a shutdown: a shutdown asks every driver
 * to stop, and a kernel with a processor that does not answer may never get
 * through that. */
static __attribute__((noreturn)) void restartsoon(void)
{
	nap(500); /* the console line above reaches the serial port first */
	writefile("/proc/sysrq-trigger", "b");
	sys6(NR_reboot, 0xfee1dead, 672274793, 0x01234567, 0, 0, 0); /* LINUX_REBOOT_CMD_RESTART */
	for (;;)
		nap(1000);
}

/* letgo_timed: letgo, by a child, waited for at most `secs` seconds; -110
 * when it did not finish. Letting go of a device runs its driver's removal,
 * and on a test host one never returned (30 November 2026, once in twelve
 * moves: the transfer card's, right after the card was hot-added): the system
 * stayed frozen here for good, with no image taken and no copy anywhere else.
 * The kernel's hung-task report says nothing while the snapshot device is
 * open, so nothing else would ever tell. A child can be left behind; this
 * process cannot, it holds the system. */
static long letgo_timed(char **keep, int nkeep, int secs)
{
	int fd[2];
	if (SYS(293, fd, O_CLOEXEC, 0) < 0) /* pipe2 */
		return letgo(keep, nkeep);
	long pid = SYS(NR_fork, 0, 0, 0);
	if (pid < 0) {
		sclose(fd[0]);
		sclose(fd[1]);
		return letgo(keep, nkeep);
	}
	if (pid == 0) {
		sclose(fd[0]);
		while (P.stuck) /* for tests of the way back only */
			nap(1000);
		long r = letgo(keep, nkeep);
		swrite(fd[1], &r, sizeof r);
		sexit(0);
	}
	sclose(fd[1]);
	long r = -110;
	u64 t0 = now_ms();
	while (now_ms() - t0 < (u64)secs * 1000) {
		struct {
			int fd;
			short events, revents;
		} pf = {fd[0], 1, 0};
		if (sys6(7, (long)&pf, 1, 500, 0, 0, 0) <= 0) /* poll */
			continue;
		long got = sread(fd[0], &r, sizeof r);
		if (got != (long)sizeof r)
			r = -5; /* the child ended without saying: EIO */
		break;
	}
	sclose(fd[0]);
	if (r == -110) {
		pr("envmove: letting go of the devices did not finish in %d s: a driver's removal never returned. "
		   "The system thaws where it was; restart it before moving it again\n", secs);
		return r;
	}
	int st;
	SYS(NR_wait4, pid, &st, 0);
	return r;
}

static int leave(char **envp)
{
	if (SYS(NR_chdir, "/sys", 0, 0) < 0)
		SYS(NR_chdir, "/proc", 0, 0);
	long r = sioctl(SNAP, SNAP_FREEZE, 0);
	if (r < 0) {
		pr("envmove: freeze: %e\n", r);
		return 1;
	}
	logaside(); /* nothing reads the log while frozen, and it may be in swap */
	int held = P.nleaves || P.nmaps || P.nmounts, final = 0;
	if (held) {
		if (unmountplain() < 0 || hold() < 0 || refingerprint() < 0) {
			back();
			unfreeze();
			pr("envmove: thawed, nothing happened\n");
			return 1;
		}
	}
	if (P.dconn >= 0) {
		/* What was written since the last pass of the copy. With the storage
		 * held nothing can be written any more, so the copy is final now;
		 * otherwise the kernel may still write until the image is taken, and
		 * one more look follows then. */
		u64 t0 = now_ms();
		if (dpass() < 0 || dsync(held) < 0) {
			back();
			unfreeze();
			pr("envmove: the disk copy could not be finished; thawed, nothing happened\n");
			return 1;
		}
		final = held;
		pr("disks: %U KiB written since the last pass sent in %U ms while frozen%s\n", (dsent + dzero) >> 10, now_ms() - t0,
		   final ? "; the copy is final" : "");
	}
	if (held) {
		pr("storage: mappings held; letting go of the disk controllers\n");
		if (P.debug)
			for (int i = 0; i < P.nleaves; i++) {
				char p[128], a[64], st[64];
				readfile(join(p, sizeof p, "/sys/block/", P.leaves[i].disk, "/inflight", 0), a, sizeof a);
				readfile(join(p, sizeof p, "/sys/block/", P.leaves[i].disk, "/device/state", 0), st, sizeof st);
				pr("debug: %s in flight (read write): %s, state %s\n", P.leaves[i].disk, a, st);
			}
	}
	if (P.dconn >= 0)
		dclose();
	if (held || P.letgo) {
		letgone = 1;
		if (P.pfd >= 0)
			swrite(P.pfd, "letgo\n", 6);
		long lr = letgo_timed(P.stay, P.nstay, 60);
		if (lr == -110) {
			/* The device that did not leave holds the kernel's PCI lock, and a
			 * rescan here would wait behind it: the rescan goes to a child, and
			 * the system thaws now, where it was. */
			if (SYS(NR_fork, 0, 0, 0) == 0) {
				comeback(0);
				sexit(0);
			}
			sioctl(SNAP, SNAP_FREE, 0);
			if (P.nleaves || P.nmaps || P.nmounts)
				release();
			unfreeze();
			pr("envmove: thawed, nothing happened (the devices let go of come back once the one that did not leave has)\n");
			return 1;
		}
		if (lr < 0) {
			back();
			unfreeze();
			pr("envmove: thawed, nothing happened\n");
			return 1;
		}
	}
	/* For tests of the safety net only: stop here, at the worst moment. */
	if (P.crash)
		*(volatile int *)0 = 1; /* a bug in this program */
	if (P.die)
		sexit(9); /* killed outright, no chance to clean up */

	int onsource = 0;
	clockmark();
	carryclear();
	r = sioctl(SNAP, SNAP_CREATE_IMAGE, &onsource);
	/* A driver may refuse for a moment; asked again, still frozen. VMware's
	 * display driver ("Can't hibernate while 3D resources are active", real
	 * ESXi hosts, 29 November 2026) does not refuse for a moment but for good,
	 * and asking again never helps it: the Go part switches its screens off
	 * before the freeze instead (display_linux.go, quietDisplay). */
	for (int t = 0; r == -16 && t < 10; t++) {
		pr("the kernel could not take the memory image yet (a driver is busy); asking again\n");
		nap(300);
		onsource = 0;
		carryclear();
		r = sioctl(SNAP, SNAP_CREATE_IMAGE, &onsource);
	}
	/* still on the machine the clock was read on, whatever the kernel answered */
	if (whereabouts[1] != WHERE_MOVED)
		clockkeep();
	if (r < 0) {
		back();
		unfreeze();
		if (r == -16)
			/* VMware's display driver, when a buffer it keeps bound on the
			 * host is passed by ("Can't hibernate while 3D resources are
			 * active"): its screens are switched off before the freeze for
			 * that (quietDisplay), so what is left is a desktop's own
			 * buffers, or a driver this program does not know of */
			pr("envmove: a driver refused to be frozen (on VMware: the display driver, which keeps a buffer bound on the host; the display line above says whether its screen could be switched off); thawed, nothing happened, the system runs here as before\n");
		else
			pr("envmove: the kernel could not take the memory image: %e; thawed, nothing happened\n", r);
		return 1;
	}
	if (whereabouts[1] == WHERE_MOVED) {
		saidsource = onsource;
		return arrive(envp);
	}
	if (!onsource) {
		/* The kernel says "restored", and this system's own page says it never
		 * left: no image was taken (see whereabouts). */
		back();
		unfreeze();
		/* the watcher's reason for the page (vmmove.came_back) */
		pr("THAWED: carrying on here: the kernel did not take the memory image; it answered as if this system had just been restored, which it was not (so it answers when a processor would not stop for the image, or something woke the system, and its log says which), and nothing of the system reached the new VM\n");
		return 1;
	}
	/* The copy of whereabouts sent in the image will say MOVED. */
	if (!(markpfn = framenum(whereabouts)))
		return thawfail("cannot find where this program's own page lies in memory (/proc/self/pagemap), so the moved system could not tell it had arrived", 0);
	{
		static const u64 moved = WHERE_MOVED;
		struct patch *mp = &P.patch[P.npatch++];
		mp->pfn = markpfn;
		mp->off = 8;
		mp->kind = 0;
		mp->len = 8;
		mp->data = (u8 *)&moved;
		for (int j = P.npatch - 1; j > 0 && P.patch[j - 1].pfn > P.patch[j].pfn; j--) {
			struct patch t = P.patch[j];
			P.patch[j] = P.patch[j - 1];
			P.patch[j - 1] = t;
		}
	}

	/* Still on the source. The image exists; everything else here is frozen. */
	pr("image taken; bringing the network card back to carry it out\n");
	if ((r = comeback(P.cardpci[0] ? P.cardpci : 0)) < 0)
		return thawfail("cannot rediscover the network card", r);
	int s = ctlsock();
	char name[16] = "";
	for (int i = 0; i < 300 && !ifbymac(s, P.id.mac, name); i++)
		nap(100);
	if (!name[0])
		return thawfail("the network card did not come back", 0);
	/* The card comes back as a new device under the kernel's own name (eth1).
	 * The guest's firewall lets the move's card through by its name, so under
	 * another name every call to the verdict port was turned away (an ICMP
	 * "administratively prohibited", seen as "no route to host"): the moved
	 * system could not tell this copy to power off, and "Bring it back" could
	 * not reach it once the image had crossed (real ESXi 8.0.3 hosts, 29
	 * November 2026). It gets its name back first. */
	if (P.id.name[0] && !seq(name, P.id.name)) {
		long rn = ifrename(s, name, P.id.name);
		if (rn == -EEXIST && letgoagain(P.id.name))
			rn = ifrename(s, name, P.id.name);
		if (rn < 0)
			pr("network: the card came back as %s and could not be given its name %s again: %e; calls to this system may be turned away by its firewall\n", name, P.id.name, rn);
		else {
			pr("network: the card came back as %s and has its name %s again\n", name, P.id.name);
			scpy(name, P.id.name, sizeof name);
		}
	}
	if ((r = ifconfigure(s, name, &P.id)) < 0)
		return thawfail("cannot configure the network card", r);
	sclose(s);
	if (P.dconn >= 0 && !final) {
		/* Anything the kernel wrote after the last pass, before the image. */
		u64 before = dsent + dzero;
		if (dpass() < 0 || dsync(1) < 0)
			return thawfail("the disk copy could not be made final", 0);
		pr("disks: the copy is final (%U KiB more after the image was taken)\n", (dsent + dzero - before) >> 10);
	}
	int sock = -1;
	for (int i = 0; i < 60 && sock < 0; i++) {
		long t = SYS(NR_socket, 2, 1, 0); /* AF_INET, SOCK_STREAM */
		u8 sa[16];
		memset(sa, 0, sizeof sa);
		*(u16 *)sa = 2;
		sa[2] = (u8)(P.to_port >> 8), sa[3] = (u8)P.to_port;
		memcpy(sa + 4, P.to_ip, 4);
		if (t >= 0 && SYS(NR_connect, t, sa, 16) == 0)
			sock = (int)t;
		else {
			if (t >= 0)
				sclose((int)t);
			nap(500);
		}
	}
	if (sock < 0)
		return thawfail("cannot reach the receiver to send the image", 0);
	{
		/* A receiver that dies while the image crosses never says so: the
		 * connection just stops moving, and this system would stay frozen
		 * until a person acted (a whole minute after "Bring it back", on
		 * real hosts). Unacknowledged for 60 s, the connection fails, and
		 * this system thaws: nothing can run on the other side yet. */
		u32 ms = 60000;
		sys6(54, sock, 6, 18, (long)&ms, 4, 0); /* setsockopt IPPROTO_TCP, TCP_USER_TIMEOUT */
	}
	i64 size = 0;
	if ((r = sioctl(SNAP, SNAP_GET_IMAGE_SIZE, &size)) < 0)
		return thawfail("cannot size the image", r);
	u64 total = (u64)size / PAGE;
	/* The kernel saves the pages this system took out of use (soft offline)
	 * like any other: on the receiver they are no memory, and writing one
	 * there took its kernel down (a page at 0xdef0000 that the receiver's
	 * firmware keeps for itself, real ESXi 8.0.3 hosts, 29 November 2026). So
	 * the page lists are read before anything is sent, those pages are taken
	 * out of them and out of the counts in the header, and their contents are
	 * skipped. They hold nothing: the kernel moved what was in them. */
	static u8 hdr[PAGE] __attribute__((aligned(4096)));
	long k0 = rdall(SNAP, hdr, PAGE);
	if (k0 != PAGE)
		return thawfail("reading the image", k0 < 0 ? k0 : -5);
	u64 imgp = *(u64 *)(hdr + OFF_IMAGE_PAGES), lists0 = *(u64 *)(hdr + OFF_PAGES) - imgp - 1;
	if (1 + lists0 + imgp != total)
		return thawfail("the image header does not match the image's size", 0);
	u64 *L = (u64 *)sys6(9, 0, (long)(lists0 * PAGE), 3, 0x22, -1, 0); /* anonymous, private */
	if ((long)L < 0 && (long)L > -4096)
		return thawfail("no memory to hold the image's page lists", (long)L);
	for (u64 i = 0; i < lists0; i++) {
		long k = rdall(SNAP, (u8 *)L + i * PAGE, PAGE);
		if (k != PAGE)
			return thawfail("reading the image", k < 0 ? k : -5);
	}
	u64 per = PAGE / 8, nl = lists0, ndropd = 0, ndrop = 0, keepn = 0, di = 0;
	u64 *dropd = 0;
	if (P.nrm) {
		u64 most = 0;
		for (int x = 0; x < P.nrm; x++)
			most += P.rmhi[x] - P.rmlo[x] + 1;
		dropd = alloc(sizeof(u64) * (most + 1));
		for (u64 r0 = 0; r0 < lists0 * per; r0++) {
			u64 e = L[r0];
			if (e == END_OF_LIST)
				break;
			u64 pfn = e & ~ZERO_PAGE_FLAG;
			int isdata = !(e & ZERO_PAGE_FLAG), gone = 0;
			for (int x = 0; x < P.nrm && !gone; x++)
				gone = pfn >= P.rmlo[x] && pfn <= P.rmhi[x];
			if (gone) {
				ndrop++;
				if (isdata && ndropd < most)
					dropd[ndropd++] = di;
			} else
				L[keepn++] = e;
			if (isdata)
				di++;
		}
		if (ndrop) {
			nl = (keepn * 8 + PAGE - 1) / PAGE;
			for (u64 r0 = keepn; r0 < nl * per; r0++)
				L[r0] = END_OF_LIST;
			imgp -= ndropd;
			*(u64 *)(hdr + OFF_IMAGE_PAGES) = imgp;
			*(u64 *)(hdr + OFF_PAGES) = 1 + nl + imgp;
			*(u64 *)(hdr + OFF_PAGES + 8) = (1 + nl + imgp) * PAGE; /* size */
			total = 1 + nl + imgp;
			pr("memory: %U page(s) taken out of use here left out of the image\n", ndrop);
		}
	}
	/* F105: the pages the kernel left out although they are in use, as the
	 * probes read them when the image was taken, go into the lists and the
	 * counts, and their contents among the others in the order of the lists. */
	u64 ncar = 0, ci = 0, *cdat = 0;
	int *cwhich = 0;
	u8 *cpages = 0;
	if (P.ncarry) {
		long tl = 0;
		char *tt = carryread(&tl);
		if (!tt)
			return thawfail("the pages this kernel leaves out of its image could not be read back from the probes", tl);
		cpages = (u8 *)sys6(9, 0, (long)P.ncarry * PAGE, 3, 0x22, -1, 0);
		if ((long)cpages < 0 && (long)cpages > -4096)
			return thawfail("no memory to hold the pages to carry", (long)cpages);
		u8 got[64];
		int whole = carryparse(tt, (u64)tl, P.ncarry, cpages, got);
		sys6(11, (long)tt, ((long)P.ncarry * 8 + 16) * 4096, 0, 0, 0, 0); /* munmap */
		if (whole != P.ncarry)
			return thawfail("the probes did not read every page this kernel leaves out of its image when it was taken", 0);
		u64 n0 = 0;
		while (n0 < nl * per && L[n0] != END_OF_LIST)
			n0++;
		u64 *M = (u64 *)sys6(9, 0, (long)((nl + 1) * PAGE), 3, 0x22, -1, 0); /* up to 64 more: one more list at most */
		if ((long)M < 0 && (long)M > -4096)
			return thawfail("no memory for the image's page lists", (long)M);
		cdat = alloc(sizeof(u64) * (u64)P.ncarry);
		cwhich = alloc(sizeof(int) * (u64)P.ncarry);
		int nin = 0;
		long nm = carrymerge(L, n0, P.carrypfn, P.ncarry, M, cdat, cwhich, &nin);
		if (nm < 0)
			return thawfail("the image's page lists are not in order, so the pages it leaves out cannot be put in", 0);
		if (nin) {
			L = M;
			nl = ((u64)nm * 8 + PAGE - 1) / PAGE;
			for (u64 r0 = (u64)nm; r0 < nl * per; r0++)
				L[r0] = END_OF_LIST;
			imgp += (u64)nin;
			*(u64 *)(hdr + OFF_IMAGE_PAGES) = imgp;
			*(u64 *)(hdr + OFF_PAGES) = 1 + nl + imgp;
			*(u64 *)(hdr + OFF_PAGES + 8) = (1 + nl + imgp) * PAGE; /* size */
			total = 1 + nl + imgp;
			ncar = (u64)nin;
		}
		pr("memory: %d page(s) in use that this kernel leaves out of its image put into it, as they were when it was taken%s\n",
		   nin, nin < P.ncarry ? " (the others were in it already)" : "");
	}
	/* Nothing is sent unless the page that tells the moved system where it
	 * is travels in the image with contents to correct (whereabouts). */
	{
		int there = 0;
		for (u64 r0 = 0; r0 < nl * per && L[r0] != END_OF_LIST && !there; r0++)
			there = L[r0] == markpfn;
		if (!there)
			return thawfail("this program's own page is not in the image, so the moved system could not tell it had arrived", 0);
	}
	int marked = 0;
	u64 dsrc = 0;
	u64 dk = 0;
	u8 *ftab = 0; /* fingerprints of what the receiver holds, per page frame */
	if (P.pre >= 0) {
		ftab = smmap(P.pre, P.premax * 16, 0);
		if (!ftab)
			return thawfail("cannot map the fingerprints of the memory sent ahead", 0);
	}
	u8 head[16 + 1 + 96];
	u64 tl0 = slen(P.rxtoken), hl = 0;
	memcpy(head, ftab ? "ENVMOVE2" : "ENVMOVE1", 8);
	head[8] = (u8)tl0;
	memcpy(head + 9, P.rxtoken, tl0);
	hl = 9 + tl0;
	*(u64 *)(head + hl) = total;
	if ((r = wrall(sock, head, hl + 8)) < 0)
		return thawfail("sending", r);
	/* the KVM clock records, for the receiver to rewrite */
	u32 npv = (u32)P.npv;
	if ((r = wrall(sock, (const u8 *)&npv, 4)) < 0)
		return thawfail("sending", r);
	for (int i = 0; i < P.npv; i++) {
		u8 rec[16];
		memset(rec, 0, 16);
		*(u64 *)rec = P.pvpfn[i];
		*(u32 *)(rec + 8) = P.pvoff[i];
		if ((r = wrall(sock, rec, 16)) < 0)
			return thawfail("sending", r);
	}
	static u8 pg[PAGE] __attribute__((aligned(4096)));
	u64 lists = 0, data = 0, fixed = 0;
	/* data page number -> page frame, for the few pages to correct, in order */
	u64 *want_d = alloc(sizeof(u64) * (u64)(P.npatch + 1)), *want_f = alloc(sizeof(u64) * (u64)(P.npatch + 1));
	int nwant = 0, at = 0;
	/* With memory sent ahead, data pages go in groups of 64: a bit per page
	 * that the receiver already holds, then the pages it does not. */
	static u8 group[64 * PAGE] __attribute__((aligned(4096)));
	u64 gmask = 0, ndata = 0, same = 0;
	int gn = 0, gk = 0;
	u64 *datapfn = 0;
	for (u64 i = 0; i < total; i++) {
		if (i == 0)
			memcpy(pg, hdr, PAGE);
		else if (i <= nl)
			memcpy(pg, (u8 *)L + (i - 1) * PAGE, PAGE);
		else if (ci < ncar && cdat[ci] == data) /* a page carried in (F105) */
			memcpy(pg, cpages + (u64)cwhich[ci++] * PAGE, PAGE);
		else
			for (;;) {
				long k = rdall(SNAP, pg, PAGE);
				if (k != PAGE)
					return thawfail("reading the image", k < 0 ? k : -5);
				if (dk < ndropd && dropd[dk] == dsrc) { /* a page taken out of use: left out */
					dk++;
					dsrc++;
					continue;
				}
				dsrc++;
				break;
			}
		if (i == 0) {
			lists = *(u64 *)(pg + OFF_PAGES) - *(u64 *)(pg + OFF_IMAGE_PAGES) - 1;
			ndata = total - 1 - lists;
			if (ftab || P.npv)
				datapfn = alloc(sizeof(u64) * (ndata + 1));
		} else if (i <= lists) { /* a list of the page frames whose contents follow */
			for (int o = 0; o < PAGE; o += 8) {
				u64 e = *(u64 *)(pg + o);
				if (e == END_OF_LIST)
					break;
				if (e & ZERO_PAGE_FLAG)
					continue;
				if (wanted(e) >= 0 && nwant <= P.npatch) {
					want_d[nwant] = data;
					want_f[nwant++] = e;
				}
				if (datapfn && data < ndata)
					datapfn[data] = e;
				data++;
			}
			if (i == lists)
				data = 0;
		} else {
			if (at < nwant && want_d[at] == data) {
				u64 f = want_f[at++];
				int n = apply(f, pg);
				if (f == markpfn) {
					if (((u64 *)pg)[0] != WHERE_MAGIC || ((u64 *)pg)[1] != WHERE_MOVED)
						return thawfail("the page that tells the moved system it has arrived could not be marked", 0);
					marked = 1;
					n--;
				}
				fixed += (u64)n;
			}
			if (P.npv && pvhas(datapfn[data]))
				fixed += (u64)pvsend(datapfn[data], pg);
			if (ftab) {
				u64 pfn = datapfn[data];
				int known = 0;
				if (pfn < P.premax) {
					const u64 *t = (const u64 *)(ftab + pfn * 16);
					if (t[0] | t[1]) {
						u64 a = xxh64page(pg, P.seed_a), b = xxh64page(pg, P.seed_b);
						if (!a && !b)
							a = 1;
						known = a == t[0] && b == t[1];
					}
				}
				if (known) {
					gmask |= 1UL << gn;
					same++;
				} else
					memcpy(group + (u64)gk++ * PAGE, pg, PAGE);
				gn++;
				data++;
				if (gn == 64 || data == ndata) {
					if (i == total - 1 && !marked)
						return thawfail("the image's last page was reached without the page that tells the moved system it has arrived", 0);
					if ((r = wrall(sock, (const u8 *)&gmask, 8)) < 0 || (r = wrall(sock, group, (u64)gk * PAGE)) < 0) {
						if (i == total - 1)
							return undecided(sock, r);
						return thawfail("sending the image", r);
					}
					gmask = 0;
					gn = gk = 0;
				}
				continue;
			}
			data++;
		}
		if (i == total - 1 && !marked)
			return thawfail("the image's last page was reached without the page that tells the moved system it has arrived", 0);
		if ((r = wrall(sock, pg, PAGE)) < 0) {
			if (i == total - 1)
				return undecided(sock, r);
			return thawfail("sending the image", r);
		}
	}
	char ack[8];
	if (rdall(sock, (u8 *)ack, 7) != 7 || memcmp(ack, "LOADED\n", 7) != 0)
		return undecided(sock, 0);
	sclose(sock);
	if (ftab)
		pr("memory: %U of %U pages were already on the other side; %U MiB crossed while frozen\n", same, ndata, (total - same) * PAGE >> 20);
	pr("sent %U pages (%U MiB), %U corrections made in transit. The receiver has it all.\n", total, total * PAGE >> 20, fixed);
	return verdictwait();
}

/* undecided: the last of the image was sent but its receipt is not known.
 * The receiver may have it all and be restoring it: thawing here could make
 * two copies run. So only a verdict decides from here, as after LOADED. */
static int undecided(int sock, long e)
{
	sclose(sock);
	if (e)
		pr("envmove: the receiver's confirmation did not come (%e); this system stays frozen, and only a verdict decides now\n", e);
	else
		pr("envmove: the receiver's confirmation did not come; this system stays frozen, and only a verdict decides now\n");
	return verdictwait();
}

/* verdictwait: the system stays frozen until it is told "die" (it runs on
 * the other side) or "thaw" (it did not arrive), on the console or, with a
 * verdict port, over the network with the token first. Nothing else ever
 * thaws it: no lost console, no failed call, no failed power-off. */
static int verdictwait(void)
{
	pr("WAITING: this system stays frozen. Type die when it runs on the other side, or thaw to carry on here.\n");
	int lfd = P.vfd;
	if (lfd < 0 && P.vport) {
		lfd = (int)SYS(NR_socket, 2, 1, 0);
		int one = 1;
		sys6(54, lfd, 1, 2, (long)&one, 4, 0); /* SO_REUSEADDR */
		u8 sa[16];
		memset(sa, 0, sizeof sa);
		*(u16 *)sa = 2;
		sa[2] = (u8)(P.vport >> 8), sa[3] = (u8)P.vport;
		if (lfd < 0 || SYS(49, lfd, sa, 16) < 0 || SYS(50, lfd, 4, 0) < 0) { /* bind, listen */
			pr("envmove: cannot wait for a verdict on port %u; the console still works\n", (unsigned)P.vport);
			lfd = -1;
		}
	}
	if (lfd >= 0)
		pr("WAITING: a verdict is also taken on port %u\n", (unsigned)P.vport);
	char line[160];
	int ln = 0, console = 1;
	for (;;) {
		char vbuf[256]; /* the token and "thaw <why>" */
		const char *verdict = 0;
		if (!console && lfd < 0) {
			/* nobody can tell this system anything any more: it stays frozen
			 * until its machine is powered off from outside */
			nap(1000);
			continue;
		}
		struct {
			int fd;
			short events, revents;
		} pf[2] = {{console ? 0 : -1, 1, 0}, {lfd, 1, 0}};
		long n = sys6(7, (long)pf, 2, -1, 0, 0, 0); /* poll */
		if (n < 0) {
			nap(200);
			continue;
		}
		if (console && pf[0].revents) {
			char c;
			long k = sread(0, &c, 1);
			if (k == -EINTR)
				continue;
			if (k != 1) {
				if (lfd < 0)
					pr("envmove: no console and no verdict port: this system stays frozen until it is powered off from its hypervisor\n");
				console = 0;
				continue;
			}
			if (c != '\n' && c != '\r') {
				if (ln < (int)sizeof line - 1)
					line[ln++] = c;
				continue;
			}
			line[ln] = 0;
			ln = 0;
			trim(line);
			verdict = line;
			while (*verdict == ' ')
				verdict++;
		} else if (lfd >= 0 && pf[1].revents) {
			long c = SYS(43, lfd, 0, 0); /* accept */
			if (c < 0)
				continue;
			long t0 = (long)now_ms(), got = 0;
			while (got < (long)sizeof vbuf - 1 && (long)now_ms() - t0 < 5000) {
				long k = sread((int)c, vbuf + got, 1);
				if (k != 1 || vbuf[got] == '\n')
					break;
				got++;
			}
			vbuf[got] = 0;
			trim(vbuf);
			if (seq(vbuf, "ENVMOVEV?")) {
				wrall((int)c, (const u8 *)"ENVMOVEV!\n", 10);
				sclose((int)c);
				continue;
			}
			u64 tl = slen(P.vtoken);
			int ok = tl > 0 && (u64)got > tl && memcmp(vbuf, P.vtoken, tl) == 0 && vbuf[tl] == ' ';
			if (ok) {
				/* "TAKEN <ns>": this copy's wall clock, still running, so the
				 * moved system can take it back whatever the two hosts' own
				 * clocks say (F3, 9 December 2026) */
				char tk[48] = "TAKEN ", dg[24];
				u64 ns = now_real_ns();
				/* a clock the kernel moved and that could not be set back is
				 * told as it should read (clockkeep) */
				if (CK.moved && !CK.setback)
					ns -= (u64)(CK.moved * 1000000L);
				int nd = 0, at = 6;
				do {
					dg[nd++] = (char)('0' + ns % 10);
					ns /= 10;
				} while (ns && nd < 22);
				while (nd)
					tk[at++] = dg[--nd];
				if (CK.moved) {
					/* "TAKEN <ns> <+|-ms>": what the kernel did to this copy's
					 * clock while it made the image, said in the moved
					 * system's log, the only one a person reads afterwards */
					u64 m = (u64)(CK.moved < 0 ? -CK.moved : CK.moved);
					tk[at++] = ' ';
					tk[at++] = CK.moved < 0 ? '-' : '+';
					do {
						dg[nd++] = (char)('0' + m % 10);
						m /= 10;
					} while (m && nd < 14);
					while (nd)
						tk[at++] = dg[--nd];
				}
				tk[at++] = '\n';
				wrall((int)c, (const u8 *)tk, (u64)at);
			} else
				wrall((int)c, (const u8 *)"REFUSED\n", 8);
			sclose((int)c);
			if (!ok)
				continue;
			verdict = vbuf + tl + 1;
		}
		if (!verdict)
			continue;
		if (seq(verdict, "die")) {
			pr("leaving: powering this machine off\n");
			for (;;) {
				sys6(NR_reboot, 0xfee1dead, 672274793, 0x4321fedc, 0, 0, 0);
				nap(1000); /* never thawed after "die": the other copy runs */
			}
		}
		/* "thaw", or "thaw <why>" from a new VM that found itself unfit */
		const char *why = 0;
		if (verdict[0] == 't' && verdict[1] == 'h' && verdict[2] == 'a' && verdict[3] == 'w' && verdict[4] == ' ')
			why = verdict + 5;
		if (seq(verdict, "thaw") || why) {
			if (lfd >= 0)
				sclose(lfd);
			back();
			unfreeze();
			if (why)
				pr("THAWED: carrying on here: %s\n", why);
			else
				pr("THAWED: carrying on here\n");
			return 1; /* the move did not happen: the program says so with its exit status */
		}
	}
}

static int restorefail(const char *what, long e)
{
	unfreeze();
	if (e)
		pr("envmove: %s: %e; nothing was restored\n", what, e);
	else
		pr("envmove: %s; nothing was restored\n", what);
	return 1;
}

static int finishrestore(void)
{
	wrall(CONN, (const u8 *)"LOADED\n", 7);
	sclose(CONN);
	if (P.hold) {
		pr("HOLDING: image loaded (%U pages) and deliberately not restored\n", P.total);
		unfreeze();
		return 1;
	}
	pr("image loaded: %U pages (%U MiB); letting go of this machine's devices and restoring\n", P.total, P.total * PAGE >> 20);
	if (bridgesonly(P.stay, P.nstay) < 0) {
		unfreeze();
		return 1;
	}
	long r = sioctl(SNAP, SNAP_ATOMIC_RESTORE, 0); /* does not come back when it works */
	unfreeze();
	pr("envmove: the kernel did not restore the image: %e\n", r);
	return 1;
}

/* restore2 puts the image together from the pages sent ahead and the pages
 * that crossed during the freeze. */
static int restore2(u8 *pg)
{
	u32 *index = smmap(P.pre, P.premax * 4, 0);
	if (!index || P.preslots < 0)
		return restorefail("cannot map the pages sent ahead", 0);
	u64 lists = *(u64 *)(P.header + OFF_PAGES) - *(u64 *)(P.header + OFF_IMAGE_PAGES) - 1;
	u64 ndata = P.total - 1 - lists, data = 0, reused = 0;
	u64 *datapfn = alloc(sizeof(u64) * (ndata + 1));
	long r;
	for (u64 i = 1; i <= lists; i++) {
		if (rdall(CONN, pg, PAGE) != PAGE)
			return restorefail("the image stopped arriving in its page lists", 0);
		for (int o = 0; o < PAGE; o += 8) {
			u64 e = *(u64 *)(pg + o);
			if (e == END_OF_LIST)
				break;
			if (e & ZERO_PAGE_FLAG)
				continue;
			if (data < ndata)
				datapfn[data] = e;
			data++;
		}
		if ((r = wrall(SNAP, pg, PAGE)) < 0)
			return restorefail("the kernel refused a page list of the image", r);
	}
	if (data != ndata)
		return restorefail("the page lists do not match the image size", 0);
	for (data = 0; data < ndata;) {
		u64 mask;
		if (rdall(CONN, (u8 *)&mask, 8) != 8)
			return restorefail("the image stopped arriving", 0);
		for (int g = 0; g < 64 && data < ndata; g++, data++) {
			if (mask >> g & 1) {
				u64 pfn = datapfn[data];
				u32 slot = pfn < P.premax ? index[pfn] : 0;
				if (!slot)
					return restorefail("the sender believes a page is here that never arrived", 0);
				if (slot == 0xFFFFFFFFu) {
					memset(pg, 0, PAGE); /* known to be zeros: nothing was kept for it */
				} else {
					if (spread(P.preslots, pg, PAGE, (u64)(slot - 1) * PAGE) != PAGE)
						return restorefail("cannot read a page sent ahead", 0);
					/* the copy kept here is no longer needed: give its memory back */
					sys6(285, P.preslots, 3, (long)(slot - 1) * PAGE, PAGE, 0, 0); /* fallocate, punch hole */
				}
				reused++;
			} else if (rdall(CONN, pg, PAGE) != PAGE)
				return restorefail("the image stopped arriving", 0);
			if (P.npv && pvhas(datapfn[data]))
				pvrecv(datapfn[data], pg);
			if ((r = wrall(SNAP, pg, PAGE)) < 0)
				return restorefail("the kernel refused a page of the image", r);
		}
	}
	pr("memory: %U pages taken from what was sent ahead, %U crossed while frozen\n", reused, P.total - reused);
	return finishrestore();
}

/* restore runs on the receiver: the header page (already adjusted for this
 * machine by the Go part) and then the rest of the image are written to the
 * kernel, which then jumps into them. */
static int restore(void)
{
	/* The freeze comes first: old kernels (3.10) build, at this request, the
	 * tables they need to place an incoming image safely. */
	long r = sioctl(SNAP, SNAP_FREEZE, 0);
	if (r < 0) {
		pr("envmove: freeze before restore: %e\n", r);
		return 1;
	}
	if (!P.header || !P.total) {
		unfreeze();
		pr("envmove: the plan has no image header\n");
		return 1;
	}
	if ((r = wrall(SNAP, P.header, PAGE)) < 0) {
		unfreeze();
		pr("envmove: the kernel refused the image header: %e; nothing was restored\n", r);
		return 1;
	}
	static u8 pg[PAGE] __attribute__((aligned(4096)));
	if (P.format == 2)
		return restore2(pg);
	u64 lists = *(u64 *)(P.header + OFF_PAGES) - *(u64 *)(P.header + OFF_IMAGE_PAGES) - 1, data = 0, nd = P.total - 1 - lists;
	u64 *dpfn = P.npv ? alloc(sizeof(u64) * (nd + 1)) : 0;
	for (u64 i = 1; i < P.total; i++) {
		long k = rdall(CONN, pg, PAGE);
		if (k == PAGE && dpfn) {
			if (i <= lists) {
				for (int o = 0; o < PAGE; o += 8) {
					u64 e = *(u64 *)(pg + o);
					if (e == END_OF_LIST)
						break;
					if (!(e & ZERO_PAGE_FLAG) && data < nd)
						dpfn[data++] = e;
				}
				if (i == lists)
					data = 0;
			} else {
				if (data < nd && pvhas(dpfn[data]))
					pvrecv(dpfn[data], pg);
				data++;
			}
		}
		if (k != PAGE) {
			unfreeze();
			pr("envmove: the image stopped arriving at page %U of %U; nothing was restored\n", i, P.total);
			return 1;
		}
		if ((r = wrall(SNAP, pg, PAGE)) < 0) {
			unfreeze();
			pr("envmove: the kernel refused page %U of the image: %e; nothing was restored\n", i, r);
			return 1;
		}
	}
	wrall(CONN, (const u8 *)"LOADED\n", 7);
	sclose(CONN);
	if (P.hold) {
		pr("HOLDING: image loaded (%U pages) and deliberately not restored\n", P.total);
		unfreeze();
		return 1;
	}
	pr("image loaded: %U pages (%U MiB); letting go of this machine's devices and restoring\n", P.total, P.total * PAGE >> 20);
	if (bridgesonly(P.stay, P.nstay) < 0) {
		unfreeze();
		return 1;
	}
	r = sioctl(SNAP, SNAP_ATOMIC_RESTORE, 0); /* does not come back when it works */
	unfreeze();
	pr("envmove: the kernel did not restore the image: %e\n", r);
	return 1;
}

/* ------------------------------------------------------------------ self test */

static int selftest(void)
{
	u8 h[32];
	sha256((const u8 *)"abc", 3, h);
	const char *want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
	u8 w[32];
	unhex(want, w, 32);
	pr("sha256 abc: %s\n", memcmp(h, w, 32) == 0 ? "ok" : "WRONG");
	u8 *big = alloc(1000000);
	memset(big, 'a', 1000000);
	sha256(big, 1000000, h);
	unhex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", w, 32);
	pr("sha256 million a: %s\n", memcmp(h, w, 32) == 0 ? "ok" : "WRONG");
	int moved = 0;
	P.nleaves = 1;
	scpy(P.leaves[0].was, "8:2", sizeof P.leaves[0].was);
	scpy(P.leaves[0].now, "8:18", sizeof P.leaves[0].now);
	char *t = swapdev("0 11526144 linear 8:2 2048", &moved);
	pr("swapdev: %s (%s)\n", t, seq(t, "0 11526144 linear 8:18 2048") && moved ? "ok" : "WRONG");
	t = swapdev("2 1 8:20 128 254:8:2 x18:2", &moved);
	pr("swapdev boundaries: %s (%s)\n", t, seq(t, "2 1 8:20 128 254:8:2 x18:2") ? "ok" : "WRONG");
	P.nleaves = 0;
	struct pcidev *d;
	int n = pcilist(&d);
	pr("pci devices seen: %d\n", n);
	if (n)
		pciprint(d, n < 4 ? n : 4);
	char **ds;
	int nd = dirlist("/sys/block", &ds);
	pr("block devices: %d%s%s\n", nd, nd ? ", first " : "", nd ? ds[0] : "");
	int s = ctlsock();
	char nm[16];
	u8 mac[6];
	char ms[18];
	for (int i = 1; i <= 16; i++)
		if (ifnameat(s, i, nm)) {
			int ok = ifmac(s, nm, mac);
			fmtmac(mac, ms);
			pr("interface %d: %s %s\n", i, nm, ok ? ms : "-");
		}
	u8 *page = alloc(PAGE);
	for (int i = 0; i < PAGE; i++)
		page[i] = (u8)(i * 7 + 3);
	pr("xxh64 test page: %X %X\n", xxh64page(page, 12345), xxh64page(page, 0));
	pr("arena used: %U KiB, clock %U ms\n", atop >> 10, now_ms());
	return 0;
}

/* logtest is for core_log_test.go: the log on fd 1 takes no more bytes, as a
 * log page in swap on held storage does. Set aside, a line never waits; fd 6
 * says so, fd 5 says the log has room again. */
static int logtest(void)
{
	logaside();
	pr("aside: one\n");
	pr("aside: two\n");
	swrite(6, "k", 1);
	char c;
	while (sread(5, &c, 1) == -EINTR)
		;
	logback();
	pr("back: three\n");
	return 0;
}

/* fptest is for core_disks_test.go: the disks are files under root (its
 * sys/block and dev), the plan on fd 4 names the leaves. */
static int fptest(const char *root)
{
	blkroot = root;
	P.pfd = -1;
	if (readplan(PLAN) < 0)
		return 1;
	const char *m = placeall();
	pr("before: %s\n", m ? m : "in place");
	pr("refingerprint: %d\n", refingerprint());
	letgone = 1;
	for (int i = 0; i < P.nleaves; i++)
		P.leaves[i].now[0] = 0;
	m = placeall();
	for (int i = 0; i < P.nleaves; i++)
		pr("leaf %s now %s\n", P.leaves[i].was, P.leaves[i].now[0] ? P.leaves[i].now : "-");
	return 0;
}

/* -------------------------------------------------------------------- start */

static int cmain(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		pr("usage: envmove-core leave|restore|selftest\n");
		return 2;
	}
	if (seq(argv[1], "selftest"))
		return selftest();
	if (seq(argv[1], "logtest"))
		return logtest();
	if (seq(argv[1], "fptest") && argc > 2)
		return fptest(argv[2]);
	/* Everything this program will ever touch stays in memory: nothing of it
	 * may need a disk that this move is holding still. */
	SYS(NR_mlockall, 3, 0, 0);
	whereabouts[1] = WHERE_HERE; /* made this program's own page now, not while frozen */
	CK.mono0 = now_mono_ns(); /* the counter's rate is measured from here to the image (clockwant) */
	CK.tsc0 = rdtsc();
	kmsg = (int)sopen("/dev/kmsg", O_WRONLY | O_CLOEXEC);
	P.dconn = -1;
	P.pre = -1;
	P.vfd = -1;
	P.pfd = -1;
	P.preslots = -1;
	if (readplan(PLAN) < 0) {
		pr("envmove: the plan handed to the frozen part is malformed\n");
		return 1;
	}
	sclose(PLAN);
	/* Wait until the parent has given up its copy of the snapshot device. */
	char one;
	while (sread(GATE, &one, 1) == -EINTR)
		;
	sclose(GATE);
	if (seq(argv[1], "leave")) {
		if (P.nleaves || P.nmaps || P.nmounts) {
			long fd = sopen("/dev/mapper/control", O_RDWR | O_CLOEXEC);
			if (fd < 0) {
				pr("envmove: device-mapper: %e\n", fd);
				return 1;
			}
			dmctl = (int)fd;
		}
		if (P.dconn >= 0 && dopen() < 0)
			return 1;
		return leave(envp);
	}
	if (seq(argv[1], "restore"))
		return restore();
	pr("envmove-core: unknown mode %s\n", argv[1]);
	return 2;
}

__attribute__((used, noreturn)) void cstart(long *sp)
{
	int argc = (int)sp[0];
	char **argv = (char **)(sp + 1);
	char **envp = argv + argc + 1;
	int r = cmain(argc, argv, envp);
	if (logpipe >= 0 && logfile < 0)
		logdrain(1); /* what helpers said after the log came back */
	sexit(r);
}

__asm__(".text\n"
	".global _start\n"
	"_start:\n"
	"	xor %rbp, %rbp\n"
	"	mov %rsp, %rdi\n"
	"	and $-16, %rsp\n"
	"	call cstart\n"
	"	hlt\n");
