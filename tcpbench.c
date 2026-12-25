/*	$OpenBSD: tcpbench.c,v 1.80 2026/10/22 04:35:22 bket Exp $	*/

/*
 * Copyright (c) 2008 Damien Miller <djm@mindrot.org>
 * Copyright (c) 2011 Christiano F. Haesbaert <haesbaert@haesbaert.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/queue.h>
#include <sys/un.h>

#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

#include <unistd.h>
#include <getopt.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#ifdef __OpenBSD__
#include <event.h>
#else
#include <event2/event_struct.h>
#include <event2/event.h>
#include <event2/event_compat.h>
#endif
#include <netdb.h>
#include <signal.h>
#include <err.h>
#include <fcntl.h>
#include <poll.h>
#include <math.h>
#ifndef NO_TLS
#include <tls.h>
#endif

#ifndef NO_TLS
#define TLS_USAGE_FLAGS	"c"
#define TLS_USAGE_FILES	" [-C certfile -K keyfile]"
#else
#define TLS_USAGE_FLAGS	""
#define TLS_USAGE_FILES	""
#endif

#include "xoshiro256ss.h"

#if defined(__OpenBSD__) || defined(__linux__)
#define HAVE_TCP_INFO
typedef struct tcp_info		tcp_info_t;
#define TCP_INFO_OPT		TCP_INFO
#elif defined(__APPLE__)
#define HAVE_TCP_INFO
typedef struct tcp_connection_info tcp_info_t;
#define TCP_INFO_OPT		TCP_CONNECTION_INFO
#endif

#ifndef SOCK_NONBLOCK
#define SOCK_NONBLOCK 0
static int
accept4(int fd, struct sockaddr *addr, socklen_t *addrlen, int flags)
{
	int s, fl;

	(void)flags;
	if ((s = accept(fd, addr, addrlen)) == -1)
		return (-1);
	if ((fl = fcntl(s, F_GETFL)) == -1) {
		close(s);
		return (-1);
	}
	if (fcntl(s, F_SETFL, fl | O_NONBLOCK) == -1) {
		close(s);
		return (-1);
	}
	return (s);
}
#endif

#define DEFAULT_PORT "12345"
#define DEFAULT_STATS_INTERVAL 1000 /* ms */
#define DEFAULT_BUF (256 * 1024)
#define DEFAULT_UDP_PKT (1500 - 28) /* TODO don't hardcode this */
#define TCP_MODE !ptb->uflag
#define UDP_MODE ptb->uflag
#define MAX_FD 1024

#define VERIFY_MAGIC		"TCPBENCH"
#define VERIFY_MAGIC_LEN	8
#define VERIFY_TCP_HDR_LEN	16	/* magic + seed */
#define VERIFY_UDP_HDR_LEN	24	/* magic + seed + seqno */
#define VERIFY_WRITE_BURST	64	/* max writes per event */

/* TLS transfers one record of up to 16k at a time, do several per event. */
#define TLS_BURST		64
#define MAX_WRITE_SIZE		(64 * 1024)

#define VERIFY_MODE ptb->verify

/* Our tcpbench globals */
struct {
	int	  Dflag;	/* Socket debug */
	int	  Sflag;	/* Socket buffer size */
	u_int	  rflag;	/* Report rate (ms) */
	int	  sflag;	/* True if server */
	int	  Tflag;	/* ToS if != -1 */
	int	  vflag;	/* Verbose */
	int	  uflag;	/* UDP mode */
	int	  Uflag;	/* UNIX (AF_LOCAL) mode */
	int	  Rflag;	/* randomize client write size */
	char	**kvars;	/* Kvm enabled vars */
	size_t	  dummybuf_len;	/* IO buffer len */
#ifndef NO_TLS
	struct tls_config *tls_cfg;
#endif
	/* Verify mode */
	int	  verify;	/* verify mode enabled */
	int	  Wflag;	/* write size override */
	uint64_t  base_seed;
	int	  seed_set;
} tcpbench, *ptb;

struct tcpservsock {
	struct event ev;
	struct event evt;
	int fd;
};

/* stats for a single tcp connection, udp uses only one  */
struct statctx {
	TAILQ_ENTRY(statctx) entry;
	struct timeval t_start, t_last;
	unsigned long long bytes;
	int fd;
	char *buf;
	size_t buflen;
	struct event ev;
	/* TCP only */
	struct tcpservsock *tcp_ts;
	int conn_id;
	/* UDP only */
	u_long udp_slice_pkts;
#ifndef NO_TLS
	/* TLS context */
	struct tls *tls;
#endif
	/* Verify mode state */
	struct xoshiro256ss_state prbs;
	uint64_t seed;
	uint64_t bytes_verified;
	uint64_t verify_errors;
	uint64_t first_error_offset;
	uint64_t prbs_leftover;
	int prbs_leftover_bytes;
	uint8_t hdr_buf[VERIFY_UDP_HDR_LEN];
	int hdr_len;
	int header_done;
	size_t buf_pos;		/* write position for partial writes */
	size_t buf_fill;	/* valid bytes in buf */
	/* UDP verify */
	uint64_t udp_seqno;
	uint64_t udp_rx_count;
};

#ifndef NO_TLS
char *tls_ciphers;
char *tls_protocols;
#endif
struct statctx *udp_sc; /* singleton */

static void	signal_handler(int, short, void *);
static void	saddr_ntop(const struct sockaddr *, socklen_t, char *, size_t);
static void	set_slice_timer(int);
static void	print_tcp_header(void);
static void	list_kvars(void);
#ifdef HAVE_TCP_INFO
static void	check_kvar(const char *);
static char **	check_prepare_kvars(char *);
#endif
static void	stats_prepare(struct statctx *);
static void	verify_display(struct statctx *);
static void	summary_display(void);
static void	tcp_stats_display(unsigned long long, long double, float,
    struct statctx *
#ifdef HAVE_TCP_INFO
    , tcp_info_t *
#endif
    );
static void	tcp_process_slice(int, short, void *);
static void	tcp_server_handle_sc(int, short, void *);
#ifndef NO_TLS
static int	timeout_tls(int, struct tls *, int (*)(struct tls *));
#endif
static void	tcp_server_accept(int, short, void *);
static void	server_init(struct addrinfo *);
static void	client_handle_sc(int, short, void *);
static void	client_init(struct addrinfo *, int, struct addrinfo *);
static int	clock_gettime_tv(clockid_t, struct timeval *);
static void	udp_server_handle_sc(int, short, void *);
static void	udp_process_slice(int, short, void *);
#ifdef __OpenBSD__
static int	map_tos(char *, int *);
#endif
static void	quit(int, short, void *);
static void	wrapup(int);
#ifndef NO_TLS
static int	process_tls_opt(char *);
#endif

/*
 * We account the mainstats here, that is the stats
 * for all connections, all variables starting with slice
 * are used to account information for the timeslice
 * between each output. Peak variables record the highest
 * between all slices so far.
 */
static struct {
	struct timeval t_first;		/* first connect / packet */
	unsigned long long total_bytes; /* bytes since t_first */
	unsigned long long n_slices;	/* slices since start */
	unsigned long long slice_bytes; /* bytes since slice reset */
	long double peak_mbps;		/* peak mbps so far */
	long double floor_mbps;		/* floor mbps so far */
	long double mean_mbps;		/* mean mbps so far */
	long double nvariance_mbps;     /* for online std dev */
	int nconns;		        /* connected clients */
	struct event timer;		/* process timer */
	const char *host;               /* remote server for display */
	/* Verify totals of closed connections */
	unsigned long long closed_conns;
	unsigned long long closed_verified;
	unsigned long long closed_errors;
} mainstats;

/* When adding variables, also add to tcp_stats_display() */
static const char *allowed_kvars[] = {
#ifdef HAVE_TCP_INFO
#if defined(__OpenBSD__) || defined(__linux__)
	"last_ack_recv",
	"last_ack_sent",
	"last_data_recv",
	"last_data_sent",
#endif
#ifdef __APPLE__
	"maxseg",
#endif
#ifdef __OpenBSD__
	"max_sndwnd",
#endif
	"options",
#ifdef __OpenBSD__
	"rcv_adv",
#endif
#if defined(__OpenBSD__) || defined(__linux__)
	"rcv_mss",
#endif
#ifdef __OpenBSD__
	"rcv_nxt",
	"rcv_ooopack",
#endif
#if defined(__OpenBSD__) || defined(__linux__)
	"rcv_space",
#endif
#ifdef __OpenBSD__
	"rcv_up",
#endif
	"rcv_wscale",
#ifdef __APPLE__
	"rcv_wnd",
#endif
#ifdef __OpenBSD__
	"rfbuf_cnt",
	"rfbuf_ts",
#endif
#if defined(__OpenBSD__) || defined(__linux__)
	"rtt",
#endif
#ifdef __APPLE__
	"rttcur",
	"rto",
#endif
#ifdef __OpenBSD__
	"rttmin",
#endif
	"rttvar",
#ifdef __APPLE__
	"rxbytes",
	"rxoutoforderbytes",
	"rxpackets",
#endif
	"snd_cwnd",
#ifdef __OpenBSD__
	"snd_max",
#endif
#if defined(__OpenBSD__) || defined(__linux__)
	"snd_mss",
#endif
#ifdef __OpenBSD__
	"snd_nxt",
	"snd_rexmitpack",
#endif
#ifdef __APPLE__
	"snd_sbbytes",
#endif
	"snd_ssthresh",
#ifdef __OpenBSD__
	"snd_una",
	"snd_wl1",
	"snd_wl2",
#endif
#if defined(__OpenBSD__) || defined(__APPLE__)
	"snd_wnd",
	"snd_wscale",
#endif
#ifdef __OpenBSD__
	"snd_zerowin",
	"so_rcv_sb_cc",
	"so_rcv_sb_hiwat",
	"so_rcv_sb_lowat",
	"so_rcv_sb_wat",
	"so_snd_sb_cc",
	"so_snd_sb_hiwat",
	"so_snd_sb_lowat",
	"so_snd_sb_wat",
#endif
#ifdef __APPLE__
	"srtt",
#endif
#ifdef __OpenBSD__
	"ts_recent",
	"ts_recent_age",
#endif
#ifdef __APPLE__
	"txbytes",
	"txpackets",
	"txretransmitbytes",
	"txretransmitpackets",
#endif
#endif /* HAVE_TCP_INFO */
	NULL
};

TAILQ_HEAD(, statctx) sc_queue;

static void
usage(void)
{
	fprintf(stderr,
	    "usage: tcpbench -l\n"
	    "       tcpbench [-46" TLS_USAGE_FLAGS "DRUuv] [-B buf]"
	    " [-b sourceaddr] [-k kvars] [-n connections]\n"
	    "                [-p port] [-r interval] [-S space] [-T keyword] [-t secs]\n"
	    "                [-V rtable] [-W writesize] [--verify] [--seed seed] hostname\n"
	    "       tcpbench -s [-46" TLS_USAGE_FLAGS "DUuv] [-B buf]"
	    TLS_USAGE_FILES " [-k kvars]\n"
	    "                [-p port] [-r interval] [-S space] [-T keyword] [-V rtable]\n"
	    "                [--verify] [hostname]\n");
	exit(1);
}

static void
signal_handler(int sig, short event, void *bula)
{
	/*
	 * signal handler rules don't apply, libevent decouples for us
	 */
	switch (sig) {
#ifdef __OpenBSD__
	case SIGINFO:
		printf("\n");
		wrapup(-1);
		break;
#endif
	case SIGINT:
		printf("\n");
		wrapup(0);
		break;		/* NOTREACHED */
	case SIGTERM:
	case SIGHUP:
		warnx("Terminated by signal %d", sig);
		wrapup(0);
		break;		/* NOTREACHED */
	default:
		errx(1, "unexpected signal %d", sig);
		break;		/* NOTREACHED */
	}
}

static void
saddr_ntop(const struct sockaddr *addr, socklen_t alen, char *buf, size_t len)
{
	char hbuf[NI_MAXHOST], pbuf[NI_MAXSERV];
	int herr;

	if (addr->sa_family == AF_UNIX) {
		struct sockaddr_un *sun = (struct sockaddr_un *)addr;
		snprintf(buf, len, "%s", sun->sun_path);
		return;
	}
	if ((herr = getnameinfo(addr, alen, hbuf, sizeof(hbuf),
	    pbuf, sizeof(pbuf), NI_NUMERICHOST|NI_NUMERICSERV)) != 0) {
		if (herr == EAI_SYSTEM)
			err(1, "getnameinfo");
		else
			errx(1, "getnameinfo: %s", gai_strerror(herr));
	}
	snprintf(buf, len, "[%s]:%s", hbuf, pbuf);
}

static void
set_slice_timer(int on)
{
	struct timeval tv;

	if (ptb->rflag == 0)
		return;

	if (on) {
		if (evtimer_pending(&mainstats.timer, NULL))
			return;
		/* XXX Is there a better way to do this ? */
		tv.tv_sec = ptb->rflag / 1000;
		tv.tv_usec = (ptb->rflag % 1000) * 1000;

		evtimer_add(&mainstats.timer, &tv);
	} else
		evtimer_del(&mainstats.timer);
}

static int
clock_gettime_tv(clockid_t clock_id, struct timeval *tv)
{
	struct timespec ts;

	if (clock_gettime(clock_id, &ts) == -1)
		return (-1);

	TIMESPEC_TO_TIMEVAL(tv, &ts);

	return (0);
}

static void
print_tcp_header(void)
{
	char **kv;

	if (ptb->rflag == 0)
		return;

	printf("%12s %14s %12s %8s ", "elapsed_ms", "bytes", "mbps",
	    "bwidth");
	if (VERIFY_MODE)
		printf("%10s %8s ", "verified", "errors");
	for (kv = ptb->kvars;  ptb->kvars != NULL && *kv != NULL; kv++)
		printf("%s%s", kv != ptb->kvars ? "," : "", *kv);
	printf("\n");
}

#ifdef HAVE_TCP_INFO
static void
check_kvar(const char *var)
{
	u_int i;

	for (i = 0; allowed_kvars[i] != NULL; i++)
		if (strcmp(allowed_kvars[i], var) == 0)
			return;
	errx(1, "Unrecognised kvar: %s", var);
}
#endif

static void
list_kvars(void)
{
	u_int i;

	printf("Supported kernel variables:\n");
	for (i = 0; allowed_kvars[i] != NULL; i++)
		printf("\t%s\n", allowed_kvars[i]);
}

#ifdef HAVE_TCP_INFO
static char **
check_prepare_kvars(char *list)
{
	char *item, **ret = NULL;
	u_int n = 0;

	while ((item = strsep(&list, ", \t\n")) != NULL) {
		check_kvar(item);
		if ((ret = reallocarray(ret, (++n + 1), sizeof(*ret))) == NULL)
			err(1, "reallocarray(kvars)");
		if ((ret[n - 1] = strdup(item)) == NULL)
			err(1, "strdup");
		ret[n] = NULL;
	}
	return (ret);
}
#endif /* HAVE_TCP_INFO */

/*
 * Fill buffer with PRBS data for sending.
 * Handles non-8-aligned boundaries by carrying leftover bytes.
 */
static size_t
prbs_fill(struct statctx *sc, char *buf, size_t len)
{
	struct xoshiro256ss_state prbs;
	size_t i = 0;
	uint8_t *p;

	/* Drain leftover bytes from previous fill */
	if (sc->prbs_leftover_bytes > 0) {
		p = (uint8_t *)&sc->prbs_leftover +
		    (8 - sc->prbs_leftover_bytes);
		while (sc->prbs_leftover_bytes > 0 && i < len) {
			buf[i++] = *p++;
			sc->prbs_leftover_bytes--;
		}
	}

	/* Use a local copy, buf might alias the state in sc. */
	prbs = sc->prbs;
	while (i + 8 <= len) {
		uint64_t val = xoshiro256ss_next(&prbs);
		memcpy(buf + i, &val, 8);
		i += 8;
	}
	sc->prbs = prbs;

	if (i < len) {
		sc->prbs_leftover = xoshiro256ss_next(&sc->prbs);
		p = (uint8_t *)&sc->prbs_leftover;
		sc->prbs_leftover_bytes = 8;
		while (i < len) {
			buf[i++] = *p++;
			sc->prbs_leftover_bytes--;
		}
	}

	return len;
}

/*
 * Compare data with the PRBS sequence one word at a time.  The length must
 * be a multiple of 8 and there must be no leftover bytes.  The PRBS state
 * only advances if everything matches.
 */
static int
prbs_match(struct statctx *sc, const char *buf, size_t len)
{
	struct xoshiro256ss_state prbs = sc->prbs;
	uint64_t diff = 0;
	size_t i;

	for (i = 0; i < len; i += 8) {
		uint64_t val;
		memcpy(&val, buf + i, 8);
		diff |= val ^ xoshiro256ss_next(&prbs);
	}
	if (diff != 0)
		return 0;

	sc->prbs = prbs;
	return 1;
}

/*
 * Verify received data against expected PRBS sequence.
 * Whole words are compared directly.  Unaligned boundaries and chunks
 * with a mismatch are generated via prbs_fill and compared by byte.
 */
#define VERIFY_CHUNK 8192

static uint64_t
prbs_verify(struct statctx *sc, const char *buf, size_t len)
{
	char expected[VERIFY_CHUNK];
	uint64_t errors = 0;
	size_t off = 0;

	while (off < len) {
		size_t chunk = len - off;
		if (chunk > VERIFY_CHUNK)
			chunk = VERIFY_CHUNK;

		if (sc->prbs_leftover_bytes > 0) {
			/* Get back to a word boundary first. */
			if (chunk > (size_t)sc->prbs_leftover_bytes)
				chunk = sc->prbs_leftover_bytes;
		} else if (chunk >= 8) {
			chunk -= chunk % 8;
			if (prbs_match(sc, buf + off, chunk)) {
				off += chunk;
				continue;
			}
		}

		prbs_fill(sc, expected, chunk);

		if (memcmp(expected, buf + off, chunk) != 0) {
			for (size_t j = 0; j < chunk; j++) {
				if (expected[j] != buf[off + j]) {
					errors++;
					if (sc->verify_errors == 0 &&
					    errors == 1) {
						sc->first_error_offset =
						    sc->bytes_verified +
						    off + j;
						if (ptb->vflag)
							fprintf(stderr,
							    "verify: conn %d: "
							    "mismatch at offset "
							    "%llu: expected "
							    "0x%02x got "
							    "0x%02x\n",
							    sc->conn_id,
							    (unsigned long long)
							    sc->first_error_offset,
							    (uint8_t)expected[j],
							    (uint8_t)buf[off + j]);
					}
				}
			}
		}
		off += chunk;
	}

	sc->bytes_verified += len;
	return errors;
}

/*
 * Write TCP stream header for verify mode (magic + seed).
 */
static void
tcp_write_verify_header(struct statctx *sc)
{
	uint8_t hdr[VERIFY_TCP_HDR_LEN];
	ssize_t n;

	memcpy(hdr, VERIFY_MAGIC, VERIFY_MAGIC_LEN);
	memcpy(hdr + VERIFY_MAGIC_LEN, &sc->seed, 8);

#ifndef NO_TLS
	if (sc->tls)
		n = tls_write(sc->tls, hdr, sizeof(hdr));
	else
#endif
		n = write(sc->fd, hdr, sizeof(hdr));
	if (n < 0)
		err(1, "write verify header");
	if ((size_t)n != sizeof(hdr))
		errx(1, "short write on verify header");
}

/*
 * Build a self-contained UDP datagram with verify header.
 */
static size_t
udp_build_verify_packet(struct statctx *sc, char *buf, size_t maxlen)
{
	struct xoshiro256ss_state dgram_prbs;
	size_t payload_off = VERIFY_UDP_HDR_LEN;
	uint64_t seqno = sc->udp_seqno++;
	size_t payload_len, i;

	if (maxlen < payload_off + 8)
		errx(1, "write size too small for UDP verify header");

	memcpy(buf, VERIFY_MAGIC, VERIFY_MAGIC_LEN);
	memcpy(buf + VERIFY_MAGIC_LEN, &sc->seed, 8);
	memcpy(buf + VERIFY_MAGIC_LEN + 8, &seqno, 8);

	xoshiro256ss_init(&dgram_prbs, sc->seed ^ seqno);

	payload_len = maxlen - payload_off;
	i = 0;
	while (i + 8 <= payload_len) {
		uint64_t val = xoshiro256ss_next(&dgram_prbs);
		memcpy(buf + payload_off + i, &val, 8);
		i += 8;
	}
	if (i < payload_len) {
		uint64_t val = xoshiro256ss_next(&dgram_prbs);
		memcpy(buf + payload_off + i, &val, payload_len - i);
	}

	return maxlen;
}

/*
 * Verify a received UDP datagram.
 */
static void
udp_verify_packet(struct statctx *sc, const char *buf, size_t len)
{
	struct xoshiro256ss_state dgram_prbs;
	uint64_t seed, seqno;
	size_t payload_off = VERIFY_UDP_HDR_LEN;
	size_t payload_len, i;
	const uint8_t *payload;

	if (len < payload_off) {
		if (ptb->vflag)
			fprintf(stderr, "verify: runt datagram (%zu bytes)\n",
			    len);
		sc->verify_errors++;
		return;
	}

	if (memcmp(buf, VERIFY_MAGIC, VERIFY_MAGIC_LEN) != 0) {
		if (ptb->vflag)
			fprintf(stderr, "verify: bad magic\n");
		sc->verify_errors++;
		return;
	}

	memcpy(&seed, buf + VERIFY_MAGIC_LEN, 8);
	memcpy(&seqno, buf + VERIFY_MAGIC_LEN + 8, 8);

	/* Learn seed from first datagram */
	if (sc->udp_rx_count == 0)
		sc->seed = seed;

	if (seed != sc->seed) {
		if (ptb->vflag)
			fprintf(stderr, "verify: seed mismatch: "
			    "expected 0x%llx got 0x%llx\n",
			    (unsigned long long)sc->seed,
			    (unsigned long long)seed);
		sc->verify_errors++;
		return;
	}

	sc->udp_rx_count++;

	xoshiro256ss_init(&dgram_prbs, seed ^ seqno);

	payload_len = len - payload_off;
	payload = (const uint8_t *)(buf + payload_off);
	i = 0;
	while (i + 8 <= payload_len) {
		uint64_t expected = xoshiro256ss_next(&dgram_prbs);
		uint64_t actual;
		memcpy(&actual, payload + i, 8);
		if (expected != actual) {
			uint8_t *ep = (uint8_t *)&expected;
			for (int j = 0; j < 8; j++) {
				if (ep[j] != payload[i + j])
					sc->verify_errors++;
			}
		}
		i += 8;
	}
	if (i < payload_len) {
		uint64_t expected = xoshiro256ss_next(&dgram_prbs);
		uint8_t *ep = (uint8_t *)&expected;
		for (size_t j = 0; j < payload_len - i; j++) {
			if (ep[j] != payload[i + j])
				sc->verify_errors++;
		}
	}

	sc->bytes_verified += payload_len;
}

static size_t
get_write_size(struct statctx *sc)
{
	size_t blen = sc->buflen;

	if (ptb->Wflag > 0)
		blen = (size_t)ptb->Wflag;
	if (blen > sc->buflen)
		blen = sc->buflen;
	return blen;
}

static void
stats_prepare(struct statctx *sc)
{
	if ((sc->buf = malloc(ptb->dummybuf_len)) == NULL)
		err(1, "malloc");
	sc->buflen = ptb->dummybuf_len;
	arc4random_buf(sc->buf, sc->buflen);

	if (clock_gettime_tv(CLOCK_MONOTONIC, &sc->t_start) == -1)
		err(1, "clock_gettime_tv");
	sc->t_last = sc->t_start;
	if (!timerisset(&mainstats.t_first))
		mainstats.t_first = sc->t_start;
}

static void
verify_display(struct statctx *sc)
{
	printf("  conn %d: %llu verified, %llu errors",
	    sc->conn_id,
	    (unsigned long long)sc->bytes_verified,
	    (unsigned long long)sc->verify_errors);
	if (sc->verify_errors > 0)
		printf(" (first at offset %llu)",
		    (unsigned long long)sc->first_error_offset);
	printf("\n");
}

static void
summary_display(void)
{
	struct timeval t_cur, t_diff;
	long double std_dev;
	unsigned long long total_elapsed;
	char *direction;

	if (!ptb->sflag) {
		direction = "sent";
		printf("--- %s tcpbench statistics ---\n", mainstats.host);
	} else {
		direction = "received";
		printf("--- tcpbench server statistics ---\n");
	}

	std_dev = sqrtl(mainstats.nvariance_mbps / mainstats.n_slices);

	if (clock_gettime_tv(CLOCK_MONOTONIC, &t_cur) == -1)
		err(1, "clock_gettime_tv");
	timersub(&t_cur, &mainstats.t_first, &t_diff);
	total_elapsed = t_diff.tv_sec * 1000 + t_diff.tv_usec / 1000;

	printf("%llu bytes %s over %.3Lf seconds\n",
	    mainstats.total_bytes, direction, total_elapsed/1000.0L);
	printf("bandwidth min/avg/max/std-dev = %.3Lf/%.3Lf/%.3Lf/%.3Lf Mbps\n",
	    mainstats.floor_mbps, mainstats.mean_mbps, mainstats.peak_mbps,
	    std_dev);

	if (VERIFY_MODE) {
		struct statctx *sc;
		uint64_t total_errors = mainstats.closed_errors;

		if (mainstats.closed_conns > 0)
			printf("  %llu closed: %llu verified, %llu errors\n",
			    mainstats.closed_conns, mainstats.closed_verified,
			    mainstats.closed_errors);
		TAILQ_FOREACH(sc, &sc_queue, entry) {
			verify_display(sc);
			total_errors += sc->verify_errors;
		}
		if (UDP_MODE && udp_sc != NULL) {
			total_errors += udp_sc->verify_errors;
			printf("  udp: %llu verified, %llu errors, "
			    "%llu datagrams\n",
			    (unsigned long long)udp_sc->bytes_verified,
			    (unsigned long long)udp_sc->verify_errors,
			    (unsigned long long)udp_sc->udp_rx_count);
		}
		if (total_errors == 0)
			printf("verify: all streams OK "
			    "(seed 0x%llx)\n",
			    (unsigned long long)ptb->base_seed);
		else
			printf("verify: FAILED - %llu byte errors "
			    "(seed 0x%llx)\n",
			    (unsigned long long)total_errors,
			    (unsigned long long)ptb->base_seed);
	}
}

static void
tcp_stats_display(unsigned long long total_elapsed, long double mbps,
    float bwperc, struct statctx *sc
#ifdef HAVE_TCP_INFO
    , tcp_info_t *tcpi
#endif
    )
{
	printf("%12llu %14llu %12.3Lf %7.2f%% ", total_elapsed, sc->bytes,
	    mbps, bwperc);

	if (VERIFY_MODE)
		printf("%10llu %8llu ",
		    (unsigned long long)sc->bytes_verified,
		    (unsigned long long)sc->verify_errors);

#ifdef HAVE_TCP_INFO
	if (ptb->kvars != NULL) {
		int j;
		for (j = 0; ptb->kvars[j] != NULL; j++) {
#define S(a) #a
#define P(b, v, f)							\
			if (strcmp(ptb->kvars[j], S(v)) == 0) {		\
				printf("%s"f, j > 0 ? "," : "", b->tcpi_##v); \
				continue;				\
			}
#define PL(b, v, f)							\
			if (strcmp(ptb->kvars[j], S(v)) == 0) {		\
				printf("%s"f, j > 0 ? "," : "",		\
				    (unsigned long long)b->tcpi_##v);	\
				continue;				\
			}
#if defined(__OpenBSD__) || defined(__linux__)
			P(tcpi, last_ack_recv, "%u")
			P(tcpi, last_ack_sent, "%u")
			P(tcpi, last_data_recv, "%u")
			P(tcpi, last_data_sent, "%u")
#endif
#ifdef __APPLE__
			P(tcpi, maxseg, "%u")
#endif
#ifdef __OpenBSD__
			P(tcpi, max_sndwnd, "%u")
#endif
#ifdef __APPLE__
			P(tcpi, options, "%u")
#else
			P(tcpi, options, "%hhu")
#endif
#ifdef __OpenBSD__
			P(tcpi, rcv_adv, "%u")
#endif
#if defined(__OpenBSD__) || defined(__linux__)
			P(tcpi, rcv_mss, "%u")
#endif
#ifdef __OpenBSD__
			P(tcpi, rcv_nxt, "%u")
			P(tcpi, rcv_ooopack, "%u")
#endif
#if defined(__OpenBSD__) || defined(__linux__)
			P(tcpi, rcv_space, "%u")
#endif
#ifdef __OpenBSD__
			P(tcpi, rcv_up, "%u")
#endif
			P(tcpi, rcv_wscale, "%hhu")
#ifdef __APPLE__
			P(tcpi, rcv_wnd, "%u")
#endif
#ifdef __OpenBSD__
			P(tcpi, rfbuf_cnt, "%u")
			P(tcpi, rfbuf_ts, "%u")
#endif
#if defined(__OpenBSD__) || defined(__linux__)
			P(tcpi, rtt, "%u")
#endif
#ifdef __APPLE__
			P(tcpi, rttcur, "%u")
			P(tcpi, rto, "%u")
#endif
#ifdef __OpenBSD__
			P(tcpi, rttmin, "%u")
#endif
			P(tcpi, rttvar, "%u")
#ifdef __APPLE__
			PL(tcpi, rxbytes, "%llu")
			PL(tcpi, rxoutoforderbytes, "%llu")
			PL(tcpi, rxpackets, "%llu")
#endif
			P(tcpi, snd_cwnd, "%u")
#ifdef __OpenBSD__
			P(tcpi, snd_max, "%u")
#endif
#if defined(__OpenBSD__) || defined(__linux__)
			P(tcpi, snd_mss, "%u")
#endif
#ifdef __OpenBSD__
			P(tcpi, snd_nxt, "%u")
			P(tcpi, snd_rexmitpack, "%u")
#endif
#ifdef __APPLE__
			P(tcpi, snd_sbbytes, "%u")
#endif
			P(tcpi, snd_ssthresh, "%u")
#ifdef __OpenBSD__
			P(tcpi, snd_una, "%u")
			P(tcpi, snd_wl1, "%u")
			P(tcpi, snd_wl2, "%u")
#endif
#if defined(__OpenBSD__) || defined(__APPLE__)
			P(tcpi, snd_wnd, "%u")
			P(tcpi, snd_wscale, "%hhu")
#endif
#ifdef __OpenBSD__
			P(tcpi, snd_zerowin, "%u")
			P(tcpi, so_rcv_sb_cc, "%u")
			P(tcpi, so_rcv_sb_hiwat, "%u")
			P(tcpi, so_rcv_sb_lowat, "%u")
			P(tcpi, so_rcv_sb_wat, "%u")
			P(tcpi, so_snd_sb_cc, "%u")
			P(tcpi, so_snd_sb_hiwat, "%u")
			P(tcpi, so_snd_sb_lowat, "%u")
			P(tcpi, so_snd_sb_wat, "%u")
#endif
#ifdef __APPLE__
			P(tcpi, srtt, "%u")
#endif
#ifdef __OpenBSD__
			P(tcpi, ts_recent, "%u")
			P(tcpi, ts_recent_age, "%u")
#endif
#ifdef __APPLE__
			PL(tcpi, txbytes, "%llu")
			PL(tcpi, txpackets, "%llu")
			PL(tcpi, txretransmitbytes, "%llu")
			PL(tcpi, txretransmitpackets, "%llu")
#endif
#undef S
#undef P
#undef PL
		}
	}
#endif /* HAVE_TCP_INFO */
	printf("\n");
}

static void
tcp_process_slice(int fd, short event, void *bula)
{
	unsigned long long total_elapsed, since_last;
	long double mbps, old_mean_mbps, slice_mbps = 0;
	float bwperc;
	struct statctx *sc;
	struct timeval t_cur, t_diff;
#ifdef HAVE_TCP_INFO
	tcp_info_t tcpi;
	socklen_t tcpilen;
#endif

	if (TAILQ_EMPTY(&sc_queue))
		return; /* don't pollute stats */

	mainstats.n_slices++;

	TAILQ_FOREACH(sc, &sc_queue, entry) {
		if (clock_gettime_tv(CLOCK_MONOTONIC, &t_cur) == -1)
			err(1, "clock_gettime_tv");
#ifdef HAVE_TCP_INFO
		if (ptb->kvars != NULL) { /* process kernel stats */
			tcpilen = sizeof(tcpi);
			if (getsockopt(sc->fd, IPPROTO_TCP, TCP_INFO_OPT,
			    &tcpi, &tcpilen) == -1)
				err(1, "get tcp_info");
		}
#endif

		timersub(&t_cur, &sc->t_start, &t_diff);
		total_elapsed = t_diff.tv_sec * 1000 + t_diff.tv_usec / 1000;
		timersub(&t_cur, &sc->t_last, &t_diff);
		since_last = t_diff.tv_sec * 1000 + t_diff.tv_usec / 1000;
		if (since_last == 0)
			continue;
		bwperc = (sc->bytes * 100.0) / mainstats.slice_bytes;
		mbps = (sc->bytes * 8) / (since_last * 1000.0);
		slice_mbps += mbps;

#ifdef HAVE_TCP_INFO
		tcp_stats_display(total_elapsed, mbps, bwperc, sc, &tcpi);
#else
		tcp_stats_display(total_elapsed, mbps, bwperc, sc);
#endif

		sc->t_last = t_cur;
		sc->bytes = 0;
	}

	/* process stats for this slice */
	if (slice_mbps > mainstats.peak_mbps)
		mainstats.peak_mbps = slice_mbps;
	if (slice_mbps < mainstats.floor_mbps)
		mainstats.floor_mbps = slice_mbps;
	old_mean_mbps = mainstats.mean_mbps;
	mainstats.mean_mbps += (slice_mbps - mainstats.mean_mbps) /
				mainstats.n_slices;

	/* "Welford's method" for online variance
	 * see Knuth, TAoCP Volume 2, 3rd edn., p232 */
	mainstats.nvariance_mbps += (slice_mbps - old_mean_mbps) *
				    (slice_mbps - mainstats.mean_mbps);

	printf("Conn: %3d Mbps: %12.3Lf Peak Mbps: %12.3Lf Avg Mbps: %12.3Lf\n",
	    mainstats.nconns, slice_mbps, mainstats.peak_mbps,
	    mainstats.nconns ? slice_mbps / mainstats.nconns : 0);

	mainstats.slice_bytes = 0;
	set_slice_timer(mainstats.nconns > 0);
}

static void
udp_process_slice(int fd, short event, void *bula)
{
	unsigned long long total_elapsed, since_last, pps;
	long double old_mean_mbps, slice_mbps;
	struct timeval t_cur, t_diff;

	mainstats.n_slices++;

	if (clock_gettime_tv(CLOCK_MONOTONIC, &t_cur) == -1)
		err(1, "clock_gettime_tv");

	timersub(&t_cur, &udp_sc->t_start, &t_diff);
	total_elapsed = t_diff.tv_sec * 1000 + t_diff.tv_usec / 1000;

	timersub(&t_cur, &udp_sc->t_last, &t_diff);
	since_last = t_diff.tv_sec * 1000 + t_diff.tv_usec / 1000;
	if (since_last == 0)
		return;

	slice_mbps = (udp_sc->bytes * 8) / (since_last * 1000.0);
	pps = (udp_sc->udp_slice_pkts * 1000) / since_last;

	if (slice_mbps > mainstats.peak_mbps)
		mainstats.peak_mbps = slice_mbps;
	if (slice_mbps < mainstats.floor_mbps)
		mainstats.floor_mbps = slice_mbps;
	old_mean_mbps = mainstats.mean_mbps;
	mainstats.mean_mbps += (slice_mbps - mainstats.mean_mbps) /
				mainstats.n_slices;

	/* "Welford's method" for online variance
	 * see Knuth, TAoCP Volume 2, 3rd edn., p232 */
	mainstats.nvariance_mbps += (slice_mbps - old_mean_mbps) *
				    (slice_mbps - mainstats.mean_mbps);

	if (VERIFY_MODE)
		printf("Elapsed: %11llu Mbps: %11.3Lf Peak Mbps: %11.3Lf "
		    "%s PPS: %7llu Verified: %llu Errors: %llu\n",
		    total_elapsed, slice_mbps, mainstats.peak_mbps,
		    ptb->sflag ? "Rx" : "Tx", pps,
		    (unsigned long long)udp_sc->bytes_verified,
		    (unsigned long long)udp_sc->verify_errors);
	else
		printf("Elapsed: %11llu Mbps: %11.3Lf Peak Mbps: %11.3Lf "
		    "%s PPS: %7llu\n",
		    total_elapsed, slice_mbps, mainstats.peak_mbps,
		    ptb->sflag ? "Rx" : "Tx", pps);

	/* Clean up this slice time */
	udp_sc->t_last = t_cur;
	udp_sc->bytes = 0;
	udp_sc->udp_slice_pkts = 0;

	mainstats.slice_bytes = 0;
	set_slice_timer(1);
}

static void
udp_server_handle_sc(int fd, short event, void *bula)
{
	static int first_read = 1;
	ssize_t n;

	n = read(fd, udp_sc->buf, udp_sc->buflen);
	if (n == 0)
		return;
	else if (n == -1) {
		if (errno != EINTR && errno != EWOULDBLOCK)
			warn("fd %d read error", fd);
		return;
	}

	if (ptb->vflag >= 3)
		fprintf(stderr, "read: %zd bytes\n", n);
	if (first_read) {
		first_read = 0;
		if (clock_gettime_tv(CLOCK_MONOTONIC, &udp_sc->t_start) == -1)
			err(1, "clock_gettime_tv");
		udp_sc->t_last = udp_sc->t_start;
		if (!timerisset(&mainstats.t_first))
			mainstats.t_first = udp_sc->t_start;
		set_slice_timer(1);
	}

	if (VERIFY_MODE)
		udp_verify_packet(udp_sc, udp_sc->buf, n);

	/* Account packet */
	udp_sc->udp_slice_pkts++;
	udp_sc->bytes += n;
	mainstats.slice_bytes += n;
	mainstats.total_bytes += n;
}

/* Returns 1 if data was received, 0 if there is none or sc was closed. */
static int
tcp_server_read(struct statctx *sc)
{
	ssize_t n;

#ifndef NO_TLS
	if (sc->tls)
		n = tls_read(sc->tls, sc->buf, sc->buflen);
	else
#endif
		n = read(sc->fd, sc->buf, sc->buflen);
#ifndef NO_TLS
	/* No application data yet, wait for the next event. */
	if (sc->tls && (n == TLS_WANT_POLLIN || n == TLS_WANT_POLLOUT))
		return 0;
	/* A TLS failure is fatal for this connection, not for the server. */
	if (sc->tls && n == -1) {
		warnx("fd %d tls_read: %s", sc->fd, tls_error(sc->tls));
		n = 0;
	}
#endif
	if (n == -1) {
		if (errno != EINTR && errno != EWOULDBLOCK)
			warn("fd %d read error", sc->fd);
		return 0;
	} else if (n == 0) {
		if (ptb->vflag)
			fprintf(stderr, "%8d closed by remote end\n", sc->fd);

		TAILQ_REMOVE(&sc_queue, sc, entry);

		if (VERIFY_MODE) {
			verify_display(sc);
			mainstats.closed_conns++;
			mainstats.closed_verified += sc->bytes_verified;
			mainstats.closed_errors += sc->verify_errors;
		}

		event_del(&sc->ev);
#ifndef NO_TLS
		tls_free(sc->tls);
#endif
		close(sc->fd);

		/* Some file descriptors are available again. */
		if (evtimer_pending(&sc->tcp_ts->evt, NULL)) {
			evtimer_del(&sc->tcp_ts->evt);
			event_add(&sc->tcp_ts->ev, NULL);
		}

		free(sc->buf);
		free(sc);
		mainstats.nconns--;
		return 0;
	}
	if (ptb->vflag >= 3)
		fprintf(stderr, "read: %zd bytes\n", n);

	if (VERIFY_MODE) {
		char *data = sc->buf;
		size_t remaining = n;

		/* Parse header if not yet done */
		if (!sc->header_done) {
			size_t need = VERIFY_TCP_HDR_LEN - sc->hdr_len;
			size_t copy = remaining < need ? remaining : need;

			memcpy(sc->hdr_buf + sc->hdr_len, data, copy);
			sc->hdr_len += copy;
			data += copy;
			remaining -= copy;

			if (sc->hdr_len == VERIFY_TCP_HDR_LEN) {
				if (memcmp(sc->hdr_buf, VERIFY_MAGIC,
				    VERIFY_MAGIC_LEN) != 0) {
					fprintf(stderr, "verify: conn %d: "
					    "bad magic in header\n",
					    sc->conn_id);
					sc->verify_errors++;
				}
				memcpy(&sc->seed,
				    sc->hdr_buf + VERIFY_MAGIC_LEN, 8);
				xoshiro256ss_init(&sc->prbs, sc->seed);
				sc->header_done = 1;
				if (ptb->vflag)
					fprintf(stderr, "verify: conn %d: "
					    "header parsed, seed 0x%llx\n",
					    sc->conn_id,
					    (unsigned long long)sc->seed);
			}
		}

		if (sc->header_done && remaining > 0) {
			uint64_t errs = prbs_verify(sc, data, remaining);
			sc->verify_errors += errs;
		}
	}

	sc->bytes += n;
	mainstats.slice_bytes += n;
	mainstats.total_bytes += n;

	return 1;
}

static void
tcp_server_handle_sc(int fd, short event, void *v_sc)
{
	struct statctx *sc = v_sc;
	int burst = 1;

#ifndef NO_TLS
	if (sc->tls)
		burst = TLS_BURST;
#endif
	while (burst-- > 0 && tcp_server_read(sc))
		;
}

#ifndef NO_TLS
static int
timeout_tls(int s, struct tls *tls_ctx, int (*func)(struct tls *))
{
	struct pollfd pfd;
	int ret;

	while ((ret = func(tls_ctx)) != 0) {
		if (ret == TLS_WANT_POLLIN)
			pfd.events = POLLIN;
		else if (ret == TLS_WANT_POLLOUT)
			pfd.events = POLLOUT;
		else
			break;
		pfd.fd = s;
		if ((ret = poll(&pfd, 1, -1)) == 1)
			continue;
		else if (ret == 0) {
			errno = ETIMEDOUT;
			ret = -1;
			break;
		} else
			err(1, "poll failed");
	}

	return ret;
}
#endif

static void
tcp_server_accept(int fd, short event, void *arg)
{
	struct tcpservsock *ts = arg;
	int sock;
	struct statctx *sc;
	struct sockaddr_storage ss;
	socklen_t sslen;
	char tmp[NI_MAXHOST + 2 + NI_MAXSERV];
#ifndef NO_TLS
	static struct tls *tls = NULL;

	if (ptb->tls_cfg && tls == NULL) {
		tls = tls_server();
		if (tls == NULL)
			err(1, "Unable to create TLS context.");
		if (tls_configure(tls, ptb->tls_cfg) == -1)
			errx(1, "tls_configure: %s", tls_error(tls));
	}
#endif

	sslen = sizeof(ss);

	event_add(&ts->ev, NULL);
	if (event & EV_TIMEOUT)
		return;
	if ((sock = accept4(fd, (struct sockaddr *)&ss, &sslen, SOCK_NONBLOCK))
	    == -1) {
		/*
		 * Pause accept if we are out of file descriptors, or
		 * libevent will haunt us here too.
		 */
		if (errno == ENFILE || errno == EMFILE) {
			struct timeval evtpause = { 1, 0 };

			event_del(&ts->ev);
			evtimer_add(&ts->evt, &evtpause);
		} else if (errno != EWOULDBLOCK && errno != EINTR &&
		    errno != ECONNABORTED)
			warn("accept");
		return;
	}
	saddr_ntop((struct sockaddr *)&ss, sslen,
	    tmp, sizeof(tmp));
	if (ptb->Tflag != -1 && ss.ss_family == AF_INET) {
		if (setsockopt(sock, IPPROTO_IP, IP_TOS,
		    &ptb->Tflag, sizeof(ptb->Tflag)))
			err(1, "setsockopt IP_TOS");
	}
	if (ptb->Tflag != -1 && ss.ss_family == AF_INET6) {
		if (setsockopt(sock, IPPROTO_IPV6, IPV6_TCLASS,
		    &ptb->Tflag, sizeof(ptb->Tflag)))
			err(1, "setsockopt IPV6_TCLASS");
	}
	/* Alloc client structure and register reading callback */
	if ((sc = calloc(1, sizeof(*sc))) == NULL)
		err(1, "calloc");
	sc->tcp_ts = ts;
	sc->fd = sock;
	sc->conn_id = mainstats.nconns;
	stats_prepare(sc);
#ifndef NO_TLS
	if (tls && tls_accept_socket(tls, &sc->tls, sc->fd) == -1)
		err(1, "tls_accept_socket: %s", tls_error(tls));
#endif

	event_set(&sc->ev, sc->fd, EV_READ | EV_PERSIST,
	    tcp_server_handle_sc, sc);
	event_add(&sc->ev, NULL);
	TAILQ_INSERT_TAIL(&sc_queue, sc, entry);

	mainstats.nconns++;
	if (mainstats.nconns == 1)
		set_slice_timer(1);
	if (ptb->vflag)
		fprintf(stderr, "Accepted connection from %s, fd = %d\n",
		    tmp, sc->fd);
}

static void
server_init(struct addrinfo *aitop)
{
	int sock, on = 1;
	struct addrinfo *ai;
	struct event *ev;
	struct tcpservsock *ts;
	nfds_t lnfds;

	lnfds = 0;
	for (ai = aitop; ai != NULL; ai = ai->ai_next) {
		char tmp[NI_MAXHOST + 2 + NI_MAXSERV];

		saddr_ntop(ai->ai_addr, ai->ai_addrlen, tmp, sizeof(tmp));
		if (ptb->vflag)
			fprintf(stderr, "Try to bind to %s\n", tmp);
		if ((sock = socket(ai->ai_family, ai->ai_socktype,
		    ai->ai_protocol)) == -1) {
			if (ai->ai_next == NULL)
				err(1, "socket");
			if (ptb->vflag)
				warn("socket");
			continue;
		}
		if (ptb->Dflag) {
			if (setsockopt(sock, SOL_SOCKET, SO_DEBUG,
			    &ptb->Dflag, sizeof(ptb->Dflag)))
				err(1, "setsockopt SO_DEBUG");
		}
		if (ptb->Tflag != -1 && ai->ai_family == AF_INET) {
			if (setsockopt(sock, IPPROTO_IP, IP_TOS,
			    &ptb->Tflag, sizeof(ptb->Tflag)))
				err(1, "setsockopt IP_TOS");
		}
		if (ptb->Tflag != -1 && ai->ai_family == AF_INET6) {
			if (setsockopt(sock, IPPROTO_IPV6, IPV6_TCLASS,
			    &ptb->Tflag, sizeof(ptb->Tflag)))
				err(1, "setsockopt IPV6_TCLASS");
		}
#ifndef __OpenBSD__
		if (ai->ai_family == AF_INET6) {
			if (setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY,
			    &on, sizeof(on)) == -1)
				warn("ipv6 only");
		}
#endif
		if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR,
		    &on, sizeof(on)) == -1)
			warn("reuse port");
		if (bind(sock, ai->ai_addr, ai->ai_addrlen) != 0) {
			if (ai->ai_next == NULL)
				err(1, "bind");
			if (ptb->vflag)
				warn("bind");
			close(sock);
			continue;
		}
		if (ptb->Sflag) {
			if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF,
			    &ptb->Sflag, sizeof(ptb->Sflag)) == -1)
				warn("set receive socket buffer size");
		}
		if (TCP_MODE) {
			if (listen(sock, 64) == -1) {
				if (ai->ai_next == NULL)
					err(1, "listen");
				if (ptb->vflag)
					warn("listen");
				close(sock);
				continue;
			}
		}
		if (UDP_MODE) {
			if ((ev = calloc(1, sizeof(*ev))) == NULL)
				err(1, "calloc");
			event_set(ev, sock, EV_READ | EV_PERSIST,
			    udp_server_handle_sc, NULL);
			event_add(ev, NULL);
		} else {
			if ((ts = calloc(1, sizeof(*ts))) == NULL)
				err(1, "calloc");

			ts->fd = sock;
			evtimer_set(&ts->evt, tcp_server_accept, ts);
			event_set(&ts->ev, ts->fd, EV_READ,
			    tcp_server_accept, ts);
			event_add(&ts->ev, NULL);
		}
		if (ptb->vflag >= 3)
			fprintf(stderr, "bound to fd %d\n", sock);
		lnfds++;
	}
	if (!ptb->Uflag)
		freeaddrinfo(aitop);
	if (lnfds == 0)
		errx(1, "No working listen addresses found");
}

/* Returns 1 if data was sent and more might be possible. */
static int
client_write(struct statctx *sc)
{
	ssize_t n;
	size_t blen;
	int i;

	if (VERIFY_MODE && TCP_MODE) {
		/* Send header on first call */
		if (!sc->header_done) {
			tcp_write_verify_header(sc);
			sc->header_done = 1;
		}

		/*
		 * Write in a loop to reduce event dispatch overhead.
		 * Refill and drain the buffer repeatedly until the
		 * kernel send buffer is full (EWOULDBLOCK).  Bound the
		 * number of writes so that a fast receiver cannot keep
		 * timers and signals from being processed.
		 */
		for (i = 0; i < VERIFY_WRITE_BURST; i++) {
			if (sc->buf_pos >= sc->buf_fill) {
				blen = get_write_size(sc);
				prbs_fill(sc, sc->buf, blen);
				sc->buf_fill = blen;
				sc->buf_pos = 0;
			}

#ifndef NO_TLS
			if (sc->tls)
				n = tls_write(sc->tls, sc->buf + sc->buf_pos,
				    sc->buf_fill - sc->buf_pos);
			else
#endif
				n = write(sc->fd, sc->buf + sc->buf_pos,
				    sc->buf_fill - sc->buf_pos);
			if (n <= 0)
				break;
			sc->buf_pos += n;
			sc->bytes += n;
			mainstats.slice_bytes += n;
			mainstats.total_bytes += n;
			if (ptb->vflag >= 3)
				fprintf(stderr, "write: %zd bytes\n", n);
		}
		if (n == -1) {
#ifndef NO_TLS
			if (sc->tls)
				warn("tls_write: %s", tls_error(sc->tls));
#endif
			if (errno == EINTR || errno == EWOULDBLOCK)
				return 0;
			warn("write");
			wrapup(1);
		}
		if (n == 0) {
			fprintf(stderr, "Remote end closed connection");
			wrapup(1);
		}
		return 0;
	} else if (VERIFY_MODE && UDP_MODE) {
		blen = get_write_size(sc);
		udp_build_verify_packet(sc, sc->buf, blen);
		n = write(sc->fd, sc->buf, blen);
	} else {
		blen = sc->buflen;
		if (ptb->Wflag > 0) {
			blen = (size_t)ptb->Wflag;
			if (blen > sc->buflen)
				blen = sc->buflen;
		}
		if (ptb->Rflag)
			blen = arc4random_uniform(blen) + 1;

#ifndef NO_TLS
		if (sc->tls)
			n = tls_write(sc->tls, sc->buf, blen);
		else
#endif
			n = write(sc->fd, sc->buf, blen);
	}

#ifndef NO_TLS
	/* Nothing was sent, retry on the next event. */
	if (sc->tls && (n == TLS_WANT_POLLIN || n == TLS_WANT_POLLOUT))
		return 0;
#endif
	if (n == -1) {
#ifndef NO_TLS
		if (sc->tls)
			warn("tls_write: %s", tls_error(sc->tls));
#endif
		if (errno == EINTR || errno == EWOULDBLOCK ||
		    (UDP_MODE && errno == ENOBUFS))
			return 0;
		warn("write");
		wrapup(1);
	}
	if (TCP_MODE && n == 0) {
		fprintf(stderr, "Remote end closed connection");
		wrapup(1);
	}
	if (ptb->vflag >= 3)
		fprintf(stderr, "write: %zd bytes\n", n);

	sc->bytes += n;
	mainstats.slice_bytes += n;
	mainstats.total_bytes += n;
	if (UDP_MODE)
		sc->udp_slice_pkts++;

	return 1;
}

static void
client_handle_sc(int fd, short event, void *v_sc)
{
	struct statctx *sc = v_sc;
	int burst = 1;

#ifndef NO_TLS
	if (sc->tls)
		burst = TLS_BURST;
#endif
	while (burst-- > 0 && client_write(sc))
		;
}

static void
client_init(struct addrinfo *aitop, int nconn, struct addrinfo *aib)
{
	struct statctx *sc;
	struct addrinfo *ai;
	int i, r, sock;

	for (i = 0; i < nconn; i++) {
		for (sock = -1, ai = aitop; ai != NULL; ai = ai->ai_next) {
			char tmp[NI_MAXHOST + 2 + NI_MAXSERV];

			saddr_ntop(ai->ai_addr, ai->ai_addrlen, tmp,
			    sizeof(tmp));
			if (ptb->vflag && i == 0)
				fprintf(stderr, "Trying %s\n", tmp);
			if ((sock = socket(ai->ai_family, ai->ai_socktype,
			    ai->ai_protocol)) == -1) {
				if (ai->ai_next == NULL)
					err(1, "socket");
				if (ptb->vflag)
					warn("socket");
				continue;
			}
			if (ptb->Dflag) {
				if (setsockopt(sock, SOL_SOCKET, SO_DEBUG,
				    &ptb->Dflag, sizeof(ptb->Dflag)))
					err(1, "setsockopt SO_DEBUG");
			}
			if (aib != NULL) {
				saddr_ntop(aib->ai_addr, aib->ai_addrlen,
				    tmp, sizeof(tmp));
				if (ptb->vflag)
					fprintf(stderr,
					    "Try to bind to %s\n", tmp);
				if (bind(sock, (struct sockaddr *)aib->ai_addr,
				    aib->ai_addrlen) == -1)
					err(1, "bind");
			}
			if (ptb->Tflag != -1 && ai->ai_family == AF_INET) {
				if (setsockopt(sock, IPPROTO_IP, IP_TOS,
				    &ptb->Tflag, sizeof(ptb->Tflag)))
					err(1, "setsockopt IP_TOS");
			}
			if (ptb->Tflag != -1 && ai->ai_family == AF_INET6) {
				if (setsockopt(sock, IPPROTO_IPV6, IPV6_TCLASS,
				    &ptb->Tflag, sizeof(ptb->Tflag)))
					err(1, "setsockopt IPV6_TCLASS");
			}
			if (ptb->Sflag) {
				if (setsockopt(sock, SOL_SOCKET, SO_SNDBUF,
				    &ptb->Sflag, sizeof(ptb->Sflag)) == -1)
					warn("set send socket buffer size");
			}
			if (connect(sock, ai->ai_addr, ai->ai_addrlen) != 0) {
				if (ai->ai_next == NULL)
					err(1, "connect");
				if (ptb->vflag)
					warn("connect");
				close(sock);
				sock = -1;
				continue;
			}
			break;
		}
		if (sock == -1)
			errx(1, "No host found");
		if ((r = fcntl(sock, F_GETFL)) == -1)
			err(1, "fcntl(F_GETFL)");
		r |= O_NONBLOCK;
		if (fcntl(sock, F_SETFL, r) == -1)
			err(1, "fcntl(F_SETFL, O_NONBLOCK)");
		/* Alloc and prepare stats */
		if (TCP_MODE) {
			if ((sc = calloc(1, sizeof(*sc))) == NULL)
				err(1, "calloc");
		} else
			sc = udp_sc;

		sc->fd = sock;
		sc->conn_id = i;

		if (VERIFY_MODE) {
			sc->seed = ptb->base_seed ^ (uint64_t)i;
			xoshiro256ss_init(&sc->prbs, sc->seed);
		}

#ifndef NO_TLS
		if (ptb->tls_cfg) {
			sc->tls = tls_client();
			if (sc->tls == NULL)
				err(1, "Unable to create TLS context.");

			if (tls_configure(sc->tls, ptb->tls_cfg) == -1)
				errx(1, "tls_configure: %s",
				    tls_error(sc->tls));

			/* A scoped IPv6 address is not a valid server name. */
			if (tls_connect_socket(sc->tls, sc->fd,
			    strchr(mainstats.host, '%') != NULL ?
			    NULL : mainstats.host) == -1)
				errx(1, "tls_connect_socket: %s",
				    tls_error(sc->tls));
			if (timeout_tls(sc->fd, sc->tls, tls_handshake) == -1) {
				const char *errstr;

				if ((errstr = tls_error(sc->tls)) == NULL)
					errstr = strerror(errno);
				errx(1, "tls handshake failed (%s)", errstr);
			}
		}
#endif

		stats_prepare(sc);

		event_set(&sc->ev, sc->fd, EV_WRITE | EV_PERSIST,
		    client_handle_sc, sc);
		event_add(&sc->ev, NULL);
		TAILQ_INSERT_TAIL(&sc_queue, sc, entry);

		mainstats.nconns++;
		if (mainstats.nconns == 1)
			set_slice_timer(1);
	}
	if (!ptb->Uflag)
		freeaddrinfo(aitop);
	if (aib != NULL)
		freeaddrinfo(aib);

	if (ptb->vflag && nconn > 1)
		fprintf(stderr, "%d connections established\n",
		    mainstats.nconns);
}

#ifdef __OpenBSD__
static int
map_tos(char *s, int *val)
{
	/* DiffServ Codepoints and other TOS mappings */
	const struct toskeywords {
		const char	*keyword;
		int		 val;
	} *t, toskeywords[] = {
		{ "af11",		IPTOS_DSCP_AF11 },
		{ "af12",		IPTOS_DSCP_AF12 },
		{ "af13",		IPTOS_DSCP_AF13 },
		{ "af21",		IPTOS_DSCP_AF21 },
		{ "af22",		IPTOS_DSCP_AF22 },
		{ "af23",		IPTOS_DSCP_AF23 },
		{ "af31",		IPTOS_DSCP_AF31 },
		{ "af32",		IPTOS_DSCP_AF32 },
		{ "af33",		IPTOS_DSCP_AF33 },
		{ "af41",		IPTOS_DSCP_AF41 },
		{ "af42",		IPTOS_DSCP_AF42 },
		{ "af43",		IPTOS_DSCP_AF43 },
		{ "critical",		IPTOS_PREC_CRITIC_ECP },
		{ "cs0",		IPTOS_DSCP_CS0 },
		{ "cs1",		IPTOS_DSCP_CS1 },
		{ "cs2",		IPTOS_DSCP_CS2 },
		{ "cs3",		IPTOS_DSCP_CS3 },
		{ "cs4",		IPTOS_DSCP_CS4 },
		{ "cs5",		IPTOS_DSCP_CS5 },
		{ "cs6",		IPTOS_DSCP_CS6 },
		{ "cs7",		IPTOS_DSCP_CS7 },
		{ "ef",			IPTOS_DSCP_EF },
		{ "inetcontrol",	IPTOS_PREC_INTERNETCONTROL },
		{ "lowdelay",		IPTOS_LOWDELAY },
		{ "netcontrol",		IPTOS_PREC_NETCONTROL },
		{ "reliability",	IPTOS_RELIABILITY },
		{ "throughput",		IPTOS_THROUGHPUT },
		{ "va",			IPTOS_DSCP_VA },
		{ NULL,			-1 },
	};

	for (t = toskeywords; t->keyword != NULL; t++) {
		if (strcmp(s, t->keyword) == 0) {
			*val = t->val;
			return (1);
		}
	}

	return (0);
}
#endif

static void
quit(int sig, short event, void *arg)
{
	wrapup(0);
}

static void
wrapup(int err)
{
	const int transfers = timerisset(&mainstats.t_first);
	const int stats = (mainstats.floor_mbps != INFINITY);

	if (transfers) {
		if (!stats) {
			if (UDP_MODE)
				udp_process_slice(0, 0, NULL);
			else
				tcp_process_slice(0, 0, NULL);
		}

		summary_display();
	}

	if (err != -1)
		exit(err);
}

#ifndef NO_TLS
static int
process_tls_opt(char *s)
{
	size_t len;
	char *v;

	const struct tlskeywords {
		const char	 *keyword;
		char		**value;
	} *t, tlskeywords[] = {
		{ "ciphers",	&tls_ciphers },
		{ "protocols",	&tls_protocols },
		{ NULL,		NULL },
	};

	len = strlen(s);
	if ((v = strchr(s, '=')) != NULL) {
		len = v - s;
		v++;
	}

	for (t = tlskeywords; t->keyword != NULL; t++) {
		if (strlen(t->keyword) == len &&
		    strncmp(s, t->keyword, len) == 0) {
			if (v == NULL)
				errx(1, "invalid tls value `%s'", s);
			*t->value = v;
			return 1;
		}
	}
	return 0;
}
#endif

int
main(int argc, char **argv)
{
	struct timeval tv;
#ifdef __OpenBSD__
	unsigned int secs, rtable;
#else
	unsigned int secs;
#endif
	char *tmp;
	struct addrinfo *aitop, *aib, hints;
	const char *errstr;
	struct rlimit rl;
	int ch, herr, nconn, usetls = 0;
	int family = PF_UNSPEC;
	const char *host = NULL, *port = DEFAULT_PORT, *srcbind = NULL;
#ifdef __OpenBSD__
	struct event ev_sigint, ev_sigterm, ev_sighup, ev_siginfo, ev_progtimer;
#else
	struct event ev_sigint, ev_sigterm, ev_sighup, ev_progtimer;
#endif
	struct sockaddr_un sock_un;
#ifndef NO_TLS
	char *crtfile = NULL, *keyfile = NULL;
	uint8_t *crt = NULL, *key = NULL;
	size_t key_size, crt_size;
#endif

	/* Init world */
	setvbuf(stdout, NULL, _IOLBF, 0);
	ptb = &tcpbench;
	ptb->dummybuf_len = 0;
	ptb->Dflag = 0;
	ptb->Sflag = ptb->sflag = ptb->vflag = ptb->Rflag = ptb->Uflag = 0;
	ptb->kvars = NULL;
	ptb->rflag = DEFAULT_STATS_INTERVAL;
	ptb->Tflag = -1;
#ifndef NO_TLS
	ptb->tls_cfg = NULL;
#endif
	nconn = 1;
	aib = NULL;
	secs = 0;

	static struct option longopts[] = {
		{ "verify",	no_argument,		NULL, 0x100 },
		{ "seed",	required_argument,	NULL, 0x101 },
		{ NULL,		0,			NULL, 0 }
	};

	while ((ch = getopt_long(argc, argv,
	    "46b:B:cC:Dhlk:K:n:p:Rr:sS:t:T:uUvV:W:", longopts, NULL))
	    != -1) {
		switch (ch) {
		case '4':
			family = PF_INET;
			break;
		case '6':
			family = PF_INET6;
			break;
		case 'b':
			srcbind = optarg;
			break;
		case 'c':
#ifndef NO_TLS
			usetls = 1;
			break;
#else
			warnx("TLS is not supported");
			usage();
#endif
		case 'C':
#ifndef NO_TLS
			crtfile = optarg;
			break;
#else
			warnx("TLS is not supported");
			usage();
#endif
		case 'D':
			ptb->Dflag = 1;
			break;
		case 'l':
			list_kvars();
			exit(0);
		case 'k':
#ifdef HAVE_TCP_INFO
			if ((tmp = strdup(optarg)) == NULL)
				err(1, "strdup");
			ptb->kvars = check_prepare_kvars(tmp);
			free(tmp);
#else
			errx(1, "kvars not supported on this platform");
#endif
			break;
		case 'K':
#ifndef NO_TLS
			keyfile = optarg;
			break;
#else
			warnx("TLS is not supported");
			usage();
#endif
		case 'R':
			ptb->Rflag = 1;
			break;
		case 'r':
			ptb->rflag = strtonum(optarg, 0, 60 * 60 * 24 * 1000,
			    &errstr);
			if (errstr != NULL)
				errx(1, "statistics interval is %s: %s",
				    errstr, optarg);
			break;
		case 'p':
			port = optarg;
			break;
		case 's':
			ptb->sflag = 1;
			break;
		case 'S':
			ptb->Sflag = strtonum(optarg, 0, 1024*1024*1024,
			    &errstr);
			if (errstr != NULL)
				errx(1, "socket buffer size is %s: %s",
				    errstr, optarg);
			break;
		case 'B':
			ptb->dummybuf_len = strtonum(optarg, 0, 1024*1024*1024,
			    &errstr);
			if (errstr != NULL)
				errx(1, "read/write buffer size is %s: %s",
				    errstr, optarg);
			break;
		case 'v':
			ptb->vflag++;
			break;
#ifdef __OpenBSD__
		case 'V':
			rtable = (unsigned int)strtonum(optarg, 0,
			    RT_TABLEID_MAX, &errstr);
			if (errstr)
				errx(1, "rtable value is %s: %s",
				    errstr, optarg);
			if (setrtable(rtable) == -1)
				err(1, "setrtable");
			break;
#endif
		case 'n':
			nconn = strtonum(optarg, 1, 65535, &errstr);
			if (errstr != NULL)
				errx(1, "number of connections is %s: %s",
				    errstr, optarg);
			break;
		case 'u':
			ptb->uflag = 1;
			break;
		case 'U':
			ptb->Uflag = 1;
			break;
		case 'T':
#ifndef NO_TLS
			if (process_tls_opt(optarg))
				break;
#endif
#ifdef __OpenBSD__
			if (map_tos(optarg, &ptb->Tflag))
				break;
#endif
			errstr = NULL;
			if (strlen(optarg) > 1 && optarg[0] == '0' &&
			    optarg[1] == 'x')
				ptb->Tflag = (int)strtol(optarg, NULL, 16);
			else
				ptb->Tflag = (int)strtonum(optarg, 0, 255,
				    &errstr);
			if (ptb->Tflag == -1 || ptb->Tflag > 255 || errstr)
				errx(1, "illegal tos value %s", optarg);
			break;
		case 't':
			secs = strtonum(optarg, 1, UINT_MAX, &errstr);
			if (errstr != NULL)
				errx(1, "secs is %s: %s",
				    errstr, optarg);
			break;
		case 'W':
			ptb->Wflag = strtonum(optarg, 1, MAX_WRITE_SIZE,
			    &errstr);
			if (errstr != NULL)
				errx(1, "write size is %s: %s",
				    errstr, optarg);
			break;
		case 0x100:	/* --verify */
			ptb->verify = 1;
			break;
		case 0x101:	/* --seed */
			ptb->base_seed = strtoull(optarg, NULL, 0);
			ptb->seed_set = 1;
			break;
		case 'h':
		default:
			usage();
		}
	}

#ifdef __OpenBSD__
	if (pledge("stdio unveil rpath dns inet unix id", NULL) == -1)
		err(1, "pledge");
#endif

	argv += optind;
	argc -= optind;
	if ((argc != (ptb->sflag && !ptb->Uflag ? 0 : 1)) ||
	    (UDP_MODE && (ptb->kvars || nconn != 1 || usetls)))
		usage();

#ifndef NO_TLS
	if (ptb->sflag && usetls && (crtfile == NULL || keyfile == NULL))
		usage();

	if (crtfile != NULL && keyfile != NULL) {
		if ((crt = tls_load_file(crtfile, &crt_size, NULL)) == NULL)
			err(1, "tls_load_file");
		if ((key = tls_load_file(keyfile, &key_size, NULL)) == NULL)
			err(1, "tls_load_file");
	}
#endif

	if (!ptb->sflag || ptb->Uflag)
		mainstats.host = host = argv[0];

#ifdef __OpenBSD__
	if (ptb->Uflag)
		if (unveil(host, "rwc") == -1)
			err(1, "unveil %s", host);

	if (pledge("stdio id dns inet unix", NULL) == -1)
		err(1, "pledge");
#endif

	/*
	 * Rationale,
	 * If TCP, use a big buffer with big reads/writes.
	 * If UDP, use a big buffer in server and a buffer the size of a
	 * ethernet packet.
	 */
	if (!ptb->dummybuf_len) {
		if (ptb->sflag || TCP_MODE)
			ptb->dummybuf_len = DEFAULT_BUF;
		else
			ptb->dummybuf_len = DEFAULT_UDP_PKT;
	}

	bzero(&hints, sizeof(hints));
	hints.ai_family = family;
	if (UDP_MODE) {
		hints.ai_socktype = SOCK_DGRAM;
		hints.ai_protocol = IPPROTO_UDP;
	} else {
		hints.ai_socktype = SOCK_STREAM;
		hints.ai_protocol = IPPROTO_TCP;
	}
	if (ptb->Uflag) {
		hints.ai_family = AF_UNIX;
		hints.ai_protocol = 0;
		sock_un.sun_family = AF_UNIX;
		if (strlcpy(sock_un.sun_path, host, sizeof(sock_un.sun_path)) >=
		    sizeof(sock_un.sun_path))
			errx(1, "socket name '%s' too long", host);
		hints.ai_addr = (struct sockaddr *)&sock_un;
		hints.ai_addrlen = sizeof(sock_un);
		aitop = &hints;
	} else {
		if (ptb->sflag)
			hints.ai_flags = AI_PASSIVE;
		if (srcbind != NULL) {
			hints.ai_flags |= AI_NUMERICHOST;
			herr = getaddrinfo(srcbind, NULL, &hints, &aib);
			hints.ai_flags &= ~AI_NUMERICHOST;
			if (herr != 0) {
				if (herr == EAI_SYSTEM)
					err(1, "getaddrinfo");
				else
					errx(1, "getaddrinfo: %s",
					    gai_strerror(herr));
			}
		}
		if ((herr = getaddrinfo(host, port, &hints, &aitop)) != 0) {
			if (herr == EAI_SYSTEM)
				err(1, "getaddrinfo");
			else
				errx(1, "getaddrinfo: %s", gai_strerror(herr));
		}
	}

#ifdef __OpenBSD__
	if (pledge("stdio id inet unix", NULL) == -1)
		err(1, "pledge");
#endif

	if (getrlimit(RLIMIT_NOFILE, &rl) == -1)
		err(1, "getrlimit");
	if (rl.rlim_cur < MAX_FD)
		rl.rlim_cur = MAX_FD;
	if (setrlimit(RLIMIT_NOFILE, &rl))
		err(1, "setrlimit");
	if (getrlimit(RLIMIT_NOFILE, &rl) == -1)
		err(1, "getrlimit");

#ifdef __OpenBSD__
	if (pledge("stdio inet unix", NULL) == -1)
		err(1, "pledge");
#endif

#ifndef NO_TLS
	if (usetls) {
		uint32_t protocols = 0;

		if ((ptb->tls_cfg = tls_config_new()) == NULL)
			errx(1, "unable to allocate TLS config");

		if (ptb->sflag) {
			if (tls_config_set_key_mem(ptb->tls_cfg, key,
			    key_size) == -1)
				errx(1, "%s", tls_config_error(ptb->tls_cfg));
			if (tls_config_set_cert_mem(ptb->tls_cfg, crt,
			    crt_size) == -1)
				errx(1, "%s", tls_config_error(ptb->tls_cfg));
		} else {
			/* Don't check server certificate. */
			tls_config_insecure_noverifyname(ptb->tls_cfg);
			tls_config_insecure_noverifycert(ptb->tls_cfg);
		}

		if (tls_config_parse_protocols(&protocols, tls_protocols) == -1)
			errx(1, "invalid TLS protocols `%s'", tls_protocols);
		if (tls_config_set_protocols(ptb->tls_cfg, protocols) == -1)
			errx(1, "%s", tls_config_error(ptb->tls_cfg));
		if (tls_config_set_ciphers(ptb->tls_cfg, tls_ciphers) == -1)
			errx(1, "%s", tls_config_error(ptb->tls_cfg));
	}
#endif

	/* Init world */
	TAILQ_INIT(&sc_queue);

	if (VERIFY_MODE && !ptb->seed_set) {
		arc4random_buf(&ptb->base_seed, sizeof(ptb->base_seed));
	}
	if (VERIFY_MODE && ptb->vflag)
		fprintf(stderr, "verify: base seed 0x%llx\n",
		    (unsigned long long)ptb->base_seed);

	timerclear(&mainstats.t_first);
	mainstats.floor_mbps = INFINITY;

	/* Setup libevent and signals */
	event_init();
	signal_set(&ev_sigterm, SIGTERM, signal_handler, NULL);
	signal_set(&ev_sighup, SIGHUP, signal_handler, NULL);
	signal_set(&ev_sigint, SIGINT, signal_handler, NULL);
#ifdef __OpenBSD__
	signal_set(&ev_siginfo, SIGINFO, signal_handler, NULL);
#endif
	signal_add(&ev_sigint, NULL);
	signal_add(&ev_sigterm, NULL);
	signal_add(&ev_sighup, NULL);
#ifdef __OpenBSD__
	signal_add(&ev_siginfo, NULL);
#endif
	signal(SIGPIPE, SIG_IGN);

	if (UDP_MODE) {
		if ((udp_sc = calloc(1, sizeof(*udp_sc))) == NULL)
			err(1, "calloc");
		udp_sc->fd = -1;
		if ((udp_sc->buf = malloc(ptb->dummybuf_len)) == NULL)
			err(1, "malloc");
		udp_sc->buflen = ptb->dummybuf_len;
		arc4random_buf(udp_sc->buf, udp_sc->buflen);
		if (VERIFY_MODE) {
			udp_sc->seed = ptb->base_seed;
			xoshiro256ss_init(&udp_sc->prbs, udp_sc->seed);
		}
		evtimer_set(&mainstats.timer, udp_process_slice, NULL);
	} else {
		print_tcp_header();
		evtimer_set(&mainstats.timer, tcp_process_slice, NULL);
	}

	if (ptb->sflag)
		server_init(aitop);
	else {
		if (secs > 0) {
			timerclear(&tv);
			tv.tv_sec = secs + 1;
			evtimer_set(&ev_progtimer, quit, NULL);
			evtimer_add(&ev_progtimer, &tv);
		}
		client_init(aitop, nconn, aib);

#ifdef __OpenBSD__
		if (pledge("stdio inet", NULL) == -1)
			err(1, "pledge");
#endif
	}

	/* libevent main loop*/
	event_dispatch();

	return (0);
}
