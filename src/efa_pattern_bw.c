/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * efa_pattern_bw - standalone EFA SRD verbs test.
 *
 * Generates a repeating, bidirectional traffic pattern between two ranks:
 *   [ RDMA write-with-immediate (default 7520 B) x N ] then [ send (default 32 B) x M ]
 * repeated for a number of "units". Both ranks run the identical pattern
 * simultaneously (point-to-point, one SRD QP each), and we measure the total
 * operation rate, where one "op" is a single write-with-imm or a single send.
 *
 * Topology mirrors `ib_write_bw -c SRD -q 1`: 1 PD, 1 SRD QP, separate send
 * and recv CQs, 1 AH; posting via the ibv_wr API (one op per doorbell, like
 * post_list=1), batched ibv_poll_cq, solicited receives reposted one-at-a-time.
 *
 * Ordering: ops are *posted* in program order (writes then send); SRD does not
 * guarantee in-order delivery and none is required here -- the goal is to
 * generate the pattern and measure throughput.
 *
 * Bootstrap is over a plain TCP socket (exchange GID / QPN / PSN / remote
 * target address + rkey). Intended for two identical hosts (same endianness).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <getopt.h>
#include <time.h>
#include <stdint.h>
#include <inttypes.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#include <infiniband/verbs.h>
#include <infiniband/efadv.h>

#define DEF_QKEY        0x11111111
#define IB_PORT         1
#define PKEY_INDEX      0
#define POLL_BATCH      64
#define RECV_BUF_SLOT   64        /* >= send_size; SRD adds no GRH */

#define CHECK(cond, msg)                                                       \
	do {                                                                   \
		if (!(cond)) {                                                 \
			fprintf(stderr, "ERROR: %s (%s:%d) errno=%d (%s)\n",   \
				msg, __FILE__, __LINE__, errno, strerror(errno)); \
			goto err;                                              \
		}                                                              \
	} while (0)

struct cfg {
	const char	*server;	/* NULL => server (listener); else client */
	const char	*dev_name;	/* ibverbs device name, NULL => first */
	int		 tcp_port;
	int		 gid_index;
	size_t		 write_size;
	int		 write_count;
	size_t		 send_size;
	int		 send_count;
	uint64_t	 units;
	int		 tx_depth;
	int		 rx_depth;
	int		 post_list;	/* TX WQEs per doorbell (ibv_wr batch) */
};

/* Exchanged over TCP. Same arch on both ends -> raw struct is fine.
 * Field order avoids internal padding; both ranks are identical hosts. */
struct exch {
	union ibv_gid	gid;
	uint32_t	qpn;
	uint32_t	psn;
	uint64_t	target_addr;
	uint32_t	target_rkey;
};

struct rsrc {
	struct ibv_context	*ctx;
	struct ibv_pd		*pd;
	struct ibv_cq		*send_cq;
	struct ibv_cq		*recv_cq;
	struct ibv_qp		*qp;
	struct ibv_qp_ex	*qpx;
	struct ibv_ah		*ah;
	uint32_t		 rem_qpn;
	uint64_t		 rem_addr;
	uint32_t		 rem_rkey;

	char			*write_src;
	struct ibv_mr		*write_src_mr;
	char			*send_src;
	struct ibv_mr		*send_src_mr;
	char			*target;	/* remote-writable */
	struct ibv_mr		*target_mr;
	char			*recv_pool;	/* rx_depth * RECV_BUF_SLOT */
	struct ibv_mr		*recv_mr;
};

/* ----------------------------- TCP bootstrap ---------------------------- */

static int tcp_connect(const struct cfg *c)
{
	struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
	struct addrinfo *res = NULL, *t;
	char port[16];
	int sfd = -1, ret;

	snprintf(port, sizeof(port), "%d", c->tcp_port);

	if (c->server) {
		ret = getaddrinfo(c->server, port, &hints, &res);
		if (ret) { fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(ret)); return -1; }
		for (t = res; t; t = t->ai_next) {
			sfd = socket(t->ai_family, t->ai_socktype, t->ai_protocol);
			if (sfd < 0) continue;
			if (!connect(sfd, t->ai_addr, t->ai_addrlen)) break;
			close(sfd); sfd = -1;
		}
		freeaddrinfo(res);
		if (sfd < 0) { fprintf(stderr, "Failed to connect to %s:%s\n", c->server, port); return -1; }
	} else {
		int lfd, one = 1;
		struct sockaddr_in addr = {
			.sin_family = AF_INET,
			.sin_addr.s_addr = htonl(INADDR_ANY),
			.sin_port = htons((uint16_t)c->tcp_port),
		};
		lfd = socket(AF_INET, SOCK_STREAM, 0);
		if (lfd < 0) { perror("socket"); return -1; }
		setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
		if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr))) { perror("bind"); close(lfd); return -1; }
		if (listen(lfd, 1)) { perror("listen"); close(lfd); return -1; }
		sfd = accept(lfd, NULL, NULL);
		close(lfd);
		if (sfd < 0) { perror("accept"); return -1; }
	}
	{ int one = 1; setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)); }
	return sfd;
}

static int xfer_all(int fd, void *buf, size_t len, int do_send)
{
	size_t off = 0;
	while (off < len) {
		ssize_t n = do_send ? send(fd, (char *)buf + off, len - off, 0)
				    : recv(fd, (char *)buf + off, len - off, 0);
		if (n <= 0) return -1;
		off += (size_t)n;
	}
	return 0;
}

/* Exchange local<->remote bootstrap info. Server sends first, client recvs first. */
static int tcp_exchange(const struct cfg *c, int fd, const struct exch *local, struct exch *remote)
{
	if (!c->server) { /* server */
		if (xfer_all(fd, (void *)local, sizeof(*local), 1)) return -1;
		if (xfer_all(fd, remote, sizeof(*remote), 0)) return -1;
	} else {          /* client */
		if (xfer_all(fd, remote, sizeof(*remote), 0)) return -1;
		if (xfer_all(fd, (void *)local, sizeof(*local), 1)) return -1;
	}
	return 0;
}

/* Simple barrier: exchange one byte each way. */
static int tcp_barrier(int fd)
{
	char s = 'x', r = 0;
	if (xfer_all(fd, &s, 1, 1)) return -1;
	if (xfer_all(fd, &r, 1, 0)) return -1;
	return 0;
}

/* ----------------------------- RDMA setup ------------------------------- */

static struct ibv_context *open_device(const char *name)
{
	struct ibv_device **list;
	struct ibv_context *ctx = NULL;
	int n, i;

	list = ibv_get_device_list(&n);
	if (!list) { perror("ibv_get_device_list"); return NULL; }
	for (i = 0; i < n; i++) {
		if (!name || !strcmp(ibv_get_device_name(list[i]), name)) {
			ctx = ibv_open_device(list[i]);
			break;
		}
	}
	if (!ctx)
		fprintf(stderr, "Device %s not found/openable\n", name ? name : "(first)");
	ibv_free_device_list(list);
	return ctx;
}

static int create_srd_qp(struct rsrc *r, const struct cfg *c)
{
	struct ibv_qp_init_attr_ex attr_ex;
	struct efadv_qp_init_attr efa_attr;

	memset(&attr_ex, 0, sizeof(attr_ex));
	memset(&efa_attr, 0, sizeof(efa_attr));

	attr_ex.qp_type   = IBV_QPT_DRIVER;
	attr_ex.send_cq   = r->send_cq;
	attr_ex.recv_cq   = r->recv_cq;
	attr_ex.pd        = r->pd;
	attr_ex.cap.max_send_wr  = c->tx_depth;
	attr_ex.cap.max_recv_wr  = c->rx_depth;
	attr_ex.cap.max_send_sge = 1;
	attr_ex.cap.max_recv_sge = 1;
	attr_ex.cap.max_inline_data = 0;
	attr_ex.comp_mask = IBV_QP_INIT_ATTR_SEND_OPS_FLAGS | IBV_QP_INIT_ATTR_PD;
	/* This QP both writes-with-imm and sends, so advertise both. */
	attr_ex.send_ops_flags = IBV_QP_EX_WITH_RDMA_WRITE_WITH_IMM |
				 IBV_QP_EX_WITH_SEND;

	efa_attr.driver_qp_type = EFADV_QP_DRIVER_TYPE_SRD;

	r->qp = efadv_create_qp_ex(r->ctx, &attr_ex, &efa_attr, sizeof(efa_attr));
	if (!r->qp) { fprintf(stderr, "efadv_create_qp_ex failed: %s\n", strerror(errno)); return -1; }

	r->qpx = ibv_qp_to_qp_ex(r->qp);
	if (!r->qpx) { fprintf(stderr, "ibv_qp_to_qp_ex failed\n"); return -1; }
	return 0;
}

static int modify_srd_qp(struct rsrc *r, uint32_t psn)
{
	struct ibv_qp_attr attr;
	int flags;

	/* INIT */
	memset(&attr, 0, sizeof(attr));
	attr.qp_state   = IBV_QPS_INIT;
	attr.pkey_index = PKEY_INDEX;
	attr.port_num   = IB_PORT;
	attr.qkey       = DEF_QKEY;
	flags = IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_QKEY;
	if (ibv_modify_qp(r->qp, &attr, flags)) { fprintf(stderr, "modify INIT: %s\n", strerror(errno)); return -1; }

	/* RTR (SRD: state only) */
	memset(&attr, 0, sizeof(attr));
	attr.qp_state = IBV_QPS_RTR;
	if (ibv_modify_qp(r->qp, &attr, IBV_QP_STATE)) { fprintf(stderr, "modify RTR: %s\n", strerror(errno)); return -1; }

	/* RTS (SRD: state + sq_psn) */
	memset(&attr, 0, sizeof(attr));
	attr.qp_state = IBV_QPS_RTS;
	attr.sq_psn   = psn;
	if (ibv_modify_qp(r->qp, &attr, IBV_QP_STATE | IBV_QP_SQ_PSN)) { fprintf(stderr, "modify RTS: %s\n", strerror(errno)); return -1; }
	return 0;
}

static int create_ah(struct rsrc *r, const struct cfg *c, const union ibv_gid *dgid)
{
	struct ibv_ah_attr ah_attr;

	memset(&ah_attr, 0, sizeof(ah_attr));
	ah_attr.is_global     = 1;
	ah_attr.grh.dgid      = *dgid;
	ah_attr.grh.sgid_index = (uint8_t)c->gid_index;
	ah_attr.grh.hop_limit = 0xFF;
	ah_attr.grh.traffic_class = 0;
	ah_attr.sl            = 0;
	ah_attr.port_num      = IB_PORT;

	r->ah = ibv_create_ah(r->pd, &ah_attr);
	if (!r->ah) { fprintf(stderr, "ibv_create_ah failed: %s\n", strerror(errno)); return -1; }
	return 0;
}

static int post_one_recv(struct rsrc *r, uint64_t slot, int rx_depth)
{
	struct ibv_sge sge = {
		.addr   = (uintptr_t)(r->recv_pool + (slot % rx_depth) * RECV_BUF_SLOT),
		.length = RECV_BUF_SLOT,
		.lkey   = r->recv_mr->lkey,
	};
	struct ibv_recv_wr wr = { .wr_id = slot, .sg_list = &sge, .num_sge = 1 };
	struct ibv_recv_wr *bad = NULL;
	return ibv_post_recv(r->qp, &wr, &bad);
}

/* ----------------------------- pattern run ------------------------------ */

enum { OP_WRITE, OP_SEND };

static inline int op_at(const struct cfg *c, uint64_t opidx)
{
	int unit_ops = c->write_count + c->send_count;
	int pos = (int)(opidx % unit_ops);
	return (pos < c->write_count) ? OP_WRITE : OP_SEND;
}

/* Post a batch of `batch` ops (in program order from start_op) within a single
 * ibv_wr_start/complete, i.e. one doorbell for the whole batch (post_list). */
static int post_batch(struct rsrc *r, const struct cfg *c, uint64_t start_op, int batch)
{
	int k;

	ibv_wr_start(r->qpx);
	for (k = 0; k < batch; k++) {
		uint64_t opidx = start_op + (uint64_t)k;
		int op = op_at(c, opidx);

		r->qpx->wr_id    = opidx;
		r->qpx->wr_flags = IBV_SEND_SIGNALED;

		if (op == OP_WRITE) {
			ibv_wr_rdma_write_imm(r->qpx, r->rem_rkey, r->rem_addr,
					      htonl((uint32_t)opidx));
			ibv_wr_set_ud_addr(r->qpx, r->ah, r->rem_qpn, DEF_QKEY);
			ibv_wr_set_sge(r->qpx, r->write_src_mr->lkey,
				       (uintptr_t)r->write_src, (uint32_t)c->write_size);
		} else {
			ibv_wr_send(r->qpx);
			ibv_wr_set_ud_addr(r->qpx, r->ah, r->rem_qpn, DEF_QKEY);
			ibv_wr_set_sge(r->qpx, r->send_src_mr->lkey,
				       (uintptr_t)r->send_src, (uint32_t)c->send_size);
		}
	}
	return ibv_wr_complete(r->qpx);	/* one doorbell for the whole batch */
}

static double now_sec(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static int run_pattern(struct rsrc *r, const struct cfg *c, int sock)
{
	const uint64_t total_ops = c->units * (uint64_t)(c->write_count + c->send_count);
	uint64_t tx_posted = 0, tx_done = 0, rx_done = 0, recv_next = 0;
	struct ibv_wc wc[POLL_BATCH];
	double start, end;
	int i, ne, ret = -1;
	uint64_t outstanding;

	/* Pre-post the full receive ring. */
	for (recv_next = 0; recv_next < (uint64_t)c->rx_depth; recv_next++) {
		if (post_one_recv(r, recv_next, c->rx_depth)) {
			fprintf(stderr, "initial ibv_post_recv failed: %s\n", strerror(errno));
			return -1;
		}
	}

	if (tcp_barrier(sock)) { fprintf(stderr, "start barrier failed\n"); return -1; }
	start = now_sec();

	while (tx_done < total_ops || rx_done < total_ops) {
		/* Keep up to tx_depth ops outstanding; post in program order,
		 * in batches of post_list (one doorbell per batch). */
		outstanding = tx_posted - tx_done;
		while (tx_posted < total_ops) {
			uint64_t remaining = total_ops - tx_posted;
			int batch = c->post_list;
			if ((uint64_t)batch > remaining)
				batch = (int)remaining;
			if (outstanding + (uint64_t)batch > (uint64_t)c->tx_depth)
				break;	/* no room for a full batch; drain first */
			ret = post_batch(r, c, tx_posted, batch);
			if (ret) {
				/* SQ full or transient: drain and retry. */
				if (ret == ENOMEM || ret == EAGAIN)
					break;
				fprintf(stderr, "ibv_wr_complete failed: %d (%s)\n", ret, strerror(ret));
				return -1;
			}
			tx_posted += (uint64_t)batch;
			outstanding = tx_posted - tx_done;
		}

		/* Reap send completions (batched). */
		if (tx_done < total_ops) {
			ne = ibv_poll_cq(r->send_cq, POLL_BATCH, wc);
			if (ne < 0) { fprintf(stderr, "poll send_cq < 0\n"); return -1; }
			for (i = 0; i < ne; i++) {
				if (wc[i].status != IBV_WC_SUCCESS) {
					fprintf(stderr, "send wc status %s (%d) wr_id=%" PRIu64 "\n",
						ibv_wc_status_str(wc[i].status), wc[i].status, wc[i].wr_id);
					return -1;
				}
			}
			tx_done += (uint64_t)ne;
		}

		/* Reap inbound writes-with-imm and sends; repost receives. */
		if (rx_done < total_ops) {
			ne = ibv_poll_cq(r->recv_cq, POLL_BATCH, wc);
			if (ne < 0) { fprintf(stderr, "poll recv_cq < 0\n"); return -1; }
			for (i = 0; i < ne; i++) {
				if (wc[i].status != IBV_WC_SUCCESS) {
					fprintf(stderr, "recv wc status %s (%d)\n",
						ibv_wc_status_str(wc[i].status), wc[i].status);
					return -1;
				}
				/* Replenish the consumed receive buffer. */
				if (post_one_recv(r, recv_next++, c->rx_depth)) {
					fprintf(stderr, "repost recv failed: %s\n", strerror(errno));
					return -1;
				}
			}
			rx_done += (uint64_t)ne;
		}
	}

	end = now_sec();
	(void)tcp_barrier(sock);	/* ensure peer is also done before teardown */

	{
		double elapsed = end - start;
		double ops_per_s = total_ops / elapsed;
		uint64_t writes = c->units * (uint64_t)c->write_count;
		uint64_t sends  = c->units * (uint64_t)c->send_count;
		printf("------------------------------------------------------------\n");
		printf(" pattern: %d x write_imm(%zuB) + %d x send(%zuB), units=%" PRIu64 "\n",
		       c->write_count, c->write_size, c->send_count, c->send_size, c->units);
		printf(" tx_depth=%d rx_depth=%d post_list=%d\n", c->tx_depth, c->rx_depth, c->post_list);
		printf(" elapsed: %.4f s\n", elapsed);
		printf(" ops (this rank): %" PRIu64 " (writes=%" PRIu64 ", sends=%" PRIu64 ")\n",
		       total_ops, writes, sends);
		printf(" --> %.3f Mops/sec (per rank; aggregate ~2x for bidirectional)\n",
		       ops_per_s / 1e6);
		printf("------------------------------------------------------------\n");
	}
	ret = 0;
	return ret;
}

/* ------------------------------- main ----------------------------------- */

static void usage(const char *prog)
{
	printf("Usage: %s [options] [server_addr]   (no addr => server/listener)\n", prog);
	printf("  -d <dev>     ibverbs device name (default: first)\n");
	printf("  -p <port>    TCP bootstrap port (default 18600)\n");
	printf("  -x <gididx>  GID index (default 0; required global for EFA)\n");
	printf("  -n <units>   pattern units to run (default 1000000)\n");
	printf("  -t <depth>   tx depth / max outstanding ops (default 128)\n");
	printf("  -r <depth>   rx depth / receive ring size (default 512)\n");
	printf("  -l <n>       TX post_list: WQEs per doorbell (default 1)\n");
	printf("  -W <bytes>   write-imm size (default 7520)\n");
	printf("  -C <count>   write-imm count per unit (default 3)\n");
	printf("  -S <bytes>   send size (default 32)\n");
	printf("  -E <count>   send count per unit (default 1)\n");
}

int main(int argc, char **argv)
{
	struct cfg c = {
		.server = NULL, .dev_name = NULL, .tcp_port = 18600, .gid_index = 0,
		.write_size = 7520, .write_count = 3, .send_size = 32, .send_count = 1,
		.units = 1000000, .tx_depth = 128, .rx_depth = 512, .post_list = 1,
	};
	struct rsrc r;
	struct exch local, remote;
	union ibv_gid my_gid;
	uint32_t my_psn;
	int sock = -1, op, rc = EXIT_FAILURE;
	size_t target_size;

	memset(&r, 0, sizeof(r));

	while ((op = getopt(argc, argv, "d:p:x:n:t:r:l:W:C:S:E:h")) != -1) {
		switch (op) {
		case 'd': c.dev_name = optarg; break;
		case 'p': c.tcp_port = atoi(optarg); break;
		case 'x': c.gid_index = atoi(optarg); break;
		case 'n': c.units = strtoull(optarg, NULL, 0); break;
		case 't': c.tx_depth = atoi(optarg); break;
		case 'r': c.rx_depth = atoi(optarg); break;
		case 'l': c.post_list = atoi(optarg); break;
		case 'W': c.write_size = strtoull(optarg, NULL, 0); break;
		case 'C': c.write_count = atoi(optarg); break;
		case 'S': c.send_size = strtoull(optarg, NULL, 0); break;
		case 'E': c.send_count = atoi(optarg); break;
		case 'h': default: usage(argv[0]); return (op == 'h') ? EXIT_SUCCESS : EXIT_FAILURE;
		}
	}
	if (optind < argc)
		c.server = argv[optind];
	if (c.write_count + c.send_count <= 0 || c.units == 0) {
		fprintf(stderr, "need at least one op per unit and units > 0\n");
		return EXIT_FAILURE;
	}
	if (c.post_list < 1)
		c.post_list = 1;
	if (c.post_list > c.tx_depth) {
		fprintf(stderr, "post_list (%d) > tx_depth (%d); clamping to tx_depth\n",
			c.post_list, c.tx_depth);
		c.post_list = c.tx_depth;
	}

	srand48((long)(now_sec() * 1e6) ^ getpid());
	my_psn = (uint32_t)(lrand48() & 0xffffff);

	/* --- device / verbs resources --- */
	r.ctx = open_device(c.dev_name);
	CHECK(r.ctx, "open device");
	r.pd = ibv_alloc_pd(r.ctx);
	CHECK(r.pd, "alloc pd");
	r.send_cq = ibv_create_cq(r.ctx, c.tx_depth + POLL_BATCH, NULL, NULL, 0);
	CHECK(r.send_cq, "create send_cq");
	r.recv_cq = ibv_create_cq(r.ctx, c.rx_depth + POLL_BATCH, NULL, NULL, 0);
	CHECK(r.recv_cq, "create recv_cq");

	CHECK(ibv_query_gid(r.ctx, IB_PORT, c.gid_index, &my_gid) == 0, "query gid");

	CHECK(create_srd_qp(&r, &c) == 0, "create SRD qp");

	/* --- buffers / MRs --- */
	target_size = c.write_size ? c.write_size : 1;
	r.write_src = calloc(1, c.write_size ? c.write_size : 1);
	r.send_src  = calloc(1, c.send_size ? c.send_size : 1);
	r.target    = calloc(1, target_size);
	r.recv_pool = calloc((size_t)c.rx_depth, RECV_BUF_SLOT);
	CHECK(r.write_src && r.send_src && r.target && r.recv_pool, "alloc buffers");

	r.write_src_mr = ibv_reg_mr(r.pd, r.write_src, c.write_size ? c.write_size : 1,
				    IBV_ACCESS_LOCAL_WRITE);
	r.send_src_mr  = ibv_reg_mr(r.pd, r.send_src, c.send_size ? c.send_size : 1,
				    IBV_ACCESS_LOCAL_WRITE);
	r.target_mr    = ibv_reg_mr(r.pd, r.target, target_size,
				    IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE);
	r.recv_mr      = ibv_reg_mr(r.pd, r.recv_pool, (size_t)c.rx_depth * RECV_BUF_SLOT,
				    IBV_ACCESS_LOCAL_WRITE);
	CHECK(r.write_src_mr && r.send_src_mr && r.target_mr && r.recv_mr, "reg mr");

	CHECK(modify_srd_qp(&r, my_psn) == 0, "modify qp to RTS");

	/* --- TCP bootstrap + exchange --- */
	sock = tcp_connect(&c);
	CHECK(sock >= 0, "tcp connect");

	memset(&local, 0, sizeof(local));
	local.gid         = my_gid;
	local.qpn         = r.qp->qp_num;
	local.psn         = my_psn;
	local.target_addr = (uint64_t)(uintptr_t)r.target;
	local.target_rkey = r.target_mr->rkey;
	CHECK(tcp_exchange(&c, sock, &local, &remote) == 0, "tcp exchange");

	r.rem_qpn  = remote.qpn;
	r.rem_addr = remote.target_addr;
	r.rem_rkey = remote.target_rkey;

	CHECK(create_ah(&r, &c, &remote.gid) == 0, "create ah");

	printf("%s: dev=%s gid_index=%d local qpn=%u rem qpn=%u\n",
	       c.server ? "client" : "server",
	       c.dev_name ? c.dev_name : ibv_get_device_name(r.ctx->device),
	       c.gid_index, r.qp->qp_num, r.rem_qpn);

	if (run_pattern(&r, &c, sock) == 0)
		rc = EXIT_SUCCESS;

err:
	if (sock >= 0) close(sock);
	if (r.ah) ibv_destroy_ah(r.ah);
	if (r.qp) ibv_destroy_qp(r.qp);
	if (r.write_src_mr) ibv_dereg_mr(r.write_src_mr);
	if (r.send_src_mr) ibv_dereg_mr(r.send_src_mr);
	if (r.target_mr) ibv_dereg_mr(r.target_mr);
	if (r.recv_mr) ibv_dereg_mr(r.recv_mr);
	free(r.write_src); free(r.send_src); free(r.target); free(r.recv_pool);
	if (r.send_cq) ibv_destroy_cq(r.send_cq);
	if (r.recv_cq) ibv_destroy_cq(r.recv_cq);
	if (r.pd) ibv_dealloc_pd(r.pd);
	if (r.ctx) ibv_close_device(r.ctx);
	return rc;
}
