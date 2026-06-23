/* Root-free verification of the parts that don't need a live network:
   Internet checksums, probe crafting (headers/ports/flags), and the
   scan-result classification truth table. Run via `make test`. */
#include "ft_nmap.h"

static int	g_total;
static int	g_fail;

static void	check(int cond, const char *msg)
{
	g_total++;
	if (!cond)
	{
		printf("  FAIL: %s\n", msg);
		g_fail++;
	}
}

/* a valid checksum, recomputed over the same bytes, must fold back to 0 */
static int	tcp_pseudo_ok(t_scan *sc, const uint8_t *buf)
{
	struct __attribute__((packed)) s_c
	{
		uint32_t	s;
		uint32_t	d;
		uint8_t		z;
		uint8_t		p;
		uint16_t	l;
		uint8_t		seg[20];
	}	c;

	c.s = sc->src.s_addr;
	c.d = sc->target.s_addr;
	c.z = 0;
	c.p = IPPROTO_TCP;
	c.l = htons(20);
	memcpy(c.seg, buf + 20, 20);
	return (cksum(&c, sizeof c) == 0);
}

static void	test_tcp(t_scan *sc, enum e_scan scan, uint8_t flags, const char *nm)
{
	uint8_t			buf[128];
	int				len;
	struct ip_hdr	*ip;
	struct tcp_hdr	*t;

	len = build_probe(sc, scan, 80, buf);
	ip = (void *)buf;
	t = (void *)(buf + 20);
	check(len == 40, "tcp probe is 40 bytes");
	check(ip->ihl_ver == 0x45, "ip version/ihl");
	check(ip->proto == IPPROTO_TCP, "ip proto = tcp");
	check(ip->daddr == sc->target.s_addr, "ip dst addr");
	check(cksum(buf, 20) == 0, "ip checksum valid");
	check(t->source == htons(SRC_PORT_BASE + scan_index(scan)),
		"src port encodes scan id");
	check(t->dest == htons(80), "tcp dest port");
	check(t->off == 0x50, "tcp data offset = 5");
	check(t->flags == flags, nm);
	check(tcp_pseudo_ok(sc, buf), "tcp checksum valid");
}

static void	test_udp(t_scan *sc)
{
	uint8_t			buf[128];
	int				len;
	struct ip_hdr	*ip;
	struct udp_hdr	*u;

	len = build_probe(sc, S_UDP, 53, buf);
	ip = (void *)buf;
	u = (void *)(buf + 20);
	check(len == 28, "udp probe is 28 bytes");
	check(ip->proto == IPPROTO_UDP, "ip proto = udp");
	check(cksum(buf, 20) == 0, "ip checksum valid (udp)");
	check(u->source == htons(SRC_PORT_BASE + scan_index(S_UDP)),
		"udp src port encodes scan id");
	check(u->dest == htons(53), "udp dest port");
	check(u->len == htons(8), "udp length");
}

static void	test_classify(void)
{
	check(classify(S_SYN, R_SYNACK) == ST_OPEN, "SYN+SYNACK=Open");
	check(classify(S_SYN, R_RST) == ST_CLOSED, "SYN+RST=Closed");
	check(classify(S_SYN, R_NONE) == ST_FILTERED, "SYN+silence=Filtered");
	check(classify(S_SYN, R_ICMP_UNREACH) == ST_FILTERED, "SYN+icmp=Filtered");
	check(classify(S_NULL, R_NONE) == ST_OPENFILT, "NULL+silence=Open|Filt");
	check(classify(S_NULL, R_RST) == ST_CLOSED, "NULL+RST=Closed");
	check(classify(S_FIN, R_RST) == ST_CLOSED, "FIN+RST=Closed");
	check(classify(S_FIN, R_ICMP_PORTUNR) == ST_FILTERED, "FIN+icmp=Filtered");
	check(classify(S_XMAS, R_NONE) == ST_OPENFILT, "XMAS+silence=Open|Filt");
	check(classify(S_XMAS, R_RST) == ST_CLOSED, "XMAS+RST=Closed");
	check(classify(S_ACK, R_RST) == ST_UNFILTERED, "ACK+RST=Unfiltered");
	check(classify(S_ACK, R_NONE) == ST_FILTERED, "ACK+silence=Filtered");
	check(classify(S_ACK, R_ICMP_UNREACH) == ST_FILTERED, "ACK+icmp=Filtered");
	check(classify(S_UDP, R_UDP) == ST_OPEN, "UDP+reply=Open");
	check(classify(S_UDP, R_ICMP_PORTUNR) == ST_CLOSED, "UDP+portunr=Closed");
	check(classify(S_UDP, R_ICMP_UNREACH) == ST_FILTERED, "UDP+icmp=Filtered");
	check(classify(S_UDP, R_NONE) == ST_OPENFILT, "UDP+silence=Open|Filt");
}

static void	test_cksum(void)
{
	uint8_t	z[20];

	memset(z, 0, sizeof z);
	check(cksum(z, 20) == 0xffff, "cksum of zeros = 0xffff");
	check(scan_index(S_SYN) == 0 && scan_index(S_UDP) == 5, "scan indices");
}

int	main(void)
{
	t_scan	sc;

	memset(&sc, 0, sizeof sc);
	sc.src.s_addr = inet_addr("192.168.1.10");
	sc.target.s_addr = inet_addr("93.184.216.34");
	test_tcp(&sc, S_SYN, TH_SYN, "SYN flag");
	test_tcp(&sc, S_NULL, 0, "NULL flag");
	test_tcp(&sc, S_FIN, TH_FIN, "FIN flag");
	test_tcp(&sc, S_XMAS, TH_FIN | TH_PSH | TH_URG, "XMAS flags");
	test_tcp(&sc, S_ACK, TH_ACK, "ACK flag");
	test_udp(&sc);
	test_classify();
	test_cksum();
	printf("unit core: %d/%d checks passed\n", g_total - g_fail, g_total);
	return (g_fail != 0);
}
