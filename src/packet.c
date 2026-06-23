#include "ft_nmap.h"

/* checksum over the TCP/UDP pseudo-header + segment */
static uint16_t	l4_cksum(struct in_addr s, struct in_addr d,
				uint8_t proto, const void *l4, int l4len)
{
	struct __attribute__((packed)) s_pseudo
	{
		uint32_t	src;
		uint32_t	dst;
		uint8_t		zero;
		uint8_t		proto;
		uint16_t	len;
	}				ph;
	uint8_t			buf[1500];

	ph.src = s.s_addr;
	ph.dst = d.s_addr;
	ph.zero = 0;
	ph.proto = proto;
	ph.len = htons((uint16_t)l4len);
	memcpy(buf, &ph, sizeof ph);
	memcpy(buf + sizeof ph, l4, (size_t)l4len);
	return (cksum(buf, (int)sizeof ph + l4len));
}

static uint8_t	tcp_flags(enum e_scan scan)
{
	if (scan == S_SYN)
		return (TH_SYN);
	if (scan == S_FIN)
		return (TH_FIN);
	if (scan == S_XMAS)
		return (TH_FIN | TH_PSH | TH_URG);
	if (scan == S_ACK)
		return (TH_ACK);
	return (0);
}

static int	build_tcp(t_scan *sc, enum e_scan scan, int port, uint8_t *buf)
{
	struct ip_hdr	*ip = (void *)buf;
	struct tcp_hdr	*t = (void *)(buf + sizeof *ip);

	ip->proto = IPPROTO_TCP;
	ip->tot_len = htons(sizeof *ip + sizeof *t);
	t->source = htons(SRC_PORT_BASE + scan_index(scan));
	t->dest = htons(port);
	t->seq = htonl(0x13371337);
	t->off = (sizeof *t / 4) << 4;
	t->flags = tcp_flags(scan);
	t->window = htons(1024);
	t->check = l4_cksum(sc->src, sc->target, IPPROTO_TCP, t, sizeof *t);
	ip->check = cksum(ip, sizeof *ip);
	return (sizeof *ip + sizeof *t);
}

static int	build_udp(t_scan *sc, enum e_scan scan, int port, uint8_t *buf)
{
	struct ip_hdr	*ip = (void *)buf;
	struct udp_hdr	*u = (void *)(buf + sizeof *ip);

	ip->proto = IPPROTO_UDP;
	ip->tot_len = htons(sizeof *ip + sizeof *u);
	u->source = htons(SRC_PORT_BASE + scan_index(scan));
	u->dest = htons(port);
	u->len = htons(sizeof *u);
	u->check = l4_cksum(sc->src, sc->target, IPPROTO_UDP, u, sizeof *u);
	ip->check = cksum(ip, sizeof *ip);
	return (sizeof *ip + sizeof *u);
}

/* craft one probe into buf (>=60 bytes); returns total length */
int	build_probe(t_scan *sc, enum e_scan scan, int port, uint8_t *buf)
{
	struct ip_hdr	*ip = (void *)buf;

	memset(buf, 0, 60);
	ip->ihl_ver = 0x45;
	ip->ttl = 64;
	ip->id = htons((uint16_t)getpid());
	ip->saddr = sc->src.s_addr;
	ip->daddr = sc->target.s_addr;
	if (scan == S_UDP)
		return (build_udp(sc, scan, port, buf));
	return (build_tcp(sc, scan, port, buf));
}
