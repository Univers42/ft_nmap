#include "ft_nmap.h"

/* record one observation; first response for a (port,scan) wins */
static void	record(t_scan *sc, int port, int sidx, enum e_resp r)
{
	int	idx;

	if (port < 0 || port > 65535 || sidx < 0 || sidx >= N_SCAN)
		return ;
	idx = sc->port2idx[port];
	if (idx < 0)
		return ;
	pthread_mutex_lock(&sc->lock);
	if (sc->resp[idx][sidx] == R_NONE)
		sc->resp[idx][sidx] = r;
	pthread_mutex_unlock(&sc->lock);
}

static void	parse_tcp(t_scan *sc, const uint8_t *l4, int l4len)
{
	const struct tcp_hdr	*t = (const void *)l4;

	if (l4len < (int)sizeof *t)
		return ;
	if ((t->flags & TH_SYN) && (t->flags & TH_ACK))
		record(sc, ntohs(t->source), ntohs(t->dest) - SRC_PORT_BASE, R_SYNACK);
	else if (t->flags & TH_RST)
		record(sc, ntohs(t->source), ntohs(t->dest) - SRC_PORT_BASE, R_RST);
}

static void	parse_udp(t_scan *sc, const uint8_t *l4, int l4len)
{
	const struct udp_hdr	*u = (const void *)l4;

	if (l4len < (int)sizeof *u)
		return ;
	record(sc, ntohs(u->source), ntohs(u->dest) - SRC_PORT_BASE, R_UDP);
}

/* ICMP dest-unreachable carries the original IP header + first 8 transport
   bytes, from which we recover our (port, scan) identity */
static void	parse_icmp(t_scan *sc, const uint8_t *l4, int l4len)
{
	const struct icmp_hdr	*ic = (const void *)l4;
	const struct ip_hdr		*eip = (const void *)(l4 + sizeof *ic);
	const struct udp_hdr	*ep;
	enum e_resp				r;

	if (l4len < (int)(sizeof *ic + sizeof *eip + 8) || ic->type != 3)
		return ;
	if (eip->proto != IPPROTO_TCP && eip->proto != IPPROTO_UDP)
		return ;
	ep = (const void *)((const uint8_t *)eip + (eip->ihl_ver & 0x0f) * 4);
	if ((const uint8_t *)ep + 8 > l4 + l4len)
		return ;
	if (ic->code == 3)
		r = R_ICMP_PORTUNR;
	else
		r = R_ICMP_UNREACH;
	record(sc, ntohs(ep->dest), ntohs(ep->source) - SRC_PORT_BASE, r);
}

void	handle_packet(t_scan *sc, const uint8_t *pkt, int caplen)
{
	const struct ip_hdr	*ip;
	int					l4off;

	if (caplen < sc->link_off + (int)sizeof *ip)
		return ;
	ip = (const void *)(pkt + sc->link_off);
	l4off = sc->link_off + (ip->ihl_ver & 0x0f) * 4;
	if (caplen <= l4off)
		return ;
	if (ip->proto == IPPROTO_TCP)
		parse_tcp(sc, pkt + l4off, caplen - l4off);
	else if (ip->proto == IPPROTO_UDP)
		parse_udp(sc, pkt + l4off, caplen - l4off);
	else if (ip->proto == IPPROTO_ICMP)
		parse_icmp(sc, pkt + l4off, caplen - l4off);
}

static void	pcap_cb(u_char *user, const struct pcap_pkthdr *h,
			const u_char *bytes)
{
	handle_packet((t_scan *)user, bytes, (int)h->caplen);
}

void	*sniffer_thread(void *arg)
{
	t_scan	*sc = arg;

	while (sc->sniffing)
		pcap_dispatch(sc->pcap, -1, pcap_cb, (u_char *)sc);
	return (NULL);
}
