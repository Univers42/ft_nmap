#include "ft_nmap.h"

typedef struct s_work
{
	t_scan	*sc;
	int		start;
	int		end;
}	t_work;

/* a sender thread: craft + emit every probe in its [start,end) slice */
static void	*worker(void *arg)
{
	t_work				*w = arg;
	t_scan				*sc = w->sc;
	struct sockaddr_in	to;
	uint8_t				buf[128];
	int					s;
	int					i;
	int					r;
	int					len;
	enum e_scan			scan;
	int					port;

	s = open_send_sock();
	if (s < 0)
		return (NULL);
	memset(&to, 0, sizeof to);
	to.sin_family = AF_INET;
	to.sin_addr = sc->target;
	i = w->start;
	while (i < w->end)
	{
		scan = sc->enabled[i / sc->cfg->n_ports];
		port = sc->cfg->ports[i % sc->cfg->n_ports];
		len = build_probe(sc, scan, port, buf);
		to.sin_port = htons(port);
		r = 0;
		while (r++ <= PROBE_RETRIES)
			sendto(s, buf, len, 0, (struct sockaddr *)&to, sizeof to);
		i++;
	}
	return (close(s), NULL);
}

static void	build_enabled(t_scan *sc)
{
	const enum e_scan	all[] = {S_SYN, S_NULL, S_FIN, S_XMAS, S_ACK, S_UDP};
	int					i;

	sc->n_enabled = 0;
	i = 0;
	while (i < N_SCAN)
	{
		if (sc->cfg->scans & all[i])
			sc->enabled[sc->n_enabled++] = all[i];
		i++;
	}
}

static int	init_ports(t_scan *sc)
{
	int	i;

	sc->port2idx = malloc(sizeof(int) * 65536);
	if (!sc->port2idx)
		return (fail("out of memory", NULL));
	i = -1;
	while (++i < 65536)
		sc->port2idx[i] = -1;
	i = 0;
	while (i < sc->cfg->n_ports)
	{
		sc->port2idx[sc->cfg->ports[i]] = i;
		i++;
	}
	return (0);
}

static int	setup_pcap(t_scan *sc)
{
	char				errbuf[PCAP_ERRBUF_SIZE];
	struct bpf_program	bpf;
	char				filter[128];

	sc->pcap = pcap_open_live("any", 256, 0, 100, errbuf);
	if (!sc->pcap)
		return (fail("pcap_open_live failed (need root?)", errbuf));
	sc->link_off = link_offset(pcap_datalink(sc->pcap));
	snprintf(filter, sizeof filter, "src host %s or icmp",
		inet_ntoa(sc->target));
	if (pcap_compile(sc->pcap, &bpf, filter, 1, PCAP_NETMASK_UNKNOWN) == 0)
	{
		pcap_setfilter(sc->pcap, &bpf);
		pcap_freecode(&bpf);
	}
	return (0);
}

static void	run_workers(t_scan *sc)
{
	pthread_t	tids[MAX_THREADS];
	t_work		works[MAX_THREADS];
	int			total;
	int			n;
	int			per;
	int			i;

	total = sc->n_enabled * sc->cfg->n_ports;
	n = sc->cfg->threads;
	if (n < 1)
		n = 1;
	if (n > total)
		n = total;
	if (n > MAX_THREADS)
		n = MAX_THREADS;
	per = (total + n - 1) / n;
	i = -1;
	while (++i < n)
	{
		works[i] = (t_work){sc, i * per, (i + 1) * per};
		if (works[i].end > total)
			works[i].end = total;
		pthread_create(&tids[i], NULL, worker, &works[i]);
	}
	i = -1;
	while (++i < n)
		pthread_join(tids[i], NULL);
}

static int	scan_one(t_config *cfg, const char *name)
{
	t_scan			sc;
	pthread_t		snif;
	struct timeval	t0;
	struct timeval	t1;
	int				probe;

	memset(&sc, 0, sizeof sc);
	sc.cfg = cfg;
	sc.name = name;
	if (resolve_host(name, &sc.target))
		return (fail("unknown host or invalid IP address", name));
	if (cfg->have_src)
		sc.src = cfg->src_override;
	else if (get_src_ip(sc.target, &sc.src))
		return (fail("cannot find source address for", name));
	probe = open_send_sock();
	if (probe < 0)
		return (fail("raw socket failed (need root?)", strerror(errno)));
	close(probe);
	build_enabled(&sc);
	if (init_ports(&sc))
		return (1);
	pthread_mutex_init(&sc.lock, NULL);
	if (setup_pcap(&sc))
		return (pthread_mutex_destroy(&sc.lock), free(sc.port2idx), 1);
	printf("\nScanning..\n");
	sc.sniffing = 1;
	gettimeofday(&t0, NULL);
	pthread_create(&snif, NULL, sniffer_thread, &sc);
	run_workers(&sc);
	usleep(GRACE_US);
	sc.sniffing = 0;
	pthread_join(snif, NULL);
	gettimeofday(&t1, NULL);
	pcap_close(sc.pcap);
	printf("Scan took %.2f seconds\n",
		(double)(t1.tv_sec - t0.tv_sec) + (t1.tv_usec - t0.tv_usec) / 1e6);
	print_results(&sc);
	pthread_mutex_destroy(&sc.lock);
	return (free(sc.port2idx), 0);
}

int	run_scan(t_config *cfg)
{
	int	i;
	int	rc;

	print_config(cfg);
	rc = 0;
	i = 0;
	while (i < cfg->n_targets)
	{
		if (scan_one(cfg, cfg->targets[i]))
			rc = 1;
		i++;
	}
	return (rc);
}
