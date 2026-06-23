#include "ft_nmap.h"

void	print_config(t_config *cfg)
{
	const enum e_scan	order[] = {S_SYN, S_NULL, S_FIN, S_XMAS, S_ACK, S_UDP};
	int					i;

	printf("Scan Configurations\n");
	i = 0;
	while (i < cfg->n_targets)
	{
		printf("Target Ip-Address : %s\n", cfg->targets[i]);
		i++;
	}
	printf("No of Ports to scan : %d\n", cfg->n_ports);
	printf("Scans to be performed :");
	i = 0;
	while (i < N_SCAN)
	{
		if (cfg->scans & order[i])
			printf(" %s", scan_name(order[i]));
		i++;
	}
	printf("\n");
	printf("No of threads : %d\n", cfg->threads);
}

/* map an observed response to a verdict, per nmap's scan semantics */
enum e_state	classify(enum e_scan scan, enum e_resp r)
{
	if (scan == S_SYN)
	{
		if (r == R_SYNACK)
			return (ST_OPEN);
		if (r == R_RST)
			return (ST_CLOSED);
		return (ST_FILTERED);
	}
	if (scan == S_NULL || scan == S_FIN || scan == S_XMAS)
	{
		if (r == R_RST)
			return (ST_CLOSED);
		if (r == R_ICMP_UNREACH || r == R_ICMP_PORTUNR)
			return (ST_FILTERED);
		return (ST_OPENFILT);
	}
	if (scan == S_ACK)
	{
		if (r == R_RST)
			return (ST_UNFILTERED);
		return (ST_FILTERED);
	}
	if (r == R_UDP)
		return (ST_OPEN);
	if (r == R_ICMP_PORTUNR)
		return (ST_CLOSED);
	if (r == R_ICMP_UNREACH)
		return (ST_FILTERED);
	return (ST_OPENFILT);
}

/* overall verdict for a port: open wins, then closed, then the unsure states */
static enum e_state	conclude(t_scan *sc, int idx)
{
	int				i;
	int				n[6];
	enum e_state	st;

	memset(n, 0, sizeof n);
	i = 0;
	while (i < sc->n_enabled)
	{
		st = classify(sc->enabled[i], sc->resp[idx][scan_index(sc->enabled[i])]);
		n[st]++;
		i++;
	}
	if (n[ST_OPEN])
		return (ST_OPEN);
	if (n[ST_CLOSED])
		return (ST_CLOSED);
	if (n[ST_OPENFILT])
		return (ST_OPENFILT);
	if (n[ST_UNFILTERED])
		return (ST_UNFILTERED);
	return (ST_FILTERED);
}

/* build the per-scan "SYN(Open) NULL(Closed) ..." results column */
static void	results_str(t_scan *sc, int idx, char *out, int cap)
{
	int				i;
	int				n;
	enum e_state	st;

	n = 0;
	out[0] = '\0';
	i = 0;
	while (i < sc->n_enabled && n < cap - 1)
	{
		st = classify(sc->enabled[i], sc->resp[idx][scan_index(sc->enabled[i])]);
		n += snprintf(out + n, cap - n, "%s%s(%s)", i ? " " : "",
				scan_name(sc->enabled[i]), state_name(st));
		i++;
	}
}

/* one section: open_section!=0 lists Open ports, else everything else */
static void	print_section(t_scan *sc, int open_section)
{
	t_config		*cfg = sc->cfg;
	char			res[256];
	int				j;
	int				idx;
	enum e_state	c;

	printf("%s\n", open_section ? "Open ports:"
		: "Closed/Filtered/Unfiltered ports:");
	printf("%-7s%-18s%-46s%s\n", "Port", "Service Name", "Results",
		"Conclusion");
	j = 0;
	while (j < cfg->n_ports)
	{
		idx = sc->port2idx[cfg->ports[j]];
		c = conclude(sc, idx);
		if (open_section == (c == ST_OPEN))
		{
			results_str(sc, idx, res, sizeof res);
			printf("%-7d%-18s%-46s%s\n", cfg->ports[j],
				port_service(cfg->ports[j]), res, state_name(c));
		}
		j++;
	}
}

void	print_results(t_scan *sc)
{
	char	ip[32];

	strcpy(ip, inet_ntoa(sc->target));
	printf("IP address: %s", ip);
	if (sc->name && strcmp(sc->name, ip) != 0)
		printf(" (%s)", sc->name);
	printf("\n");
	print_section(sc, 1);
	print_section(sc, 0);
}
