#include "ft_nmap.h"

void	print_help(void)
{
	printf("Help Screen\n");
	printf("%s [OPTIONS]\n", PROG);
	printf("--help        Print this help screen\n");
	printf("--ports       ports to scan (eg: 1-10 or 1,2,3 or 1,5-15)\n");
	printf("--ip          ip addresses to scan in dot format\n");
	printf("--file        File name containing IP addresses to scan\n");
	printf("--speedup     [250 max] number of parallel threads to use\n");
	printf("--scan        SYN/NULL/FIN/XMAS/ACK/UDP\n");
	printf("--source      [bonus] spoof/hide the source IPv4 address\n");
}

static int	parse_source(const char *s, t_config *cfg)
{
	if (!inet_aton(s, &cfg->src_override))
		return (fail("invalid --source address", s));
	cfg->have_src = 1;
	return (0);
}

static int	parse_scan(const char *s, t_config *cfg)
{
	if (!strcasecmp(s, "SYN"))
		cfg->scans |= S_SYN;
	else if (!strcasecmp(s, "NULL"))
		cfg->scans |= S_NULL;
	else if (!strcasecmp(s, "ACK"))
		cfg->scans |= S_ACK;
	else if (!strcasecmp(s, "FIN"))
		cfg->scans |= S_FIN;
	else if (!strcasecmp(s, "XMAS"))
		cfg->scans |= S_XMAS;
	else if (!strcasecmp(s, "UDP"))
		cfg->scans |= S_UDP;
	else
		return (fail("invalid scan type", s));
	return (0);
}

static int	parse_speedup(const char *s, t_config *cfg)
{
	char	*end;
	long	v;

	v = strtol(s, &end, 10);
	if (*s == '\0' || *end != '\0' || v < 0 || v > MAX_THREADS)
		return (fail("invalid --speedup value (0-250)", s));
	cfg->threads = (int)v;
	return (0);
}

/* dispatch one "--opt value" pair; advances *i. Returns 0/1, or 2 on --help. */
static int	one_opt(char **av, int ac, int *i, t_config *cfg)
{
	const char	*o = av[*i];

	if (!strcmp(o, "--help"))
		return (2);
	if (*i + 1 >= ac)
		return (fail("option requires an argument", o));
	(*i)++;
	if (!strcmp(o, "--ports") || !strcmp(o, "--port"))
		return (parse_ports(av[*i], cfg));
	if (!strcmp(o, "--ip"))
		return (parse_ip(av[*i], cfg));
	if (!strcmp(o, "--file"))
		return (parse_file(av[*i], cfg));
	if (!strcmp(o, "--speedup"))
		return (parse_speedup(av[*i], cfg));
	if (!strcmp(o, "--scan"))
		return (parse_scan(av[*i], cfg));
	if (!strcmp(o, "--source"))
		return (parse_source(av[*i], cfg));
	return (fail("unknown option", o));
}

int	parse_args(int ac, char **av, t_config *cfg)
{
	int	i;
	int	r;

	i = 1;
	while (i < ac)
	{
		r = one_opt(av, ac, &i, cfg);
		if (r == 2)
			return (print_help(), exit(0), 0);
		if (r != 0)
			return (1);
		i++;
	}
	if (cfg->scans == 0)
		cfg->scans = S_ALL;
	if (cfg->n_ports == 0 && parse_ports("1-1024", cfg) != 0)
		return (1);
	if (cfg->n_targets == 0)
		return (fail("no target given (use --ip or --file)", NULL));
	return (0);
}
