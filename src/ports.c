#include "ft_nmap.h"

static int	valid_spec(const char *s)
{
	if (!*s)
		return (0);
	while (*s)
	{
		if (!((*s >= '0' && *s <= '9') || *s == '-' || *s == ','))
			return (0);
		s++;
	}
	return (1);
}

static int	add_port(t_config *cfg, int p)
{
	int	i;

	if (p < 1 || p > 65535)
		return (fail("port out of range (1-65535)", NULL));
	i = 0;
	while (i < cfg->n_ports)
		if (cfg->ports[i++] == p)
			return (0);
	if (cfg->n_ports >= MAX_PORTS)
		return (fail("too many ports (max 1024)", NULL));
	cfg->ports[cfg->n_ports++] = p;
	return (0);
}

static int	add_token(t_config *cfg, char *tok)
{
	char	*dash;
	int		a;
	int		b;

	dash = strchr(tok, '-');
	if (dash)
	{
		*dash = '\0';
		a = atoi(tok);
		b = atoi(dash + 1);
		if (a < 1 || b < 1 || a > b)
			return (fail("invalid port range", tok));
		while (a <= b)
			if (add_port(cfg, a++))
				return (1);
		return (0);
	}
	if (atoi(tok) < 1)
		return (fail("invalid port", tok));
	return (add_port(cfg, atoi(tok)));
}

int	parse_ports(const char *spec, t_config *cfg)
{
	char	*copy;
	char	*tok;
	char	*save;

	if (!valid_spec(spec))
		return (fail("invalid --ports spec", spec));
	copy = strdup(spec);
	if (!copy)
		return (fail("out of memory", NULL));
	tok = strtok_r(copy, ",", &save);
	while (tok)
	{
		if (add_token(cfg, tok))
			return (free(copy), 1);
		tok = strtok_r(NULL, ",", &save);
	}
	return (free(copy), 0);
}
