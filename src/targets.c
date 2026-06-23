#include "ft_nmap.h"

static int	add_target(t_config *cfg, const char *s)
{
	char	**grown;

	if (!*s)
		return (0);
	grown = realloc(cfg->targets, sizeof(char *) * (size_t)(cfg->n_targets + 1));
	if (!grown)
		return (fail("out of memory", NULL));
	cfg->targets = grown;
	cfg->targets[cfg->n_targets] = strdup(s);
	if (!cfg->targets[cfg->n_targets])
		return (fail("out of memory", NULL));
	cfg->n_targets++;
	return (0);
}

int	parse_ip(const char *s, t_config *cfg)
{
	return (add_target(cfg, s));
}

/* Free-form file: one IPv4/hostname per line; blanks and #comments ignored. */
int	parse_file(const char *path, t_config *cfg)
{
	FILE	*f;
	char	line[512];
	char	*p;
	char	*e;

	f = fopen(path, "r");
	if (!f)
		return (fail("cannot open file", path));
	while (fgets(line, sizeof line, f))
	{
		p = line;
		while (*p == ' ' || *p == '\t')
			p++;
		e = p + strlen(p);
		while (e > p && (e[-1] == '\n' || e[-1] == '\r'
				|| e[-1] == ' ' || e[-1] == '\t'))
			*--e = '\0';
		if (*p == '\0' || *p == '#')
			continue ;
		if (add_target(cfg, p))
			return (fclose(f), 1);
	}
	return (fclose(f), 0);
}

void	free_config(t_config *cfg)
{
	int	i;

	i = 0;
	while (i < cfg->n_targets)
		free(cfg->targets[i++]);
	free(cfg->targets);
	cfg->targets = NULL;
}
