#include "ft_nmap.h"

int	main(int ac, char **av)
{
	t_config	cfg;
	int			rc;

	memset(&cfg, 0, sizeof cfg);
	setvbuf(stdout, NULL, _IOLBF, BUFSIZ);
	if (parse_args(ac, av, &cfg) != 0)
		return (free_config(&cfg), 1);
	rc = run_scan(&cfg);
	free_config(&cfg);
	return (rc);
}
