#include "ft_nmap.h"

int	fail(const char *msg, const char *detail)
{
	if (detail)
		fprintf(stderr, "%s: %s: %s\n", PROG, msg, detail);
	else
		fprintf(stderr, "%s: %s\n", PROG, msg);
	return (1);
}

int	scan_index(enum e_scan s)
{
	if (s == S_SYN)
		return (0);
	if (s == S_NULL)
		return (1);
	if (s == S_ACK)
		return (2);
	if (s == S_FIN)
		return (3);
	if (s == S_XMAS)
		return (4);
	return (5);
}

const char	*scan_name(enum e_scan s)
{
	if (s == S_SYN)
		return ("SYN");
	if (s == S_NULL)
		return ("NULL");
	if (s == S_ACK)
		return ("ACK");
	if (s == S_FIN)
		return ("FIN");
	if (s == S_XMAS)
		return ("XMAS");
	return ("UDP");
}

const char	*state_name(enum e_state st)
{
	static const char	*names[] = {"Unknown", "Open", "Closed",
		"Filtered", "Unfiltered", "Open|Filtered"};

	if (st > ST_OPENFILT)
		return ("Unknown");
	return (names[st]);
}
