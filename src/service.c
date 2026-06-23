#include "ft_nmap.h"

/* well-known service name for a port (tcp first, then udp); print phase only */
const char	*port_service(int port)
{
	struct servent	*se;

	se = getservbyport(htons(port), "tcp");
	if (!se)
		se = getservbyport(htons(port), "udp");
	if (se)
		return (se->s_name);
	return ("unknown");
}
