#include "ft_nmap.h"

/* standard one's-complement Internet checksum */
uint16_t	cksum(const void *data, int len)
{
	const uint16_t	*p = data;
	uint32_t		sum = 0;

	while (len > 1)
	{
		sum += *p++;
		len -= 2;
	}
	if (len == 1)
		sum += *(const uint8_t *)p;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return ((uint16_t)~sum);
}

/* resolve a hostname or dotted IPv4 to an in_addr */
int	resolve_host(const char *name, struct in_addr *out)
{
	struct addrinfo	hints;
	struct addrinfo	*res;

	memset(&hints, 0, sizeof hints);
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	if (getaddrinfo(name, NULL, &hints, &res) != 0 || !res)
		return (1);
	*out = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
	freeaddrinfo(res);
	return (0);
}

/* pick the source address the kernel would use to reach the target */
int	get_src_ip(struct in_addr target, struct in_addr *out)
{
	int					s;
	struct sockaddr_in	to;
	socklen_t			sl;

	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s < 0)
		return (1);
	memset(&to, 0, sizeof to);
	to.sin_family = AF_INET;
	to.sin_addr = target;
	to.sin_port = htons(53);
	sl = sizeof to;
	if (connect(s, (struct sockaddr *)&to, sizeof to) < 0
		|| getsockname(s, (struct sockaddr *)&to, &sl) < 0)
		return (close(s), 1);
	*out = to.sin_addr;
	return (close(s), 0);
}

/* bytes of link-layer header for the capture's datalink type */
int	link_offset(int dlt)
{
	if (dlt == DLT_EN10MB)
		return (14);
	if (dlt == DLT_LINUX_SLL)
		return (16);
#ifdef DLT_LINUX_SLL2
	if (dlt == DLT_LINUX_SLL2)
		return (20);
#endif
	if (dlt == DLT_NULL || dlt == DLT_LOOP)
		return (4);
	if (dlt == DLT_RAW)
		return (0);
	return (14);
}

/* raw socket that lets us supply the IP header ourselves */
int	open_send_sock(void)
{
	int	s;
	int	on;

	s = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
	if (s < 0)
		return (-1);
	on = 1;
	if (setsockopt(s, IPPROTO_IP, IP_HDRINCL, &on, sizeof on) < 0)
		return (close(s), -1);
	return (s);
}
