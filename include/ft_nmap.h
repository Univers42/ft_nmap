#ifndef FT_NMAP_H
# define FT_NMAP_H

# include <stdint.h>
# include <stdio.h>
# include <stdlib.h>
# include <string.h>
# include <strings.h>
# include <unistd.h>
# include <errno.h>
# include <netinet/in.h>
# include <netinet/ip.h>
# include <arpa/inet.h>
# include <netdb.h>
# include <sys/socket.h>
# include <sys/time.h>
# include <pthread.h>
# include <pcap.h>

# define PROG       "ft_nmap"
# define MAX_PORTS  1024
# define MAX_THREADS 250
# define SRC_PORT_BASE 44000
# define PROBE_RETRIES 1
# define GRACE_US    (1500 * 1000)

/* TCP flag bits (wire values) */
# define TH_FIN 0x01
# define TH_SYN 0x02
# define TH_RST 0x04
# define TH_PSH 0x08
# define TH_ACK 0x10
# define TH_URG 0x20

/* scan types as a bitmask */
enum e_scan
{
	S_SYN  = 1,
	S_NULL = 2,
	S_ACK  = 4,
	S_FIN  = 8,
	S_XMAS = 16,
	S_UDP  = 32
};

# define S_ALL  (S_SYN | S_NULL | S_ACK | S_FIN | S_XMAS | S_UDP)
# define N_SCAN 6

/* a per-(port,scantype) verdict */
enum e_state
{
	ST_UNKNOWN = 0,
	ST_OPEN,
	ST_CLOSED,
	ST_FILTERED,
	ST_UNFILTERED,
	ST_OPENFILT
};

typedef struct s_config
{
	char			**targets;
	int				n_targets;
	int				ports[MAX_PORTS];
	int				n_ports;
	int				threads;
	int				scans;
	struct in_addr	src_override;
	int				have_src;
}	t_config;

/* --- wire-format headers we craft and parse (portable, packed) --------- */
struct ip_hdr
{
	uint8_t		ihl_ver;
	uint8_t		tos;
	uint16_t	tot_len;
	uint16_t	id;
	uint16_t	frag_off;
	uint8_t		ttl;
	uint8_t		proto;
	uint16_t	check;
	uint32_t	saddr;
	uint32_t	daddr;
} __attribute__((packed));

struct tcp_hdr
{
	uint16_t	source;
	uint16_t	dest;
	uint32_t	seq;
	uint32_t	ack_seq;
	uint8_t		off;
	uint8_t		flags;
	uint16_t	window;
	uint16_t	check;
	uint16_t	urg_ptr;
} __attribute__((packed));

struct udp_hdr
{
	uint16_t	source;
	uint16_t	dest;
	uint16_t	len;
	uint16_t	check;
} __attribute__((packed));

struct icmp_hdr
{
	uint8_t		type;
	uint8_t		code;
	uint16_t	check;
	uint32_t	rest;
} __attribute__((packed));

/* what the sniffer observed for a given (port, scan) */
enum e_resp
{
	R_NONE = 0,
	R_SYNACK,
	R_RST,
	R_ICMP_UNREACH,
	R_ICMP_PORTUNR,
	R_UDP
};

/* per-target runtime context shared by sender + sniffer threads */
typedef struct s_scan
{
	t_config		*cfg;
	struct in_addr	target;
	struct in_addr	src;
	const char		*name;
	pcap_t			*pcap;
	int				link_off;
	int				*port2idx;
	int				n_enabled;
	enum e_scan		enabled[N_SCAN];
	enum e_resp		resp[MAX_PORTS][N_SCAN];
	pthread_mutex_t	lock;
	volatile int	sniffing;
}	t_scan;

/* args.c */
int		parse_args(int ac, char **av, t_config *cfg);
void	print_help(void);
/* ports.c */
int		parse_ports(const char *spec, t_config *cfg);
/* targets.c */
int		parse_ip(const char *s, t_config *cfg);
int		parse_file(const char *path, t_config *cfg);
void	free_config(t_config *cfg);
/* scan.c (mandatory engine: orchestration) */
int		run_scan(t_config *cfg);
/* net.c */
uint16_t	cksum(const void *data, int len);
int		resolve_host(const char *name, struct in_addr *out);
int		get_src_ip(struct in_addr target, struct in_addr *out);
int		link_offset(int dlt);
int		open_send_sock(void);
/* packet.c */
int		build_probe(t_scan *sc, enum e_scan scan, int port, uint8_t *buf);
/* capture.c */
void	handle_packet(t_scan *sc, const uint8_t *pkt, int caplen);
void	*sniffer_thread(void *arg);
/* service.c */
const char	*port_service(int port);
/* output.c */
void	print_config(t_config *cfg);
void	print_results(t_scan *sc);
enum e_state	classify(enum e_scan scan, enum e_resp r);
/* util.c */
int		fail(const char *msg, const char *detail);
int		scan_index(enum e_scan s);
const char	*scan_name(enum e_scan s);
const char	*state_name(enum e_state st);

#endif
