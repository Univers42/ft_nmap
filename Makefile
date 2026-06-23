# ft_nmap — multithreaded port scanner (pcap + pthread)
NAME     := ft_nmap
CC       := cc
CFLAGS   := -Wall -Wextra -Werror

# On the grading VM these defaults use the system libpcap-dev.
# Locally (no -dev installed) override, e.g.:
#   make PCAP="/lib/x86_64-linux-gnu/libpcap.so.0.8" PCAP_INC="-I/path/to/pcap/include"
PCAP     ?= -lpcap
PCAP_INC ?=

CPPFLAGS := -Iinclude $(PCAP_INC)
LDLIBS   := $(PCAP) -lpthread

SRCDIR   := src
OBJDIR   := obj
SRCS     := main.c args.c ports.c targets.c util.c output.c \
            net.c packet.c capture.c service.c scan.c
OBJS     := $(SRCS:%.c=$(OBJDIR)/%.o)

all: $(NAME)

$(NAME): $(OBJS)
	$(CC) $(CFLAGS) $(OBJS) $(LDLIBS) -o $(NAME)

$(OBJDIR)/%.o: $(SRCDIR)/%.c include/ft_nmap.h | $(OBJDIR)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

$(OBJDIR):
	mkdir -p $(OBJDIR)

clean:
	rm -rf $(OBJDIR)

fclean: clean
	rm -f $(NAME)

re: fclean all

# root-free unit test of checksums, crafting and classification
TEST_SRC := tests/unit_core.c src/net.c src/packet.c src/util.c \
            src/output.c src/service.c
test: | $(OBJDIR)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(TEST_SRC) -o $(OBJDIR)/unit_core
	@$(OBJDIR)/unit_core

.PHONY: all clean fclean re test
