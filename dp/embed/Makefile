DPDIR = ..
ROOTDIR = ../..

CC ?= gcc
CFLAGS = -Wall -g -Os -fPIE
CFLAGS += $(shell pkg-config --cflags libnfnetlink 2>/dev/null)
CFLAGS += $(shell pkg-config --cflags libnetfilter_queue 2>/dev/null)
CFLAGS += -I$(DPDIR)/ -I$(ROOTDIR)/

LDFLAGS = -lpcap -lpcre2-8 -ljansson -ljemalloc -pthread -lurcu -lurcu-cds \
          -lrt -lstdc++ -lm -lnetfilter_queue -lhs \
          -Wl,-rpath,'$$ORIGIN' -Wl,--disable-new-dtags -pie \
          -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack

# All dp objects except main.o (main.o defines main() and the globals we
# provide in embed_dpi.c).
DP_OBJS = $(DPDIR)/.objs/ctrl.o $(DPDIR)/.objs/debug.o $(DPDIR)/.objs/nfq.o \
          $(DPDIR)/.objs/pkt.o $(DPDIR)/.objs/ring.o \
          $(DPDIR)/utils/.objs/utils.o $(DPDIR)/dpi/.objs/dpi.o \
          $(DPDIR)/dpi/parsers/.objs/parsers.o $(DPDIR)/dpi/sig/.objs/sig.o

all: embed_dpi

$(DP_OBJS):
	$(MAKE) -C $(DPDIR)

embed_dpi: embed_dpi.c $(DP_OBJS)
	$(CC) $(CFLAGS) -include $(ROOTDIR)/base.h -include $(ROOTDIR)/defs.h \
		-o $@ $< $(DP_OBJS) $(LDFLAGS)

clean:
	rm -f embed_dpi

.PHONY: all clean
