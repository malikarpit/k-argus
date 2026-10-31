CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -pthread

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
TARGETS := calibrated_pacer_linux
else
TARGETS := calibrated_pacer
endif

all: $(TARGETS)

calibrated_pacer: calibrated_pacer.c
	$(CC) $(CFLAGS) $< -o $@

calibrated_pacer_linux: calibrated_pacer.c
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f calibrated_pacer calibrated_pacer_linux

.PHONY: all clean
