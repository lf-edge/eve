# Host tests for include/grub/eve_verity.h, the verity descriptor helpers of
# the GRUB measurefs command.
#
#   make check          under ASan and UBSan
#   make check SANITIZE= HDR=/grub/include
#                       inside the pkg/grub build, against the patched tree
#
# By default the header is extracted from the GRUB patch, so the test always
# runs the patch in this tree.

PATCH ?= ../../patches-2.12/0018-measurefs-measure-the-verity-descriptor-of-a-squash4.patch
HDR ?= build/include
CC ?= gcc
SANITIZE ?= -fsanitize=address,undefined -fno-sanitize-recover=all
CFLAGS ?= -O1 -g -Wall -Wextra
FUZZ_ITERS ?= 300000

.PHONY: check clean

build/include/grub/eve_verity.h: $(PATCH)
	mkdir -p build/include/grub
	awk '/^\+\+\+ b\/include\/grub\/eve_verity.h/ {on=1; next} \
	     on && /^@@/ {next} \
	     on && /^(diff --git|-- $$)/ {on=0} \
	     on {sub(/^\+/, ""); print}' $< > $@
	test -s $@

build/test: test.c $(HDR)/grub/eve_verity.h shim/grub/types.h
	mkdir -p build
	$(CC) $(CFLAGS) $(SANITIZE) -Ishim -I$(HDR) -DFUZZ_ITERS=$(FUZZ_ITERS) -o $@ test.c

check: build/test
	./build/test

clean:
	rm -rf build
