# COPR entry point.
# COPR invokes `make -f .copr/Makefile srpm outdir=<dir>`
# and rebuilds the resulting source RPM in a clean chroot.
# Delegate to the top-level srpm target so the build logic lives in one place.
#
# COPR holds no signing key, so the source RPM carries the enforcement object
# the release of this VERSION signed, taken from its lota-agent package.
VERSION := $(shell cat VERSION)
RELEASE_URL := https://github.com/szymonwilczek/lota/releases/download/v$(VERSION)
AGENT_RPM := lota-agent-$(subst -,.,$(VERSION))-1.x86_64.rpm
OBJECT_DIR := build/release-object

srpm:
	dnf -y install curl cpio git
	rm -rf $(OBJECT_DIR)
	mkdir -p $(OBJECT_DIR)
	curl -fsSL -o $(OBJECT_DIR)/$(AGENT_RPM) $(RELEASE_URL)/$(AGENT_RPM)
	cd $(OBJECT_DIR) && rpm2cpio $(AGENT_RPM) | cpio -idm --quiet \
		./usr/lib/lota/lota_lsm.bpf.o ./usr/lib/lota/lota_lsm.bpf.o.sig \
		./usr/lib/lota/enforcement.pub
	$(MAKE) srpm OUTDIR=$(outdir) SIGNED_OBJECT_DIR=$(OBJECT_DIR)/usr/lib/lota
