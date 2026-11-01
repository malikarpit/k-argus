# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

VERSION ?= 0.1.0
ARCH ?= $(shell dpkg --print-architecture 2>/dev/null || uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')
RPM_ARCH ?= $(shell uname -m)
REPO_ROOT ?= $(shell cd .. && pwd)
BUILD_DIR ?= $(REPO_ROOT)/target/package
DIST_DIR ?= $(REPO_ROOT)/dist

.PHONY: all pkg-deb pkg-rpm pkg-clean pkg-verify

all: pkg-deb

pkg-clean:
	rm -rf $(BUILD_DIR)
	rm -rf $(DIST_DIR)/*.deb $(DIST_DIR)/*.rpm

pkg-deb:
	@echo "==> Building Debian Package (.deb) for K-ARGUS v$(VERSION) ($(ARCH))..."
	@mkdir -p $(DIST_DIR)
	@mkdir -p $(BUILD_DIR)/deb/DEBIAN
	@mkdir -p $(BUILD_DIR)/deb/usr/bin
	@mkdir -p $(BUILD_DIR)/deb/usr/lib/kargus/bpf
	@mkdir -p $(BUILD_DIR)/deb/usr/lib/systemd/system
	@mkdir -p $(BUILD_DIR)/deb/etc/kargus/keys
	@mkdir -p $(BUILD_DIR)/deb/var/lib/kargus/audit
	@mkdir -p $(BUILD_DIR)/deb/var/lib/kargus/state
	@mkdir -p $(BUILD_DIR)/deb/var/lib/kargus/kargus-mesh
	
	# Install package metadata and maintainer scripts
	cp $(REPO_ROOT)/package/debian/control $(BUILD_DIR)/deb/DEBIAN/
	sed -i.bak "s/Architecture: .*/Architecture: $(ARCH)/" $(BUILD_DIR)/deb/DEBIAN/control && rm -f $(BUILD_DIR)/deb/DEBIAN/control.bak
	cp $(REPO_ROOT)/package/debian/conffiles $(BUILD_DIR)/deb/DEBIAN/
	cp $(REPO_ROOT)/package/debian/preinst $(BUILD_DIR)/deb/DEBIAN/
	cp $(REPO_ROOT)/package/debian/postinst $(BUILD_DIR)/deb/DEBIAN/
	cp $(REPO_ROOT)/package/debian/prerm $(BUILD_DIR)/deb/DEBIAN/
	cp $(REPO_ROOT)/package/debian/postrm $(BUILD_DIR)/deb/DEBIAN/
	chmod 0755 $(BUILD_DIR)/deb/DEBIAN/preinst $(BUILD_DIR)/deb/DEBIAN/postinst $(BUILD_DIR)/deb/DEBIAN/prerm $(BUILD_DIR)/deb/DEBIAN/postrm
	
	# Stage compiled executables (from target/release or target/debug)
	@for bin in kargus-loader kargus-obs kargus-auth kargus-pep kargus-mesh kargus-mesh-send; do \
		if [ -f $(REPO_ROOT)/target/release/$$bin ]; then \
			cp $(REPO_ROOT)/target/release/$$bin $(BUILD_DIR)/deb/usr/bin/; \
		elif [ -f $(REPO_ROOT)/target/debug/$$bin ]; then \
			cp $(REPO_ROOT)/target/debug/$$bin $(BUILD_DIR)/deb/usr/bin/; \
		else \
			echo "[-] FATAL: Required executable $$bin missing in target/release and target/debug. Refusing to package stub dummy binaries (R-15)!" >&2; \
			exit 1; \
		fi; \
		chmod 0755 $(BUILD_DIR)/deb/usr/bin/$$bin 2>/dev/null || true; \
	done
	
	# Stage C++ assess daemon
	@if [ -f $(REPO_ROOT)/services/kargus-assess/build/kargus-assess ]; then \
		cp $(REPO_ROOT)/services/kargus-assess/build/kargus-assess $(BUILD_DIR)/deb/usr/bin/; \
		chmod 0755 $(BUILD_DIR)/deb/usr/bin/kargus-assess; \
	elif [ -f $(REPO_ROOT)/target/release/kargus-assess ]; then \
		cp $(REPO_ROOT)/target/release/kargus-assess $(BUILD_DIR)/deb/usr/bin/; \
		chmod 0755 $(BUILD_DIR)/deb/usr/bin/kargus-assess; \
	elif [ -f $(REPO_ROOT)/target/debug/kargus-assess ]; then \
		cp $(REPO_ROOT)/target/debug/kargus-assess $(BUILD_DIR)/deb/usr/bin/; \
		chmod 0755 $(BUILD_DIR)/deb/usr/bin/kargus-assess; \
	else \
		echo "[-] FATAL: Required executable kargus-assess missing in build and target/debug. Refusing to package stub dummy binaries (R-15)!" >&2; \
		exit 1; \
	fi
	
	# Stage BPF bytecode (Strict fail-closed enforcement, R-15)
	@if ls $(REPO_ROOT)/kernel/bpf/src/*.bpf.o 1> /dev/null 2>&1; then \
		cp $(REPO_ROOT)/kernel/bpf/src/*.bpf.o $(BUILD_DIR)/deb/usr/lib/kargus/bpf/; \
		chmod 0644 $(BUILD_DIR)/deb/usr/lib/kargus/bpf/*.bpf.o; \
	elif ls $(REPO_ROOT)/kernel/bpf/*.bpf.o 1> /dev/null 2>&1; then \
		cp $(REPO_ROOT)/kernel/bpf/*.bpf.o $(BUILD_DIR)/deb/usr/lib/kargus/bpf/; \
		chmod 0644 $(BUILD_DIR)/deb/usr/lib/kargus/bpf/*.bpf.o; \
	else \
		echo "[-] FATAL: Required BPF bytecode (*.bpf.o) missing. Refusing to package incomplete archive (R-15)!" >&2; \
		exit 1; \
	fi
	
	# Stage Systemd units
	@cp $(REPO_ROOT)/deploy/systemd/kargus-*.service $(BUILD_DIR)/deb/usr/lib/systemd/system/ 2>/dev/null || true
	@chmod 0644 $(BUILD_DIR)/deb/usr/lib/systemd/system/*.service 2>/dev/null || true
	
	# Stage Default Configurations and Environment Files
	@echo "# K-ARGUS Master Configuration" > $(BUILD_DIR)/deb/etc/kargus/kargus.conf
	@echo "ringbuf_bytes = 4194304" >> $(BUILD_DIR)/deb/etc/kargus/kargus.conf
	@echo "log_level = info" >> $(BUILD_DIR)/deb/etc/kargus/kargus.conf
	@echo '{"policy_epoch": 1, "default_action": "SAFE_HOLD"}' > $(BUILD_DIR)/deb/etc/kargus/policy.json
	@for envfile in kargus-obs kargus-pep kargus-assess kargus-auth kargus-mesh kargus-loader; do \
		if [ -f $(REPO_ROOT)/deploy/systemd/$$envfile.env.example ]; then \
			cp $(REPO_ROOT)/deploy/systemd/$$envfile.env.example $(BUILD_DIR)/deb/etc/kargus/$$envfile.env; \
		fi; \
	done
	@chmod 0640 $(BUILD_DIR)/deb/etc/kargus/*.conf $(BUILD_DIR)/deb/etc/kargus/*.json $(BUILD_DIR)/deb/etc/kargus/*.env 2>/dev/null || true
	
	# Build Debian package archive (system dpkg-deb or fallback to hermetic build_package.py)
	@if command -v dpkg-deb >/dev/null 2>&1; then \
		dpkg-deb --build --root-owner-group $(BUILD_DIR)/deb $(DIST_DIR)/kargus_$(VERSION)_$(ARCH).deb; \
	else \
		echo "==> dpkg-deb not found; using hermetic offline package builder (ADR-0016)..."; \
		python3 $(REPO_ROOT)/tools/release/build_package.py --repo-root $(REPO_ROOT) --dist $(DIST_DIR) --arch $(ARCH) --version $(VERSION); \
	fi
	@echo "==> Successfully created $(DIST_DIR)/kargus_$(VERSION)_$(ARCH).deb"

pkg-verify:
	@echo "==> Verifying package FHS compliance and integrity..."
	python3 $(REPO_ROOT)/tools/release/verify_package.py $(DIST_DIR)/kargus_$(VERSION)_$(ARCH).deb --repo-root $(REPO_ROOT)
