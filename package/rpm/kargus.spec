# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

Name:           kargus
Version:        0.1.0
Release:        1%{?dist}
Summary:        K-ARGUS Zero-Trust In-Kernel Security Engine
License:        GPL-2.0-only OR BSD-2-Clause
URL:            https://github.com/malikarpit/kargus
Source0:        kargus-%{version}.tar.gz

BuildRequires:  systemd-rpm-macros
Requires:       systemd >= 245
Requires:       elfutils-libelf
Requires:       zstd

%description
K-ARGUS is an enterprise-grade, in-kernel zero-trust distributed security
architecture incorporating eBPF LSM interception, declarative DAG state
reconstruction, and cryptographic capability-bounded authorization.

%prep
%setup -q

%build
# Pre-compiled hermetic build artifacts packaged by release pipeline

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}%{_bindir}
mkdir -p %{buildroot}%{_prefix}/lib/kargus/bpf
mkdir -p %{buildroot}%{_unitdir}
mkdir -p %{buildroot}%{_sysconfdir}/kargus/keys
mkdir -p %{buildroot}%{_sharedstatedir}/kargus/audit
mkdir -p %{buildroot}%{_sharedstatedir}/kargus/state
mkdir -p %{buildroot}%{_sharedstatedir}/kargus/kargus-mesh

# Install Executables
install -m 0755 bin/kargus-loader %{buildroot}%{_bindir}/kargus-loader
install -m 0755 bin/kargus-obs %{buildroot}%{_bindir}/kargus-obs
install -m 0755 bin/kargus-assess %{buildroot}%{_bindir}/kargus-assess
install -m 0755 bin/kargus-auth %{buildroot}%{_bindir}/kargus-auth
install -m 0755 bin/kargus-pep %{buildroot}%{_bindir}/kargus-pep
install -m 0755 bin/kargus-mesh %{buildroot}%{_bindir}/kargus-mesh
install -m 0755 bin/kargus-mesh-send %{buildroot}%{_bindir}/kargus-mesh-send

# Install BPF Bytecode
install -m 0644 bpf/*.bpf.o %{buildroot}%{_prefix}/lib/kargus/bpf/

# Install Systemd Units
install -m 0644 systemd/*.service %{buildroot}%{_unitdir}/

# Install Configuration Templates & Environment Files
install -m 0640 config/kargus.conf %{buildroot}%{_sysconfdir}/kargus/kargus.conf
install -m 0640 config/policy.json %{buildroot}%{_sysconfdir}/kargus/policy.json
for envfile in obs pep assess auth mesh loader; do
    if [ -f systemd/kargus-${envfile}.env.example ]; then
        install -m 0640 systemd/kargus-${envfile}.env.example %{buildroot}%{_sysconfdir}/kargus/kargus-${envfile}.env
    elif [ -f deploy/systemd/kargus-${envfile}.env.example ]; then
        install -m 0640 deploy/systemd/kargus-${envfile}.env.example %{buildroot}%{_sysconfdir}/kargus/kargus-${envfile}.env
    fi
done

%pre
# Pre-install sanity check: evaluate kernel admission gate (ADR-0010)
KERNEL_MAJOR=$(uname -r | cut -d. -f1)
KERNEL_MINOR=$(uname -r | cut -d. -f2)
if [ "$KERNEL_MAJOR" -lt 5 ] || { [ "$KERNEL_MAJOR" -eq 5 ] && [ "$KERNEL_MINOR" -lt 15 ]; }; then
    echo "[!] ERROR: K-ARGUS requires Linux kernel >= 5.15 LTS." >&2
    exit 1
fi
if [ ! -f "/sys/fs/cgroup/cgroup.controllers" ]; then
    echo "[!] ERROR: K-ARGUS requires cgroups v2 unified hierarchy." >&2
    exit 1
fi

%post
# Provision group and users
getent group kargus >/dev/null || groupadd -r kargus
for u in _kargus-obs _kargus-assess _kargus-auth _kargus-pep _kargus-mesh; do
    id "$u" >/dev/null 2>&1 || useradd -r -g kargus -s /sbin/nologin -d / -c "K-ARGUS Service Account" "$u"
done

# Compatibility symlinks (/usr/local/bin -> %{_bindir}) (R-15)
mkdir -p /usr/local/bin
for b in kargus-loader kargus-obs kargus-assess kargus-auth kargus-pep kargus-mesh kargus-mesh-send; do
    ln -sf %{_bindir}/$b /usr/local/bin/$b
done

%systemd_post kargus-loader.service kargus-obs.service kargus-assess.service kargus-auth.service kargus-pep.service kargus-mesh.service

%preun
%systemd_preun kargus-loader.service kargus-obs.service kargus-assess.service kargus-auth.service kargus-pep.service kargus-mesh.service
rm -f /run/kargus/*.sock 2>/dev/null || true

%postun
%systemd_postun_with_restart kargus-loader.service kargus-obs.service kargus-assess.service kargus-auth.service kargus-pep.service kargus-mesh.service

%files
%{_bindir}/kargus-loader
%{_bindir}/kargus-obs
%{_bindir}/kargus-assess
%{_bindir}/kargus-auth
%{_bindir}/kargus-pep
%{_bindir}/kargus-mesh
%{_bindir}/kargus-mesh-send
%{_prefix}/lib/kargus/bpf/*.bpf.o
%{_unitdir}/kargus-*.service
%dir %attr(0750, root, kargus) %{_sysconfdir}/kargus
%dir %attr(0700, root, root) %{_sysconfdir}/kargus/keys
%config(noreplace) %attr(0640, root, kargus) %{_sysconfdir}/kargus/kargus.conf
%config(noreplace) %attr(0640, root, kargus) %{_sysconfdir}/kargus/policy.json
%config(noreplace) %attr(0640, root, kargus) %{_sysconfdir}/kargus/kargus-*.env
%dir %attr(0750, root, kargus) %{_sharedstatedir}/kargus
%dir %attr(0750, _kargus-pep, kargus) %{_sharedstatedir}/kargus/audit
%dir %attr(0750, _kargus-assess, kargus) %{_sharedstatedir}/kargus/state
%dir %attr(0700, _kargus-mesh, kargus) %{_sharedstatedir}/kargus/kargus-mesh

%changelog
* Sun Oct 11 2026 Arpit <malikarpit40@gmail.com> - 0.1.0-1
- Initial release of K-ARGUS Zero-Trust Kernel Invariant Security Engine.
