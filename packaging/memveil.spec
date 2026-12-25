# SPDX-License-Identifier: GPL-3.0-or-later
# scripts/package.py names the finished tree, its list of files and the
# version. The program is static: it requires nothing, and nothing runs
# at install time.
%global debug_package %{nil}
%global __os_install_post %{nil}

Name: memveil
Version: %{memveil_version}
Release: 1
Summary: guest-side memory sharing and I/O tracing for x86-64 Linux
License: GPL-3.0-or-later AND GPL-2.0-only
URL: https://github.com/mingulov/memveil
ExclusiveArch: x86_64
AutoReqProv: no

%description
MemVeil helps investigate which I/O paths a Linux guest uses to
share memory, how long mappings last and how much data the CPU
copies through SWIOTLB bounce buffers. Record metadata with eBPF,
replay captures offline.

Start with: sudo memveil shared. It shows what memory the host can
read. The total needs an AMD SEV or Intel TDX guest, or one that
Hyper-V isolates.
MemVeil trusts the guest kernel and cannot show what the host read.

%install
cp -a %{memveil_tree}/. %{buildroot}/

%files -f %{memveil_files}
