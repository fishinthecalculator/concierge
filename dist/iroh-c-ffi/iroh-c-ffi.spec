#
# spec file for package iroh-c-ffi
#
# Copyright (c) 2026 SUSE LLC
#
# All modifications and additions to the file contributed by third parties
# remain the property of their copyright owners, unless otherwise agreed
# upon. The license for this file, and modifications and additions to the
# file, is the same license as for the pristine package itself (unless the
# license for the pristine package is not an Open Source License, in which
# case the license is the MIT License). An "Open Source License" is a
# license that conforms to the Open Source Definition (Version 1.9)
# published by the Open Source Initiative.

# Please submit bugfixes or comments via https://bugs.opensuse.org/
#


# Upstream links the cdylib without a SONAME. Give it one equal to its
# unversioned file name, so linked programs get dependency information.
%define libname libiroh_c_ffi
%{expand:%%global build_rustflags %{build_rustflags} -C link-arg=-Wl,-soname,%{libname}.so}
Name:           iroh-c-ffi
Version:        0.101.0
Release:        0
Summary:        C API of the iroh peer-to-peer networking library
License:        Apache-2.0 OR MIT
Group:          Development/Libraries/C and C++
URL:            https://github.com/n0-computer/iroh-c-ffi
Source0:        %{name}-%{version}.tar.gz
Source1:        vendor.tar.zst
BuildRequires:  cargo-packaging
BuildRequires:  nasm
ExclusiveArch:  %{rust_tier1_arches}

%description
iroh is a peer-to-peer networking library that dials peers by public key
and establishes direct QUIC connections, falling back to relays. This
package provides its official C foreign function interface.

%package -n %{libname}
Summary:        C API of the iroh peer-to-peer networking library
Group:          System/Libraries

%description -n %{libname}
iroh is a peer-to-peer networking library that dials peers by public key
and establishes direct QUIC connections, falling back to relays. This
package contains libiroh_c_ffi, its official C foreign function interface.

%package devel
Summary:        Development files for the iroh C API
Group:          Development/Libraries/C and C++
Requires:       %{libname} = %{version}

%description devel
This package contains the C header and the pkg-config file needed to build
programs against libiroh_c_ffi, the C API of the iroh peer-to-peer
networking library.

%prep
%autosetup -a1

%build
%{cargo_build} --lib

%install
install -D -m0755 target/release/%{libname}.so %{buildroot}%{_libdir}/%{libname}.so
install -D -m0644 irohnet.h %{buildroot}%{_includedir}/irohnet.h
mkdir -p %{buildroot}%{_libdir}/pkgconfig
cat > %{buildroot}%{_libdir}/pkgconfig/iroh_c_ffi.pc <<PC
prefix=%{_prefix}
libdir=%{_libdir}
includedir=%{_includedir}

Name: iroh_c_ffi
Description: C API of the iroh peer-to-peer networking library
Version: %{version}
Libs: -L\${libdir} -liroh_c_ffi
Cflags: -I\${includedir}
PC

%check
# The skipped tests open iroh endpoints and need network access.
%{cargo_test} --release --lib -- \
  --skip stream_uni_a_b --skip stream_uni_b_a --skip datagram \
  --skip stream_bi --skip test_two_connections

%ldconfig_scriptlets -n %{libname}

%files -n %{libname}
%license LICENSE-APACHE LICENSE-MIT
%doc README.md
# The SONAME is the unversioned file name, so the runtime library needs it.
%{_libdir}/%{libname}.so

%files devel
%license LICENSE-APACHE LICENSE-MIT
%{_includedir}/irohnet.h
%{_libdir}/pkgconfig/iroh_c_ffi.pc

%changelog
