#
# spec file for package guile-iroh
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


Name:           guile-iroh
Version:        0.2.0
Release:        0
Summary:        Guile bindings for iroh
License:        GPL-3.0-or-later
Group:          Development/Libraries/Other
URL:            https://codeberg.org/fishinthecalculator/guile-iroh
Source0:        %{url}/archive/%{version}.tar.gz#/%{name}-%{version}.tar.gz
BuildRequires:  autoconf
BuildRequires:  automake
BuildRequires:  makeinfo
BuildRequires:  make
BuildRequires:  pkgconfig
BuildRequires:  pkgconfig(guile-3.0)
BuildRequires:  pkgconfig(iroh_c_ffi)
Requires:       guile >= 3.0
# libiroh_c_ffi.so is dlopened at run time, so rpm can't find this
# dependency itself
%if 0%{?__isa_bits} == 64
Requires:       libiroh_c_ffi.so()(64bit)
%else
Requires:       libiroh_c_ffi.so
%endif

# Only Guile modules and compiled .go files, nothing to debug
%define debug_package %{nil}

%description
guile-iroh provides Guile bindings for iroh, a library that dials
peers by public key and connects them over QUIC, with hole punching
and relay fallback.  It is built on iroh-c-ffi.

%prep
%autosetup -n %{name}

%build
autoreconf -fiv
%configure
# Sequential build for reproducible .go files (boo#1102408)
make GUILE_AUTO_COMPILE=0

%install
%make_install
rm -f %{buildroot}%{_infodir}/dir
# Makefile.am lists the API fragments in info_TEXINFOS, so 0.2.0 also
# installs them as standalone manuals; they are @included in guile-iroh.info
rm %{buildroot}%{_infodir}/{address,connection,endpoint}.info

%check
# Upstream 0.2.0 ships no tests: check that the modules load, which
# dlopens libiroh_c_ffi
./pre-inst-env guile --no-auto-compile -c '(use-modules (iroh))'

%files
%license COPYING
%doc README.md
%dir %{_datadir}/guile/site/3.0
%{_datadir}/guile/site/3.0/iroh.scm
%{_datadir}/guile/site/3.0/iroh/
%dir %{_libdir}/guile/3.0/site-ccache
%{_libdir}/guile/3.0/site-ccache/iroh.go
%{_libdir}/guile/3.0/site-ccache/iroh/
%{_infodir}/guile-iroh.info%{?ext_info}

%changelog
