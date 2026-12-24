#
# spec file for package concierge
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


Name:           concierge
Version:        0.1.0
Release:        0
Summary:        Secrets store built on Spritely Goblins
License:        AGPL-3.0-or-later AND GFDL-1.3-or-later
Group:          Productivity/Security
URL:            https://codeberg.org/fishinthecalculator/concierge
Source0:        %{name}-%{version}.tar.xz
BuildRequires:  autoconf
BuildRequires:  automake
BuildRequires:  guile-config
BuildRequires:  guile-fibers
BuildRequires:  guile-gnutls
BuildRequires:  guile-goblins
BuildRequires:  guile-iroh
BuildRequires:  guix-lib-guix-records
BuildRequires:  makeinfo
BuildRequires:  pkgconfig
BuildRequires:  pkgconfig(guile-3.0)
Requires:       guile >= 3.0
Requires:       guile-config
Requires:       guile-fibers
Requires:       guile-gnutls
Requires:       guile-goblins
Requires:       guile-iroh
Requires:       guix-lib-guix-records
# C.UTF-8, the locale the concierge scripts always use
Requires:       glibc-locale-base

# Only Guile modules and compiled .go files, nothing to debug
%define debug_package %{nil}

%description
Concierge is a secrets store built on Spritely Goblins. The
concierge-store program keeps secrets in persistent actors, and the
concierge client gets, sets, lists, and removes them remotely over
OCapN.

%prep
%autosetup -p1

%build
autoreconf -fiv
%configure
# Sequential build for reproducible .go files (boo#1102408)
make GUILE_AUTO_COMPILE=0

%install
%make_install
rm -f %{buildroot}%{_infodir}/dir
# Ship the HTML manual with %%doc, in the distribution's documentation
# directory
rm -r %{buildroot}%{_datadir}/doc/%{name}/concierge.html

%check
make GUILE_AUTO_COMPILE=0 check

%files
%license COPYING
%doc README.org doc/concierge.html
%{_bindir}/concierge
%{_bindir}/concierge-store
%{_datadir}/guile/site/3.0/concierge/
%{_libdir}/guile/3.0/site-ccache/concierge/
%{_infodir}/concierge.info%{?ext_info}

%changelog
