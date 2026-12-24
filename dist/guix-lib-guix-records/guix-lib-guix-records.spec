#
# spec file for package guix-lib-guix-records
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


Name:           guix-lib-guix-records
Version:        1.5.0+git20260622.e77ee9c
Release:        0
Summary:        Declarative records for Guile, from Guix
License:        GPL-3.0-or-later
Group:          Development/Libraries/Other
URL:            https://codeberg.org/fishinthecalculator/guix-records
# Upstream publishes no tags or release tarballs; generated from git by _service
Source0:        %{name}-%{version}.tar.gz
BuildRequires:  autoconf
BuildRequires:  automake
# build-aux/test-driver.scm needs the SRFI-64 of Guile 3.0.10 or later
BuildRequires:  guile-devel >= 3.0.10
BuildRequires:  make
BuildRequires:  pkgconfig
Requires:       guile >= 3.0

%description
guix-lib-guix-records packages the (guix-lib guix records) module, the
declarative record system of GNU Guix, as a standalone Guile library.  It
provides define-record-type*, an extension of SRFI-9 records with named
field initializers, default values, thunked, delayed, innate, and sanitized
fields, and a functional (inherit ...) copy form, so that Guile programs can
use it without depending on all of Guix.

%prep
%autosetup

%build
autoreconf -vif
%configure
# sequential build for reproducible .go files (boo#1102408)
make

%install
%make_install

%check
make check

%files
%license COPYING
%doc AUTHORS NEWS README.md
%dir %{_datadir}/guile/site/3.0
%dir %{_datadir}/guile/site/3.0/guix-lib
%dir %{_datadir}/guile/site/3.0/guix-lib/guix
%{_datadir}/guile/site/3.0/guix-lib/guix/records.scm
%dir %{_libdir}/guile/3.0/site-ccache
%dir %{_libdir}/guile/3.0/site-ccache/guix-lib
%dir %{_libdir}/guile/3.0/site-ccache/guix-lib/guix
%{_libdir}/guile/3.0/site-ccache/guix-lib/guix/records.go

%changelog
