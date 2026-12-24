#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright © 2026 SUSE LLC

set -eux

rm -rfv build-aux/ Makefile.am configure.ac pre-inst-env.in

# hall clean -x
hall build -xf

# Cleanup unused hall artifacts
rm -fr HACKING guix.scm ChangeLog AUTHORS NEWS INSTALL

# Restore some files somehome hall does not recognize.
git checkout -- guix.scm

# Fix configure.ac: hall defaults to gnu but we are foreign
sed -E -i 's/^(AM_INIT_AUTOMAKE\(\[.*) gnu (.*\]\))$/\1 foreign \2/' configure.ac

# Hall knows no rule to install the manual as HTML.
cat >> Makefile.am <<'MAKEFILE'

# 'make install' only installs the manual as Info: install it as HTML too.
install-data-local: install-html
MAKEFILE

exit 0
