bin_SCRIPTS = scripts/concierge-store \
              scripts/concierge

nodist_noinst_SCRIPTS = pre-inst-env

GOBJECTS = $(SOURCES:%.scm=%.go)

moddir=$(prefix)/share/guile/site/$(GUILE_EFFECTIVE_VERSION)
godir=$(libdir)/guile/$(GUILE_EFFECTIVE_VERSION)/site-ccache
ccachedir=$(libdir)/guile/$(GUILE_EFFECTIVE_VERSION)/site-ccache

nobase_dist_mod_DATA = $(SOURCES) $(NOCOMP_SOURCES)
nobase_go_DATA = $(GOBJECTS)

# Make sure source files are installed first, so that the mtime of
# installed compiled files is greater than that of installed source
# files.  See
# <http://lists.gnu.org/archive/html/guile-devel/2010-07/msg00125.html>
# for details.
guile_install_go_files = install-nobase_goDATA
$(guile_install_go_files): install-nobase_dist_modDATA

GUILE_WARNINGS = -Wunbound-variable -Warity-mismatch -Wformat
SUFFIXES = .scm .go
.scm.go:
	$(AM_V_GEN)$(top_builddir)/pre-inst-env $(GUILE_TOOLS) compile $(GUILE_TARGET) $(GUILE_WARNINGS) -o "$@" "$<"

SOURCES = concierge/store/main.scm \
          concierge/store/config.scm \
          concierge/store/netlayers.scm \
          concierge/store/intro-server.scm \
          concierge/main/errors.scm \
          concierge/cli/errors.scm \
          concierge/cli/exec.scm \
          concierge/cli/operations.scm \
          concierge/cli/store-file.scm \
          concierge/client/errors.scm \
          concierge/netlayer/iroh.scm \
          concierge/crypto/hpke.scm \
          concierge/sealing-scheme/hpke.scm \
          concierge/recipients/ssh.scm \
          concierge/crypto-sealers.scm \
          concierge/sealing-scheme.scm \
          concierge/recipients.scm \
          concierge/identity.scm \
          concierge/errors.scm \
          concierge/client.scm \
          concierge/main.scm \
          concierge/actors.scm \
          concierge/await.scm \
          concierge/utils.scm \
          concierge/config-file.scm \
          concierge/unix-domain-socket.scm \
          concierge/config.scm \
          concierge/hconfig.scm

TESTS = tests/store.scm \
        tests/end-to-end.scm \
        tests/grants.scm \
        tests/client.scm \
        tests/config-file.scm \
        tests/store-file.scm \
        tests/crypto-sealers.scm \
        tests/identity.scm \
        tests/recipients.scm \
        tests/recipients/ssh.scm

TEST_EXTENSIONS = .scm
SCM_LOG_DRIVER =                                \
  $(top_builddir)/pre-inst-env                  \
  $(GUILE) --no-auto-compile -e main            \
      $(top_srcdir)/build-aux/test-driver.scm

# Tell 'build-aux/test-driver.scm' to display only source file names,
# not indivdual test names.
AM_SCM_LOG_DRIVER_FLAGS = --brief=yes

AM_SCM_LOG_FLAGS = --no-auto-compile -L "$(top_srcdir)"

AM_TESTS_ENVIRONMENT = abs_top_srcdir="$(abs_top_srcdir)"

info_TEXINFOS = doc/concierge.texi

EXTRA_DIST = README.org \
             README \
             COPYING \
             LICENSES/Apache-2.0.txt \
             hall.scm \
             .guix-channel \
             .guix-authorizations \
             manifest.scm \
             guix.scm \
             .guix/modules/concierge-container.scm \
             .guix/modules/concierge-services.scm \
             .guix/modules/concierge.scm \
             .guix/system-test.scm \
             .guix/news.txt \
             tests/actors.scm \
             tests/utils.scm \
             build-aux/test-driver.scm \
             configure.ac \
             Makefile.am \
             pre-inst-env.in \
             build-aux/test-driver.scm \
             $(TESTS)

ACLOCAL_AMFLAGS = -I m4

AM_DISTCHECK_DVI_TARGET = info # Disable DVI as part of distcheck

clean-go:
	-$(RM) $(GOBJECTS)
.PHONY: clean-go

CLEANFILES =					\
  $(BUILT_SOURCES)				\
  $(GOBJECTS)					\
  $(TESTS:tests/%.scm=%.log)

# 'make install' only installs the manual as Info: install it as HTML too.
install-data-local: install-html
