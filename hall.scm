(hall-description
  (name "concierge")
  (prefix "")
  (postfix "")
  (version "0.1.0")
  (author "Giacomo Leidi")
  (email "goodoldpaul@autistici.org")
  (copyright (2024))
  (synopsis "")
  (description "")
  (home-page "")
  (license agpl3+)
  (dependencies
    (("guile-config" (config))
     ("guile-goblins" (goblins))
     ("guile-gnutls" (gnutls))))
  (skip (".envrc"
         "^\\.dir-locals\\.el$"
         "^CONTRIBUTING\\.md$"
         ".direnv"
         "NEWS" "AUTHORS" "ChangeLog" "HACKING"
         ".gitignore"
         "scripts/concierge$"
         "scripts/concierge-store$"
         ".*\\.go$"
         ".*\\.sin$"
         ".*\\.sed$"
         ".*\\.log$"
         ".*\\.trs$"
         ".*\\.header$"
         ".*\\.template$"
         "m4"
         "scripts/hall_refresh.sh"
         "scripts/releasectl"
         "Rules-quot"
         "po/Makevars"
         "po/Makefile.in.in"
         "configure.ac"))
  (features
    ((guix #f)
     (use-guix-specs-for-dependencies #t)
     (native-language-support #f)
     (licensing #t)))
  (files (libraries
           ((directory
              "concierge"
              ((directory
                 "store"
                 ((scheme-file "main")
                  (scheme-file "config")
                  (scheme-file "netlayers")
                  (scheme-file "intro-server")))
               (directory "main" ((scheme-file "errors")))
               (directory "cli"
                          ((scheme-file "errors")
                           (scheme-file "exec")
                           (scheme-file "operations")
                           (scheme-file "store-file")))
               (directory "client" ((scheme-file "errors")))
               (directory "netlayer" ((scheme-file "iroh")))
               (directory "crypto" ((scheme-file "hpke")))
               (directory "sealing-scheme" ((scheme-file "hpke")))
               (directory "recipients" ((scheme-file "ssh")))
               (scheme-file "crypto-sealers")
               (scheme-file "sealing-scheme")
               (scheme-file "recipients")
               (scheme-file "identity")
               (scheme-file "errors")
               (scheme-file "client")
               (scheme-file "main")
               (scheme-file "actors")
               (scheme-file "await")
               (scheme-file "utils")
               (scheme-file "config-file")
               (scheme-file "unix-domain-socket")
               (scheme-file "config")
               (scheme-file "hconfig")
               (hall-file "hconfig.scm.hall")))))
         (tests ((directory
                   "tests"
                   ((scheme-file "store")
                    (scheme-file "end-to-end")
                    (scheme-file "grants")
                    (scheme-file "client")
                    (scheme-file "config-file")
                    (scheme-file "store-file")
                    (scheme-file "crypto-sealers")
                    (scheme-file "identity")
                    (scheme-file "recipients")
                    (directory "recipients" ((scheme-file "ssh")))))))
         (programs
           ((directory
              "scripts"
              ((in-file "concierge-store")
               (in-file "concierge")))))
         (documentation
           ((org-file "README")
            (symlink "README" "README.org")
            (text-file "COPYING")
            (directory "LICENSES" ((text-file "Apache-2.0.txt")))
            (directory "doc" ((texi-file "concierge")))))
         (infrastructure
           ((scheme-file "hall")
            (text-file ".guix-channel")
            (text-file ".guix-authorizations")
            (scheme-file "manifest")
            (symlink
              "guix.scm"
              ".guix/modules/concierge.scm")
            (directory
              ".guix"
              ((directory
                 "modules"
                 ((scheme-file "concierge-container")
                  (scheme-file "concierge-services")
                  (scheme-file "concierge")))
               (scheme-file "system-test")
               (unknown-type "news.txt")))
            (directory
              "tests"
              ((scheme-file "actors") (scheme-file "utils")))
            (directory
              "build-aux"
              ((scheme-file "test-driver")))
            (autoconf-file "configure")
            (automake-file "Makefile")
            (in-file "pre-inst-env")))))
