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
  (license gpl3+)
  (dependencies
    `(("guile-config" (config) ,guile-config)
      ("guile-goblins" (goblins) ,guile-goblins)))
  (skip (".envrc"
         ".direnv"
         ".gitignore"
         "scripts/concierge$"
         "scripts/concierge-daemon$"
         ".*\\.go$"))
  (features
    ((guix #f)
     (use-guix-specs-for-dependencies #f)
     (native-language-support #f)
     (licensing #t)))
  (files (libraries
           ((directory
              "concierge"
              ((directory
                 "daemon"
                 ((scheme-file "main") (scheme-file "config")))
               (scheme-file "main")
               (scheme-file "actors")
               (scheme-file "config")
               (scheme-file "hconfig")
               (hall-file "hconfig.scm.hall")))))
         (tests ())
         (programs
           ((directory
              "scripts"
              ((in-file "concierge-daemon")
               (in-file "concierge")))))
         (documentation
           ((org-file "README")
            (symlink "README" "README.org")
            (text-file "HACKING")
            (text-file "COPYING")
            (directory "doc" ((texi-file "concierge")))
            (text-file "NEWS")
            (text-file "AUTHORS")
            (text-file "ChangeLog")))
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
                  (scheme-file "concierge")))
               (unknown-type "news.txt")))
            (directory
              "build-aux"
              ((scheme-file "test-driver")))
            (autoconf-file "configure")
            (automake-file "Makefile")
            (in-file "pre-inst-env")))))
