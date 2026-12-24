;;; SPDX-License-Identifier: AGPL-3.0-or-later

(define-module (concierge)
  #:use-module (gnu packages autotools)
  #:use-module (gnu packages guile)
  #:use-module (gnu packages guile-xyz)
  #:use-module (gnu packages pkg-config)
  #:use-module (gnu packages texinfo)
  #:use-module (gnu packages tls)
  #:use-module (guix build-system gnu)
  #:use-module (guix gexp)
  #:use-module (guix git-download)
  #:use-module ((guix licenses)
                #:prefix license:)
  #:use-module (guix packages)
  #:use-module (guix utils)
  #:use-module (guix-guile-iroh)
  #:use-module (guix-lib-guix-records)
  #:use-module (srfi srfi-1))

(define %source-dir
  (dirname (dirname (current-source-directory))))

;; guile-iroh with secret key generation and close bindings, from
;; https://codeberg.org/fishinthecalculator/guile-iroh/pulls/1.
(define guile-iroh/pull-1
  (let ((commit "70a8cbe2ab43a60d52ff9e3161edbfeada624299")
        (revision "1"))
    (package
      (inherit guile-iroh)
      (version (git-version "0.2.0" revision commit))
      (source
       (origin
         (method git-fetch)
         (uri (git-reference
               (url "https://codeberg.org/fishinthecalculator/guile-iroh.git")
               (commit commit)))
         (file-name (git-file-name "guile-iroh" version))
         (sha256
          (base32 "0zyjj726513jnxq59fjc4lmmfilzccxxrvvhwjxj9cm2kmhdxww6")))))))

;; From https://guix.gnu.org/en/blog/2023/from-development-environments-to-continuous-integrationthe-ultimate-guide-to-software-development-with-guix/
(define vcs-file?
  ;; Return true if the given file is under version control.
  (or (git-predicate %source-dir)
      (const #t)))                                ;not in a Git checkout

(define-public concierge.git
  (package
   (name "concierge.git")
   (version "0.1.0")
   (source
    (local-file "../.." "concierge-checkout"
                #:recursive? #t
                #:select? vcs-file?))

   (build-system gnu-build-system)
   (arguments
    `(#:modules
      ((ice-9 match)
       (ice-9 ftw)
       ,@%default-gnu-imported-modules)
      #:phases
      (modify-phases
       %standard-phases
       (add-after
        'install
        'hall-wrap-binaries
        (lambda* (#:key inputs outputs #:allow-other-keys)
          (define (compiled-dir out version)
            (string-append
             out
             "/lib/guile/"
             version
             "/site-ccache"))
          (define (uncompiled-dir out version)
            (string-append
             out
             "/share/guile/site"
             (if (string-null? version) "" "/")
             version))
          (define (dep-path env modules path)
            (list env
                  ":"
                  'prefix
                  ;; Every input with Guile modules, including
                  ;; the transitive propagated ones.
                  (cons modules
                        (search-path-as-list
                         (list (string-drop path 1))
                         (map cdr inputs)))))
          (define out (assoc-ref outputs "out"))
          (define bin (string-append out "/bin/"))
          (define site (uncompiled-dir out ""))
          (match (scandir site)
            (("." ".." version)
             (for-each
              (lambda (file)
                (wrap-program
                 (string-append bin file)
                 (dep-path
                  "GUILE_LOAD_PATH"
                  (uncompiled-dir out version)
                  (uncompiled-dir "" version))
                 (dep-path
                  "GUILE_LOAD_COMPILED_PATH"
                  (compiled-dir out version)
                  (compiled-dir "" version))))
              ,''("concierge" "concierge-store")))))))))
   (native-inputs
    (list autoconf
          automake
          pkg-config
          texinfo))
   (inputs (list guile-3.0-latest))
   (propagated-inputs
    (list guile-config guile-gnutls guile-goblins guile-iroh/pull-1
          guix-lib-guix-records.git))
   (synopsis "Secrets store built on Spritely Goblins")
   (description "Concierge is a secrets store built on Spritely Goblins.  The
@command{concierge-store} program keeps secrets in persistent actors, and
the @command{concierge} client gets, sets, lists, and removes them remotely
over OCapN.")
   (home-page "https://codeberg.org/fishinthecalculator/concierge")
   ;; The crypto sealers (concierge/crypto-sealers.scm and
   ;; concierge/crypto/hpke.scm) are Apache-2.0, like Goblins, so that
   ;; they can move upstream into Goblins.  Everything else is AGPL.
   (license (list license:agpl3+ license:asl2.0))))

concierge.git
