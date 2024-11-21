;;; SPDX-License-Identifier: GPL-3.0-or-later

(define-module (concierge)
  #:use-module (gnu packages autotools)
  #:use-module (gnu packages guile)
  #:use-module (gnu packages guile-xyz)
  #:use-module (gnu packages pkg-config)
  #:use-module (gnu packages texinfo)
  #:use-module (guix build-system gnu)
  #:use-module (guix gexp)
  #:use-module (guix git-download)
  #:use-module ((guix licenses)
                #:prefix license:)
  #:use-module (guix packages)
  #:use-module (guix utils)
  #:use-module (srfi srfi-1))

(define %source-dir
  (dirname (dirname (current-source-directory))))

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
             (let* ((compiled-dir
                     (lambda (out version)
                       (string-append
                        out
                        "/lib/guile/"
                        version
                        "/site-ccache")))
                    (uncompiled-dir
                     (lambda (out version)
                       (string-append
                        out
                        "/share/guile/site"
                        (if (string-null? version) "" "/")
                        version)))
                    (dep-path
                     (lambda (env modules path)
                       (list env
                             ":"
                             'prefix
                             (cons modules
                                   (map (lambda (input)
                                          (string-append
                                           (assoc-ref inputs input)
                                           path))
                                        ,''("guile-config"
                                            "guile-fibers"
                                            "guile-gcrypt"
                                            "guile-gnutls"
                                            "guile-goblins"))))))
                    (out (assoc-ref outputs "out"))
                    (bin (string-append out "/bin/"))
                    (site (uncompiled-dir out "")))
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
                   ,''("concierge" "concierge-daemon"))
                  #t))))))))
    (native-inputs
     (list autoconf
           automake
           pkg-config
           texinfo))
    (inputs (list guile-3.0))
    (propagated-inputs
     (list guile-config guile-goblins))
    (synopsis "")
    (description "")
    (home-page "")
    (license license:gpl3+)))

concierge.git
