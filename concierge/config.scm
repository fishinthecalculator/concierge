;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge config)
  #:use-module (config)
  #:use-module (config api)
  #:use-module (config licenses)
  #:use-module (config parser sexp)
  #:use-module (concierge hconfig)
  #:use-module (concierge main)
  #:use-module (concierge utils)
  #:use-module (srfi srfi-1)
  #:use-module (ice-9 match)
  #:export (%configuration
            parse-options))

(define %configuration
  (configuration
   (name 'concierge)
   (synopsis "The root configuration for concierge.")
   (keywords
    (list
     (setting
      (name 'daemon)
      ;; An empty --daemon counts as no daemon at all.
      (handler (match-lambda
                 ("" #f)
                 (value value)))
      ;; guile-config also runs the test on the #f default.
      (test (lambda (value) (or (not value) (string? value))))
      (example "ocapn://QmaF3aMLKJwLMNjiiKTiCiSG7zo4QVBYY4QhnuWR3bXvy9.libp2p/s/zu-WX43PsmLLSm4UFC7koQkfo9415nP1wRji6Ot8ukw")
      (default #f)
      (synopsis "The URL for the daemon component.")
      (description "The sturdyref to the daemon actor codified as an OCAPN URL."))
     (setting
      (name 'timeout)
      (handler (lambda (value)
                 (or (string->number value) value)))
      (test (lambda (value)
              (and (real? value) (positive? value) (finite? value))))
      (example "60")
      (default %default-timeout)
      (synopsis "Seconds to wait for the store.")
      (description "How many seconds to wait for the connection to the store and the answer to the request, together, before giving up."))))
   (subcommands
    (list
     (configuration
      (name 'get)
      (wanted '((keywords . (daemon timeout))))
      (arguments
       (list
        (argument
         (name 'secret) (test string?) (handler identity)
         (example "keycloak"))))
      (synopsis "Configuration for the get sub-command."))
     (configuration
      (name 'set)
      (wanted '((keywords . (daemon timeout))))
      (arguments
       (list
        (argument
         (name 'secret) (test valid-secret-name?) (handler identity)
         (example "keycloak"))
        (argument
         (name 'value) (test string?) (handler identity)
         (example "keycloak-secret"))))
      (synopsis "Configuration for the set sub-command."))
     (configuration
      (name 'remove)
      (wanted '((keywords . (daemon timeout))))
      (arguments
       (list
        (argument
         (name 'secret) (test string?) (handler identity)
         (example "keycloak"))))
      (synopsis "Configuration for the remove sub-command."))
     (configuration
      (name 'list)
      (wanted '((keywords . (daemon timeout))))
      (synopsis "Configuration for the list sub-command."))))
   (parser sexp-parser)
   (copyright %copyright)
   (version %version)
   (license %license)
   (author %author)))

(define (parse-options options)
  (define command (full-command options))
  (match command
   (("concierge")
    (emit-help options))
   (_
    (main (second command) options))))
