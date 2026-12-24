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
      (name 'store)
      ;; An empty --store counts as no store at all.
      (handler (match-lambda
                 ("" #f)
                 (value value)))
      ;; guile-config also runs the test on the #f default.
      (test (lambda (value) (or (not value) (string? value))))
      (example "ocapn://ee9da4d450d0a4f4428215dd266014804958dbfca7873abbfacaad3b14f48fb2.iroh/s/0Gw1T0I4y5_kp5UxnGL1I6i82apOOMNctA4Xobo1dj8?relay=https%3A%2F%2Feuc1-1.relay.n0.iroh.link.%2F")
      (default #f)
      (synopsis "The sturdyref of the secrets store.")
      (description "The sturdyref of the secrets store, as an OCapN URL."))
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
      (wanted '((keywords . (store timeout))))
      (arguments
       (list
        (argument
         (name 'secret) (test string?) (handler string-normalize-nfc)
         (example "keycloak"))))
      (synopsis "Configuration for the get sub-command."))
     (configuration
      (name 'set)
      (wanted '((keywords . (store timeout))))
      (keywords
       (list
        (setting
         (name 'file)
         (test (lambda (value) (or (not value) (string? value))))
         (example "/path/to/keycloak-secret")
         (default #f)
         (synopsis "Read the value from FILE instead of stdin.")
         (description "The file holding the value of the secret.  Its bytes are stored exactly, including any trailing newline.  Without this option, the value is read from stdin."))))
      (arguments
       (list
        (argument
         (name 'secret) (test valid-secret-name?) (handler string-normalize-nfc)
         (example "keycloak"))))
      (synopsis "Configuration for the set sub-command."))
     (configuration
      (name 'remove)
      (wanted '((keywords . (store timeout))))
      (arguments
       (list
        (argument
         (name 'secret) (test string?) (handler string-normalize-nfc)
         (example "keycloak"))))
      (synopsis "Configuration for the remove sub-command."))
     (configuration
      (name 'list)
      (wanted '((keywords . (store timeout))))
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
