;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>

(define-module (concierge config)
  #:use-module (config)
  #:use-module (config api)
  #:use-module (config licenses)
  #:use-module (config parser sexp)
  #:use-module (ice-9 match)
  #:use-module (concierge hconfig)
  #:export (%configuration
            parse-options))

(define %configuration
  (configuration
   (name 'concierge)
   (synopsis "The root configuration for concierge.")
   (subcommands
    (list
     (configuration
      (name 'get)
      (synopsis "Configuration for the get sub-command."))
     (configuration
      (name 'set)
      (synopsis "Configuration for the set sub-command."))))
   (parser sexp-parser)
   (copyright %copyright)
   (version %version)
   (license %license)
   (author %author)))

(define (parse-options options)
  (match (full-command options)
   (("concierge")
    (emit-help options))
   (("concierge" "set")
    (display "Set\n"))
   (("concierge" "get")
    (display "Get\n"))))
