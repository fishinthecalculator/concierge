;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>

(define-module (concierge daemon config)
  #:use-module (config)
  #:use-module (config api)
  #:use-module (config licenses)
  #:use-module (config parser sexp)
  #:use-module (ice-9 match)
  #:use-module (concierge hconfig)
  #:use-module (concierge daemon main)
  #:export (%configuration
            parse-options))

(define %configuration
  (configuration
   (name 'concierge-daemon)
   (synopsis "The root configuration for concierge-daemon.")
   (subcommands
    (list
     (configuration
      (name 'host)
      (synopsis "Configuration for the host sub-command."))))
   (parser sexp-parser)
   (copyright %copyright)
   (version %version)
   (license %license)
   (author %author)))

(define (parse-options options)
  (match (full-command options)
   (("concierge-daemon")
    (emit-help options))
   (("concierge-daemon" "host")
    (main))))
