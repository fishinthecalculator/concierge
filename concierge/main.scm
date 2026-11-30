;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins ocapn netlayer libp2p)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (concierge errors)
  #:use-module (concierge await)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:export (&unknown-subcommand-error
            unknown-subcommand-error?
            unknown-subcommand-error-subcommand
            get-secret
            set-secret
            remove-secret
            main))

;; Raised when asked to run a subcommand the client does not know.
(define-exception-type &unknown-subcommand-error &concierge-error
  make-unknown-subcommand-error
  unknown-subcommand-error?
  (subcommand unknown-subcommand-error-subcommand))

(define (unknown-subcommand-error subcommand)
  (make-exception
   (make-unknown-subcommand-error subcommand)
   (make-exception-with-message "Unknown subcommand")
   (make-exception-with-irritants (list subcommand))))

(define* (get-secret vat secrets-store-vow secret-name
                     #:key
                     (port (current-output-port))
                     (error-port (current-error-port)))
  "Fetch the value of SECRET-NAME from SECRETS-STORE-VOW, using VAT, and
print it to PORT.  Block until there is an answer.

Return an exit code: 0 if the secret was found, 1 if there is no secret
named SECRET-NAME, and 2 if the request failed."
  (await-request vat
                 (lambda ()
                   (<- (<- secrets-store-vow 'get secret-name) 'get))
                 (lambda (secret-value)
                   (if secret-value
                       (begin
                         (format port "Secret value: ~a\n" secret-value)
                         0)
                       (begin
                         (format error-port "No secret named ~s.\n" secret-name)
                         1)))
                 #:error-port error-port))

(define* (set-secret vat secrets-store-vow secret-name secret-value
                     #:key (error-port (current-error-port)))
  "Set SECRET-NAME to SECRET-VALUE in SECRETS-STORE-VOW, using VAT.
Block until there is an answer.

Return an exit code: 0 if the secret was set and 2 if the request
failed."
  (await-request vat
                 (lambda ()
                   (<- secrets-store-vow 'set secret-name secret-value))
                 (lambda (_) 0)
                 #:error-port error-port))

(define* (remove-secret vat secrets-store-vow secret-name
                        #:key (error-port (current-error-port)))
  "Remove SECRET-NAME from SECRETS-STORE-VOW, using VAT.  Block until
there is an answer.

Return an exit code: 0 if the secret was removed, 1 if there is no
secret named SECRET-NAME, and 2 if the request failed."
  (await-request vat
                 (lambda ()
                   (<- secrets-store-vow 'remove secret-name))
                 (lambda (removed?)
                   (if removed?
                       0
                       (begin
                         (format error-port "No secret named ~s.\n" secret-name)
                         1)))
                 #:error-port error-port))

(define (main subcommand options)
  "Run SUBCOMMAND with OPTIONS and return its exit code.  Return 2
without connecting if no daemon was given."
  (define secrets-store-sref-arg (option-ref options 'daemon))
  (if secrets-store-sref-arg
      (run-subcommand subcommand secrets-store-sref-arg options)
      (begin
        (format (current-error-port)
                "No daemon given: pass --daemon=<sturdyref>.\n")
        2)))

(define (run-subcommand subcommand secrets-store-sref-arg options)
  (define vat
    (spawn-vat))
  (define libp2p-netlayer
    (with-vat vat
      (spawn ^libp2p-netlayer)))
  (define mycapn
    (with-vat vat
      (spawn-mycapn libp2p-netlayer)))
  (define secrets-store-vow
    (with-vat vat
      (<- mycapn 'enliven (string->ocapn-id secrets-store-sref-arg))))
  (define secret-name (option-ref options '(secret)))

  (format #t "Connecting to the store on ~a, this can take a while.\n" secrets-store-sref-arg)
  (match subcommand
    ("get"
     (get-secret vat secrets-store-vow secret-name))
    ("set"
     (set-secret vat secrets-store-vow secret-name
                 (option-ref options '(value))))
    ("remove"
     (remove-secret vat secrets-store-vow secret-name))
    (_
     (raise-exception (unknown-subcommand-error subcommand)))))
