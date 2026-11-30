;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>

(define-module (concierge main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins ocapn netlayer libp2p)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (fibers conditions)
  #:use-module (ice-9 match)
  #:export (get-secret
            main))

(define* (get-secret vat secrets-store-vow secret-name
                     #:key
                     (port (current-output-port))
                     (error-port (current-error-port)))
  "Fetch the value of SECRET-NAME from SECRETS-STORE-VOW, using VAT, and
print it to PORT.  Block until there is an answer.

Return an exit code: 0 if the secret was found, 1 if there is no secret
named SECRET-NAME, and 2 if the request failed."
  (define done (make-condition))
  (define code 2)
  (with-vat vat
    (on (<- (<- secrets-store-vow 'get secret-name) 'get)
        (lambda (secret-value)
          (if secret-value
              (begin
                (format port "Secret value: ~a\n" secret-value)
                (set! code 0))
              (begin
                (format error-port "No secret named ~s.\n" secret-name)
                (set! code 1))))
        #:catch
        (lambda (err)
          (format error-port "Request failed: ~a\n" err)
          (set! code 2))
        #:finally
        (lambda ()
          (signal-condition! done))))
  (wait done)
  code)

(define (set secrets-store-vow stop-condition options)
  (define secret-name (option-ref options '(secret)))
  (define secret-value (option-ref options '(value)))
  (on (<- secrets-store-vow 'set secret-name secret-value)
      (lambda args
        (format #t "args: ~a\n" args)
        (signal-condition! stop-condition))))

(define (main subcommand options)
  (define secrets-store-sref-arg (option-ref options 'daemon))
  (define vat
    (spawn-vat))
  (define libp2p-netlayer
    (with-vat vat
      (spawn ^libp2p-netlayer)))
  (define mycapn
    (with-vat vat
      (spawn-mycapn libp2p-netlayer)))
  (define stop-condition (make-condition))
  (define secrets-store-vow
    (with-vat vat
      (<- mycapn 'enliven (string->ocapn-id secrets-store-sref-arg))))

  (format #t "Connecting to the store on ~a, this can take a while.\n" secrets-store-sref-arg)
  (match subcommand
    ("get"
     (get-secret vat secrets-store-vow (option-ref options '(secret))))
    ("set"
     (with-vat vat
       (set secrets-store-vow stop-condition options))
     (display "Waiting for condition!\n")
     (wait stop-condition)
     (format #t "Bye!~%"))
    (_
     (error "Unknown command."))))
