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
  #:export (main))

(define (get secrets-store-vow stop-condition options)
  (define secret-name (option-ref options '(secret)))
  (on (<- secrets-store-vow 'get secret-name)
        (lambda (secret-value)
          (format #t "Secret value: ~a\n" secret-value)
          (signal-condition! stop-condition))))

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

  (with-vat vat
    (define secrets-store-sref (string->ocapn-id secrets-store-sref-arg))
    (define secrets-store-vow (<- mycapn 'enliven secrets-store-sref))
    (format #t "Connecting to the store on ~a, this can take a while.\n" secrets-store-sref-arg)
    (match subcommand
      ("get"
       (get secrets-store-vow stop-condition options))
      ("set"
       (set secrets-store-vow stop-condition options))
      (_
       (error "Unknown command."))))

  (display "Waiting for condition!\n")

  (wait stop-condition)

  (format #t "Bye!~%"))
