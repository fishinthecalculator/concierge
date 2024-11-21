;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>

(define-module (concierge main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins ocapn netlayer libp2p)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (fibers conditions)
  #:export (main))

(define (main options)
  (define secret-name (option-ref options '(secret)))
  (define greeter-sref-arg (option-ref options 'daemon))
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
    (define greeter-sref (string->ocapn-id greeter-sref-arg))
    (define greeter-vow (<- mycapn 'enliven greeter-sref))
    (format #t "Connecting to Alice on ~a, this can take a while.\n" greeter-sref-arg)
    (on (<- greeter-vow secret-name)
        (lambda (alice-said)
          (format #t "Alice said: ~a\n" alice-said)
          (signal-condition! stop-condition))))

  (display "Waiting for condition!\n")

  (wait stop-condition)

  (format #t "Bye!~%"))
