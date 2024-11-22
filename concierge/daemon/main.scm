;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>

(define-module (concierge daemon main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins ocapn netlayer libp2p)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins persistence-store syrup)
  #:use-module (fibers conditions)
  #:use-module (concierge actors)
  #:export (main))

(define env
  (persistence-env-compose
   (namespace-env (concierge secrets) ^secrets-store ^secrets-store-sref)
   captp-env libp2p-netlayer-env))

(define (main)
  (define-values (vat libp2p-netlayer libp2p-mycapn store-sref)
    (spawn-persistent-vat
     env
     (lambda ()
       (define libp2p-netlayer
         (spawn ^libp2p-netlayer))
       (define libp2p-mycapn
         (spawn-mycapn libp2p-netlayer))
       (define store
         (spawn ^secrets-store))
       (define store-sref
         (spawn ^secrets-store-sref libp2p-mycapn libp2p-netlayer store))
       (values libp2p-netlayer libp2p-mycapn store-sref))
     ;; FIXME: make syrup path configurable
     (make-syrup-store "/tmp/concierge-libp2p-netlayer.syrup")))

  (with-vat vat
    (on (<- store-sref)
        (lambda (sref)
          (format #t "Connect to: ~a\n" (ocapn-id->string sref)))))
  (wait (make-condition)))
