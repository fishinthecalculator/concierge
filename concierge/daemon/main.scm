;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>

(define-module (concierge daemon main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins ocapn netlayer libp2p)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins persistence-store syrup)
  #:use-module (fibers conditions)
  #:export (main))

(define-actor (^greeter _bcom my-name)
  (lambda (your-name)
    (format #f "Hello ~a, my name is ~a!" your-name my-name)))

(define-actor (^greeter-sref bcom mycapn netlayer greeter
                             #:optional [swiss-num (spawn ^cell)])
  (lambda ()
    (if ($ swiss-num)
        (on (<- netlayer 'our-location)
            (lambda (our-location)
              (make-ocapn-sturdyref our-location ($ swiss-num)))
            #:promise? #t)
        (on (<- mycapn 'register greeter ($ netlayer 'netlayer-name))
            (lambda (sref)
              ($ swiss-num (ocapn-sturdyref-swiss-num sref))
              sref)
            #:promise? #t))))

(define env
  (persistence-env-compose
   (namespace-env (examples try-captp-libp2p) ^greeter ^greeter-sref)
   captp-env libp2p-netlayer-env))

(define (main)
  (define-values (vat libp2p-netlayer libp2p-mycapn alice-sref)
    (spawn-persistent-vat
     env
     (lambda ()
       (define libp2p-netlayer
         (spawn ^libp2p-netlayer))
       (define libp2p-mycapn
         (spawn-mycapn libp2p-netlayer))
       (define alice
         (spawn ^greeter "Alice"))
       (define alice-sref
         (spawn ^greeter-sref libp2p-mycapn libp2p-netlayer alice))
       (values libp2p-netlayer libp2p-mycapn alice-sref))
     ;; FIXME: make syrup path configurable
     (make-syrup-store "/tmp/libp2p-netlayer.syrup")))

  (with-vat vat
    (on (<- alice-sref)
        (lambda (sref)
          (format #t "Connect to: ~a\n" (ocapn-id->string sref)))))
  (wait (make-condition)))
