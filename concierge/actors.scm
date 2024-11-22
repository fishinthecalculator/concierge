;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>

(define-module (concierge actors)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins ghash)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins actor-lib common)
  #:use-module (goblins actor-lib methods)
  #:use-module (goblins ocapn ids)
  #:export (^secrets-store
            ^secrets-store-sref))

(define-actor (^secrets-store _bcom)
  (define secrets
    (spawn ^ghash))

  (methods
   ((get name)
    ($ secrets 'ref name))
   ((set name value)
    ($ secrets 'set name value))))

(define-actor (^secrets-store-sref bcom mycapn netlayer secrets-store
                                   #:optional [swiss-num (spawn ^cell)])
  (lambda ()
    (if ($ swiss-num)
        (on (<- netlayer 'our-location)
            (lambda (our-location)
              (make-ocapn-sturdyref our-location ($ swiss-num)))
            #:promise? #t)
        (on (<- mycapn 'register secrets-store ($ netlayer 'netlayer-name))
            (lambda (sref)
              ($ swiss-num (ocapn-sturdyref-swiss-num sref))
              sref)
            #:promise? #t))))
