;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>

(define-module (concierge actors)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins actor-lib common)
  #:use-module (goblins actor-lib methods)
  #:use-module (goblins ocapn ids)
  #:export (secrets-env
            ^secrets-store
            ^secrets-store-sref))

(define-actor (^secret bcom value)
  (methods
   ((get) value)
   ((set new) (bcom (^secret bcom new)))))

(define-actor (^secrets-store _bcom #:optional [secrets (spawn ^ghash)])
  (methods
   ((get name)
    (let ((s ($ secrets 'ref name)))
      (and s ($ s 'get))))
   ((set name value)
    (let ((s ($ secrets 'ref name)))
      (if s
          ($ s 'set value)
          ($ secrets 'set name (spawn ^secret value)))))))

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

;; Persistence environment for concierge's actors.  It includes
;; common-env (and so cell-env) for the ^ghash and ^cell they spawn.
(define secrets-env
  (persistence-env-compose
   (namespace-env (concierge secrets)
                  ^secret
                  ^secrets-store
                  ^secrets-store-sref)
   common-env))
