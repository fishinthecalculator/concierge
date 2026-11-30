;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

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
  "Construct a secret holding VALUE.

Each secret is its own persistent actor, so updating one secret does
not rewrite the others or the store's index.

Methods:
'get': Return the current value.
'set new-value': Replace the value with NEW-VALUE."
  (methods
   ((get) value)
   ((set new) (bcom (^secret bcom new)))))

(define-actor (^secrets-store _bcom #:optional [secrets (spawn ^ghash)])
  "Construct a secrets store, a persistent directory from names to
secret actors.

SECRETS is a '^ghash' mapping each name to its secret.  It is a
constructor argument so it is part of the store's portrait and
survives a restart.  It defaults to an empty '^ghash'.

Methods:
'get name': Return the secret actor for NAME, or #f if there is none.
'set name value': Set the value of NAME to VALUE, spawning a new secret
if NAME does not exist yet.
'remove name': Forget the secret for NAME.  Return #t if there was a
secret named NAME and #f otherwise.  References to the secret handed out
earlier keep working."
  (methods
   ((get name)
    ($ secrets 'ref name))
   ((set name value)
    (let ((s ($ secrets 'ref name)))
      (if s
          ($ s 'set value)
          ($ secrets 'set name (spawn ^secret value)))))
   ((remove name)
    (and ($ secrets 'ref name)
         (begin
           ($ secrets 'remove name)
           #t)))))

(define-actor (^secrets-store-sref bcom mycapn netlayer secrets-store
                                   #:optional [swiss-num (spawn ^cell)])
  "Construct an actor that returns a sturdyref to SECRETS-STORE on
NETLAYER.

MYCAPN is the CapTP manager that NETLAYER is registered with.
SWISS-NUM is a '^cell' that caches the store's swiss number. It defaults to an
empty '^cell'.

Calling the actor with no arguments returns a promise for the
sturdyref.  On the first call, it registers SECRETS-STORE with MYCAPN
and caches the swiss number it gets.  Later calls rebuild the sturdyref
from that cached number and NETLAYER's current location, so the
store keeps the same swiss number across restarts and earlier
sturdyrefs stay valid as long as NETLAYER's location stays the same."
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
