;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge actors)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins actor-lib common)
  #:use-module (goblins actor-lib methods)
  #:export (secrets-env
            ^secrets-store))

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
    (define secret ($ secrets 'ref name))
    (if secret
        ($ secret 'set value)
        ($ secrets 'set name (spawn ^secret value))))
   ((remove name)
    (and ($ secrets 'ref name)
         (begin
           ($ secrets 'remove name)
           #t)))))

;; Persistence environment for concierge's actors.  It includes
;; common-env for the ^ghash they spawn.
(define secrets-env
  (persistence-env-compose
   (namespace-env (concierge secrets)
                  ^secret
                  ^secrets-store)
   common-env))
