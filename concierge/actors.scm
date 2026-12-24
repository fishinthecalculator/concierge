;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge actors)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins actor-lib common)
  #:use-module (goblins actor-lib methods)
  #:use-module (goblins utils hashmap)
  #:use-module (concierge errors)
  #:use-module (concierge utils)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:export (&invalid-secret-name-error
            invalid-secret-name-error?
            secrets-env
            ^secrets-store))

;; Raised when asked to store a secret under a name that
;; 'valid-secret-name?' rejects.
(define-exception-type &invalid-secret-name-error &concierge-error
  make-invalid-secret-name-error
  invalid-secret-name-error?)

(define (invalid-secret-name-error name)
  (make-exception
   (make-invalid-secret-name-error)
   (make-exception-with-message "Invalid secret name")
   (make-exception-with-irritants (list name))))

(define-actor (^secret bcom value)
  "Construct a secret holding VALUE.

Each secret is its own persistent actor, so updating one secret does
not rewrite the others or the store's index.

Methods:
'get': Return the current value.
'set new-value': Replace the value with NEW-VALUE.
'compare-and-set expected new-value': Replace the value with NEW-VALUE
only if the current value is 'equal?' to EXPECTED.  Return #t if the
value was replaced and #f otherwise."
  (methods
   ((get) value)
   ((set new) (bcom (^secret bcom new)))
   ((compare-and-set expected new)
    (if (equal? value expected)
        (bcom (^secret bcom new) #t)
        #f))))

(define-actor (^secrets-store _bcom #:optional [secrets (spawn ^ghash)])
  "Construct a secrets store, a persistent directory from names to
secret actors.

SECRETS is a '^ghash' mapping each name to its secret.  It is a
constructor argument so it is part of the store's portrait and
survives a restart.  It defaults to an empty '^ghash'.

Methods:
'get name': Return the secret actor for NAME, or #f if there is none.
'set name value': Set the value of NAME to VALUE, spawning a new secret
if NAME does not exist yet.  Raise &invalid-secret-name-error if
'valid-secret-name?' rejects NAME.
'compare-and-set name expected value': Set the value of NAME to VALUE
only if its current value is 'equal?' to EXPECTED, where an EXPECTED of
#f means that NAME must not exist yet.  Return #t if the value was set
and #f otherwise.  Raise &invalid-secret-name-error like 'set'.
'remove name': Forget the secret for NAME.  Return #t if there was a
secret named NAME and #f otherwise.  References to the secret handed out
earlier keep working.
'list': Return the names of all secrets as a list of strings, sorted
with 'string<?'."
  (methods
   ((get name)
    ($ secrets 'ref name))
   ((set name value)
    (define secret ($ secrets 'ref name))
    (unless (valid-secret-name? name)
      (raise-exception (invalid-secret-name-error name)))
    (if secret
        ($ secret 'set value)
        ($ secrets 'set name (spawn ^secret value))))
   ((compare-and-set name expected value)
    (define secret ($ secrets 'ref name))
    (unless (valid-secret-name? name)
      (raise-exception (invalid-secret-name-error name)))
    (match (list secret expected)
      ((#f #f)
       ($ secrets 'set name (spawn ^secret value))
       #t)
      ((#f _) #f)
      ((_ #f) #f)
      (_ ($ secret 'compare-and-set expected value))))
   ((remove name)
    (and ($ secrets 'ref name)
         (begin
           ($ secrets 'remove name)
           #t)))
   ((list)
    (sort (hashmap-fold (lambda (name _secret names)
                          (cons name names))
                        '()
                        ($ secrets 'data))
          string<?))))

;; Persistence environment for concierge's actors.  It includes
;; common-env for the ^ghash they spawn.
(define secrets-env
  (persistence-env-compose
   (namespace-env (concierge secrets)
                  ^secret
                  ^secrets-store)
   common-env))
