;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge actors)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins actor-lib common)
  #:use-module (goblins actor-lib methods)
  #:use-module ((goblins utils crypto) #:select (strong-random-bytes))
  #:use-module ((goblins utils ghash) #:select (make-ghash))
  #:use-module (goblins utils hashmap)
  #:use-module (concierge errors)
  #:use-module (concierge utils)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:export (&invalid-secret-name-error
            invalid-secret-name-error?
            &invalid-grant-label-error
            invalid-grant-label-error?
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

;; Raised when asked to grant access under a label that
;; 'valid-grant-label?' rejects.
(define-exception-type &invalid-grant-label-error &concierge-error
  make-invalid-grant-label-error
  invalid-grant-label-error?)

(define (invalid-grant-label-error label)
  (make-exception
   (make-invalid-grant-label-error)
   (make-exception-with-message "Invalid grant label")
   (make-exception-with-irritants (list label))))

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

(define-actor (^grant _bcom secret)
  "Construct a read-only grant for SECRET, a '^secret'.  A grant follows
later sets of SECRET, since a '^secret' keeps its identity when its
value changes.

Methods:
'get': Return the current value of SECRET."
  (methods
   ((get) ($ secret 'get))))

(define-actor (^secrets-store _bcom #:optional
                              [secrets (spawn ^ghash)]
                              [grants (spawn ^ghash)])
  "Construct a secrets store, a persistent directory from names to
secret actors.

SECRETS is a '^ghash' mapping each name to its secret.  GRANTS is a
'^ghash' mapping each name to a ghash from label to a list of a swiss
number and a '^grant' for that secret.  They are constructor arguments
so they are part of the store's portrait and survive a restart.  They
default to empty '^ghash'es.

Methods:
'get name': Return the secret actor for NAME, or #f if there is none.
'set name value': Set the value of NAME to VALUE, spawning a new secret
if NAME does not exist yet.  Raise &invalid-secret-name-error if
'valid-secret-name?' rejects NAME.
'compare-and-set name expected value': Set the value of NAME to VALUE
only if its current value is 'equal?' to EXPECTED, where an EXPECTED of
#f means that NAME must not exist yet.  Return #t if the value was set
and #f otherwise.  Raise &invalid-secret-name-error like 'set'.
'remove name': Forget the secret for NAME and its grants.  Return #t if
there was a secret named NAME and #f otherwise.  References to the
secret handed out earlier keep working.
'list': Return the names of all secrets as a list of strings, sorted
with 'string<?'.
'grant name label': Return a pair of a swiss number and a read-only
'^grant' for NAME, scoped to LABEL, or #f if there is no secret named
NAME.  The first call for a name and label mints them; later calls
return the same pair.  Raise &invalid-grant-label-error if
'valid-grant-label?' rejects LABEL.
'drop-grant name label': Forget the grant for NAME and LABEL.  Return
#t if there was one and #f otherwise.  Its swiss number stays
registered until the daemon restarts.
'grants': Return every grant as a list of pairs of a swiss number and a
'^grant', to register them on startup."
  (define (grants-of name)
    (or ($ grants 'ref name) (make-ghash)))
  (define (entry->pair entry)
    (match entry
      ((swiss-num grant) (cons swiss-num grant))))
  (define (mint-grant name labels label secret)
    (define entry (list (strong-random-bytes 32) (spawn ^grant secret)))
    ($ grants 'set name (hashmap-set labels label entry))
    (entry->pair entry))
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
           ($ grants 'remove name)
           #t)))
   ((list)
    (sort (hashmap-fold (lambda (name _secret names)
                          (cons name names))
                        '()
                        ($ secrets 'data))
          string<?))
   ((grant name label)
    (define secret ($ secrets 'ref name))
    (define labels (grants-of name))
    (unless (valid-grant-label? label)
      (raise-exception (invalid-grant-label-error label)))
    (match (list secret (hashmap-ref labels label #f))
      ((#f _) #f)
      ((_ #f) (mint-grant name labels label secret))
      ((_ entry) (entry->pair entry))))
   ((drop-grant name label)
    (define labels (grants-of name))
    (and (hashmap-ref labels label #f)
         (begin
           ($ grants 'set name (hashmap-remove labels label))
           #t)))
   ((grants)
    (hashmap-fold (lambda (_name labels pairs)
                    (hashmap-fold (lambda (_label entry pairs)
                                    (cons (entry->pair entry) pairs))
                                  pairs
                                  labels))
                  '()
                  ($ grants 'data)))))

;; Persistence environment for concierge's actors.  It includes
;; common-env for the ^ghash they spawn.
(define secrets-env
  (persistence-env-compose
   (namespace-env (concierge secrets)
                  ^secret
                  ^grant
                  ^secrets-store)
   common-env))
