;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge store netlayers)
  #:use-module (goblins)
  #:use-module (goblins actor-lib common)
  #:use-module (goblins ocapn netlayer unix-domain-socket)
  #:use-module (goblins utils crypto)
  #:use-module (iroh)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-9)
  #:use-module (concierge errors)
  #:use-module (concierge netlayer iroh)
  #:export (&unsupported-netlayer-error
            unsupported-netlayer-error?
            unsupported-netlayer-error-name
            supported-netlayers
            netlayers-env
            stored-identity
            identity-key
            netlayer-for))

;; Raised when asked for a netlayer the daemon does not support.
(define-exception-type &unsupported-netlayer-error &concierge-error
  make-unsupported-netlayer-error
  unsupported-netlayer-error?
  (name unsupported-netlayer-error-name))

(define (unsupported-netlayer-error name)
  (make-exception
   (make-unsupported-netlayer-error name)
   (make-exception-with-message "Unsupported netlayer")
   (make-exception-with-irritants (list name))))

;; A netlayer the daemon can host the store on.  ENV is its persistence
;; env and SPAWN a procedure that spawns it, given the '^ghash' of
;; identities.
(define-record-type <netlayer-type>
  (netlayer-type name env spawn)
  netlayer-type?
  (name netlayer-type-name)
  (env netlayer-type-env)
  (spawn netlayer-type-spawn))

(define %netlayer-types
  (list (netlayer-type 'iroh iroh-netlayer-env
                       (lambda (identities)
                         (spawn ^iroh-netlayer
                                (stored-identity identities 'iroh
                                                 generate-secret-key))))
        (netlayer-type 'unix-domain-socket unix-domain-socket-netlayer-env
                       (lambda (identities)
                         (spawn ^unix-domain-socket-netlayer
                                #:designator-key
                                (identity-key identities
                                              'unix-domain-socket))))))

(define supported-netlayers
  (map netlayer-type-name %netlayer-types))

(define (netlayer-type-ref name)
  "Return the netlayer type called NAME, or raise an
'&unsupported-netlayer-error' if NAME is not supported."
  (or (find (lambda (type) (eq? (netlayer-type-name type) name))
            %netlayer-types)
      (raise-exception (unsupported-netlayer-error name))))

;; Persistence env of every netlayer, plus common-env for the network vat's
;; '^cell' and '^ghash' roots.  It includes every netlayer, so restoring works
;; whichever netlayers are requested.
(define netlayers-env
  (apply persistence-env-compose
         common-env
         (map netlayer-type-env %netlayer-types)))

(define (stored-identity identities name generate)
  "Return the identity called NAME in IDENTITIES, a '^ghash' from names to
identities.  If there is none yet, store the value of GENERATE, a thunk
returning a value that can be persisted, and return it.  Call this procedure
from the vat of IDENTITIES."
  (define (store-new)
    (define identity (generate))
    ($ identities 'set name identity)
    identity)
  (match ($ identities 'ref name)
    (#f (store-new))
    (identity identity)))

(define (identity-key identities name)
  "Return the private key called NAME in IDENTITIES, a '^ghash' from
names to private key data.  If there is none yet, create it.
Call this procedure from the vat of IDENTITIES."
  (data->private-key
   (stored-identity identities name
                    (lambda () (private-key->data (generate-key-pair))))))

(define (netlayer-for name identities)
  "Return the netlayer called NAME.  Call this procedure from the network vat.

Netlayers are spawned afresh on each start, so the daemon only uses the
netlayers it is asked for.  Their keys live in IDENTITIES, a '^ghash'."
  ((netlayer-type-spawn (netlayer-type-ref name)) identities))
