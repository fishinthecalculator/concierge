;;; SPDX-License-Identifier: Apache-2.0
;;; Copyright © 2026 SUSE LLC

(define-module (concierge crypto-sealers)
  #:use-module (goblins)
  #:use-module (goblins contrib syrup)
  #:use-module (concierge errors)
  #:use-module (concierge sealing-scheme)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module ((rnrs bytevectors) #:select (bytevector?))
  #:use-module (srfi srfi-1)
  #:export (&unseal-error
            unseal-error?
            &invalid-recipients-error
            invalid-recipients-error?
            &unknown-sealing-scheme-error
            unknown-sealing-scheme-error?
            sealed-scheme-name
            spawn-crypto-sealer-triplet
            spawn-crypto-sealer
            crypto-sealers-env))

;;; Crypto sealers: sealers whose sealed values are ciphertext, with the
;;; interface of (goblins actor-lib sealers).
;;;
;;; Goblins' sealers are enforced by the language runtime, so a sealed
;;; value persists in plaintext.  Here the sealer holds public keys, the
;;; unsealer and the checker hold a key pair, and a sealed value is a
;;; bytevector: it is passed by copy over CapTP, and whoever stores it
;;; only ever sees ciphertext.  The difference from Goblins' sealers is
;;; that only data that Syrup can encode can be sealed, not references.
;;;
;;; The cryptography comes from a sealing scheme, picked by the
;;; application (see (concierge sealing-scheme)).  A sealed value is the
;;; Syrup encoding of
;;;
;;;   (concierge-sealed SCHEME BODY)
;;;
;;; where SCHEME is the scheme's name and BODY is the Syrup encoding of
;;; the value, sealed by that scheme.

;; Raised when an unsealer cannot open a value: it was sealed for other
;; recipients or under another scheme, was changed, or is not a sealed
;; value.
(define-concierge-error (unseal-error)
  "Cannot unseal: the value is not sealed for this unsealer, or was \
changed")

;; Raised when a sealer is asked to seal for something other than a
;; non-empty list of public keys of its scheme.
(define-concierge-error (invalid-recipients-error recipients)
  "Recipients must be a non-empty list of public keys of the sealing \
scheme")

;; Raised when a persisted sealer names a scheme the application did not
;; give to 'crypto-sealers-env'.
(define-concierge-error (unknown-sealing-scheme-error name)
  "Unknown sealing scheme")

(define (valid-recipients? scheme recipients)
  (and (pair? recipients)
       (list? recipients)
       (every (sealing-scheme-public-key? scheme) recipients)))

(define (seal scheme recipients value)
  "Return VALUE sealed for every public key in RECIPIENTS under SCHEME."
  (syrup-encode
   (list 'concierge-sealed
         (sealing-scheme-name scheme)
         ((sealing-scheme-seal scheme) recipients (syrup-encode value)))))

(define (decode-sealed sealed)
  "Return the scheme name and the body of SEALED as two values, or #f
and #f if SEALED is not a sealed value."
  (define decoded
    (and (bytevector? sealed)
         ;; Syrup reports malformed input with assorted exception types.
         (guard (_ (#t #f))
           (syrup-decode sealed))))
  (match decoded
    (('concierge-sealed (? symbol? name) (? bytevector? body))
     (values name body))
    (_ (values #f #f))))

(define (sealed-scheme-name sealed)
  "Return the name of the sealing scheme SEALED was sealed under, or #f
if SEALED is not a sealed value.  Use it to find the values to seal
again when moving to another scheme."
  (receive (name _body)
      (decode-sealed sealed)
    name))

(define (unseal scheme public-key private-key sealed)
  "Return the value in SEALED, opened under SCHEME with the key pair
PUBLIC-KEY and PRIVATE-KEY.  Raise &unseal-error if that fails."
  (define scheme-name (sealing-scheme-name scheme))
  (receive (name body)
      (decode-sealed sealed)
    (match (and (eq? name scheme-name)
                ((sealing-scheme-open scheme) public-key private-key body))
      (#f (raise-exception (unseal-error)))
      (plaintext (syrup-decode plaintext)))))

(define (can-unseal? scheme public-key private-key value)
  (guard (exception ((unseal-error? exception) #f))
    (unseal scheme public-key private-key value)
    #t))

(define-actor (^crypto-sealer _bcom scheme recipients)
  #:frozen
  #:portrait (lambda () (list (sealing-scheme-name scheme) recipients))
  "Construct a sealer for RECIPIENTS, a list of public keys of SCHEME.

Called with a value, return the value sealed for every recipient, as a
bytevector.  Called with no argument, return RECIPIENTS, like a cell
returns its value."
  (case-lambda
    (() recipients)
    ((value) (seal scheme recipients value))))

(define-actor (^crypto-unsealer _bcom scheme public-key private-key)
  #:frozen
  #:portrait (lambda ()
               (list (sealing-scheme-name scheme) public-key private-key))
  "Construct an unsealer for the key pair PUBLIC-KEY and PRIVATE-KEY of
SCHEME.

Called with a sealed value, or a promise for one, return the value it
holds.  Raise &unseal-error if the value is not sealed for this key
pair."
  (define (unseal-it sealed)
    (unseal scheme public-key private-key sealed))
  (lambda (sealed)
    (if (promise-refr? sealed)
        (on sealed unseal-it #:promise? #t)
        (unseal-it sealed))))

(define-actor (^crypto-sealed? _bcom scheme public-key private-key)
  #:frozen
  #:portrait (lambda ()
               (list (sealing-scheme-name scheme) public-key private-key))
  "Construct a checker for the key pair PUBLIC-KEY and PRIVATE-KEY of
SCHEME.

Called with a value, or a promise for one, return #t if the matching
unsealer can open it and #f otherwise."
  (define (is-sealed? value)
    (can-unseal? scheme public-key private-key value))
  (lambda (maybe-sealed)
    (if (promise-refr? maybe-sealed)
        (on maybe-sealed is-sealed? #:promise? #t)
        (is-sealed? maybe-sealed))))

(define (spawn-crypto-sealer scheme recipients)
  "Spawn and return a sealer for RECIPIENTS under SCHEME, a sealing
scheme.  RECIPIENTS is a non-empty list of public keys of SCHEME, such
as the ones returned by calling sealers with no argument.  Raise
&invalid-recipients-error otherwise."
  (unless (valid-recipients? scheme recipients)
    (raise-exception (invalid-recipients-error recipients)))
  (spawn-named 'sealer ^crypto-sealer scheme recipients))

(define* (spawn-crypto-sealer-triplet scheme #:key keys)
  "Return seal, unseal, and check capabilities, like
'spawn-sealer-triplet' from (goblins actor-lib sealers), for a key pair
of SCHEME, a sealing scheme.  The sealer seals for that key pair only.

KEYS, if given, is the key pair to use, as a pair of the public key and
the private key.  Otherwise SCHEME generates a new key pair.  Raise
&invalid-recipients-error if the public key does not belong to SCHEME."
  (define (spawn-triplet public-key private-key)
    (values (spawn-crypto-sealer scheme (list public-key))
            (spawn-named 'unsealer ^crypto-unsealer scheme public-key
                         private-key)
            (spawn-named 'sealed? ^crypto-sealed? scheme public-key
                         private-key)))
  (match keys
    (#f (receive (public-key private-key)
            ((sealing-scheme-generate-keys scheme))
          (spawn-triplet public-key private-key)))
    ((public-key . private-key)
     (spawn-triplet public-key private-key))))

(define (crypto-sealers-env schemes)
  "Return the persistence environment for crypto sealers under SCHEMES,
a list of sealing schemes: the one the application seals with, plus
any it is moving away from.  Restoring a sealer whose scheme is not in
SCHEMES raises &unknown-sealing-scheme-error.  The unsealer and the
checker persist the private key in plaintext."
  (define (scheme-named name)
    (or (find (lambda (scheme)
                (eq? (sealing-scheme-name scheme) name))
              schemes)
        (raise-exception (unknown-sealing-scheme-error name))))
  (define (entry constructor name)
    (list (list '(concierge crypto-sealers) name)
          constructor
          (lambda (_version scheme-name . args)
            (apply spawn constructor (scheme-named scheme-name) args))))
  (make-persistence-env
   (list (entry ^crypto-sealer '^crypto-sealer)
         (entry ^crypto-unsealer '^crypto-unsealer)
         (entry ^crypto-sealed? '^crypto-sealed?))))
