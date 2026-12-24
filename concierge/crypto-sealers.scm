;;; SPDX-License-Identifier: Apache-2.0
;;; Copyright © 2026 SUSE LLC

(define-module (concierge crypto-sealers)
  #:use-module (goblins)
  #:use-module (goblins contrib syrup)
  #:use-module (concierge crypto hpke)
  #:use-module (concierge errors)
  #:use-module (gnutls)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module ((rnrs bytevectors) #:select (bytevector? bytevector-length
                                             make-bytevector string->utf8))
  #:use-module (srfi srfi-1)
  #:export (&unseal-error
            unseal-error?
            &invalid-recipients-error
            invalid-recipients-error?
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
;;; Format: a sealed value is the Syrup encoding of
;;;
;;;   (concierge-sealed-v1 STANZAS PAYLOAD)
;;;
;;; PAYLOAD is the Syrup encoding of the value, encrypted with
;;; ChaCha20Poly1305 under a fresh random file key.  STANZAS has one
;;; element per recipient, (ENC WRAPPED-KEY): the file key sealed with
;;; HPKE to that recipient's X25519 public key.  The payload is
;;; authenticated together with the Syrup encoding of STANZAS, so
;;; stanzas cannot be added, dropped, or swapped.  Stanzas do not name
;;; their recipient: an unsealer tries each one.

;; Raised when an unsealer cannot open a value: it was sealed for other
;; recipients, was changed, or is not a sealed value.
(define-exception-type &unseal-error &concierge-error
  make-unseal-error
  unseal-error?)

(define (unseal-error)
  (make-exception
   (make-unseal-error)
   (make-exception-with-message
    "Cannot unseal: the value is not sealed for this unsealer, or was \
changed")
   ;; 'describe-exception' needs irritants, even none.
   (make-exception-with-irritants '())))

;; Raised when a sealer is asked to seal for something other than a
;; non-empty list of X25519 public keys.
(define-exception-type &invalid-recipients-error &concierge-error
  make-invalid-recipients-error
  invalid-recipients-error?)

(define (invalid-recipients-error recipients)
  (make-exception
   (make-invalid-recipients-error)
   (make-exception-with-message
    "Recipients must be a non-empty list of 32-byte public keys")
   (make-exception-with-irritants (list recipients))))

;; Must match the literal in 'decode-sealed'.
(define tag 'concierge-sealed-v1)
(define hpke-info (string->utf8 "concierge crypto-sealer v1"))
(define file-key-length 32)

;; Each file key encrypts exactly one payload, so a constant nonce never
;; repeats under the same key.
(define payload-nonce (make-bytevector 12 0))

(define (x25519-key? key)
  (and (bytevector? key)
       (= (bytevector-length key) %x25519-key-length)))

(define (valid-recipients? recipients)
  (and (pair? recipients)
       (list? recipients)
       (every x25519-key? recipients)))

(define (payload-cipher file-key)
  (make-aead-cipher cipher/chacha20-poly1305 file-key))

(define (stanzas-aad stanzas)
  (syrup-encode (list tag stanzas)))

(define (seal recipients value)
  "Return VALUE sealed for every public key in RECIPIENTS."
  (define file-key (gnutls-random random-level/key file-key-length))
  (define (stanza recipient)
    (receive (enc wrapped-key)
        (hpke-seal recipient hpke-info #vu8() file-key)
      (list enc wrapped-key)))
  (define stanzas (map stanza recipients))
  (syrup-encode
   (list tag
         stanzas
         (aead-cipher-encrypt (payload-cipher file-key) payload-nonce
                              (stanzas-aad stanzas) 0
                              (syrup-encode value)))))

(define (gnutls-error? exception)
  (eq? (exception-kind exception) 'gnutls-error))

(define (decode-sealed sealed)
  "Return the stanzas and the payload of SEALED as two values.  Raise
&unseal-error if SEALED is not a sealed value."
  (define decoded
    (and (bytevector? sealed)
         ;; Syrup reports malformed input with assorted exception types.
         (guard (_ (#t #f))
           (syrup-decode sealed))))
  (match decoded
    (('concierge-sealed-v1 (((? x25519-key? encs) (? bytevector? keys)) ...)
                           (? bytevector? payload))
     (values (map list encs keys) payload))
    (_ (raise-exception (unseal-error)))))

(define (unseal public-key private-key sealed)
  "Return the value in SEALED, opened with the key pair PUBLIC-KEY and
PRIVATE-KEY.  Raise &unseal-error if that fails."
  (define (open-stanza stanza)
    (match stanza
      ((enc wrapped-key)
       (guard (exception ((gnutls-error? exception) #f))
         (hpke-open public-key private-key enc hpke-info #vu8()
                    wrapped-key)))))
  (receive (stanzas payload)
      (decode-sealed sealed)
    (match (any open-stanza stanzas)
      (#f (raise-exception (unseal-error)))
      (file-key
       (syrup-decode
        (guard (exception ((gnutls-error? exception)
                           (raise-exception (unseal-error))))
          (aead-cipher-decrypt (payload-cipher file-key) payload-nonce
                               (stanzas-aad stanzas) 0 payload)))))))

(define (can-unseal? public-key private-key value)
  (guard (exception ((unseal-error? exception) #f))
    (unseal public-key private-key value)
    #t))

(define-actor (^crypto-sealer _bcom recipients)
  "Construct a sealer for RECIPIENTS, a list of X25519 public keys.

Called with a value, return the value sealed for every recipient, as a
bytevector.  Called with no argument, return RECIPIENTS, like a cell
returns its value."
  #:frozen
  (case-lambda
    (() recipients)
    ((value) (seal recipients value))))

(define-actor (^crypto-unsealer _bcom public-key private-key)
  "Construct an unsealer for the key pair PUBLIC-KEY and PRIVATE-KEY.

Called with a sealed value, or a promise for one, return the value it
holds.  Raise &unseal-error if the value is not sealed for this key
pair."
  #:frozen
  (define (unseal-it sealed)
    (unseal public-key private-key sealed))
  (lambda (sealed)
    (if (promise-refr? sealed)
        (on sealed unseal-it #:promise? #t)
        (unseal-it sealed))))

(define-actor (^crypto-sealed? _bcom public-key private-key)
  "Construct a checker for the key pair PUBLIC-KEY and PRIVATE-KEY.

Called with a value, or a promise for one, return #t if the matching
unsealer can open it and #f otherwise."
  #:frozen
  (define (is-sealed? value)
    (can-unseal? public-key private-key value))
  (lambda (maybe-sealed)
    (if (promise-refr? maybe-sealed)
        (on maybe-sealed is-sealed? #:promise? #t)
        (is-sealed? maybe-sealed))))

(define (spawn-crypto-sealer recipients)
  "Spawn and return a sealer for RECIPIENTS, a non-empty list of X25519
public keys, such as the ones returned by calling sealers with no
argument.  Raise &invalid-recipients-error otherwise."
  (unless (valid-recipients? recipients)
    (raise-exception (invalid-recipients-error recipients)))
  (spawn-named 'sealer ^crypto-sealer recipients))

(define* (spawn-crypto-sealer-triplet #:key keys)
  "Return seal, unseal, and check capabilities, like
'spawn-sealer-triplet' from (goblins actor-lib sealers), for an X25519
key pair.  The sealer seals for that key pair only.

KEYS, if given, is the key pair to use, as a pair of the public key and
the private key, each a 32-byte bytevector.  Otherwise a new key pair
is generated.  Raise &invalid-recipients-error if the public key is
not a 32-byte bytevector."
  (define (spawn-triplet public-key private-key)
    (values (spawn-crypto-sealer (list public-key))
            (spawn-named 'unsealer ^crypto-unsealer public-key private-key)
            (spawn-named 'sealed? ^crypto-sealed? public-key private-key)))
  (match keys
    (#f (receive (public-key private-key)
            (generate-x25519-keys)
          (spawn-triplet public-key private-key)))
    ((public-key . private-key)
     (spawn-triplet public-key private-key))))

;; Persistence environment for crypto sealers.  The unsealer and the
;; checker persist the private key in plaintext.
(define crypto-sealers-env
  (namespace-env (concierge crypto-sealers)
                 ^crypto-sealer
                 ^crypto-unsealer
                 ^crypto-sealed?))
