;;; SPDX-License-Identifier: Apache-2.0
;;; Copyright © 2026 SUSE LLC

(define-module (concierge sealing-scheme hpke)
  #:use-module (goblins contrib syrup)
  #:use-module (concierge crypto hpke)
  #:use-module (concierge sealing-scheme)
  #:use-module (gnutls)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module ((rnrs bytevectors) #:select (bytevector? bytevector-length
                                             make-bytevector string->utf8))
  #:use-module (srfi srfi-1)
  #:re-export (%x25519-key-length)
  #:export (hpke-x25519-scheme))

;;; Sealed format: the Syrup encoding of (STANZAS PAYLOAD).  PAYLOAD is
;;; the plaintext under ChaCha20Poly1305 with a fresh random file key.
;;; STANZAS has one (ENC WRAPPED-KEY) per recipient: the file key sealed
;;; to that recipient with HPKE (RFC 9180, base mode,
;;; DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305).  The
;;; payload authenticates the scheme name and STANZAS, so stanzas cannot
;;; be added, dropped, or swapped.  Stanzas do not name their recipient:
;;; opening tries each one.

(define name 'hpke-x25519-chacha20poly1305)

(define hpke-info (string->utf8 "concierge crypto-sealer v1"))
(define file-key-length 32)

;; Each file key encrypts exactly one payload, so a constant nonce never
;; repeats under the same key.
(define payload-nonce (make-bytevector 12 0))

(define (x25519-key? key)
  (and (bytevector? key)
       (= (bytevector-length key) %x25519-key-length)))

(define (payload-cipher file-key)
  (make-aead-cipher cipher/chacha20-poly1305 file-key))

(define (stanzas-aad stanzas)
  (syrup-encode (list name stanzas)))

(define (seal-plaintext recipients plaintext)
  (define file-key (gnutls-random random-level/key file-key-length))
  (define (stanza recipient)
    (receive (enc wrapped-key)
        (hpke-seal recipient hpke-info #vu8() file-key)
      (list enc wrapped-key)))
  (define stanzas (map stanza recipients))
  (syrup-encode
   (list stanzas
         (aead-cipher-encrypt (payload-cipher file-key) payload-nonce
                              (stanzas-aad stanzas) 0 plaintext))))

(define (gnutls-error? exception)
  (eq? (exception-kind exception) 'gnutls-error))

(define (decode body)
  ;; Syrup reports malformed input with assorted exception types.
  (guard (_ (#t #f))
    (syrup-decode body)))

(define (open-body public-key private-key body)
  (define (open-stanza stanza)
    (match stanza
      (((? x25519-key? enc) (? bytevector? wrapped-key))
       (guard (exception ((gnutls-error? exception) #f))
         (hpke-open public-key private-key enc hpke-info #vu8()
                    wrapped-key)))
      (_ #f)))
  (match (decode body)
    (((stanzas ...) (? bytevector? payload))
     (match (any open-stanza stanzas)
       (#f #f)
       (file-key
        (guard (exception ((gnutls-error? exception) #f))
          (aead-cipher-decrypt (payload-cipher file-key) payload-nonce
                               (stanzas-aad stanzas) 0 payload)))))
    (_ #f)))

(define hpke-x25519-scheme
  ;; The sealing scheme built on HPKE, with X25519 keys as raw 32-byte
  ;; bytevectors.
  (make-sealing-scheme name generate-x25519-keys x25519-key? seal-plaintext
                       open-body))
