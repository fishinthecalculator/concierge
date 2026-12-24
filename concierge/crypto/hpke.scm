;;; SPDX-License-Identifier: Apache-2.0
;;; Copyright © 2026 SUSE LLC

(define-module (concierge crypto hpke)
  #:use-module (gnutls)
  #:use-module (ice-9 receive)
  #:use-module ((rnrs bytevectors)
                #:select (bytevector-length make-bytevector string->utf8
                          u8-list->bytevector))
  #:use-module ((scheme base) #:select (bytevector-append bytevector-copy))
  #:export (%x25519-key-length
            generate-x25519-keys
            hpke-seal
            hpke-open))

;;; Hybrid Public Key Encryption (RFC 9180), base mode, single shot,
;;; with the suite DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
;;; ChaCha20Poly1305.  guile-gnutls provides every primitive; this module
;;; only combines them as RFC 9180 says, in sections 4, 4.1, 5.1 and
;;; 6.1.  The tests check it against the RFC's test vectors (appendix
;;; A.2.1).
;;;
;;; Keys are raw 32-byte bytevectors, so they persist as plain data.

(define %x25519-key-length 32)

(define hash-length 32)                 ;SHA-256
(define aead-key-length 32)             ;ChaCha20Poly1305, Nk
(define aead-nonce-length 12)           ;ChaCha20Poly1305, Nn

(define (i2osp n len)
  "Return N as a big-endian bytevector of LEN bytes (RFC 8017,
section 4.1)."
  (u8-list->bytevector
   (map (lambda (i)
          (logand 255 (ash n (* -8 (- len i 1)))))
        (iota len))))

;; HKDF (RFC 5869, section 2).
(define (hkdf-extract salt ikm)
  (hmac-direct mac/sha256
               (if (zero? (bytevector-length salt))
                   (make-bytevector hash-length 0)
                   salt)
               ikm))

(define (hkdf-expand prk info len)
  (define (blocks i previous)
    (if (>= (* (- i 1) hash-length) len)
        '()
        (receive (block)
            (hmac-direct mac/sha256 prk
                         (bytevector-append previous info (i2osp i 1)))
          (cons block (blocks (+ i 1) block)))))
  (bytevector-copy (apply bytevector-append (blocks 1 #vu8())) 0 len))

;; RFC 9180, section 4.
(define hpke-v1 (string->utf8 "HPKE-v1"))

(define (labeled-extract suite-id salt label ikm)
  (hkdf-extract salt
                (bytevector-append hpke-v1 suite-id (string->utf8 label) ikm)))

(define (labeled-expand suite-id prk label info len)
  (hkdf-expand prk
               (bytevector-append (i2osp len 2) hpke-v1 suite-id
                                  (string->utf8 label) info)
               len))

(define kem-id #x0020)                  ;DHKEM(X25519, HKDF-SHA256)
(define kdf-id #x0001)                  ;HKDF-SHA256
(define aead-id #x0003)                 ;ChaCha20Poly1305

(define kem-suite-id
  (bytevector-append (string->utf8 "KEM") (i2osp kem-id 2)))

(define hpke-suite-id
  (bytevector-append (string->utf8 "HPKE") (i2osp kem-id 2)
                     (i2osp kdf-id 2) (i2osp aead-id 2)))

(define (generate-x25519-keys)
  "Return a new X25519 key pair as two values: the public key and the
private key, each a 32-byte bytevector."
  (receive (_curve public _y private)
      (private-key-export-raw-ecc
       (generate-private-key pk-algorithm/ecdh-x25519 ecc-curve/x25519))
    (values public private)))

(define (dh private-key public-of-private public-key)
  "Return the X25519 shared secret of PRIVATE-KEY, whose public key is
PUBLIC-OF-PRIVATE, and PUBLIC-KEY."
  (private-key-derive-secret
   (import-raw-ecc-private-key ecc-curve/x25519 public-of-private #f
                               private-key)
   (import-raw-ecc-public-key ecc-curve/x25519 public-key #f)))

;; RFC 9180, section 4.1: the DHKEM shared secret.
(define (kem-shared-secret dh-output enc recipient-public)
  (labeled-expand kem-suite-id
                  (labeled-extract kem-suite-id #vu8() "eae_prk" dh-output)
                  "shared_secret"
                  (bytevector-append enc recipient-public)
                  hash-length))

;; RFC 9180, section 5.1, in mode_base (no PSK).  Return the AEAD key
;; and the base nonce, which is the nonce of the one message a single
;; shot context encrypts.
(define (key-schedule shared-secret info)
  (define context
    (bytevector-append
     (i2osp 0 1)
     (labeled-extract hpke-suite-id #vu8() "psk_id_hash" #vu8())
     (labeled-extract hpke-suite-id #vu8() "info_hash" info)))
  (define secret
    (labeled-extract hpke-suite-id shared-secret "secret" #vu8()))
  (values (labeled-expand hpke-suite-id secret "key" context
                          aead-key-length)
          (labeled-expand hpke-suite-id secret "base_nonce" context
                          aead-nonce-length)))

(define* (hpke-seal recipient-public info aad plaintext
                    #:key ephemeral-keys)
  "Encrypt PLAINTEXT, a bytevector, to the X25519 public key
RECIPIENT-PUBLIC, binding it to INFO and AAD.  Return two values: the
encapsulated key and the ciphertext.

EPHEMERAL-KEYS, a pair of a public and a private key, replaces the
fresh ephemeral key pair.  It exists only for the RFC 9180 test vectors:
reusing an ephemeral key breaks the encryption."
  (define ephemeral
    (or ephemeral-keys
        (receive (public private)
            (generate-x25519-keys)
          (cons public private))))
  (define enc (car ephemeral))
  (receive (key nonce)
      (key-schedule (kem-shared-secret (dh (cdr ephemeral) enc
                                           recipient-public)
                                       enc recipient-public)
                    info)
    (values enc
            (aead-cipher-encrypt
             (make-aead-cipher cipher/chacha20-poly1305 key)
             nonce aad 0 plaintext))))

(define (hpke-open recipient-public recipient-private enc info aad
                   ciphertext)
  "Decrypt CIPHERTEXT, sealed with 'hpke-seal' to RECIPIENT-PUBLIC,
whose private key is RECIPIENT-PRIVATE, with encapsulated key ENC, INFO
and AAD.  Return the plaintext.  Raise a 'gnutls-error' exception if the
key is wrong or any input was changed."
  (receive (key nonce)
      (key-schedule (kem-shared-secret (dh recipient-private
                                           recipient-public enc)
                                       enc recipient-public)
                    info)
    (aead-cipher-decrypt (make-aead-cipher cipher/chacha20-poly1305 key)
                         nonce aad 0 ciphertext)))
