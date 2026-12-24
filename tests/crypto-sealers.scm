;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests crypto-sealers)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins contrib syrup)
  #:use-module (goblins persistence-store memory)
  #:use-module (concierge await)
  #:use-module (concierge crypto hpke)
  #:use-module (concierge crypto-sealers)
  #:use-module (concierge sealing-scheme)
  #:use-module (concierge sealing-scheme hpke)
  #:use-module ((gnutls) #:select (gnutls-random random-level/nonce))
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 format)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-64)
  #:use-module (tests utils))

(define (hex->bytevector hex)
  (u8-list->bytevector
   (map (lambda (i)
          (string->number (substring hex (* 2 i) (+ 2 (* 2 i))) 16))
        (iota (quotient (string-length hex) 2)))))

(define (bytevector->hex bytevector)
  (format #f "~{~2,'0x~}" (bytevector->u8-list bytevector)))

;;; RFC 9180, appendix A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
;;; ChaCha20Poly1305, base mode, sequence number 0.
(define rfc-info (hex->bytevector "4f6465206f6e2061204772656369616e2055726e"))
(define rfc-pk-e
  (hex->bytevector
   "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"))
(define rfc-sk-e
  (hex->bytevector
   "f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600"))
(define rfc-pk-r
  (hex->bytevector
   "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a"))
(define rfc-sk-r
  (hex->bytevector
   "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb"))
(define rfc-pt
  (hex->bytevector
   "4265617574792069732074727574682c20747275746820626561757479"))
(define rfc-aad (hex->bytevector "436f756e742d30"))
(define rfc-ct
  (string-append
   "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db"
   "21993c62ce81883d2dd1b51a28"))

(define (test-keys)
  (define key (gnutls-random random-level/nonce 8))
  (values key key))

(define (test-public-key? key)
  (and (bytevector? key) (= (bytevector-length key) 8)))

(define (test-seal recipients plaintext)
  (syrup-encode (list recipients plaintext)))

(define (test-open public-key _private-key body)
  (match (syrup-decode body)
    ((recipients plaintext)
     (and (member public-key recipients) plaintext))))

;; A second scheme, without any cryptography, to check moving between
;; schemes.
(define test-scheme
  (make-sealing-scheme 'test-plain test-keys test-public-key? test-seal
                       test-open))

(define vat (spawn-vat #:name 'crypto-sealers))

(define (triplet)
  "Return a new crypto sealer triplet spawned in VAT."
  (with-vat vat (spawn-crypto-sealer-triplet hpke-x25519-scheme)))

(define-values (alice-seal alice-unseal alice-sealed?) (triplet))
(define-values (bob-seal bob-unseal bob-sealed?) (triplet))
(define-values (carol-seal carol-unseal carol-sealed?) (triplet))

(define alice-and-bob
  (with-vat vat
    (spawn-crypto-sealer hpke-x25519-scheme
                         (append ($ alice-seal) ($ bob-seal)))))

(define (call actor . args)
  (with-vat vat (apply $ actor args)))

(define (exception-type thunk)
  "Call THUNK in VAT and return the name of the concierge error it
raises, or the value it returns."
  (guard (exception
          ((unseal-error? exception) 'unseal-error)
          ((invalid-recipients-error? exception) 'invalid-recipients-error)
          ((unknown-sealing-scheme-error? exception)
           'unknown-sealing-scheme-error))
    (with-vat vat (thunk))))

(define (flip-byte bytevector index)
  "Return a copy of BYTEVECTOR with the byte at INDEX changed."
  (u8-list->bytevector
   (map (lambda (byte i)
          (if (= i index) (logxor byte 1) byte))
        (bytevector->u8-list bytevector)
        (iota (bytevector-length bytevector)))))

(define (drop-first-stanza sealed)
  "Return SEALED without the first recipient's stanza."
  (match (syrup-decode sealed)
    ((tag name body)
     (match (syrup-decode body)
       (((_ . stanzas) payload)
        (syrup-encode
         (list tag name (syrup-encode (list stanzas payload)))))))))

(test-begin "crypto-sealers")

(test-equal "HPKE matches the RFC 9180 test vector"
  (list rfc-pk-e rfc-ct)
  (receive (enc ciphertext)
      (hpke-seal rfc-pk-r rfc-info rfc-aad rfc-pt
                 #:ephemeral-keys (cons rfc-pk-e rfc-sk-e))
    (list enc (bytevector->hex ciphertext))))

(test-equal "HPKE opens the RFC 9180 test vector"
  rfc-pt
  (hpke-open rfc-pk-r rfc-sk-r rfc-pk-e rfc-info rfc-aad
             (hex->bytevector rfc-ct)))

(test-equal "unseal what was sealed"
  '("apple" (1 "two" #vu8(3)))
  (list (call alice-unseal (call alice-seal "apple"))
        (call alice-unseal (call alice-seal '(1 "two" #vu8(3))))))

(test-assert "a sealed value is a bytevector without the plaintext"
  (receive (sealed) (call alice-seal "apple")
    (and (bytevector? sealed)
         (not (contains-text? sealed "apple")))))

(test-assert "sealing the same value twice gives different bytes"
  (not (equal? (call alice-seal "apple") (call alice-seal "apple"))))

(test-equal "a sealer called with no argument returns its public keys"
  '(1 32 2)
  (list (length (call alice-seal))
        (bytevector-length (car (call alice-seal)))
        (length (call alice-and-bob))))

(test-equal "the checker recognizes values sealed for its key pair"
  '(#t #f #f)
  (list (call alice-sealed? (call alice-seal "apple"))
        (call carol-sealed? (call alice-seal "apple"))
        (call alice-sealed? "apple")))

(test-equal "a value sealed for several recipients opens for each"
  '("shared" "shared" #t #t)
  (receive (sealed) (call alice-and-bob "shared")
    (list (call alice-unseal sealed)
          (call bob-unseal sealed)
          (call alice-sealed? sealed)
          (call bob-sealed? sealed))))

(test-equal "other recipients cannot unseal"
  '(unseal-error #f)
  (receive (sealed) (call alice-and-bob "shared")
    (list (exception-type (lambda () ($ carol-unseal sealed)))
          (call carol-sealed? sealed))))

(test-equal "a changed sealed value does not unseal"
  'unseal-error
  (receive (sealed) (call alice-seal "apple")
    (exception-type
     (lambda ()
       ($ alice-unseal (flip-byte sealed (- (bytevector-length sealed) 1)))))))

(test-equal "dropping a recipient breaks the value for the others"
  'unseal-error
  (receive (sealed) (call alice-and-bob "shared")
    (exception-type
     (lambda () ($ bob-unseal (drop-first-stanza sealed))))))

(test-equal "values that are not sealed do not unseal"
  '(unseal-error unseal-error unseal-error)
  (map (lambda (value)
         (exception-type (lambda () ($ alice-unseal value))))
       (list "apple" #vu8(1 2 3) (syrup-encode '(concierge-sealed)))))

(test-equal "a sealer needs a non-empty list of the scheme's public keys"
  '(invalid-recipients-error invalid-recipients-error
    invalid-recipients-error)
  (map (lambda (recipients)
         (exception-type
          (lambda () (spawn-crypto-sealer hpke-x25519-scheme recipients))))
       (list '() (list #vu8(1 2 3)) "key")))

(test-equal "the unsealer accepts a promise"
  "apple"
  (await-promise vat
   (lambda ()
     (<- alice-unseal (<- alice-seal "apple")))))

(define-values (test-seal-it test-unseal test-sealed?)
  (with-vat vat (spawn-crypto-sealer-triplet test-scheme)))

(test-equal "a sealed value names its scheme"
  '(hpke-x25519-chacha20poly1305 test-plain #f)
  (list (sealed-scheme-name (call alice-seal "apple"))
        (sealed-scheme-name (call test-seal-it "apple"))
        (sealed-scheme-name "apple")))

(define (open-across-schemes)
  "Try to open a value of each scheme with the other scheme's unsealer
and checker."
  (define hpke-sealed (call alice-seal "apple"))
  (define test-sealed (call test-seal-it "apple"))
  (list (exception-type (lambda () ($ test-unseal hpke-sealed)))
        (exception-type (lambda () ($ alice-unseal test-sealed)))
        (call alice-sealed? test-sealed)))

(test-equal "an unsealer only opens values of its scheme"
  '(unseal-error unseal-error #f)
  (open-across-schemes))

(test-equal "a value moves to another scheme"
  '(test-plain "apple")
  (receive (sealed)
      (call test-seal-it (call alice-unseal (call alice-seal "apple")))
    (list (sealed-scheme-name sealed) (call test-unseal sealed))))

(define (restore-with schemes)
  "Persist a sealer triplet of TEST-SCHEME and HPKE-X25519-SCHEME, restore
it with SCHEMES, and return the restored unsealers' results on values
sealed before the restart, or 'restore-failed."
  (define store (make-memory-store))
  (define (env schemes)
    (persistence-env-compose (crypto-sealers-env schemes) cell-env))
  (define (spawn-both)
    (receive (seal-1 unseal-1 _sealed-1?)
        (spawn-crypto-sealer-triplet test-scheme)
      (receive (seal-2 unseal-2 _sealed-2?)
          (spawn-crypto-sealer-triplet hpke-x25519-scheme)
        (list seal-1 unseal-1 seal-2 unseal-2))))
  (define sealed
    (receive (vat seal-unseal-list)
        (spawn-persistent-vat (env (list test-scheme hpke-x25519-scheme))
                              (lambda () (spawn ^cell (spawn-both)))
                              store)
      (with-vat vat
        (match ($ seal-unseal-list)
          ((seal-1 _ seal-2 _)
           (list ($ seal-1 "apple") ($ seal-2 "apple")))))))
  ;; Goblins wraps the exception of a failed restore in a match error.
  (guard (_ (#t 'restore-failed))
    (receive (vat seal-unseal-list)
        (spawn-persistent-vat (env schemes) (const #f) store)
      (with-vat vat
        (match ($ seal-unseal-list)
          ((_ unseal-1 _ unseal-2)
           (list ($ unseal-1 (car sealed)) ($ unseal-2 (cadr sealed)))))))))

(test-equal "sealers of two schemes survive a restart"
  '("apple" "apple")
  (restore-with (list test-scheme hpke-x25519-scheme)))

(test-equal "restoring a sealer needs its scheme"
  'restore-failed
  (restore-with (list hpke-x25519-scheme)))

(test-end "crypto-sealers")
