;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests crypto-sealers)
  #:use-module (goblins)
  #:use-module (goblins contrib syrup)
  #:use-module (concierge await)
  #:use-module (concierge crypto hpke)
  #:use-module (concierge crypto-sealers)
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

(define vat (spawn-vat #:name 'crypto-sealers))

(define (triplet)
  "Return a new crypto sealer triplet spawned in VAT."
  (with-vat vat (spawn-crypto-sealer-triplet)))

(define-values (alice-seal alice-unseal alice-sealed?) (triplet))
(define-values (bob-seal bob-unseal bob-sealed?) (triplet))
(define-values (carol-seal carol-unseal carol-sealed?) (triplet))

(define alice-and-bob
  (with-vat vat
    (spawn-crypto-sealer (append ($ alice-seal) ($ bob-seal)))))

(define (call actor . args)
  (with-vat vat (apply $ actor args)))

(define (exception-type thunk)
  "Call THUNK in VAT and return 'unseal-error or
'invalid-recipients-error if it raises one, or the value it returns."
  (guard (exception
          ((unseal-error? exception) 'unseal-error)
          ((invalid-recipients-error? exception) 'invalid-recipients-error))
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
    ((tag (_ . stanzas) payload)
     (syrup-encode (list tag stanzas payload)))))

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
  '("hunter2" (1 "two" #vu8(3)))
  (list (call alice-unseal (call alice-seal "hunter2"))
        (call alice-unseal (call alice-seal '(1 "two" #vu8(3))))))

(test-assert "a sealed value is a bytevector without the plaintext"
  (receive (sealed) (call alice-seal "hunter2")
    (and (bytevector? sealed)
         (not (contains-text? sealed "hunter2")))))

(test-assert "sealing the same value twice gives different bytes"
  (not (equal? (call alice-seal "hunter2") (call alice-seal "hunter2"))))

(test-equal "a sealer called with no argument returns its public keys"
  '(1 32 2)
  (list (length (call alice-seal))
        (bytevector-length (car (call alice-seal)))
        (length (call alice-and-bob))))

(test-equal "the checker recognizes values sealed for its key pair"
  '(#t #f #f)
  (list (call alice-sealed? (call alice-seal "hunter2"))
        (call carol-sealed? (call alice-seal "hunter2"))
        (call alice-sealed? "hunter2")))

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
  (receive (sealed) (call alice-seal "hunter2")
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
       (list "hunter2" #vu8(1 2 3) (syrup-encode '(concierge-sealed-v1)))))

(test-equal "a sealer needs a non-empty list of 32-byte public keys"
  '(invalid-recipients-error invalid-recipients-error
    invalid-recipients-error)
  (map (lambda (recipients)
         (exception-type (lambda () (spawn-crypto-sealer recipients))))
       (list '() (list #vu8(1 2 3)) "key")))

(test-equal "the unsealer accepts a promise"
  "hunter2"
  (await-promise vat
   (lambda ()
     (<- alice-unseal (<- alice-seal "hunter2")))))

(test-end "crypto-sealers")
