;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests crypto-sealers)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins contrib syrup)
  #:use-module (goblins persistence-store memory)
  #:use-module (concierge await)
  #:use-module (concierge crypto-sealers)
  #:use-module (concierge sealing-scheme)
  #:use-module (concierge sealing-scheme age)
  #:use-module ((gnutls) #:select (gnutls-random random-level/nonce))
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-64)
  #:use-module (tests utils))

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
  (with-vat vat (spawn-crypto-sealer-triplet age-scheme)))

(define-values (alice-seal alice-unseal alice-sealed?) (triplet))
(define-values (bob-seal bob-unseal bob-sealed?) (triplet))
(define-values (carol-seal carol-unseal carol-sealed?) (triplet))

(define alice-and-bob
  (with-vat vat
    (spawn-crypto-sealer age-scheme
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

(test-begin "crypto-sealers")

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
  '(1 #t 2)
  (list (length (call alice-seal))
        (string-prefix? "age1pq1" (car (call alice-seal)))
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
          (lambda () (spawn-crypto-sealer age-scheme recipients))))
       (list '() (list #vu8(1 2 3)) "key")))

(test-equal "the unsealer accepts a promise"
  "apple"
  (await-promise vat
   (lambda ()
     (<- alice-unseal (<- alice-seal "apple")))))

(define-values (test-seal-it test-unseal test-sealed?)
  (with-vat vat (spawn-crypto-sealer-triplet test-scheme)))

(test-equal "a sealed value names its scheme"
  '(age test-plain #f)
  (list (sealed-scheme-name (call alice-seal "apple"))
        (sealed-scheme-name (call test-seal-it "apple"))
        (sealed-scheme-name "apple")))

(define (open-across-schemes)
  "Try to open a value of each scheme with the other scheme's unsealer
and checker."
  (define age-sealed (call alice-seal "apple"))
  (define test-sealed (call test-seal-it "apple"))
  (list (exception-type (lambda () ($ test-unseal age-sealed)))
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
  "Persist a sealer triplet of TEST-SCHEME and AGE-SCHEME, restore
it with SCHEMES, and return the restored unsealers' results on values
sealed before the restart, or 'restore-failed."
  (define store (make-memory-store))
  (define (env schemes)
    (persistence-env-compose (crypto-sealers-env schemes) cell-env))
  (define (spawn-both)
    (receive (seal-1 unseal-1 _sealed-1?)
        (spawn-crypto-sealer-triplet test-scheme)
      (receive (seal-2 unseal-2 _sealed-2?)
          (spawn-crypto-sealer-triplet age-scheme)
        (list seal-1 unseal-1 seal-2 unseal-2))))
  (define sealed
    (receive (vat seal-unseal-list)
        (spawn-persistent-vat (env (list test-scheme age-scheme))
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
  (restore-with (list test-scheme age-scheme)))

(test-equal "restoring a sealer needs its scheme"
  'restore-failed
  (restore-with (list age-scheme)))

(test-end "crypto-sealers")
