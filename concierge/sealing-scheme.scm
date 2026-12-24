;;; SPDX-License-Identifier: Apache-2.0
;;; Copyright © 2026 SUSE LLC

(define-module (concierge sealing-scheme)
  #:use-module (srfi srfi-9)
  #:export (make-sealing-scheme
            sealing-scheme?
            sealing-scheme-name
            sealing-scheme-generate-keys
            sealing-scheme-public-key?
            sealing-scheme-seal
            sealing-scheme-open))

;;; A sealing scheme is the public key cryptography behind crypto
;;; sealers.  An application picks one when it spawns its sealers, and
;;; can switch to another later: every sealed value names its scheme,
;;; so values sealed under the old one can still be found, unsealed,
;;; and sealed again under the new one.

(define-record-type <sealing-scheme>
  (make-sealing-scheme name generate-keys public-key? seal open)
  sealing-scheme?
  ;; A symbol, written in every value sealed under this scheme.  Change
  ;; it whenever the format of sealed values changes.
  (name sealing-scheme-name)
  ;; A thunk returning a new key pair as two values: the public key and
  ;; the private key.  Keys can be any value Syrup encodes, such as
  ;; bytevectors or strings: sealers persist them and send public keys
  ;; over CapTP.
  (generate-keys sealing-scheme-generate-keys)
  ;; A predicate: is a value a public key of this scheme?
  (public-key? sealing-scheme-public-key?)
  ;; A procedure taking a non-empty list of public keys and a
  ;; bytevector, and returning the bytevector encrypted for every key.
  ;; Raise an exception if it cannot.
  (seal sealing-scheme-seal)
  ;; A procedure taking a public key, its private key, and a bytevector
  ;; returned by SEAL, and returning the plaintext, or #f if the key
  ;; pair cannot open it.
  (open sealing-scheme-open))
