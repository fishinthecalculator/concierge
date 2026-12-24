;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge identity)
  #:use-module (goblins)
  #:use-module (goblins persistence-store bloblin)
  #:use-module (concierge crypto-sealers)
  #:use-module (concierge errors)
  #:use-module (concierge utils)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:export (&identity-directory-error
            identity-directory-error?
            identity-directory
            spawn-identity-vat))

;;; The client's identity: a crypto sealer triplet in a persistent vat.
;;; The client seals values before sending them to the store and unseals
;;; what it gets back, so the store only ever holds ciphertext.  The
;;; private key is stored unencrypted, like an ssh key without a
;;; passphrase, and losing it means losing every secret sealed for it.

;; Raised when no directory for the identity can be found.
(define-exception-type &identity-directory-error &concierge-error
  make-identity-directory-error
  identity-directory-error?)

(define (identity-directory-error)
  (make-exception
   (make-identity-directory-error)
   (make-exception-with-message
    "Cannot find a directory for the identity: set XDG_DATA_HOME or \
HOME")
   ;; 'describe-exception' needs irritants, even none.
   (make-exception-with-irritants '())))

(define* (identity-directory #:key (getenv getenv))
  "Return the directory where the client keeps its identity:
$XDG_DATA_HOME/concierge/identity, else
$HOME/.local/share/concierge/identity.  Raise &identity-directory-error
if neither variable is set to a non-empty value.

It lives in the XDG data directory, not the state directory, because
losing it cannot be undone.  GETENV can be replaced in tests."
  (define (in-data-home data-home)
    (string-append data-home "/concierge/identity"))
  (match (map (compose non-empty getenv) '("XDG_DATA_HOME" "HOME"))
    (((? string? data-home) _) (in-data-home data-home))
    ((#f (? string? home)) (in-data-home (string-append home "/.local/share")))
    ((#f #f) (raise-exception (identity-directory-error)))))

(define (spawn-identity-vat directory)
  "Spawn a persistent vat holding the identity kept in a Bloblin store in
DIRECTORY, creating DIRECTORY and a new identity the first time.  Return
four values: the vat and the seal, unseal, and check capabilities of the
identity's crypto sealer triplet."
  (mkdir-p directory)
  (spawn-persistent-vat crypto-sealers-env
                        spawn-crypto-sealer-triplet
                        (make-bloblin-store directory)))
