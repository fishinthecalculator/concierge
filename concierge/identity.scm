;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge identity)
  #:use-module (goblins)
  #:use-module (goblins persistence-store bloblin)
  #:use-module (concierge crypto-sealers)
  #:use-module (concierge errors)
  #:use-module (concierge recipients ssh)
  #:use-module (concierge utils)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:export (&identity-directory-error
            identity-directory-error?
            &conflicting-identity-options-error
            conflicting-identity-options-error?
            identity-directory
            spawn-identity-vat
            spawn-ssh-identity-vat
            load-identity))

;;; The client's identity: a crypto sealer triplet in a persistent vat.
;;; The client seals values before sending them to the store and unseals
;;; what it gets back, so the store only ever holds ciphertext.  The
;;; private key is stored unencrypted, like an ssh key without a
;;; passphrase, and losing it means losing every secret sealed for it.
;;;
;;; An identity can also be derived from an ed25519 SSH key, such as a
;;; host's SSH host key.  Then nothing is persisted: the key pair is
;;; derived again on each run.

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

;; Raised when the client is given more than one identity source.
(define-exception-type &conflicting-identity-options-error &concierge-error
  make-conflicting-identity-options-error
  conflicting-identity-options-error?)

(define (conflicting-identity-options-error)
  (make-exception
   (make-conflicting-identity-options-error)
   (make-exception-with-message
    "Give either --identity-directory or --ssh-host-key, not both")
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

(define (spawn-ssh-identity-vat file)
  "Spawn a vat holding an identity derived from the unencrypted ed25519
SSH private key in FILE.  Return four values, like
'spawn-identity-vat'.  Nothing is persisted.  Raise
&invalid-ssh-key-error or &encrypted-ssh-key-error if FILE cannot be
used."
  (define keys
    (receive (public-key private-key)
        (ssh-private-key-file->keys file)
      (cons public-key private-key)))
  (define vat (spawn-vat #:name 'identity))
  (receive (seal unseal sealed?)
      (with-vat vat
        (spawn-crypto-sealer-triplet #:keys keys))
    (values vat seal unseal sealed?)))

(define* (load-identity #:key directory ssh-key-file)
  "Return four values, like 'spawn-identity-vat', for the client's
identity: the one derived from the SSH private key in SSH-KEY-FILE if
it is given, else the one kept in DIRECTORY if it is given, else the one
in 'identity-directory'.  Raise &conflicting-identity-options-error if
both DIRECTORY and SSH-KEY-FILE are given."
  (match (list directory ssh-key-file)
    ((#f #f) (spawn-identity-vat (identity-directory)))
    ((directory #f) (spawn-identity-vat directory))
    ((#f ssh-key-file) (spawn-ssh-identity-vat ssh-key-file))
    (_ (raise-exception (conflicting-identity-options-error)))))
