;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge identity)
  #:use-module (goblins)
  #:use-module (goblins persistence-store bloblin)
  #:use-module (concierge crypto-sealers)
  #:use-module (concierge errors)
  #:use-module ((concierge recipients) #:select (recipient->string))
  #:use-module (concierge recipients ssh)
  #:use-module (concierge sealing-scheme hpke)
  #:use-module (concierge utils)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module (srfi srfi-9)
  #:export (%sealing-scheme
            &identity-directory-error
            identity-directory-error?
            &conflicting-identity-options-error
            conflicting-identity-options-error?
            identity?
            identity-vat
            identity-seal
            identity-unseal
            identity-sealed?
            identity-directory
            spawn-identity-vat
            spawn-ssh-identity-vat
            load-identity
            print-identity))

;;; The client's identity: a crypto sealer triplet in a persistent vat.
;;; The client seals values before sending them to the store and unseals
;;; what it gets back, so the store only ever holds ciphertext.  The
;;; private key is stored unencrypted, like an ssh key without a
;;; passphrase, and losing it means losing every secret sealed for it.
;;;
;;; An identity can also be derived from an ed25519 SSH key, such as a
;;; host's SSH host key.  Then nothing is persisted: the key pair is
;;; derived again on each run.

;; Every secret is sealed under this scheme.  To move to another one, add
;; it to 'crypto-sealers-env' next to this one, then seal every value
;; again (see 'sealed-scheme-name').
(define %sealing-scheme hpke-x25519-scheme)

;; Raised when no directory for the identity can be found.
(define-concierge-error (identity-directory-error)
  "Cannot find a directory for the identity: set XDG_DATA_HOME or \
HOME")

;; Raised when the client is given more than one identity source.
(define-concierge-error (conflicting-identity-options-error)
  "Give either --identity-directory or --ssh-host-key, not both")

(define-record-type <identity>
  (make-identity vat seal unseal sealed?)
  identity?
  (vat identity-vat)
  (seal identity-seal)
  (unseal identity-unseal)
  (sealed? identity-sealed?))

(define* (identity-directory #:key (getenv getenv))
  "Return the directory where the client keeps its identity:
$XDG_DATA_HOME/concierge/identity, else
$HOME/.local/share/concierge/identity.  Raise &identity-directory-error
if neither variable is set to a non-empty value.

It lives in the XDG data directory, not the state directory, because
losing it cannot be undone.  GETENV can be replaced in tests."
  (match (xdg-directory "XDG_DATA_HOME" ".local/share" #:getenv getenv)
    (#f (raise-exception (identity-directory-error)))
    (directory (string-append directory "/identity"))))

(define (spawn-identity-vat directory)
  "Spawn a persistent vat holding the identity kept in a Bloblin store in
DIRECTORY, creating DIRECTORY and a new identity the first time.  Return
an identity: the vat and the seal, unseal, and check capabilities of its
crypto sealer triplet."
  (mkdir-p directory)
  (receive (vat seal unseal sealed?)
      (spawn-persistent-vat (crypto-sealers-env (list %sealing-scheme))
                            (lambda ()
                              (spawn-crypto-sealer-triplet %sealing-scheme))
                            (make-bloblin-store directory))
    (make-identity vat seal unseal sealed?)))

(define (spawn-ssh-identity-vat file)
  "Spawn a vat holding an identity derived from the unencrypted ed25519
SSH private key in FILE.  Return an identity, like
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
        (spawn-crypto-sealer-triplet %sealing-scheme #:keys keys))
    (make-identity vat seal unseal sealed?)))

(define* (load-identity #:key directory ssh-key-file)
  "Return the client's identity, like 'spawn-identity-vat': the one derived from the SSH private key in SSH-KEY-FILE if
it is given, else the one kept in DIRECTORY if it is given, else the one
in 'identity-directory'.  Raise &conflicting-identity-options-error if
both DIRECTORY and SSH-KEY-FILE are given."
  (match (list directory ssh-key-file)
    ((#f #f) (spawn-identity-vat (identity-directory)))
    ((directory #f) (spawn-identity-vat directory))
    ((#f ssh-key-file) (spawn-ssh-identity-vat ssh-key-file))
    (_ (raise-exception (conflicting-identity-options-error)))))

(define* (print-identity identity
                         #:key (output-port (current-output-port)))
  "Print the public key IDENTITY seals for, in the \"cpk:\" format, to
OUTPUT-PORT.  This is supposed to be called outside a vat.  Return 0."
  (with-vat (identity-vat identity)
    (for-each (lambda (key)
                (format output-port "~a\n" (recipient->string key)))
              ($ (identity-seal identity))))
  0)
