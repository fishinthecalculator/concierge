;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests identity)
  #:use-module (goblins)
  #:use-module (concierge identity)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 receive)
  #:use-module (rnrs bytevectors)
  #:use-module (srfi srfi-64)
  #:use-module (tests utils))

(define (seal-and-restart directory)
  "Seal a secret with a new identity in DIRECTORY, restart the identity
from DIRECTORY, and unseal the secret with it.  Return the unsealed
value, whether the restarted identity kept its public key, and whether
DIRECTORY holds the plaintext."
  (define first (spawn-identity-vat directory))
  (define-values (sealed public-keys)
    (with-vat (identity-vat first)
      (values ($ (identity-seal first) "apple") ($ (identity-seal first)))))
  (define restarted (spawn-identity-vat directory))
  (with-vat (identity-vat restarted)
    (list ($ (identity-unseal restarted) sealed)
          (equal? public-keys ($ (identity-seal restarted)))
          (directory-contains-text? directory "apple"))))

(define (nested-directory directory)
  (string-append directory "/a/b"))

(test-begin "identity")

(test-equal "the identity lives in XDG_DATA_HOME"
  "/data/concierge/identity"
  (identity-directory
   #:getenv (environment '(("XDG_DATA_HOME" . "/data")
                           ("HOME" . "/home/user")))))

(test-equal "the identity falls back to HOME"
  "/home/user/.local/share/concierge/identity"
  (identity-directory
   #:getenv (environment '(("XDG_DATA_HOME" . "")
                           ("HOME" . "/home/user")))))

(test-assert "no identity directory without XDG_DATA_HOME or HOME"
  (guard (exception ((identity-directory-error? exception) #t))
    (identity-directory #:getenv (environment '()))
    #f))

(test-equal "an identity survives a restart and stores no plaintext"
  '("apple" #t #f)
  (call-with-temporary-directory seal-and-restart))

(test-equal "the identity directory is created private"
  #o700
  (call-with-temporary-directory
   (lambda (directory)
     (spawn-identity-vat (nested-directory directory))
     (stat:perms (stat (nested-directory directory))))))

(test-equal "an identity is either a directory or an SSH key"
  #t
  (guard (exception
          ((conflicting-identity-options-error? exception) #t))
    (load-identity #:directory "/tmp" #:ssh-key-file "/tmp/key")
    #f))

(test-end "identity")
