;;; SPDX-License-Identifier: Apache-2.0
;;; Copyright © 2026 SUSE LLC

(define-module (concierge sealing-scheme age)
  #:use-module (concierge errors)
  #:use-module (concierge sealing-scheme)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 receive)
  #:use-module ((rage) #:prefix rage:)
  #:export (&age-seal-error
            age-seal-error?
            age-scheme))

;;; The sealing scheme built on age (https://age-encryption.org), through
;;; guile-rage.  A sealed body is a binary age file.  Public keys are age
;;; recipients ("age1…", "age1pq1…", or "ssh-ed25519 …"), and private keys
;;; are age secret keys or OpenSSH private keys, all as strings.  age
;;; does the multi-recipient format itself.

;; Raised when age cannot seal, for example for post-quantum and classic
;; recipients at once.  The irritant is age's message.
(define-concierge-error (age-seal-error reason)
  "Cannot seal with age")

(define (generate-keys)
  ;; age recommends post-quantum identities for new keys.  age cannot
  ;; encrypt to post-quantum and classic recipients (such as SSH keys)
  ;; at once.
  (receive (identity recipient)
      (rage:generate-identity)
    (values recipient identity)))

(define (seal-body recipients plaintext)
  (guard (exception
          ((rage:rage-error? exception)
           (raise-exception (age-seal-error (exception-message exception)))))
    (rage:encrypt recipients plaintext)))

(define (open-body _public-key private-key body)
  (guard (exception ((rage:rage-error? exception) #f))
    (rage:decrypt (list private-key) body)))

(define age-scheme
  ;; The sealing scheme built on age.
  (make-sealing-scheme 'age generate-keys rage:recipient? seal-body
                       open-body))
