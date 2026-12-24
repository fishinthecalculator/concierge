;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge recipients)
  #:use-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module ((rage) #:select ((recipient? . age-recipient?)))
  #:export (&invalid-recipient-error
            invalid-recipient-error?
            recipient?
            recipient-text?
            recipient->string
            string->recipient))

;;; Recipients are age's: X25519 ("age1…") and post-quantum ("age1pq1…")
;;; recipients, and SSH public keys ("ssh-ed25519 AAAA…"), as strings.

;; Raised when a string is not an age recipient.
(define-concierge-error (invalid-recipient-error text)
  "Invalid recipient: expected an age recipient (\"age1…\") or an SSH \
public key")

(define (recipient? value)
  "Return #t if VALUE is a recipient in canonical form: an age recipient,
or an SSH public key without a comment."
  (and (age-recipient? value)
       (string=? value (canonical value))))

(define (recipient-text? text)
  "Return #t if TEXT looks like a recipient rather than an alias: it
starts with \"age1\" or \"ssh-\", whether or not it is valid."
  (or (string-prefix? "age1" text)
      (string-prefix? "ssh-" text)))

(define (recipient->string recipient)
  "Return RECIPIENT as text, which it already is."
  recipient)

;; Return TEXT without surrounding whitespace and, for an SSH public key,
;; without its comment, so that a key always compares equal to itself.
(define (canonical text)
  (define trimmed (string-trim-both text))
  (if (string-prefix? "ssh-" trimmed)
      (match (string-tokenize trimmed)
        ((type key . _) (string-append type " " key))
        (_ trimmed))
      trimmed))

(define (string->recipient text)
  "Return the recipient TEXT stands for, in canonical form: an age
recipient, or an SSH public key such as the 'host-key' of a Guix
'machine-ssh-configuration', whose comment is dropped.  Raise
&invalid-recipient-error if age cannot encrypt to it."
  (define recipient (and (string? text) (canonical text)))
  (if (and recipient (age-recipient? recipient))
      recipient
      (raise-exception (invalid-recipient-error text))))
