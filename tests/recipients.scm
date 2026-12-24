;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests recipients)
  #:use-module (concierge recipients)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 receive)
  #:use-module ((rage) #:select (generate-identity))
  #:use-module (srfi srfi-64)
  #:use-module (tests utils))

(define (new-recipient post-quantum?)
  "Return the recipient of a new age identity."
  (receive (_identity recipient)
      (generate-identity #:post-quantum? post-quantum?)
    recipient))

(define %pq-recipient (new-recipient #t))
(define %classic-recipient (new-recipient #f))

(define (raised thunk)
  "Call THUNK and return 'invalid-recipient-error if it raises that
exception, or 'none."
  (guard (exception
          ((invalid-recipient-error? exception) 'invalid-recipient-error))
    (thunk)
    'none))

(define (ssh-key-without-comment line)
  "Return LINE, an SSH public key, without its comment."
  (string-join (list-head (string-tokenize line) 2) " "))

(test-begin "recipients")

(test-equal "age recipients survive a round trip through text"
  (list %pq-recipient %classic-recipient)
  (map (compose recipient->string string->recipient)
       (list %pq-recipient %classic-recipient)))

(test-equal "an SSH public key loses its comment"
  (ssh-key-without-comment %ssh-public-key)
  (string->recipient %ssh-public-key))

(test-equal "only canonical recipients are recipients"
  '(#t #t #f #t)
  (map recipient?
       (list %pq-recipient %classic-recipient %ssh-public-key
             (string->recipient %ssh-public-key))))

(test-equal "RSA SSH public keys are recipients too"
  #t
  (recipient? (string->recipient %ssh-rsa-public-key)))

(test-equal "a pasted sturdyref is not a recipient"
  'invalid-recipient-error
  (raised (lambda () (string->recipient "ocapn://abc.iroh/s/xyz"))))

(test-equal "a mangled recipient is not a recipient"
  '(invalid-recipient-error invalid-recipient-error)
  (map (lambda (text) (raised (lambda () (string->recipient text))))
       (list (string-append %classic-recipient "q")
             "ssh-ed25519 AAAA")))

(test-equal "recipient text is told apart from aliases"
  '(#t #t #t #f)
  (map recipient-text?
       (list %pq-recipient "age1nope" %ssh-public-key "banana")))

(test-end "recipients")
