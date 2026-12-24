;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests recipients)
  #:use-module (concierge recipients)
  #:use-module (ice-9 exceptions)
  #:use-module ((rnrs bytevectors) #:select (make-bytevector))
  #:use-module (srfi srfi-64))

;; A recipient as text.  (tests recipients ssh) derives it from an SSH
;; key.
(define %recipient "cpk:pCc1mZueU-xqLYbEpgum7EgSpU3o-VIsHkqEt4-BHTY")

(define (raised thunk)
  "Call THUNK and return 'invalid-recipient-error if it raises that
exception, or 'none."
  (guard (exception
          ((invalid-recipient-error? exception) 'invalid-recipient-error))
    (thunk)
    'none))

(test-begin "recipients")

(test-equal "a recipient survives a round trip through text"
  %recipient
  (recipient->string (string->recipient %recipient)))

(test-equal "a pasted sturdyref is not a recipient"
  'invalid-recipient-error
  (raised (lambda () (string->recipient "ocapn://abc.iroh/s/xyz"))))

(test-equal "a recipient must be 32 bytes"
  'invalid-recipient-error
  (raised (lambda ()
            (string->recipient
             (recipient->string (make-bytevector 31 1))))))

(test-equal "a recipient must be canonical base64url"
  'invalid-recipient-error
  ;; The last character carries 4 bits, and the others must be zero.
  (raised (lambda ()
            (string->recipient
             "cpk:pCc1mZueU-xqLYbEpgum7EgSpU3o-VIsHkqEt4-BHTZ"))))

(test-end "recipients")
