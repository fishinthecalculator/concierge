;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:export (&concierge-error
            concierge-error?
            describe-exception))

;; The root of every exception concierge raises.
(define-exception-type &concierge-error &error
  make-concierge-error
  concierge-error?)

(define (describe-exception exception)
  "Return a message describing EXCEPTION.  Concierge errors give their
message and irritants; any other exception is written as is."
  (match exception
    ((? concierge-error?)
     (format #f "~a~{: ~a~}."
             (exception-message exception)
             (exception-irritants exception)))
    (_ exception)))
