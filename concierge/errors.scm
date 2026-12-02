;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge errors)
  #:use-module ((goblins ocapn captp-types) #:select (mystery-exception?))
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 format)
  #:use-module (ice-9 match)
  #:export (&concierge-error
            concierge-error?
            describe-exception))

;; The root of every exception concierge raises.
(define-exception-type &concierge-error &error
  make-concierge-error
  concierge-error?)

(define (message-and-irritants exception)
  "Return the message of EXCEPTION followed by its irritants"
  (format #f "~a~{: ~a~}."
          (exception-message exception)
          (exception-irritants exception)))

(define (describe-exception exception)
  "Return a message describing EXCEPTION.  Concierge errors and the
mystery exceptions CapTP gives for errors in remote objects give their
message and irritants; any other exception is written as is."
  (match exception
    ((? concierge-error?)
     (message-and-irritants exception))
    ;; CapTP hides the details of a remote error and sends a mystery
    ;; exception with a fixed message instead.
    ((? mystery-exception?)
     (message-and-irritants exception))
    (_ exception)))
