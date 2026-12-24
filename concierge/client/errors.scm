;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge client errors)
  #:use-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:export (&unsupported-transport-error
            unsupported-transport-error?
            unsupported-transport-error-transport
            unsupported-transport-error
            &store-connection-severed-error
            store-connection-severed-error?
            store-connection-severed-error
            &store-timeout-error
            store-timeout-error?
            store-timeout-error-seconds
            store-timeout-error
            &invalid-envelope-error
            invalid-envelope-error?
            invalid-envelope-error))

;;; Exception types raised by (concierge client).

;; Raised when the store's sturdyref uses a transport the client has no
;; netlayer for.
(define-exception-type &unsupported-transport-error &concierge-error
  make-unsupported-transport-error
  unsupported-transport-error?
  (transport unsupported-transport-error-transport))

(define (unsupported-transport-error transport)
  "Return an &unsupported-transport-error for TRANSPORT, a symbol."
  (make-exception
   (make-unsupported-transport-error transport)
   (make-exception-with-message "Unsupported transport")
   (make-exception-with-irritants (list transport))))

;; Raised when the CapTP session to the store severs before a request
;; gets its answer.
(define-exception-type &store-connection-severed-error &concierge-error
  make-store-connection-severed-error
  store-connection-severed-error?)

(define* (store-connection-severed-error #:optional reason)
  "Return a &store-connection-severed-error.  REASON, if given, is the
reason CapTP gave for the severance."
  (make-exception
   (make-store-connection-severed-error)
   (make-exception-with-message "Connection to the store was severed")
   (make-exception-with-irritants (if reason (list reason) '()))))

;; Raised when the connection to the store and the answer to a request
;; take longer than the client is willing to wait.
(define-exception-type &store-timeout-error &concierge-error
  make-store-timeout-error
  store-timeout-error?
  (seconds store-timeout-error-seconds))

(define (store-timeout-error seconds)
  "Return a &store-timeout-error for a request that got no answer within
SECONDS."
  (make-exception
   (make-store-timeout-error seconds)
   (make-exception-with-message "Timed out waiting for the store")
   (make-exception-with-irritants
    (list (format #f "~a seconds" seconds)))))

;; Raised when an unsealed value is not a secret envelope.
(define-exception-type &invalid-envelope-error &concierge-error
  make-invalid-envelope-error
  invalid-envelope-error?)

(define (invalid-envelope-error)
  "Return an &invalid-envelope-error."
  (make-exception
   (make-invalid-envelope-error)
   (make-exception-with-message
    "The secret's value is not in the format this client writes")
   ;; 'describe-exception' needs irritants, even none.
   (make-exception-with-irritants '())))
