;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge client errors)
  #:use-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:export (&unsupported-transport-error
            unsupported-transport-error?
            unsupported-transport-error
            &store-connection-severed-error
            store-connection-severed-error?
            store-connection-severed-error
            &store-timeout-error
            store-timeout-error?
            store-timeout-error
            &unseal-error
            unseal-error?
            unseal-error
            &invalid-envelope-error
            invalid-envelope-error?
            invalid-envelope-error))

;;; Exception types raised by (concierge client).

;; Raised when the store's sturdyref uses a transport the client has no
;; netlayer for.
(define-concierge-error (unsupported-transport-error transport)
  "Return an &unsupported-transport-error for TRANSPORT, a symbol."
  "Unsupported transport")

;; Raised when the CapTP session to the store severs before a request
;; gets its answer.
(define-concierge-error (store-connection-severed-error #:optional reason)
  "Return a &store-connection-severed-error.  REASON, if given, is the
reason CapTP gave for the severance."
  "Connection to the store was severed"
  (if reason (list reason) '()))

;; Raised when the connection to the store and the answer to a request
;; take longer than the client is willing to wait.
(define-concierge-error (store-timeout-error seconds)
  "Return a &store-timeout-error for a request that got no answer within
SECONDS."
  "Timed out waiting for the store"
  (list (format #f "~a seconds" seconds)))

;; Raised when an unsealer cannot open a value: it was sealed for other
;; recipients or under another scheme, was changed, or is not a sealed
;; value.
(define-concierge-error (unseal-error)
  "Cannot unseal: the value is not sealed for this unsealer, or was \
changed")

;; Raised when an unsealed value is not a secret envelope.
(define-concierge-error (invalid-envelope-error)
  "Return an &invalid-envelope-error."
  "The secret's value is not in the format this client writes")
