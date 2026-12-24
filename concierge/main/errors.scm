;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge main errors)
  #:use-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:export (&unknown-subcommand-error
            unknown-subcommand-error?
            unknown-subcommand-error-subcommand
            unknown-subcommand-error
            &unsupported-transport-error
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
            &secret-file-error
            secret-file-error?
            secret-file-error-file
            secret-file-error))

;;; Exception types raised by the client in (concierge main).

;; Raised when asked to run a subcommand the client does not know.
(define-exception-type &unknown-subcommand-error &concierge-error
  make-unknown-subcommand-error
  unknown-subcommand-error?
  (subcommand unknown-subcommand-error-subcommand))

(define (unknown-subcommand-error subcommand)
  (make-exception
   (make-unknown-subcommand-error subcommand)
   (make-exception-with-message "Unknown subcommand")
   (make-exception-with-irritants (list subcommand))))

;; Raised when the store's sturdyref uses a transport the client has no
;; netlayer for.
(define-exception-type &unsupported-transport-error &concierge-error
  make-unsupported-transport-error
  unsupported-transport-error?
  (transport unsupported-transport-error-transport))

(define (unsupported-transport-error transport)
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

;; Raised when the client cannot read a secret's value from a file.
(define-exception-type &secret-file-error &concierge-error
  make-secret-file-error
  secret-file-error?
  (file secret-file-error-file))

(define (secret-file-error file reason)
  "Return a &secret-file-error for FILE, which could not be read because
of REASON, a string such as \"No such file or directory\"."
  (make-exception
   (make-secret-file-error file)
   (make-exception-with-message "Cannot read the secret value")
   (make-exception-with-irritants (list file reason))))
