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
            secret-file-error
            &secret-changed-error
            secret-changed-error?
            secret-changed-error
            &unknown-recipient-error
            unknown-recipient-error?
            unknown-recipient-error
            &invalid-envelope-error
            invalid-envelope-error?
            invalid-envelope-error
            &secret-output-error
            secret-output-error?
            secret-output-error-file
            secret-output-error
            &unknown-user-error
            unknown-user-error?
            unknown-user-error
            &unknown-group-error
            unknown-group-error?
            unknown-group-error
            &grant-fetch-error
            grant-fetch-error?
            grant-fetch-error-variable
            grant-fetch-error
            &environment-value-error
            environment-value-error?
            environment-value-error-variable
            environment-value-error
            &program-error
            program-error?
            program-error-program
            program-error))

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

;; Raised when a secret changed between the moment the client read it
;; and the moment it wrote it, so the write was refused.
(define-exception-type &secret-changed-error &concierge-error
  make-secret-changed-error
  secret-changed-error?)

(define (secret-changed-error name)
  "Return a &secret-changed-error for the secret NAME."
  (make-exception
   (make-secret-changed-error)
   (make-exception-with-message
    "The secret was changed by someone else meanwhile, try again")
   (make-exception-with-irritants (list name))))

;; Raised when --recipient names neither a public key nor an alias from
;; the recipients file.
(define-exception-type &unknown-recipient-error &concierge-error
  make-unknown-recipient-error
  unknown-recipient-error?)

(define (unknown-recipient-error alias)
  "Return an &unknown-recipient-error for ALIAS."
  (make-exception
   (make-unknown-recipient-error)
   (make-exception-with-message
    "Unknown recipient: not a \"cpk:\" key or an alias in the recipients \
file")
   (make-exception-with-irritants (list alias))))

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

;; Raised when the client cannot write a secret's value to a file.
(define-exception-type &secret-output-error &concierge-error
  make-secret-output-error
  secret-output-error?
  (file secret-output-error-file))

(define (secret-output-error file reason)
  "Return a &secret-output-error for FILE, which could not be written
because of REASON, a string such as \"Permission denied\"."
  (make-exception
   (make-secret-output-error file)
   (make-exception-with-message "Cannot write the secret value")
   (make-exception-with-irritants (list file reason))))

;; Raised when --owner names no user of this system.
(define-exception-type &unknown-user-error &concierge-error
  make-unknown-user-error
  unknown-user-error?)

(define (unknown-user-error user)
  "Return an &unknown-user-error for USER, a user name."
  (make-exception
   (make-unknown-user-error)
   (make-exception-with-message "Unknown user")
   (make-exception-with-irritants (list user))))

;; Raised when --group names no group of this system.
(define-exception-type &unknown-group-error &concierge-error
  make-unknown-group-error
  unknown-group-error?)

(define (unknown-group-error group)
  "Return an &unknown-group-error for GROUP, a group name."
  (make-exception
   (make-unknown-group-error)
   (make-exception-with-message "Unknown group")
   (make-exception-with-irritants (list group))))

;; Raised when 'exec' cannot fetch or open the secret for a variable.
(define-exception-type &grant-fetch-error &concierge-error
  make-grant-fetch-error
  grant-fetch-error?
  (variable grant-fetch-error-variable))

(define (grant-fetch-error variable reason)
  "Return a &grant-fetch-error for the environment variable VARIABLE,
whose grant could not be fetched or opened because of REASON, a
string."
  (make-exception
   (make-grant-fetch-error variable)
   (make-exception-with-message "Cannot fetch the secret for the variable")
   (make-exception-with-irritants (list variable reason))))

;; Raised when a secret's value cannot be the value of an environment
;; variable.
(define-exception-type &environment-value-error &concierge-error
  make-environment-value-error
  environment-value-error?
  (variable environment-value-error-variable))

(define (environment-value-error variable reason)
  "Return an &environment-value-error for the environment variable
VARIABLE, whose secret cannot be put in the environment because of
REASON, a string such as \"it contains a NUL byte\"."
  (make-exception
   (make-environment-value-error variable)
   (make-exception-with-message "Cannot put the secret in the environment variable")
   (make-exception-with-irritants (list variable reason))))

;; Raised when 'exec' cannot find or run its program.
(define-exception-type &program-error &concierge-error
  make-program-error
  program-error?
  (program program-error-program))

(define (program-error program reason)
  "Return a &program-error for PROGRAM, which cannot be run because of
REASON, a string such as \"Permission denied\"."
  (make-exception
   (make-program-error program)
   (make-exception-with-message "Cannot run the program")
   (make-exception-with-irritants (list program reason))))
