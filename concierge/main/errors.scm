;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge main errors)
  #:use-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:export (&unknown-subcommand-error
            unknown-subcommand-error?
            unknown-subcommand-error
            &secret-file-error
            secret-file-error?
            secret-file-error
            &secret-changed-error
            secret-changed-error?
            secret-changed-error
            &unknown-recipient-error
            unknown-recipient-error?
            unknown-recipient-error
            &secret-output-error
            secret-output-error?
            secret-output-error
            &grant-fetch-error
            grant-fetch-error?
            grant-fetch-error
            &environment-value-error
            environment-value-error?
            environment-value-error
            &program-error
            program-error?
            program-error))

;;; Exception types raised by the client in (concierge main).

;; Raised when asked to run a subcommand the client does not know.
(define-concierge-error (unknown-subcommand-error subcommand)
  "Unknown subcommand")

;; Raised when the client cannot read a secret's value from a file.
(define-concierge-error (secret-file-error file reason)
  "Return a &secret-file-error for FILE, which could not be read because
of REASON, a string such as \"No such file or directory\"."
  "Cannot read the secret value")

;; Raised when a secret changed between the moment the client read it
;; and the moment it wrote it, so the write was refused.
(define-concierge-error (secret-changed-error name)
  "Return a &secret-changed-error for the secret NAME."
  "The secret was changed by someone else meanwhile, try again")

;; Raised when --recipient names neither a public key nor an alias from
;; the recipients file.
(define-concierge-error (unknown-recipient-error alias)
  "Return an &unknown-recipient-error for ALIAS."
  "Unknown recipient: not a \"cpk:\" key or an alias in the recipients \
file")

;; Raised when the client cannot write a secret's value to a file.
(define-concierge-error (secret-output-error file reason)
  "Return a &secret-output-error for FILE, which could not be written
because of REASON, a string such as \"Permission denied\"."
  "Cannot write the secret value")

;; Raised when 'exec' cannot fetch or open the secret for a variable.
(define-concierge-error (grant-fetch-error variable reason)
  "Return a &grant-fetch-error for the environment variable VARIABLE,
whose grant could not be fetched or opened because of REASON, a
string."
  "Cannot fetch the secret for the variable")

;; Raised when a secret's value cannot be the value of an environment
;; variable.
(define-concierge-error (environment-value-error variable reason)
  "Return an &environment-value-error for the environment variable
VARIABLE, whose secret cannot be put in the environment because of
REASON, a string such as \"it contains a NUL byte\"."
  "Cannot put the secret in the environment variable")

;; Raised when 'exec' cannot find or run its program.
(define-concierge-error (program-error program reason)
  "Return a &program-error for PROGRAM, which cannot be run because of
REASON, a string such as \"Permission denied\"."
  "Cannot run the program")
