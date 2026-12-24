;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge main errors)
  #:use-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:export (&unknown-subcommand-error
            unknown-subcommand-error?
            unknown-subcommand-error))

;;; Exception types raised by the client in (concierge main).

;; Raised when asked to run a subcommand the client does not know.
(define-concierge-error (unknown-subcommand-error subcommand)
  "Unknown subcommand")
