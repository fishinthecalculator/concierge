;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:export (&concierge-error
            concierge-error?))

;; The root of every exception concierge raises.
(define-exception-type &concierge-error &error
  make-concierge-error
  concierge-error?)
