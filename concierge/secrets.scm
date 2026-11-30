;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 Giacomo Leidi <giacomo.leidi@suse.com>

(define-module (concierge secrets)
  #:use-module (goblins)
  #:use-module (fibers conditions)
  #:export (await-request))

(define* (await-request vat make-request handle-value
                        #:key (error-port (current-error-port)))
  "Call MAKE-REQUEST, a thunk returning a promise, inside VAT and block
until the promise settles.

When the promise is fulfilled, call HANDLE-VALUE with its value.
HANDLE-VALUE runs inside VAT and must return an exit code, which
becomes the result.  When the promise is broken, print the problem to
ERROR-PORT and return 2.  If HANDLE-VALUE itself raises an exception,
also return 2."
  (define done (make-condition))
  (define code 2)
  (with-vat vat
    (on (make-request)
        (lambda (value)
          (set! code (handle-value value)))
        #:catch
        (lambda (err)
          (format error-port "Request failed: ~a\n" err)
          (set! code 2))
        #:finally
        (lambda ()
          (signal-condition! done))))
  (wait done)
  code)
