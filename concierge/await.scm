;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge await)
  #:use-module (goblins)
  #:use-module ((goblins vat) #:select (syscaller-free-fiber))
  #:use-module (fibers channels)
  #:use-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:export (await-promise
            await-request))

(define (await-promise vat make-promise)
  "Call MAKE-PROMISE, a thunk returning a promise, inside VAT and block
until the promise settles.  Return its value, or raise the exception it
was broken with.  This is supposed to be called from outside any vat."
  (define settled (make-channel))
  ;; A vat turn cannot block, so put the message from its own fiber.
  ;; Return MESSAGE because Goblins expects one value from a handler and
  ;; 'syscaller-free-fiber' returns none.
  (define (send message)
    (syscaller-free-fiber
     (lambda ()
       (put-message settled message)))
    message)
  (with-vat vat
    (on (make-promise)
        (lambda (value)
          (send `(fulfilled ,value)))
        #:catch
        (lambda (exception)
          (send `(broken ,exception)))))
  (match (get-message settled)
    (('fulfilled value) value)
    (('broken exception) (raise-exception exception))))

(define* (await-request vat make-request handle-value
                        #:key (error-port (current-error-port)))
  "Call MAKE-REQUEST, a thunk returning a promise, inside VAT and block
until the promise settles.

When the promise is fulfilled, call HANDLE-VALUE with its value.
HANDLE-VALUE runs inside VAT and must return an exit code, which
becomes the result.  When the promise is broken, or HANDLE-VALUE
raises an exception, print the problem to ERROR-PORT and return 2."
  (with-exception-handler
      (lambda (exception)
        (format error-port "Request failed: ~a\n"
                (describe-exception exception))
        2)
    (lambda ()
      (await-promise vat
        (lambda ()
          (on (make-request) handle-value #:promise? #t))))
    #:unwind? #t))
