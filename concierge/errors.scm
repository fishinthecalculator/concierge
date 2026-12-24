;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge errors)
  #:use-module ((goblins ocapn captp-types) #:select (mystery-exception?))
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 format)
  #:use-module (ice-9 match)
  #:export (&concierge-error
            concierge-error?
            define-concierge-error
            describe-exception
            exception-reason))

;; The root of every exception concierge raises.
(define-exception-type &concierge-error &error
  make-concierge-error
  concierge-error?)

(define-syntax define-concierge-error
  (lambda (stx)
    "Define (NAME . FORMALS), returning a new &NAME exception, a subtype
of &concierge-error with predicate NAME?, carrying MESSAGE and
IRRITANTS, by default the arguments.  Usage:

  (define-concierge-error (NAME . FORMALS) [DOCSTRING] MESSAGE [IRRITANTS])"
    (define (derived name format-string)
      (datum->syntax name
                     (string->symbol
                      (format #f format-string (syntax->datum name)))))
    (define (string-syntax? x)
      (string? (syntax->datum x)))
    (define (define-error name formals docstring message irritants)
      (with-syntax ((type (derived name "&~a"))
                    (make (derived name "make-~a"))
                    (predicate (derived name "~a?"))
                    (name name)
                    (formals formals)
                    ((docstring ...) docstring)
                    (message message)
                    (irritants irritants))
        #'(begin
            (define-exception-type type &concierge-error make predicate)
            (define* (name . formals)
              docstring ...
              (make-exception (make)
                              (make-exception-with-message message)
                              (make-exception-with-irritants irritants))))))
    (syntax-case stx ()
      ((_ (name arg ...) message)
       (define-error #'name #'(arg ...) #'() #'message #'(list arg ...)))
      ((_ (name arg ...) docstring message)
       (and (string-syntax? #'docstring) (string-syntax? #'message))
       (define-error #'name #'(arg ...) #'(docstring) #'message
                     #'(list arg ...)))
      ((_ (name . formals) message irritants)
       (define-error #'name #'formals #'() #'message #'irritants))
      ((_ (name . formals) docstring message irritants)
       (define-error #'name #'formals #'(docstring) #'message
                     #'irritants)))))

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

(define (exception-reason exception)
  "Return the description of EXCEPTION, without its final period, to use
as the reason of another exception."
  (match (describe-exception exception)
    ((? string? description) (string-trim-right description #\.))
    (_ (format #f "~a" exception))))
