;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge cli exec)
  #:use-module (goblins)
  #:use-module ((goblins actor-lib joiners) #:select (all-of*))
  #:use-module (concierge await)
  #:use-module (concierge client)
  #:use-module (concierge errors)
  #:use-module (concierge cli errors)
  #:use-module ((concierge utils) #:select (call-with-system-error))
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module ((rnrs bytevectors)
                #:select (bytevector->u8-list utf8->string))
  #:use-module (srfi srfi-1)
  #:export (valid-environment-variable-name?
            fetch-environment
            exec-environment
            program-file
            execute))

;;; The exec subcommand.

(define (valid-environment-variable-name? name)
  "Return #t if NAME is a string that can name an environment variable:
it is not empty and has no \"=\" or NUL character.  Names are bytes to
the system, so any script is fine."
  (and (string? name)
       (not (string-null? name))
       (not (string-index name (char-set #\= #\nul)))))

;; Return VALUE, a secret's bytevector, as a string to give VARIABLE.
;; Raise &environment-value-error if it contains a NUL byte or is not
;; valid UTF-8: an environment variable cannot hold it.
(define (environment-value variable value)
  (match (find zero? (bytevector->u8-list value))
    (0 (raise-exception
        (environment-value-error variable "it contains a NUL byte")))
    (#f (guard (exception
                ((eq? (exception-kind exception) 'decoding-error)
                 (raise-exception
                  (environment-value-error variable
                                           "it is not valid UTF-8"))))
          (utf8->string value)))))

(define* (fetch-environment vat grant-vows unseal
                            #:key (timeout %default-timeout))
  "Fetch, using VAT, the secrets GRANT-VOWS give access to, all at once,
and open them with the crypto unsealer UNSEAL.  GRANT-VOWS is an alist
from the name of an environment variable to a vow for a read-only
grant.  Block until every value has arrived, for at most TIMEOUT
seconds in all.

Return an alist from each name to its value, a string, in the order of
GRANT-VOWS.  Raise &grant-fetch-error, naming the variable, if a grant
cannot be fetched or its value opened, and &environment-value-error if
a value contains a NUL byte or is not valid UTF-8."
  (define (fetch variable grant-vow)
    (on (read-grant grant-vow unseal #:timeout timeout)
        (lambda (value)
          (cons variable (environment-value variable value)))
        #:catch
        (lambda (exception)
          (raise-exception
           (grant-fetch-error variable (exception-reason exception))))
        #:promise? #t))
  ;; Every fetch starts in this turn, so their timeouts end together.
  (await-promise vat
    (lambda ()
      (all-of* (map (match-lambda
                      ((variable . grant-vow) (fetch variable grant-vow)))
                    grant-vows)))))

(define (exec-environment environment variables)
  "Return ENVIRONMENT, a list of \"NAME=VALUE\" strings as 'environ'
returns, with VARIABLES, an alist from names to string values, added
at its end in their order.  A variable of ENVIRONMENT with the name of
one of VARIABLES is dropped."
  (define (entry-name entry)
    (match (string-index entry #\=)
      (#f entry)
      (index (substring entry 0 index))))
  (append (remove (lambda (entry)
                    (assoc (entry-name entry) variables))
                  environment)
          (map (match-lambda
                 ((name . value) (string-append name "=" value)))
               variables)))

(define (program-file program path)
  "Return the file to run for PROGRAM: PROGRAM itself if it has a slash,
and otherwise the first file of that name in the directories of PATH, a
string like $PATH or #f.  Raise &program-error if there is none."
  (if (string-index program #\/)
      program
      (or (and path (search-path (parse-path path) program))
          (raise-exception (program-error program "not found in $PATH")))))

(define (execute file arguments environment)
  "Replace this process with FILE, run with ARGUMENTS, the first being the
program's name, and ENVIRONMENT, a list of \"NAME=VALUE\" strings.
Raise &program-error if the system refuses."
  ;; Buffered output would be lost.
  (flush-all-ports)
  (call-with-system-error
      (lambda (reason)
        (program-error (car arguments) reason))
    (lambda ()
      (apply execle file environment arguments))))
