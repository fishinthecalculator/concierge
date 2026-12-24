;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge utils)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (concierge errors)
  #:export (&state-directory-error
            state-directory-error?
            mkdir-p
            non-empty
            state-directory
            connect-error?
            connect-error-reason
            valid-secret-name?))

;; Raised when no state directory is configured.
(define-exception-type &state-directory-error &concierge-error
  make-state-directory-error
  state-directory-error?)

(define (state-directory-error)
  (make-exception
   (make-state-directory-error)
   (make-exception-with-message
    "Cannot find a state directory: set --state-directory, \
CONCIERGE_STATE_DIRECTORY, XDG_STATE_HOME, or HOME.")))

(define (mkdir-p directory)
  "Create DIRECTORY and any missing parents, accessible only to the
current user."
  (unless (file-exists? directory)
    (mkdir-p (dirname directory))
    (mkdir directory #o700)))

(define (non-empty value)
  "Return VALUE, or #f if it is #f or the empty string."
  (and value (not (string-null? value)) value))

(define* (state-directory #:optional cli-value #:key (getenv getenv))
  "Return the directory where the daemon keeps its state.

Use the first non-empty value among CLI-VALUE, the
CONCIERGE_STATE_DIRECTORY environment variable, and
$XDG_STATE_HOME/concierge.  Fall back to $HOME/.local/state/concierge,
and raise a '&state-directory-error' if HOME is not set either.

GETENV is a procedure that defaults to the usual Guile behavior. It can be
used in tests to mock an environment."
  (define (in-state-home state-home)
    (string-append state-home "/concierge"))
  (match (map non-empty
              (list cli-value
                    (getenv "CONCIERGE_STATE_DIRECTORY")
                    (getenv "XDG_STATE_HOME")
                    (getenv "HOME")))
    (((? string? directory) _ _ _) directory)
    ((#f (? string? directory) _ _) directory)
    ((#f #f (? string? state-home) _) (in-state-home state-home))
    ((#f #f #f (? string? home))
     (in-state-home (string-append home "/.local/state")))
    ((#f #f #f #f) (raise-exception (state-directory-error)))))

(define (connect-error? exception)
  "Return #t if EXCEPTION was raised by a failed connect(2) call."
  (and (external-error? exception)
       (exception-with-origin? exception)
       (equal? (exception-origin exception) "connect")))

(define (connect-error-reason exception)
  "Return the system's description of the connect(2) failure in
EXCEPTION, such as \"No such file or directory\"."
  (apply format #f
         (exception-message exception)
         (exception-irritants exception)))

(define (valid-secret-name? name)
  "Return #t if NAME can name a secret: a string without newlines, so
that 'list' can print one name per line."
  (and (string? name)
       (not (string-index name #\newline))))
