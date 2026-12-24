;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge utils)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (concierge errors)
  #:use-module ((srfi srfi-1) #:select (every))
  #:export (&state-directory-error
            state-directory-error?
            &unknown-user-error
            unknown-user-error?
            unknown-user-error
            &unknown-group-error
            unknown-group-error?
            unknown-group-error
            call-with-system-error
            xdg-directory
            user-id
            group-id
            call-with-atomic-output-file
            mkdir-p
            non-empty
            state-directory
            connect-error?
            connect-error-reason
            valid-secret-name?
            valid-grant-label?))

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

(define (call-with-system-error make-error thunk)
  "Call THUNK and return its value.  If it raises a 'system-error', raise
the exception MAKE-ERROR returns for the system's description of the
failure, such as \"No such file or directory\", instead."
  (guard (exception
          ((eq? (exception-kind exception) 'system-error)
           (raise-exception
            (make-error
             (match (exception-args exception)
               ((_subr _message _arguments (errno)) (strerror errno))
               (_ "unknown system error"))))))
    (thunk)))

(define* (mkdir-p directory #:key (mode #o700))
  "Create DIRECTORY and any missing parents with MODE, masked by the
umask.  By default, they are accessible only to the current user.
Existing directories are left alone."
  (unless (file-exists? directory)
    (mkdir-p (dirname directory) #:mode mode)
    (mkdir directory mode)))

(define* (call-with-atomic-output-file file proc
                                       #:key (mode #o600) (owner -1) (group -1))
  "Call PROC with a binary output port to a new file and replace FILE with
it once PROC returns.  The new file is created in FILE's directory, so
the rename is atomic: readers see either the old FILE or the complete
new one.  Before PROC writes anything, the new file gets MODE, by
default readable only by the current user, the user ID OWNER, and the
group ID GROUP, where -1 leaves them unchanged.  If anything fails,
delete the new file, leave FILE alone, and raise the exception
again."
  (define port (mkstemp (string-append file ".XXXXXX") "wb"))
  (define temporary (port-filename port))
  (with-exception-handler
      (lambda (exception)
        (close-port port)
        (false-if-exception (delete-file temporary))
        (raise-exception exception))
    (lambda ()
      ;; chown can clear the set-user-ID and set-group-ID bits, so chmod
      ;; comes after it.
      (chown port owner group)
      ;; POSIX leaves mkstemp's mode unspecified.
      (chmod port mode)
      (proc port)
      (force-output port)
      (fsync port)
      (close-port port)
      (rename-file temporary file))
    #:unwind? #t))

(define (non-empty value)
  "Return VALUE, or #f if it is #f or the empty string."
  (and value (not (string-null? value)) value))

(define* (xdg-directory variable home-directory #:key (getenv getenv))
  "Return the concierge directory in the XDG base directory VARIABLE,
such as \"XDG_STATE_HOME\", or in HOME-DIRECTORY, such as
\".local/state\", under $HOME if VARIABLE is unset or empty.  Return #f
if HOME is unset or empty too.  GETENV can be replaced in tests."
  (match (map (compose non-empty getenv) (list variable "HOME"))
    (((? string? base) _) (string-append base "/concierge"))
    ((#f (? string? home))
     (string-append home "/" home-directory "/concierge"))
    ((#f #f) #f)))

(define* (state-directory #:optional cli-value #:key (getenv getenv))
  "Return the directory where the daemon keeps its state.

Use the first non-empty value among CLI-VALUE, the
CONCIERGE_STATE_DIRECTORY environment variable, and
$XDG_STATE_HOME/concierge.  Fall back to $HOME/.local/state/concierge,
and raise a '&state-directory-error' if HOME is not set either.

GETENV is a procedure that defaults to the usual Guile behavior. It can be
used in tests to mock an environment."
  (or (non-empty cli-value)
      (non-empty (getenv "CONCIERGE_STATE_DIRECTORY"))
      (xdg-directory "XDG_STATE_HOME" ".local/state" #:getenv getenv)
      (raise-exception (state-directory-error))))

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

;; Return #t if CHAR may appear in a secret name segment.
(define (secret-name-char? char)
  ;; Letters (L*), combining marks (M*), and numbers (N*) of any script,
  ;; so names can be written in Arabic, Chinese, Devanagari, Georgian,
  ;; Japanese, Russian, and so on.
  (or (memv (char-general-category char)
            '(Lu Ll Lt Lm Lo Mn Mc Me Nd Nl No))
      (memv char '(#\. #\_ #\- #\x200c #\x200d))))

(define (valid-secret-name? name)
  "Return #t if NAME can name a secret: a string in Unicode normalization
form C (NFC) made of one or more segments separated by slashes, where
each segment is made of letters, combining marks, and digits of any
script, '.', '_', and '-', and is neither '.' nor '..'.  Such a name is
safe as a file path, like 'wireguard/peer1' or 'ვაშლი/მსხალი' (Georgian for
apple/pear), and has
no whitespace, so that 'list' can print one name per line.  Requiring
NFC means that two names that look the same are the same string."
  (define (valid-segment? segment)
    (and (not (member segment '("" "." "..")))
         (string-every secret-name-char? segment)))
  (and (string? name)
       (string=? name (string-normalize-nfc name))
       (every valid-segment? (string-split name #\/))))

(define (valid-grant-label? label)
  "Return #t if LABEL can label a grant: a non-empty string in Unicode
normalization form C (NFC), in any script.  Requiring NFC means that two
labels that look the same are the same string."
  (and (string? label)
       (not (string-null? label))
       (string=? label (string-normalize-nfc label))))

;; As chown(1) reads --owner and --group.
(define (numeric-id text)
  (and (not (string-null? text))
       (string-every (string->char-set "0123456789") text)
       (string->number text 10)))

(define (account-id text lookup entry-id make-error)
  (match (numeric-id text)
    (#f
     (match (false-if-exception (lookup text))
       (#f (raise-exception (make-error text)))
       (entry (entry-id entry))))
    (id id)))

(define (user-id text)
  "Return the user ID for TEXT: a number, or the name of a user of this
system.  Raise &unknown-user-error for an unknown name."
  (account-id text getpwnam passwd:uid unknown-user-error))

(define (group-id text)
  "Return the group ID for TEXT: a number, or the name of a group of this
system.  Raise &unknown-group-error for an unknown name."
  (account-id text getgrnam group:gid unknown-group-error))
