;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge unix-domain-socket)
  #:use-module (goblins utils unix-domain-socket)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (concierge errors)
  #:use-module (concierge utils)
  #:export (&intro-server-unreachable-error
            intro-server-unreachable-error?
            intro-server-unreachable-error
            intro-socket-file
            connect-intro-server))

;;; Helpers shared by the daemon and the client for the Unix domain
;;; socket netlayer.

;; Raised when nothing accepts connections on the intro server's socket.
(define-exception-type &intro-server-unreachable-error &concierge-error
  make-intro-server-unreachable-error
  intro-server-unreachable-error?)

(define (intro-server-unreachable-error file reason)
  "Return an &intro-server-unreachable-error for the socket FILE, which
connect(2) refused for REASON."
  (make-exception
   (make-intro-server-unreachable-error)
   (make-exception-with-message "Cannot reach the intro server")
   (make-exception-with-irritants (list file reason))))

(define* (intro-socket-file #:key config-value (getenv getenv)
                            fallback-directory)
  "Return the file the intro server listens on.

Use the first non-empty value among the CONCIERGE_INTRO_SOCKET
environment variable, CONFIG-VALUE (from the configuration file), and
$XDG_RUNTIME_DIR/concierge/intro.sock.  Fall back to intro.sock in
FALLBACK-DIRECTORY or, if it is #f, in the directory 'state-directory'
picks.

GETENV is a procedure that defaults to the usual Guile behavior.  It can
be used in tests to mock an environment."
  (define (fallback)
    (string-append (or fallback-directory (state-directory #:getenv getenv))
                   "/intro.sock"))
  (match (map non-empty
              (list (getenv "CONCIERGE_INTRO_SOCKET")
                    config-value
                    (getenv "XDG_RUNTIME_DIR")))
    (((? string? file) _ _) file)
    ((#f (? string? file) _) file)
    ((#f #f (? string? runtime-directory))
     (string-append runtime-directory "/concierge/intro.sock"))
    ((#f #f #f) (fallback))))

(define (connect-intro-server file)
  "Return a socket connected to the intro server listening on FILE.
Raise '&intro-server-unreachable-error' if the connection fails."
  (define sock (make-unix-domain-socket))
  (guard (exception
          ((connect-error? exception)
           (close-port sock)
           (raise-exception
            (intro-server-unreachable-error
             file (connect-error-reason exception)))))
    (connect sock (make-socket-address AF_UNIX file))
    sock))
