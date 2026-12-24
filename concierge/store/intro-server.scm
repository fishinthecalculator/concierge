;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge store intro-server)
  #:use-module (goblins)
  #:use-module (goblins utils unix-domain-socket)
  #:use-module (goblins utils unix-domain-socket-server)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 format)
  #:use-module (ice-9 match)
  #:use-module (concierge errors)
  #:use-module (concierge unix-domain-socket)
  #:use-module (concierge utils)
  #:export (&intro-socket-in-use-error
            intro-socket-in-use-error?
            serve-introductions))

;; Raised when another intro server already listens on the socket the
;; daemon wants to use.
(define-exception-type &intro-socket-in-use-error &concierge-error
  make-intro-socket-in-use-error
  intro-socket-in-use-error?)

(define (intro-socket-in-use-error file)
  (make-exception
   (make-intro-socket-in-use-error)
   (make-exception-with-message "An intro server already listens on")
   (make-exception-with-irritants (list file))))

;; How many times, 10 ms apart, to try connecting to the intro server
;; while it starts.
(define %connect-attempts 100)

(define (remove-stale-socket file)
  "Delete FILE, a socket, if it refuses connections.  Raise
'&intro-socket-in-use-error' if something accepts connections on it."
  (define (stale?)
    (guard (exception
            ((intro-server-unreachable-error? exception) #t))
      (close-port (connect-intro-server file))
      #f))
  (when (and (file-exists? file)
             (eq? (stat:type (stat file)) 'socket))
    (if (stale?)
        (delete-file file)
        (raise-exception (intro-socket-in-use-error file)))))

(define (connect-when-listening file)
  "Return a socket connected to the intro server on FILE.  The server
binds its socket asynchronously, in a fiber, so retry for a while
before giving up with '&intro-server-unreachable-error'."
  (let retry ((attempts %connect-attempts))
    (guard (exception
            ((and (intro-server-unreachable-error? exception)
                  (> attempts 1))
             (usleep 10000)
             (retry (- attempts 1))))
      (connect-intro-server file))))

(define* (serve-introductions netlayer-vat netlayer key file
                              #:key (error-port (current-error-port)))
  "Start an intro server whose identity is KEY, a private key, listening
on FILE, and connect NETLAYER, a '^unix-domain-socket-netlayer' living
in NETLAYER-VAT, to it.  Call this procedure from outside any vat.

Raise '&intro-socket-in-use-error' if another intro server already
listens on FILE."
  (mkdir-p (dirname file))
  (remove-stale-socket file)
  (with-vat (spawn-vat #:name 'intro)
    ($ (spawn ^unix-domain-socket-server key)
       (make-unix-domain-socket)
       (make-socket-address AF_UNIX file)))
  (define sock (connect-when-listening file))
  (with-vat netlayer-vat
    (on ($ netlayer 'add-server sock)
        (lambda (_)
          (format error-port "Lost the connection to the intro server on ~a.\n"
                  file)))))
