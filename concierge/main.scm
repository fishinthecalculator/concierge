;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins ocapn netlayer libp2p)
  #:use-module (goblins ocapn captp)
  #:use-module ((goblins ocapn captp-types) #:select (captp-session-severed?))
  #:use-module (goblins ocapn ids)
  #:use-module (concierge errors)
  #:use-module (concierge await)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:export (&unknown-subcommand-error
            unknown-subcommand-error?
            unknown-subcommand-error-subcommand
            &libp2p-daemon-unreachable-error
            libp2p-daemon-unreachable-error?
            &store-connection-severed-error
            store-connection-severed-error?
            spawn-libp2p-netlayer
            get-secret
            set-secret
            remove-secret
            list-secrets
            main))

;; Raised when asked to run a subcommand the client does not know.
(define-exception-type &unknown-subcommand-error &concierge-error
  make-unknown-subcommand-error
  unknown-subcommand-error?
  (subcommand unknown-subcommand-error-subcommand))

(define (unknown-subcommand-error subcommand)
  (make-exception
   (make-unknown-subcommand-error subcommand)
   (make-exception-with-message "Unknown subcommand")
   (make-exception-with-irritants (list subcommand))))

;; Raised when the client cannot connect to the libp2p daemon's control
;; socket, for example because the daemon is not running.
(define-exception-type &libp2p-daemon-unreachable-error &concierge-error
  make-libp2p-daemon-unreachable-error
  libp2p-daemon-unreachable-error?)

(define (libp2p-daemon-unreachable-error reason)
  (make-exception
   (make-libp2p-daemon-unreachable-error)
   (make-exception-with-message "Cannot reach the libp2p daemon")
   (make-exception-with-irritants (list reason))))

;; Raised when the CapTP session to the store severs before a request
;; gets its answer.
(define-exception-type &store-connection-severed-error &concierge-error
  make-store-connection-severed-error
  store-connection-severed-error?)

(define* (store-connection-severed-error #:optional reason)
  "Return a &store-connection-severed-error.  REASON, if given, is the
reason CapTP gave for the severance."
  (make-exception
   (make-store-connection-severed-error)
   (make-exception-with-message "Connection to the store was severed")
   (make-exception-with-irritants (if reason (list reason) '()))))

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

(define (spawn-libp2p-netlayer vat . args)
  "Spawn a ^libp2p-netlayer in VAT, passing ARGS to its constructor, and
return it.  Raise &libp2p-daemon-unreachable-error if the libp2p daemon's
control socket refuses the connection.

The error is caught inside the vat turn: an exception that escapes the
turn makes the vat print a backtrace."
  (match (with-vat vat
           (guard (exception
                   ((connect-error? exception)
                    (libp2p-daemon-unreachable-error
                     (connect-error-reason exception))))
             (apply spawn ^libp2p-netlayer args)))
    ((? libp2p-daemon-unreachable-error? exception)
     (raise-exception exception))
    (netlayer netlayer)))

(define (unless-severed secrets-store-vow make-request)
  "Call MAKE-REQUEST, a thunk returning a promise for a request to
SECRETS-STORE-VOW, and return a promise that settles like it.  If the
CapTP session to the store severs first, break the returned promise
with &store-connection-severed-error instead.  This is supposed to be
called inside a vat."
  (define-values (answer-vow answer-resolver)
    (spawn-promise-and-resolver))
  (on secrets-store-vow
      (lambda (secrets-store)
        (on-sever secrets-store
                  (lambda (_shutdown-type reason)
                    (<-np answer-resolver 'break
                          (store-connection-severed-error reason))))))
  ;; A message sent to a remote object after the severance breaks with a
  ;; bare '<captp-session-severed>', which has no reason.  When
  ;; 'on-sever' fires first, the resolver ignores this second
  ;; resolution, so the reason is kept.
  (on (make-request)
      (lambda (value)
        (<-np answer-resolver 'fulfill value))
      #:catch
      (lambda (exception)
        (<-np answer-resolver 'break
              (if (captp-session-severed? exception)
                  (store-connection-severed-error)
                  exception))))
  answer-vow)

(define* (get-secret vat secrets-store-vow secret-name
                     #:key
                     (output-port (current-output-port))
                     (error-port (current-error-port)))
  "Fetch the value of SECRET-NAME from SECRETS-STORE-VOW, using VAT, and
print it to OUTPUT-PORT.  Block until there is an answer.

Return an exit code: 0 if the secret was found, 1 if there is no secret
named SECRET-NAME, and 2 if the request failed."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- (<- secrets-store-vow 'get secret-name) 'get))))
    (lambda (secret-value)
      (if secret-value
          (begin
            (format output-port "~a\n" secret-value)
            0)
          (begin
            (format error-port "No secret named ~s.\n" secret-name)
            1)))
    #:error-port error-port))

(define* (set-secret vat secrets-store-vow secret-name secret-value
                     #:key (error-port (current-error-port)))
  "Set SECRET-NAME to SECRET-VALUE in SECRETS-STORE-VOW, using VAT.
Block until there is an answer.

Return an exit code: 0 if the secret was set and 2 if the request
failed."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- secrets-store-vow 'set secret-name secret-value))))
    (lambda (_) 0)
    #:error-port error-port))

(define* (remove-secret vat secrets-store-vow secret-name
                        #:key (error-port (current-error-port)))
  "Remove SECRET-NAME from SECRETS-STORE-VOW, using VAT.  Block until
there is an answer.

Return an exit code: 0 if the secret was removed, 1 if there is no
secret named SECRET-NAME, and 2 if the request failed."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- secrets-store-vow 'remove secret-name))))
    (lambda (removed?)
      (if removed?
          0
          (begin
            (format error-port "No secret named ~s.\n" secret-name)
            1)))
    #:error-port error-port))

(define* (list-secrets vat secrets-store-vow
                       #:key
                       (output-port (current-output-port))
                       (error-port (current-error-port)))
  "Print the names of all secrets in SECRETS-STORE-VOW, using VAT, to
OUTPUT-PORT, one per line and sorted.  Print nothing if there are none.
Block until there is an answer.

Return an exit code: 0 if the names were listed, even if there are
none, and 2 if the request failed."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- secrets-store-vow 'list))))
    (lambda (names)
      (for-each (lambda (name)
                  (format output-port "~a\n" name))
                names)
      0)
    #:error-port error-port))

(define (main subcommand options)
  "Run SUBCOMMAND with OPTIONS and return its exit code.  Return 2
without connecting if no daemon was given."
  (define secrets-store-sref-arg (option-ref options 'daemon))
  (if secrets-store-sref-arg
      (run-subcommand subcommand secrets-store-sref-arg options)
      (begin
        (format (current-error-port)
                "No daemon given: pass --daemon=<sturdyref>.\n")
        2)))

(define (run-subcommand subcommand secrets-store-sref-arg options)
  "Run SUBCOMMAND against the store at SECRETS-STORE-SREF-ARG and return
its exit code.  Return 2 if the libp2p daemon cannot be reached."
  (guard (exception
          ((libp2p-daemon-unreachable-error? exception)
           (format (current-error-port) "~a: ~a.\n"
                   (exception-message exception)
                   (car (exception-irritants exception)))
           2))
    (connect-and-run subcommand secrets-store-sref-arg options)))

(define (connect-and-run subcommand secrets-store-sref-arg options)
  (define vat
    (spawn-vat))
  (define libp2p-netlayer
    (spawn-libp2p-netlayer vat))
  (define mycapn
    (with-vat vat
      (spawn-mycapn libp2p-netlayer)))
  (define secrets-store-vow
    (with-vat vat
      (<- mycapn 'enliven (string->ocapn-id secrets-store-sref-arg))))
  (define secret-name (option-ref options '(secret)))

  (format (current-error-port)
          "Connecting to the store on ~a, this can take a while.\n"
          secrets-store-sref-arg)
  (match subcommand
    ("get"
     (get-secret vat secrets-store-vow secret-name))
    ("set"
     (set-secret vat secrets-store-vow secret-name
                 (option-ref options '(value))))
    ("remove"
     (remove-secret vat secrets-store-vow secret-name))
    ("list"
     (list-secrets vat secrets-store-vow))
    (_
     (raise-exception (unknown-subcommand-error subcommand)))))
