;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module ((goblins actor-lib timers) #:select ((timeout . timeout-vow)))
  #:use-module (goblins ocapn netlayer libp2p)
  #:use-module (goblins ocapn captp)
  #:use-module ((goblins ocapn captp-types) #:select (captp-session-severed?))
  #:use-module (goblins ocapn ids)
  #:use-module (concierge await)
  #:use-module (concierge main errors)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:export (%default-timeout
            spawn-libp2p-netlayer
            get-secret
            set-secret
            remove-secret
            list-secrets
            main))

;; How many seconds the client waits, by default, for the connection to
;; the store and the answer to its request, together.
(define %default-timeout 60)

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

(define* (unless-severed secrets-store-vow make-request
                         #:key (timeout %default-timeout))
  "Call MAKE-REQUEST, a thunk returning a promise for a request to
SECRETS-STORE-VOW, and return a promise that settles like it.  If the
CapTP session to the store severs first, break the returned promise
with &store-connection-severed-error instead.  If neither happens
within TIMEOUT seconds, counted from this call, break it with
&store-timeout-error.  This is supposed to be called inside a vat."
  (define-values (answer-vow answer-resolver)
    (spawn-promise-and-resolver))
  ;; SECRETS-STORE-VOW is still unresolved while the client connects, so
  ;; this one deadline covers the connection and the request.
  (on (timeout-vow timeout)
      (lambda (_)
        (<-np answer-resolver 'break (store-timeout-error timeout))))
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
                     (error-port (current-error-port))
                     (timeout %default-timeout))
  "Fetch the value of SECRET-NAME from SECRETS-STORE-VOW, using VAT, and
print it to OUTPUT-PORT.  Block until there is an answer, for at most
TIMEOUT seconds.

Return an exit code: 0 if the secret was found, 1 if there is no secret
named SECRET-NAME, and 2 if the request failed or timed out."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- (<- secrets-store-vow 'get secret-name) 'get))
        #:timeout timeout))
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
                     #:key
                     (error-port (current-error-port))
                     (timeout %default-timeout))
  "Set SECRET-NAME to SECRET-VALUE in SECRETS-STORE-VOW, using VAT.
Block until there is an answer, for at most TIMEOUT seconds.

Return an exit code: 0 if the secret was set and 2 if the request
failed or timed out."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- secrets-store-vow 'set secret-name secret-value))
        #:timeout timeout))
    (lambda (_) 0)
    #:error-port error-port))

(define* (remove-secret vat secrets-store-vow secret-name
                        #:key
                        (error-port (current-error-port))
                        (timeout %default-timeout))
  "Remove SECRET-NAME from SECRETS-STORE-VOW, using VAT.  Block until
there is an answer, for at most TIMEOUT seconds.

Return an exit code: 0 if the secret was removed, 1 if there is no
secret named SECRET-NAME, and 2 if the request failed or timed
out."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- secrets-store-vow 'remove secret-name))
        #:timeout timeout))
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
                       (error-port (current-error-port))
                       (timeout %default-timeout))
  "Print the names of all secrets in SECRETS-STORE-VOW, using VAT, to
OUTPUT-PORT, one per line and sorted.  Print nothing if there are none.
Block until there is an answer, for at most TIMEOUT seconds.

Return an exit code: 0 if the names were listed, even if there are
none, and 2 if the request failed or timed out."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- secrets-store-vow 'list))
        #:timeout timeout))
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
  (define timeout (option-ref options 'timeout))

  (format (current-error-port)
          "Connecting to the store on ~a, this can take a while.\n"
          secrets-store-sref-arg)
  (match subcommand
    ("get"
     (get-secret vat secrets-store-vow secret-name #:timeout timeout))
    ("set"
     (set-secret vat secrets-store-vow secret-name
                 (option-ref options '(value))
                 #:timeout timeout))
    ("remove"
     (remove-secret vat secrets-store-vow secret-name
                    #:timeout timeout))
    ("list"
     (list-secrets vat secrets-store-vow #:timeout timeout))
    (_
     (raise-exception (unknown-subcommand-error subcommand)))))
