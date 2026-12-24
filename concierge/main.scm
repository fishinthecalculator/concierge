;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module ((goblins actor-lib timers) #:select ((timeout . timeout-vow)))
  #:use-module (goblins ocapn netlayer unix-domain-socket)
  #:use-module (goblins ocapn captp)
  #:use-module ((goblins ocapn captp-types) #:select (captp-session-severed?))
  #:use-module (goblins ocapn ids)
  #:use-module ((iroh) #:select (generate-secret-key))
  #:use-module (concierge await)
  #:use-module (concierge config-file)
  #:use-module (concierge errors)
  #:use-module (concierge identity)
  #:use-module (concierge main errors)
  #:use-module (concierge netlayer iroh)
  #:use-module (concierge unix-domain-socket)
  #:use-module (ice-9 binary-ports)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:export (%default-timeout
            spawn-iroh-netlayer
            spawn-unix-domain-socket-netlayer
            read-secret-value
            get-secret
            set-secret
            remove-secret
            list-secrets
            main))

;; How many seconds the client waits, by default, for the connection to
;; the store and the answer to its request, together.
(define %default-timeout 60)

(define (spawn-iroh-netlayer vat)
  "Spawn a ^iroh-netlayer with a new identity in VAT and return it.

The client only dials, so its location needs no relay URL and the
netlayer doesn't wait for one."
  (with-vat vat
    (spawn ^iroh-netlayer (generate-secret-key) #:online-timeout-ms 0)))

(define (spawn-unix-domain-socket-netlayer vat intro-socket)
  "Spawn a ^unix-domain-socket-netlayer in VAT, connected to the intro
server listening on the file INTRO-SOCKET, and return it.  Raise
&intro-server-unreachable-error if the connection fails.

The netlayer gets a new identity on each run.  It must not be
persisted: an intro server cannot register the same peer twice."
  (define sock (connect-intro-server intro-socket))
  (with-vat vat
    (define netlayer (spawn ^unix-domain-socket-netlayer))
    ($ netlayer 'add-server sock)
    netlayer))

(define (spawn-netlayer-for vat sturdyref config-file)
  "Spawn, in VAT, a netlayer that can reach STURDYREF configured by the
CONFIG-FILE, and return it.  Raise
&unsupported-transport-error if the client has no netlayer for its
transport."
  (match (ocapn-peer-transport (ocapn-sturdyref-peer sturdyref))
    ('iroh
     (spawn-iroh-netlayer vat))
    ('unix-domain-socket
     (spawn-unix-domain-socket-netlayer
      vat
      (intro-socket-file
       #:config-value (configured-intro-socket
                       (load-config-file 'concierge config-file)))))
    (transport
     (raise-exception (unsupported-transport-error transport)))))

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

(define* (get-secret vat secrets-store-vow unseal secret-name
                     #:key
                     (output-port (current-output-port))
                     (error-port (current-error-port))
                     (timeout %default-timeout))
  "Fetch the sealed value of SECRET-NAME from SECRETS-STORE-VOW, using
VAT, open it with the crypto unsealer UNSEAL, and write its exact bytes
to OUTPUT-PORT, followed by a newline only if OUTPUT-PORT is a
terminal.  Block until the store answers, for at most TIMEOUT
seconds.

Return an exit code: 0 if the secret was found, 1 if there is no secret
named SECRET-NAME, and 2 if the request failed or timed out, or UNSEAL
cannot open the value."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- (<- secrets-store-vow 'get secret-name) 'get))
        #:timeout timeout))
    (lambda (sealed-value)
      (if sealed-value
          (on (<- unseal sealed-value)
              (lambda (secret-value)
                (put-bytevector output-port secret-value)
                ;; A newline keeps the shell prompt off the value, but
                ;; a file or a pipe gets the exact bytes.
                (when (isatty? output-port)
                  (newline output-port))
                0)
              #:promise? #t)
          (begin
            (format error-port "No secret named ~s.\n" secret-name)
            1)))
    #:error-port error-port))

(define* (set-secret vat secrets-store-vow seal secret-name secret-value
                     #:key
                     (error-port (current-error-port))
                     (timeout %default-timeout))
  "Seal SECRET-VALUE, a bytevector, with the crypto sealer SEAL and store
it under SECRET-NAME in SECRETS-STORE-VOW, using VAT, so the store only gets
ciphertext.  Block until there is an answer, for at most TIMEOUT
seconds.

Return an exit code: 0 if the secret was set and 2 if the request
failed or timed out."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          ;; Send the sealed bytevector itself: a promise for it would
          ;; reach the store as a reference into this client.
          (on (<- seal secret-value)
              (lambda (sealed-value)
                (<- secrets-store-vow 'set secret-name sealed-value))
              #:promise? #t))
        #:timeout timeout))
    (lambda (_) 0)
    #:error-port error-port))

(define* (read-secret-value #:optional file
                            #:key (input-port (current-input-port)))
  "Return the value of a secret, as a bytevector holding the exact bytes
of FILE or, when FILE is #f, of everything left in INPUT-PORT.  Raise
&secret-file-error if FILE cannot be read."
  (define (read-all port)
    (match (get-bytevector-all port)
      ((? eof-object?) #vu8())
      (bytes bytes)))
  ;; Opening and reading fail with different messages, but both carry
  ;; the errno.
  (define (system-error-reason exception)
    (match (exception-args exception)
      ((_subr _message _arguments (errno)) (strerror errno))))
  (if file
      (guard (exception
              ((eq? (exception-kind exception) 'system-error)
               (raise-exception
                (secret-file-error file (system-error-reason exception)))))
        (call-with-input-file file read-all #:binary #t))
      (read-all input-port)))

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

(define* (main subcommand options
               #:key (config-file (config-file-location 'concierge)))
  "Run SUBCOMMAND with OPTIONS and return its exit code.  CONFIG-FILE is
the configuration file, or #f for none.  Return 2 without connecting if
no store was given."
  (define secrets-store-sref-arg (option-ref options 'store))
  (if secrets-store-sref-arg
      (run-subcommand subcommand secrets-store-sref-arg options config-file)
      (begin
        (format (current-error-port)
                "No store given: pass --store=<sturdyref>.\n")
        2)))

(define (run-subcommand subcommand secrets-store-sref-arg options
                        config-file)
  "Run SUBCOMMAND against the store at SECRETS-STORE-SREF-ARG and return
its exit code.  Return 2 if a concierge error, such as an unreachable
intro server or a broken CONFIG-FILE, prevents connecting."
  (guard (exception
          ((concierge-error? exception)
           (format (current-error-port) "~a\n"
                   (describe-exception exception))
           2))
    (connect-and-run subcommand secrets-store-sref-arg options config-file)))

(define (connect-and-run subcommand secrets-store-sref-arg options
                         config-file)
  (define vat
    (spawn-vat))
  (define sturdyref
    (string->ocapn-id secrets-store-sref-arg))
  (define netlayer
    (spawn-netlayer-for vat sturdyref config-file))
  (define mycapn
    (with-vat vat
      (spawn-mycapn netlayer)))
  (define secrets-store-vow
    (with-vat vat
      (<- mycapn 'enliven sturdyref)))
  (define secret-name (option-ref options '(secret)))
  (define timeout (option-ref options 'timeout))

  (format (current-error-port)
          "Connecting to the store on ~a, this can take a while.\n"
          secrets-store-sref-arg)
  ;; Only 'get' and 'set' need the identity, so the others never create
  ;; one.
  (define (identity)
    (spawn-identity-vat (identity-directory)))

  (match subcommand
    ("get"
     (receive (_vat _seal unseal _sealed?)
         (identity)
       (get-secret vat secrets-store-vow unseal secret-name
                   #:timeout timeout)))
    ("set"
     (receive (_vat seal _unseal _sealed?)
         (identity)
       (set-secret vat secrets-store-vow seal secret-name
                   (read-secret-value (option-ref options 'file))
                   #:timeout timeout)))
    ("remove"
     (remove-secret vat secrets-store-vow secret-name
                    #:timeout timeout))
    ("list"
     (list-secrets vat secrets-store-vow #:timeout timeout))
    (_
     (raise-exception (unknown-subcommand-error subcommand)))))
