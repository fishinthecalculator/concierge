;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module ((goblins actor-lib joiners) #:select (all-of*))
  #:use-module ((goblins actor-lib timers) #:select ((timeout . timeout-vow)))
  #:use-module (goblins ocapn netlayer unix-domain-socket)
  #:use-module (goblins ocapn captp)
  #:use-module ((goblins ocapn captp-types) #:select (captp-session-severed?))
  #:use-module (goblins ocapn ids)
  #:use-module ((iroh) #:select (generate-secret-key))
  #:use-module (concierge await)
  #:use-module (concierge config-file)
  #:use-module (concierge crypto-sealers)
  #:use-module (concierge errors)
  #:use-module (concierge identity)
  #:use-module (concierge main errors)
  #:use-module (concierge netlayer iroh)
  #:use-module (concierge recipients)
  #:use-module (concierge unix-domain-socket)
  #:use-module ((concierge utils)
                #:select (call-with-atomic-output-file mkdir-p))
  #:use-module (ice-9 binary-ports)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module ((rnrs bytevectors)
                #:select (bytevector? bytevector->u8-list utf8->string))
  #:use-module (srfi srfi-1)
  #:export (%default-timeout
            spawn-iroh-netlayer
            spawn-unix-domain-socket-netlayer
            read-secret-value
            get-secret
            fetch-secret
            set-secret
            remove-secret
            list-secrets
            grant-secret
            drop-grant
            resolve-recipients
            print-identity
            valid-environment-variable-name?
            fetch-environment
            exec-environment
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

;; Return the envelope sealed for a secret: VALUE, a bytevector, with
;; RECIPIENTS, the public keys it is sealed for.  Recipients travel inside
;; the sealed value, so the store never learns them and cannot add one.
(define (envelope value recipients)
  (list 'concierge-secret-v1 value recipients))

;; Return the value in OPENED, an unsealed envelope.  Raise
;; &invalid-envelope-error if OPENED is not an envelope.
(define (envelope-value opened)
  (match opened
    (('concierge-secret-v1 (? bytevector? value) ((? recipient?) ...))
     value)
    (_ (raise-exception (invalid-envelope-error)))))

;; Return the recipients in OPENED, an unsealed envelope.  Raise
;; &invalid-envelope-error if OPENED is not an envelope.
(define (envelope-recipients opened)
  (match opened
    (('concierge-secret-v1 (? bytevector?) ((? recipient? recipients) ...))
     recipients)
    (_ (raise-exception (invalid-envelope-error)))))

;; Write VALUE, a bytevector, to OUTPUT-PORT.  A newline follows only if
;; OUTPUT-PORT is a terminal: it keeps the shell prompt off the value, but
;; a file or a pipe gets the exact bytes.
(define (write-value-to-port value output-port)
  (put-bytevector output-port value)
  (when (isatty? output-port)
    (newline output-port)))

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

Return an exit code: 0 if the secret was found, 3 if there is no secret
named SECRET-NAME, and 2 if the request failed or timed out, or UNSEAL
cannot open the value or it is not in the format 'set-secret'
writes."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- (<- secrets-store-vow 'get secret-name) 'get))
        #:timeout timeout))
    (lambda (sealed-value)
      (if sealed-value
          (on (<- unseal sealed-value)
              (lambda (opened)
                (write-value-to-port (envelope-value opened) output-port)
                0)
              #:promise? #t)
          (begin
            (format error-port "No secret named ~s.\n" secret-name)
            3)))
    #:error-port error-port))

;; Return the system's description of the failure in EXCEPTION, a
;; 'system-error', such as "No such file or directory".  Opening, reading,
;; and writing fail with different messages, but all carry the errno.
(define (system-error-reason exception)
  (match (exception-args exception)
    ((_subr _message _arguments (errno)) (strerror errno))))

;; Replace FILE with VALUE, a bytevector, atomically, with MODE and the
;; user and group IDs OWNER and GROUP (-1 for unchanged).  Create FILE's
;; missing parent directories with mode 755, masked by the umask.  Raise
;; &secret-output-error if this fails.
(define (write-secret-file file value mode owner group)
  (guard (exception
          ((eq? (exception-kind exception) 'system-error)
           (raise-exception
            (secret-output-error file (system-error-reason exception)))))
    (mkdir-p (dirname file) #:mode #o755)
    (call-with-atomic-output-file file
      (lambda (port)
        (put-bytevector port value))
      #:mode mode #:owner owner #:group group)))

(define* (fetch-secret vat grant-vow unseal
                       #:key
                       (output-file #f)
                       (mode #o600)
                       (owner -1)
                       (group -1)
                       (output-port (current-output-port))
                       (error-port (current-error-port))
                       (timeout %default-timeout))
  "Fetch the sealed value of the secret GRANT-VOW, a read-only grant,
gives access to, using VAT, and open it with the crypto unsealer
UNSEAL.  Block until the store answers, for at most TIMEOUT seconds.

If OUTPUT-FILE is #f, write the value's exact bytes to OUTPUT-PORT,
followed by a newline only if OUTPUT-PORT is a terminal, as
'get-secret' does.  Otherwise, replace OUTPUT-FILE atomically with
them, creating its missing parent directories.  OUTPUT-FILE gets MODE
and the user and group IDs OWNER and GROUP, where -1 leaves them
unchanged, before the value is written.  If anything fails, an existing
OUTPUT-FILE is left alone.

Return an exit code: 0 if the value was written, and 2 if the request
failed or timed out, UNSEAL cannot open the value or it is not in the
format 'set-secret' writes, or OUTPUT-FILE cannot be written."
  (define (write-value value)
    (if output-file
        (write-secret-file output-file value mode owner group)
        (write-value-to-port value output-port)))
  (await-request vat
    (lambda ()
      (unless-severed grant-vow
        (lambda ()
          (<- grant-vow 'get))
        #:timeout timeout))
    (lambda (sealed-value)
      (on (<- unseal sealed-value)
          (lambda (opened)
            (write-value (envelope-value opened))
            0)
          #:promise? #t))
    #:error-port error-port))

(define* (set-secret vat secrets-store-vow seal unseal secret-name
                     secret-value
                     #:key
                     (recipients '())
                     (exact? #f)
                     (error-port (current-error-port))
                     (timeout %default-timeout))
  "Store SECRET-VALUE, a bytevector, under SECRET-NAME in
SECRETS-STORE-VOW, using VAT, sealed so the store only gets ciphertext.
SEAL and UNSEAL are the client identity's crypto sealer and unsealer.
Block until there is an answer, for at most TIMEOUT seconds.

The value is sealed for the identity, for every recipient of the
current value, and for RECIPIENTS, a list of public keys: setting a
secret never drops a recipient.  If EXACT? is true, it is sealed only
for the identity and RECIPIENTS, which drops every other recipient of
the current value; the identity is always kept, so it cannot lock
itself out.  Either way, the current value is read and replaced with a
compare-and-set, so a concurrent writer cannot change its recipients
unnoticed.

Return an exit code: 0 if the secret was set and 2 if the request
failed or timed out, UNSEAL cannot open the current value, or the
secret changed meanwhile."
  (define (current-sealed-value)
    (on (<- secrets-store-vow 'get secret-name)
        (lambda (secret)
          (and secret (<- secret 'get)))
        #:promise? #t))
  (define (write-value sealed-value old-recipients)
    (on (<- seal)
        (lambda (own-recipients)
          (define all-recipients
            (delete-duplicates
             (append own-recipients
                     (if exact? '() old-recipients)
                     recipients)))
          (define sealer (spawn-crypto-sealer all-recipients))
          ;; Send the sealed bytevector itself: a promise for it would
          ;; reach the store as a reference into this client.
          (on (<- secrets-store-vow 'compare-and-set secret-name
                  sealed-value
                  ($ sealer (envelope secret-value all-recipients)))
              (lambda (set?)
                (unless set?
                  (raise-exception (secret-changed-error secret-name)))
                set?)
              #:promise? #t))
        #:promise? #t))
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (on (current-sealed-value)
              (lambda (sealed-value)
                (if sealed-value
                    (on (<- unseal sealed-value)
                        (lambda (opened)
                          (write-value sealed-value
                                       (envelope-recipients opened)))
                        #:promise? #t)
                    (write-value #f '())))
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

Return an exit code: 0 if the secret was removed, 3 if there is no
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
            3)))
    #:error-port error-port))

(define* (grant-secret vat secrets-store-vow secret-name label
                       #:key
                       (output-port (current-output-port))
                       (error-port (current-error-port))
                       (timeout %default-timeout))
  "Ask SECRETS-STORE-VOW, using VAT, for the read-only grant for
SECRET-NAME scoped to LABEL, creating it the first time, and print its
sturdyrefs, one per netlayer, to OUTPUT-PORT, one per line.  Asking
again for the same name and label prints the same sturdyrefs.  Block
until there is an answer, for at most TIMEOUT seconds.

Return an exit code: 0 if the sturdyrefs were printed, 3 if there is no
secret named SECRET-NAME, and 2 if the request failed or timed out, for
example because the store rejected LABEL."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- secrets-store-vow 'grant secret-name label))
        #:timeout timeout))
    (lambda (sturdyrefs)
      (match sturdyrefs
        (#f
         (format error-port "No secret named ~s.\n" secret-name)
         3)
        (_
         (for-each (lambda (sturdyref)
                     (format output-port "~a\n" sturdyref))
                   sturdyrefs)
         0)))
    #:error-port error-port))

(define* (drop-grant vat secrets-store-vow secret-name label
                     #:key
                     (error-port (current-error-port))
                     (timeout %default-timeout))
  "Drop the grant for SECRET-NAME scoped to LABEL from SECRETS-STORE-VOW,
using VAT.  Its sturdyrefs keep working until the store restarts.  Block
until there is an answer, for at most TIMEOUT seconds.

Return an exit code: 0 if the grant was dropped, 3 if there was no such
grant, and 2 if the request failed or timed out."
  (await-request vat
    (lambda ()
      (unless-severed secrets-store-vow
        (lambda ()
          (<- secrets-store-vow 'drop-grant secret-name label))
        #:timeout timeout))
    (lambda (dropped?)
      (if dropped?
          0
          (begin
            (format error-port "No grant labeled ~s for the secret ~s.\n"
                    label secret-name)
            3)))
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

(define (resolve-recipients texts recipients-file)
  "Return the public keys for TEXTS, a list of strings, each a \"cpk:\"
key or an alias from RECIPIENTS-FILE, the recipients file, or #f for
none.  The file is only loaded if an alias is used.  Raise
&unknown-recipient-error for an alias the file lacks, and
&invalid-recipient-error for a malformed key."
  (define (key-text? text)
    (string-prefix? "cpk:" text))
  (define aliases
    (if (every key-text? texts)
        '()
        (concierge-recipients-recipients
         (load-config-file 'concierge-recipients recipients-file))))
  (map (lambda (text)
         (if (key-text? text)
             (string->recipient text)
             (match (assoc text aliases)
               (#f (raise-exception (unknown-recipient-error text)))
               ((_ . key) key))))
       texts))

;; Return the vat and the crypto sealer triplet of the identity OPTIONS
;; selects.
(define (open-identity options)
  (load-identity #:directory (option-ref options 'identity-directory)
                 #:ssh-key-file (option-ref options 'ssh-host-key)))

(define* (print-identity seal #:key (output-port (current-output-port)))
  "Print the public key SEAL seals for, in the \"cpk:\" format, to
OUTPUT-PORT.  SEAL is the crypto sealer of an identity, and this
procedure is supposed to be called inside its vat.  Return 0."
  (for-each (lambda (key)
              (format output-port "~a\n" (recipient->string key)))
            ($ seal))
  0)

;; Call THUNK and return its value.  If it raises a concierge error,
;; print it to the current error port and return 2.
(define (report-errors thunk)
  (guard (exception
          ((concierge-error? exception)
           (format (current-error-port) "~a\n"
                   (describe-exception exception))
           2))
    (thunk)))

(define* (main subcommand options
               #:key
               (config-file (config-file-location 'concierge))
               (recipients-file (config-file-location 'concierge-recipients))
               (command '()))
  "Run SUBCOMMAND with OPTIONS and return its exit code.  CONFIG-FILE is
the configuration file and RECIPIENTS-FILE the recipients file, or #f
for none.  COMMAND is the program and arguments 'exec' runs, the list
of strings after \"--\" on its command line.  Return 2 without
connecting if SUBCOMMAND needs a store and none was given."
  (define secrets-store-sref-arg (option-ref options 'store))
  (match (list subcommand secrets-store-sref-arg)
    (("identity" _)
     (report-errors
      (lambda ()
        ;; The vat runs on its own thread, which does not see this
        ;; thread's current output port.
        (define output-port (current-output-port))
        (receive (vat seal _unseal _sealed?)
            (open-identity options)
          (with-vat vat
            (print-identity seal #:output-port output-port))))))
    ;; 'fetch' takes a grant, not a store.
    (("fetch" _)
     (report-errors
      (lambda ()
        (run-fetch options config-file))))
    ;; 'exec' takes grants, not a store.
    (("exec" _)
     (report-errors
      (lambda ()
        (run-exec options command config-file))))
    ((_ #f)
     (format (current-error-port)
             "No store given: pass --store=<sturdyref>.\n")
     2)
    (_
     (report-errors
      (lambda ()
        (connect-and-run subcommand secrets-store-sref-arg options
                         config-file recipients-file))))))

;; Return TEXT, from --owner or --group, as a number if it is made only
;; of ASCII digits, as chown(1) reads it, or #f otherwise.
(define (numeric-id text)
  (and (not (string-null? text))
       (string-every (string->char-set "0123456789") text)
       (string->number text 10)))

;; Return the user ID for TEXT, from --owner: a number, or the name of a
;; user of this system.  Raise &unknown-user-error for an unknown name.
(define (user-id text)
  (match (numeric-id text)
    (#f
     (match (false-if-exception (getpwnam text))
       (#f (raise-exception (unknown-user-error text)))
       (entry (passwd:uid entry))))
    (id id)))

;; Return the group ID for TEXT, from --group: a number, or the name of a
;; group of this system.  Raise &unknown-group-error for an unknown name.
(define (group-id text)
  (match (numeric-id text)
    (#f
     (match (false-if-exception (getgrnam text))
       (#f (raise-exception (unknown-group-error text)))
       (entry (group:gid entry))))
    (id id)))

;; Return a vat and a list of vows for the objects at SREF-ARGS,
;; sturdyref strings, enlivened from that vat through one mycapn with one
;; netlayer for each of their transports, configured by CONFIG-FILE.
;; mycapn opens one session per peer, so sturdyrefs for objects of the
;; same store share a connection.
(define (enliven-all sref-args config-file)
  (define vat
    (spawn-vat))
  (define sturdyrefs
    (map string->ocapn-id sref-args))
  (define (transport sturdyref)
    (ocapn-peer-transport (ocapn-sturdyref-peer sturdyref)))
  (define netlayers
    (map (lambda (sturdyref)
           (spawn-netlayer-for vat sturdyref config-file))
         (delete-duplicates sturdyrefs
                            (lambda (a b)
                              (eq? (transport a) (transport b))))))
  (define mycapn
    (with-vat vat
      (apply spawn-mycapn netlayers)))
  (for-each (lambda (sref-arg)
              (format (current-error-port)
                      "Connecting to the store on ~a, this can take a while.\n"
                      sref-arg))
            (delete-duplicates sref-args))
  (values vat
          (with-vat vat
            (map (lambda (sturdyref)
                   (<- mycapn 'enliven sturdyref))
                 sturdyrefs))))

;; Return a vat and a vow for the object at SREF-ARG, a sturdyref string,
;; enlivened from that vat through a netlayer for its transport,
;; configured by CONFIG-FILE.
(define (enliven sref-arg config-file)
  (receive (vat vows)
      (enliven-all (list sref-arg) config-file)
    (values vat (car vows))))

(define (run-fetch options config-file)
  "Run the 'fetch' subcommand with OPTIONS and return its exit code."
  (define grant-sref-arg (option-ref options 'grant))
  (define output-file (option-ref options 'output))
  (define owner (option-ref options 'owner))
  (define group (option-ref options 'group))
  (define mode (option-ref options 'mode))
  (define (fetch)
    ;; Check the owner and group before creating an identity or
    ;; connecting.
    (define uid (if owner (user-id owner) -1))
    (define gid (if group (group-id group) -1))
    (receive (_identity-vat _seal unseal _sealed?)
        (open-identity options)
      (receive (vat grant-vow)
          (enliven grant-sref-arg config-file)
        (fetch-secret vat grant-vow unseal
                      #:output-file output-file
                      #:mode (or mode #o600)
                      #:owner uid
                      #:group gid
                      #:timeout (option-ref options 'timeout)))))
  (match (list grant-sref-arg output-file (or owner group mode))
    ((#f _ _)
     (format (current-error-port)
             "No grant given: pass --grant=<sturdyref>.\n")
     2)
    ((_ #f (not #f))
     (format (current-error-port)
             "--owner, --group, and --mode need --output.\n")
     2)
    (_ (fetch))))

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

;; Return the description of EXCEPTION, without its final period, to
;; use as the reason of another exception.
(define (exception-reason exception)
  (match (describe-exception exception)
    ((? string? description) (string-trim-right description #\.))
    (_ (format #f "~a" exception))))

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
    (on (on (unless-severed grant-vow
              (lambda ()
                (<- grant-vow 'get))
              #:timeout timeout)
            (lambda (sealed-value)
              (on (<- unseal sealed-value) envelope-value #:promise? #t))
            #:promise? #t)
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

;; Return the file to run for PROGRAM: PROGRAM itself if it has a slash,
;; and otherwise the first file of that name in the directories of PATH,
;; a string like $PATH or #f.  Raise &program-error if there is none.
(define (program-file program path)
  (if (string-index program #\/)
      program
      (or (and path (search-path (parse-path path) program))
          (raise-exception (program-error program "not found in $PATH")))))

;; Replace this process with FILE, run with ARGUMENTS, the first being
;; the program's name, and ENVIRONMENT, a list of "NAME=VALUE" strings.
;; Raise &program-error if the system refuses.
(define (execute file arguments environment)
  ;; Buffered output would be lost.
  (flush-all-ports)
  (guard (exception
          ((eq? (exception-kind exception) 'system-error)
           (raise-exception
            (program-error (car arguments)
                           (system-error-reason exception)))))
    (apply execle file environment arguments)))

(define (run-exec options command config-file)
  "Run the 'exec' subcommand with OPTIONS and COMMAND, the program and its
arguments.  Return 2 if anything fails; on success, never return."
  (define variables (option-ref options 'env))
  (define (exec program arguments)
    ;; Taken before any vat runs: Goblins sets COLUMNS when it prints a
    ;; backtrace (goblins/utils/error-handling.scm).
    (define environment (environ))
    ;; Find the program before creating an identity or connecting.
    (define file (program-file program (getenv "PATH")))
    (receive (_identity-vat _seal unseal _sealed?)
        (open-identity options)
      (receive (vat grant-vows)
          (enliven-all (map cdr variables) config-file)
        (define secrets
          (fetch-environment vat (map cons (map car variables) grant-vows)
                             unseal
                             #:timeout (option-ref options 'timeout)))
        (execute file (cons program arguments)
                 (exec-environment environment secrets)))))
  (match (list variables command)
    ((() _)
     (format (current-error-port)
             "No grant given: pass --env=VARIABLE=GRANT.\n")
     2)
    ((_ ())
     (format (current-error-port)
             "No program given: pass -- PROGRAM [ARGUMENT]... last.\n")
     2)
    ((_ (program . arguments))
     (exec program arguments))))

(define (connect-and-run subcommand secrets-store-sref-arg options
                         config-file recipients-file)
  "Run SUBCOMMAND against the store at SECRETS-STORE-SREF-ARG and return
its exit code."
  (define secret-name (option-ref options '(secret)))
  (define timeout (option-ref options 'timeout))
  (define-values (vat secrets-store-vow)
    (enliven secrets-store-sref-arg config-file))
  ;; Only 'get' and 'set' need the identity, so the others never create
  ;; one.
  (match subcommand
    ("get"
     (receive (_vat _seal unseal _sealed?)
         (open-identity options)
       (get-secret vat secrets-store-vow unseal secret-name
                   #:timeout timeout)))
    ("set"
     (receive (_vat seal unseal _sealed?)
         (open-identity options)
       (define recipients
         (resolve-recipients (option-ref options 'recipient)
                             recipients-file))
       (set-secret vat secrets-store-vow seal unseal secret-name
                   (read-secret-value (option-ref options 'file))
                   #:recipients recipients
                   #:exact? (option-ref options 'exact)
                   #:timeout timeout)))
    ("remove"
     (remove-secret vat secrets-store-vow secret-name
                    #:timeout timeout))
    ("list"
     (list-secrets vat secrets-store-vow #:timeout timeout))
    ("grant"
     (grant-secret vat secrets-store-vow secret-name
                   (option-ref options '(label))
                   #:timeout timeout))
    ("drop-grant"
     (drop-grant vat secrets-store-vow secret-name
                 (option-ref options '(label))
                 #:timeout timeout))
    (_
     (raise-exception (unknown-subcommand-error subcommand)))))
