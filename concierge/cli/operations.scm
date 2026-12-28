;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <therewasa@fishinthecalculator.me>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge cli operations)
  #:use-module (goblins)
  #:use-module (concierge await)
  #:use-module (concierge client)
  #:use-module (goblins-crypto-sealers)
  #:use-module ((concierge identity) #:select (%sealing-scheme))
  #:use-module (concierge cli errors)
  #:use-module ((concierge client errors) #:select (unseal-error))
  #:use-module ((concierge utils)
                #:select (call-with-atomic-output-file call-with-system-error
                          mkdir-p))
  #:use-module (ice-9 binary-ports)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (srfi srfi-1)
  #:export (read-secret-value
            get-secret
            fetch-secret
            set-secret
            remove-secret
            list-secrets
            share-secret
            revoke-grant
            list-grants
            list-secret-grants))

(define* (store-request vat vow make-request handle-value
                        #:key error-port timeout)
  (await-request vat
    (lambda ()
      (unless-severed vow make-request #:timeout timeout))
    handle-value
    #:error-port error-port))

(define (no-secret error-port secret-name)
  (format error-port "No secret named ~s.\n" secret-name)
  3)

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
  (store-request vat secrets-store-vow
    (lambda ()
      (<- (<- secrets-store-vow 'get secret-name) 'get))
    (lambda (sealed-value)
      (if sealed-value
          (on (unseal-value unseal sealed-value)
              (lambda (value)
                (write-value-to-port value output-port)
                0)
              #:promise? #t)
          (no-secret error-port secret-name)))
    #:error-port error-port
    #:timeout timeout))

;; Replace FILE with VALUE, a bytevector, atomically, with MODE and the
;; user and group IDs OWNER and GROUP (-1 for unchanged).  Create FILE's
;; missing parent directories with mode 755, masked by the umask.  Raise
;; &secret-output-error if this fails.
(define (write-secret-file file value mode owner group)
  (call-with-system-error
      (lambda (reason)
        (secret-output-error file reason))
    (lambda ()
      (mkdir-p (dirname file) #:mode #o755)
      (call-with-atomic-output-file file
        (lambda (port)
          (put-bytevector port value))
        #:mode mode #:owner owner #:group group))))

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
      (read-grant grant-vow unseal #:timeout timeout))
    (lambda (value)
      (write-value value)
      0)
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
          (define sealer
            (spawn-crypto-sealer %sealing-scheme all-recipients))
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
  (store-request vat secrets-store-vow
    (lambda ()
      (on (current-sealed-value)
          (lambda (sealed-value)
            (if sealed-value
                (on (<- unseal sealed-value)
                    (lambda (opened)
                      (write-value sealed-value
                                   (envelope-recipients opened)))
                    #:catch
                    (lambda (exception)
                      (raise-exception (if (crypto-unseal-error? exception)
                                           (unseal-error)
                                           exception)))
                    #:promise? #t)
                (write-value #f '())))
          #:promise? #t))
    (lambda (_) 0)
    #:error-port error-port
    #:timeout timeout))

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
      (call-with-system-error
          (lambda (reason)
            (secret-file-error file reason))
        (lambda ()
          (call-with-input-file file read-all #:binary #t)))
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
  (store-request vat secrets-store-vow
    (lambda ()
      (<- secrets-store-vow 'remove secret-name))
    (lambda (removed?)
      (if removed?
          0
          (no-secret error-port secret-name)))
    #:error-port error-port
    #:timeout timeout))

(define* (share-secret vat secrets-store-vow secret-name label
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
  (store-request vat secrets-store-vow
    (lambda ()
      (<- secrets-store-vow 'share secret-name label))
    (lambda (sturdyrefs)
      (match sturdyrefs
        (#f (no-secret error-port secret-name))
        (_
         (for-each (lambda (sturdyref)
                     (format output-port "~a\n" sturdyref))
                   sturdyrefs)
         0)))
    #:error-port error-port
    #:timeout timeout))

(define* (revoke-grant vat secrets-store-vow secret-name label
                       #:key
                       (error-port (current-error-port))
                       (timeout %default-timeout))
  "Revoke the grant for SECRET-NAME scoped to LABEL from SECRETS-STORE-VOW,
using VAT.  Its sturdyrefs keep working until the store restarts.  Block
until there is an answer, for at most TIMEOUT seconds.

Return an exit code: 0 if the grant was revoked, 3 if there was no such
grant, and 2 if the request failed or timed out."
  (store-request vat secrets-store-vow
    (lambda ()
      (<- secrets-store-vow 'revoke secret-name label))
    (lambda (dropped?)
      (if dropped?
          0
          (begin
            (format error-port "No grant labeled ~s for the secret ~s.\n"
                    label secret-name)
            3)))
    #:error-port error-port
    #:timeout timeout))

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
  (store-request vat secrets-store-vow
    (lambda ()
      (<- secrets-store-vow 'list))
    (lambda (names)
      (for-each (lambda (name)
                  (format output-port "~a\n" name))
                names)
      0)
    #:error-port error-port
    #:timeout timeout))

(define* (list-grants vat secrets-store-vow
                      #:key
                      (output-port (current-output-port))
                      (error-port (current-error-port))
                      (timeout %default-timeout))
  "Print every grant of SECRETS-STORE-VOW, using VAT, to OUTPUT-PORT, one
per line: the secret's name, a tab, and the grant's label, sorted by
name, then label.  Print nothing if there are none.  Block until there
is an answer, for at most TIMEOUT seconds.

Return an exit code: 0 if the grants were listed, even if there are
none, and 2 if the request failed or timed out."
  (store-request vat secrets-store-vow
    (lambda ()
      (<- secrets-store-vow 'grant-labels))
    (lambda (grants)
      (for-each (match-lambda
                  ((name label)
                   (format output-port "~a\t~a\n" name label)))
                grants)
      0)
    #:error-port error-port
    #:timeout timeout))

(define* (list-secret-grants vat secrets-store-vow secret-name
                             #:key
                             (output-port (current-output-port))
                             (error-port (current-error-port))
                             (timeout %default-timeout))
  "Print the labels of SECRET-NAME's grants in SECRETS-STORE-VOW, using
VAT, to OUTPUT-PORT, one per line and sorted.  Print nothing if there
are none.  Block until there is an answer, for at most TIMEOUT seconds.

Return an exit code: 0 if the labels were listed, even if there are
none, 3 if there is no secret named SECRET-NAME, and 2 if the request
failed or timed out."
  (store-request vat secrets-store-vow
    (lambda ()
      (<- secrets-store-vow 'grant-labels secret-name))
    (lambda (labels)
      (match labels
        (#f (no-secret error-port secret-name))
        (_
         (for-each (lambda (label)
                     (format output-port "~a\n" label))
                   labels)
         0)))
    #:error-port error-port
    #:timeout timeout))
