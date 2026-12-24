;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests end-to-end)
  #:use-module (goblins)
  #:use-module (goblins ocapn netlayer fake)
  #:use-module (config)
  #:use-module (concierge actors)
  #:use-module (concierge await)
  #:use-module (concierge config)
  #:use-module (concierge crypto-sealers)
  #:use-module (concierge errors)
  #:use-module (concierge main)
  #:use-module (concierge main errors)
  #:use-module (ice-9 binary-ports)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 receive)
  #:use-module ((rnrs bytevectors) #:select (bytevector? string->utf8))
  #:use-module (srfi srfi-64)
  #:use-module (tests actors)
  #:use-module (tests utils))

;;; A store vat and a client vat talking CapTP over Goblins' fake
;;; netlayer, so no real network is needed.

(define network-vat (spawn-vat #:name 'network))
(define network (with-vat network-vat (spawn ^fake-network)))

(define-values (store-vat store-mycapn store-netlayer)
  (make-node network-vat network "store"))
(define-values (client-vat client-mycapn client-netlayer)
  (make-node network-vat network "client"))

(define-values (seal unseal sealed?)
  (with-vat client-vat (spawn-crypto-sealer-triplet)))

(define store (with-vat store-vat (spawn ^secrets-store)))
(with-vat store-vat
  ($ store 'set "password"
     (with-vat client-vat ($ seal (string->utf8 "secret")))))

(define store-sref
  (await-promise store-vat
    (lambda ()
      (<- store-mycapn 'register store 'fake))))

(define empty-store-sref
  (await-promise store-vat
    (lambda ()
      (<- store-mycapn 'register (spawn ^secrets-store) 'fake))))

(define (list-empty-store)
  "Run list-secrets against an empty store from the client vat.  Return
the exit code and what was printed to the output port."
  (define output (open-output-string))
  (define code
    (list-secrets client-vat
                  (with-vat client-vat
                    (<- client-mycapn 'enliven empty-store-sref))
                  #:output-port output
                  #:error-port (open-output-string)))
  (values code (get-output-string output)))

(define (enliven-store)
  "Return a vow for the store, enlivened from the client vat."
  (with-vat client-vat
    (<- client-mycapn 'enliven store-sref)))

(define* (client-get name #:optional (unseal unseal))
  "Run get-secret for NAME from the client vat, unsealing with UNSEAL.
Return the exit code and the bytes written to the output port."
  (define store-vow (enliven-store))
  (define-values (output get-bytes) (open-bytevector-output-port))
  (define code
    (get-secret client-vat store-vow unseal name
                #:output-port output
                #:error-port (open-output-string)))
  (values code (get-bytes)))

(define (client-set name value)
  "Run set-secret from the client vat to store VALUE, a bytevector, under
NAME.  Return the exit code."
  (set-secret client-vat (enliven-store) seal name value
              #:error-port (open-output-string)))

(define (set-and-get name value)
  "Store VALUE under NAME from the client vat and get it back.  Return
the exit code of the set and the bytes the get wrote."
  (define code (client-set name value))
  (receive (_ output) (client-get name)
    (list code output)))

(define (stored-value name)
  "Return the value the store holds for NAME."
  (with-vat store-vat
    ($ ($ store 'get name) 'get)))

(define (other-identity-get name)
  "Run get-secret for NAME with an unsealer of another identity.  Return
the exit code and what was printed to the error port."
  (define-values (_seal other-unseal _sealed?)
    (with-vat client-vat (spawn-crypto-sealer-triplet)))
  (exit-code-and-errors
   (lambda (error-port)
     (get-secret client-vat (enliven-store) other-unseal name
                 #:output-port (open-output-string)
                 #:error-port error-port))))

(test-begin "end-to-end")

(test-equal "get an existing secret over CapTP"
  (list 0 (string->utf8 "secret"))
  (receive (code output) (client-get "password") (list code output)))

(test-equal "get a missing secret over CapTP"
  '(1 #vu8())
  (receive (code output) (client-get "missing") (list code output)))

(test-equal "set a new secret over CapTP"
  (list 0 (string->utf8 "new-value"))
  (set-and-get "new" (string->utf8 "new-value")))

(test-equal "overwrite a secret over CapTP"
  (list 0 (string->utf8 "newer-value"))
  (set-and-get "new" (string->utf8 "newer-value")))

(test-equal "binary values keep their exact bytes"
  '(0 #vu8(0 255 10 13 10))
  (set-and-get "binary" #vu8(0 255 10 13 10)))

(test-equal "an empty value round trips"
  '(0 #vu8())
  (set-and-get "empty" #vu8()))

(test-equal "path-like names work over CapTP"
  (list 0 (string->utf8 "peer"))
  (set-and-get "wireguard/peer1" (string->utf8 "peer")))

(test-equal "non-Latin names and values work over CapTP"
  (list 0 (string->utf8 "банан"))
  (set-and-get "ვაშლი/груша" (string->utf8 "банан")))

(test-assert "the store holds only ciphertext of a non-Latin value"
  (receive (stored) (stored-value "ვაშლი/груша")
    (and (bytevector? stored)
         (not (contains-text? stored "банан")))))

(test-assert "the store holds only ciphertext"
  (receive (stored) (stored-value "new")
    (and (bytevector? stored)
         (not (contains-text? stored "newer-value")))))

(test-equal "another identity cannot read a secret"
  '(2 "Request failed: Cannot unseal: the value is not sealed for this \
unsealer, or was changed.\n")
  (other-identity-get "password"))

(test-equal "remove a secret over CapTP"
  '(0 1)
  (list (remove-secret client-vat (enliven-store) "new"
                       #:error-port (open-output-string))
        (receive (code _) (client-get "new") code)))

(test-equal "remove a missing secret over CapTP"
  '(1 "No secret named \"missing\".\n")
  (exit-code-and-errors
   (lambda (error-port)
     (remove-secret client-vat (enliven-store) "missing"
                    #:error-port error-port))))

(define (client-list)
  "Run list-secrets from the client vat.  Return the exit code and what
was printed to the output port."
  (define output (open-output-string))
  (define code
    (list-secrets client-vat (enliven-store)
                  #:output-port output
                  #:error-port (open-output-string)))
  (values code (get-output-string output)))

(test-equal "list secrets over CapTP"
  '(0 "a\nbinary\nempty\npassword\nwireguard/peer1\nვაშლი/груша\n")
  (begin
    (client-set "a" (string->utf8 "a-value"))
    (receive (code output) (client-list) (list code output))))

(test-equal "list an empty store over CapTP"
  '(0 "")
  (receive (code output) (list-empty-store) (list code output)))

(define (store-set-errors name)
  "Run set-secret for NAME from the client vat, bypassing the CLI's
check of the name.  Return the exit code and what was printed to the
error port."
  (exit-code-and-errors
   (lambda (error-port)
     (set-secret client-vat (enliven-store) seal name
                 (string->utf8 "secret")
                 #:error-port error-port))))

(test-equal "the store rejects a name with a newline"
  '(2 "Request failed: Unknown error occurred with remote object.\n")
  (store-set-errors "a\nb"))

(test-equal "the store rejects a name with a .. segment"
  '(2 "Request failed: Unknown error occurred with remote object.\n")
  (store-set-errors "a/../b"))

(define (parse-arguments subcommand . arguments)
  "Parse the command line 'concierge SUBCOMMAND --store=x ARGUMENTS...'.
Return the options, or '(quit (1)) if guile-config rejects the command
line."
  ;; guile-config reports an invalid argument with (throw 'quit 1).
  (guard (exception
          ((eq? (exception-kind exception) 'quit)
           (list (exception-kind exception) (exception-args exception))))
    (parameterize ((current-error-port (open-output-string)))
      (getopt-config-auto (cons* "concierge" subcommand "--store=x" arguments)
                          %configuration))))

(define (parse-set-arguments . arguments)
  "Like parse-arguments, for the set subcommand."
  (apply parse-arguments "set" arguments))

(define (parsed-secret-names name)
  "Return the secret name each of get, set, and remove parse from NAME."
  (map (lambda (subcommand)
         (option-ref (parse-arguments subcommand name) '(secret)))
       '("get" "set" "remove")))

(test-equal "the client rejects a name with a newline"
  '(quit (1))
  (parse-set-arguments "a\nb"))

(test-equal "the client rejects a name with a .. segment"
  '(quit (1))
  (parse-set-arguments "../a"))

(test-equal "the client rejects a name with non-ASCII punctuation"
  '(quit (1))
  (parse-set-arguments "苹果？"))   ; Chinese "pingguo" (apple)

(test-equal "the client accepts names in any script"
  ;; Arabic "tuffah" (apple), Chinese "pingguo" (apple), Georgian
  ;; "vashli/mskhali" (apple/pear).
  '("تفاح" "苹果" "ვაშლი/მსხალი")
  (map (lambda (name)
         (option-ref (parse-set-arguments name) '(secret)))
       '("تفاح" "苹果" "ვაშლი/მსხალი")))

(test-equal "the client normalizes secret names to NFC"
  '("ぶどう" "ぶどう" "ぶどう")
  ;; Japanese "budou" (grape): ふ followed by a combining dakuten
  ;; (U+3099) becomes the precomposed ぶ.
  (parsed-secret-names "\u3075\u3099\u3069\u3046"))

(test-equal "set reads the value from --file"
  "/tmp/value"
  (option-ref (parse-set-arguments "--file=/tmp/value" "a") 'file))

(test-equal "set reads the value from stdin by default"
  #f
  (option-ref (parse-set-arguments "a") 'file))

(test-equal "read the value from a port, exactly"
  #vu8(0 1 10)
  (read-secret-value #:input-port (open-bytevector-input-port #vu8(0 1 10))))

(test-equal "read an empty value from a port"
  #vu8()
  (read-secret-value #:input-port (open-bytevector-input-port #vu8())))

(define (read-file-value bytes)
  "Write BYTES to a temporary file and read it back with
read-secret-value."
  (call-with-temporary-directory
   (lambda (directory)
     (define file (string-append directory "/value"))
     (call-with-output-file file
       (lambda (port) (put-bytevector port bytes))
       #:binary #t)
     (read-secret-value file))))

(test-equal "read the value from a file, exactly"
  #vu8(0 255 10)
  (read-file-value #vu8(0 255 10)))

(define (missing-file-error)
  "Return the description of the error raised when reading the value
from a file that doesn't exist."
  (guard (exception
          ((secret-file-error? exception)
           (describe-exception exception)))
    (read-secret-value "/nonexistent/value")))

(test-equal "reading a missing file raises &secret-file-error"
  "Cannot read the secret value: /nonexistent/value: No such file or directory."
  (missing-file-error))

(test-equal "fail without --store"
  '(2 "No store given: pass --store=<sturdyref>.\n")
  (exit-code-and-errors
   (lambda (error-port)
     (parameterize ((current-error-port error-port))
       (parse-options
        (getopt-config-auto '("concierge" "get" "password")
                            %configuration))))))

(test-equal "fail with an empty --store"
  '(2 "No store given: pass --store=<sturdyref>.\n")
  (exit-code-and-errors
   (lambda (error-port)
     (parameterize ((current-error-port error-port))
       (parse-options
        (getopt-config-auto '("concierge" "get" "--store=" "password")
                            %configuration))))))

(test-end "end-to-end")
