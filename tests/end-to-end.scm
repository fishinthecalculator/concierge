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
  #:use-module (concierge main)
  #:use-module (concierge main errors)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 receive)
  #:use-module ((rnrs bytevectors) #:select (bytevector?))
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
  ($ store 'set "password" (with-vat client-vat ($ seal "secret"))))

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
Return the exit code and what was printed to the output port."
  (define store-vow (enliven-store))
  (define output (open-output-string))
  (define code
    (get-secret client-vat store-vow unseal name
                #:output-port output
                #:error-port (open-output-string)))
  (values code (get-output-string output)))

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
  '(0 "secret\n")
  (receive (code output) (client-get "password") (list code output)))

(test-equal "get a missing secret over CapTP"
  '(1 "")
  (receive (code output) (client-get "missing") (list code output)))

(test-equal "set a new secret over CapTP"
  '(0 "new-value\n")
  (list (set-secret client-vat (enliven-store) seal "new" "new-value"
                    #:error-port (open-output-string))
        (receive (_ output) (client-get "new") output)))

(test-equal "overwrite a secret over CapTP"
  '(0 "newer-value\n")
  (list (set-secret client-vat (enliven-store) seal "new" "newer-value"
                    #:error-port (open-output-string))
        (receive (_ output) (client-get "new") output)))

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
  '(0 "a\npassword\n")
  (begin
    (set-secret client-vat (enliven-store) seal "a" "a-value"
                #:error-port (open-output-string))
    (receive (code output) (client-list) (list code output))))

(test-equal "list an empty store over CapTP"
  '(0 "")
  (receive (code output) (list-empty-store) (list code output)))

(test-equal "the store rejects a name with a newline"
  '(2 "Request failed: Unknown error occurred with remote object.\n")
  (exit-code-and-errors
   (lambda (error-port)
     (set-secret client-vat (enliven-store) seal "a\nb" "secret"
                 #:error-port error-port))))

(test-equal "the client rejects a name with a newline"
  '(quit (1))
  ;; guile-config reports an invalid argument with (throw 'quit 1).
  (guard (exception
          ((eq? (exception-kind exception) 'quit)
           (list (exception-kind exception) (exception-args exception))))
    (parameterize ((current-error-port (open-output-string)))
      (getopt-config-auto '("concierge" "set" "--store=x" "a\nb" "v")
                          %configuration))
    #f))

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
