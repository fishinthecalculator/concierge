;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests end-to-end)
  #:use-module (goblins)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn netlayer fake)
  #:use-module (fibers channels)
  #:use-module (fibers conditions)
  #:use-module (config)
  #:use-module (concierge actors)
  #:use-module (concierge config)
  #:use-module (concierge main)
  #:use-module (srfi srfi-64))

;;; A daemon vat and a client vat talking CapTP over Goblins' fake
;;; netlayer, so no libp2p daemon is needed.

(define network-vat (spawn-vat #:name 'network))
(define network (with-vat network-vat (spawn ^fake-network)))

(define (make-node name)
  "Spawn a vat with a fake netlayer called NAME.  Return the vat and its
mycapn."
  (define vat (spawn-vat #:name name))
  (define new-conn-ch (make-channel))
  (with-vat network-vat
    ($ network 'register name new-conn-ch))
  (define netlayer
    (with-vat vat
      (spawn ^fake-netlayer name network new-conn-ch)))
  (values vat (with-vat vat (spawn-mycapn netlayer))))

(define (await vat thunk)
  "Call THUNK in VAT and block until the promise it returns is fulfilled.
Return its value."
  (define done (make-condition))
  (define result #f)
  (with-vat vat
    (on (thunk)
        (lambda (value)
          (set! result value)
          (signal-condition! done))))
  (wait done)
  result)

(define-values (daemon-vat daemon-mycapn) (make-node "daemon"))
(define-values (client-vat client-mycapn) (make-node "client"))

(define store (with-vat daemon-vat (spawn ^secrets-store)))
(with-vat daemon-vat
  ($ store 'set "password" "secret"))

(define store-sref
  (await daemon-vat
         (lambda ()
           (<- daemon-mycapn 'register store 'fake))))

(define (enliven-store)
  "Return a vow for the store, enlivened from the client vat."
  (with-vat client-vat
    (<- client-mycapn 'enliven store-sref)))

(define (client-get name)
  "Run get-secret for NAME from the client vat.  Return the exit code and
what was printed to the output port."
  (define store-vow (enliven-store))
  (define output (open-output-string))
  (define code
    (get-secret client-vat store-vow name
                #:port output
                #:error-port (open-output-string)))
  (values code (get-output-string output)))

(test-begin "end-to-end")

(test-equal "get an existing secret over CapTP"
  '(0 "Secret value: secret\n")
  (call-with-values (lambda () (client-get "password")) list))

(test-equal "get a missing secret over CapTP"
  '(1 "")
  (call-with-values (lambda () (client-get "missing")) list))

(test-equal "set a new secret over CapTP"
  '(0 "Secret value: new-value\n")
  (list (set-secret client-vat (enliven-store) "new" "new-value"
                    #:error-port (open-output-string))
        (call-with-values (lambda () (client-get "new")) (lambda (_ out) out))))

(test-equal "overwrite a secret over CapTP"
  '(0 "Secret value: newer-value\n")
  (list (set-secret client-vat (enliven-store) "new" "newer-value"
                    #:error-port (open-output-string))
        (call-with-values (lambda () (client-get "new")) (lambda (_ out) out))))

(test-equal "remove a secret over CapTP"
  '(0 1)
  (list (remove-secret client-vat (enliven-store) "new"
                       #:error-port (open-output-string))
        (call-with-values (lambda () (client-get "new")) (lambda (code _) code))))

(test-equal "remove a missing secret over CapTP"
  '(1 "No secret named \"missing\".\n")
  (let* ((error-port (open-output-string))
         (code (remove-secret client-vat (enliven-store) "missing"
                              #:error-port error-port)))
    (list code (get-output-string error-port))))

(test-equal "fail without --daemon"
  '(2 "No daemon given: pass --daemon=<sturdyref>.\n")
  (let* ((error-port (open-output-string))
         (code (parameterize ((current-error-port error-port))
                 (parse-options
                  (getopt-config-auto '("concierge" "get" "password")
                                      %configuration)))))
    (list code (get-output-string error-port))))

(test-end "end-to-end")
