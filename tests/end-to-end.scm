;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests end-to-end)
  #:use-module (goblins)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn netlayer fake)
  #:use-module (fibers channels)
  #:use-module (config)
  #:use-module (concierge actors)
  #:use-module (concierge config)
  #:use-module (concierge main)
  #:use-module (concierge await)
  #:use-module (ice-9 receive)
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

(define-values (daemon-vat daemon-mycapn) (make-node "daemon"))
(define-values (client-vat client-mycapn) (make-node "client"))

(define store (with-vat daemon-vat (spawn ^secrets-store)))
(with-vat daemon-vat
  ($ store 'set "password" "secret"))

(define store-sref
  (await-promise daemon-vat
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

(define (exit-code-and-errors proc)
  "Call PROC with a string port for errors.  Return a list of the exit
code it returns and what it printed to the port."
  (define error-port (open-output-string))
  (define code (proc error-port))
  (list code (get-output-string error-port)))

(test-begin "end-to-end")

(test-equal "get an existing secret over CapTP"
  '(0 "Secret value: secret\n")
  (receive (code output) (client-get "password") (list code output)))

(test-equal "get a missing secret over CapTP"
  '(1 "")
  (receive (code output) (client-get "missing") (list code output)))

(test-equal "set a new secret over CapTP"
  '(0 "Secret value: new-value\n")
  (list (set-secret client-vat (enliven-store) "new" "new-value"
                    #:error-port (open-output-string))
        (receive (_ output) (client-get "new") output)))

(test-equal "overwrite a secret over CapTP"
  '(0 "Secret value: newer-value\n")
  (list (set-secret client-vat (enliven-store) "new" "newer-value"
                    #:error-port (open-output-string))
        (receive (_ output) (client-get "new") output)))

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

(test-equal "fail without --daemon"
  '(2 "No daemon given: pass --daemon=<sturdyref>.\n")
  (exit-code-and-errors
   (lambda (error-port)
     (parameterize ((current-error-port error-port))
       (parse-options
        (getopt-config-auto '("concierge" "get" "password")
                            %configuration))))))

(test-end "end-to-end")
