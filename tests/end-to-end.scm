;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 Giacomo Leidi <giacomo.leidi@suse.com>

(define-module (tests end-to-end)
  #:use-module (goblins)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn netlayer fake)
  #:use-module (fibers channels)
  #:use-module (fibers conditions)
  #:use-module (concierge actors)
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

(define (client-get name)
  "Run get-secret for NAME from the client vat.  Return the exit code and
what was printed to the output port."
  (define store-vow
    (with-vat client-vat
      (<- client-mycapn 'enliven store-sref)))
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

(test-end "end-to-end")
