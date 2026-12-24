;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests client)
  #:use-module (fibers channels)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins ocapn netlayer fake)
  #:use-module (goblins persistence-store memory)
  #:use-module (concierge actors)
  #:use-module (concierge await)
  #:use-module (concierge client)
  #:use-module (concierge client errors)
  #:use-module (concierge crypto-sealers)
  #:use-module ((concierge identity) #:select (%sealing-scheme))
  #:use-module (concierge errors)
  #:use-module (concierge store main)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module ((rnrs bytevectors) #:select (string->utf8 utf8->string))
  #:use-module (srfi srfi-64)
  #:use-module (tests actors))

;;; The (concierge client) library over Goblins' fake netlayer: a daemon
;;; serving its store through a '^store-front', as 'host-store' does,
;;; restarting from a memory store, and readers connecting to a grant.

(define network-vat (spawn-vat #:name 'network))
(define network (with-vat network-vat (spawn ^fake-network)))

(define memory-store (make-memory-store))

(define identity-vat (spawn-vat #:name 'identity))

(define-values (seal unseal _sealed?)
  (with-vat identity-vat (spawn-crypto-sealer-triplet %sealing-scheme)))

(define-values (_other-seal other-unseal _other-sealed?)
  (with-vat identity-vat (spawn-crypto-sealer-triplet %sealing-scheme)))

(define (sealed text)
  "Return TEXT sealed for this identity, as the concierge command line
seals it."
  (with-vat identity-vat
    ($ seal (envelope (string->utf8 text) ($ seal)))))

(define (start-daemon swiss-num)
  "Start the daemon: restore the store from MEMORY-STORE, register a node
called \"store\" on the fake network, replacing any earlier one, and
serve the store there under SWISS-NUM, a bytevector or #f to mint one.
Return the admin sturdyref, the node's vat, and its netlayer."
  (define-values (_secrets-vat store)
    (spawn-persistent-vat secrets-env
                          (lambda ()
                            (spawn ^secrets-store))
                          memory-store))
  (define-values (vat mycapn netlayer)
    (make-node network-vat network "store"))
  (define cell (with-vat vat (spawn ^cell swiss-num)))
  (values (car (await-promise vat
                 (lambda ()
                   (serve-store mycapn (list netlayer) store cell))))
          vat
          netlayer))

(define (send-to sref message . args)
  "Enliven SREF, a sturdyref or its string, from a new node and send it
MESSAGE with ARGS.  Return the answer."
  (define-values (vat mycapn _netlayer)
    (make-node network-vat network (symbol->string (gensym "admin-"))))
  (define sturdyref
    (if (string? sref) (string->ocapn-id sref) sref))
  (await-promise vat
    (lambda ()
      (apply <- (<- mycapn 'enliven sturdyref) message args))))

(define* (fake-connect #:optional counter)
  "Return a 'connect' procedure for '^grant-reader' that dials over a new
fake netlayer each time, and adds one to COUNTER, a '^cell' in the
reader's vat, if given."
  (lambda (sturdyref)
    (when counter
      ($ counter (1+ ($ counter))))
    (<- (spawn-mycapn (spawn ^fake-netlayer
                             (symbol->string (gensym "reader-"))
                             network
                             (make-channel)))
        'enliven sturdyref)))

(define (silent-connect counter)
  "Return a 'connect' procedure for '^grant-reader' whose vows never
resolve, as if the store never answered, adding one to COUNTER, a
'^cell' in the reader's vat, each time."
  (lambda (_sturdyref)
    ($ counter (1+ ($ counter)))
    (unresolved-promise)))

(define (unresolved-promise)
  "Return a promise nothing resolves."
  (define-values (vow _resolver)
    (spawn-promise-and-resolver))
  vow)

(define-values (admin-sref daemon-vat daemon-netlayer)
  (start-daemon #f))

(send-to admin-sref 'set "db/password" (sealed "one"))
(send-to admin-sref 'set "other" (sealed "other"))

(define grant-sref
  (string->ocapn-id (car (send-to admin-sref 'share "db/password" "app"))))

(define other-grant-sref
  (string->ocapn-id (car (send-to admin-sref 'share "other" "app"))))

(define reader-vat (spawn-vat #:name 'reader))

(define (spawn-reader sref unseal connect timeout)
  "Spawn, in READER-VAT, a cell counting connections and a
'^grant-reader' for SREF with UNSEAL, TIMEOUT, and the 'connect'
procedure CONNECT returns for that cell.  Return the reader and the
cell."
  (with-vat reader-vat
    (define counter (spawn ^cell 0))
    (values (spawn ^grant-reader sref unseal
                   #:timeout timeout
                   #:connect (connect counter))
            counter)))

(define-values (reader connections)
  (spawn-reader grant-sref unseal fake-connect 5))

(define* (read-and-count #:optional (reader reader)
                         (connections connections))
  "Read READER's secret and return its text, or the description of the
concierge error the read raised, and how many connections READER opened."
  (define value
    (guard (exception
            ((concierge-error? exception)
             (describe-exception exception)))
      (utf8->string
       (await-promise reader-vat
         (lambda ()
           (<- reader 'get))))))
  (list value (with-vat reader-vat ($ connections))))

(test-begin "client")

(test-equal "a reader reads the granted secret"
  '("one" 1)
  (read-and-count))

(test-equal "a reader sees a new value over the same connection"
  '("two" 1)
  (begin
    (send-to admin-sref 'set "db/password" (sealed "two"))
    (read-and-count)))

(define (restart-daemon)
  "Halt the daemon's netlayer, which severs every session to it, and
start the daemon again from MEMORY-STORE under the same swiss number."
  (with-vat daemon-vat
    ($ daemon-netlayer 'halt))
  (start-daemon (ocapn-sturdyref-swiss-num admin-sref)))

(test-equal "a reader connects again after the daemon restarts"
  '("two" 2)
  (begin
    (restart-daemon)
    (read-and-count)))

(test-equal "a reader keeps working after the restart"
  '("three" 2)
  (begin
    (send-to admin-sref 'set "db/password" (sealed "three"))
    (read-and-count)))

(define-values (other-reader other-connections)
  (spawn-reader other-grant-sref other-unseal fake-connect 5))

(test-equal "a reader does not connect again when it cannot open the value"
  (make-list 2 '("Cannot unseal: the value is not sealed for this \
unsealer, or was changed." 1))
  (list (read-and-count other-reader other-connections)
        (read-and-count other-reader other-connections)))

(define-values (silent-reader silent-connections)
  (spawn-reader grant-sref unseal silent-connect 0.2))

(test-equal "a reader times out, then connects again on the next read"
  '(("Timed out waiting for the store: 0.2 seconds." 1)
    ("Timed out waiting for the store: 0.2 seconds." 2))
  (list (read-and-count silent-reader silent-connections)
        (read-and-count silent-reader silent-connections)))

(define (open-and-read sref)
  "Open the grant at SREF with 'open-grant' and read it with
'grant-value'.  Return whether it is a grant and the text read."
  (define grant
    (open-grant sref #:unseal unseal #:connect (fake-connect)))
  (list (grant? grant) (utf8->string (grant-value grant))))

(test-equal "open-grant and grant-value read a secret"
  '(#t "three")
  (open-and-read grant-sref))

(test-equal "open-grant takes the sturdyref as a string"
  '(#t "three")
  (open-and-read (ocapn-id->string grant-sref)))

(test-end "client")
