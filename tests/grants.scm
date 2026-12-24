;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests grants)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins ocapn netlayer fake)
  #:use-module (goblins persistence-store memory)
  #:use-module (concierge actors)
  #:use-module (concierge await)
  #:use-module (concierge store main)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 receive)
  #:use-module (srfi srfi-64)
  #:use-module (tests actors))

;;; A daemon, an admin, and grantees talking CapTP over Goblins' fake
;;; netlayer.  The daemon serves its store through a '^store-front', as
;;; 'host-store' does, and restarts from a memory store.

(define network-vat (spawn-vat #:name 'network))
(define network (with-vat network-vat (spawn ^fake-network)))

(define memory-store (make-memory-store))

(define (start-daemon swiss-num)
  "Start the daemon: restore the store from MEMORY-STORE, register a node
called \"store\" on the fake network, replacing any earlier one, and
serve the store there under SWISS-NUM, a bytevector or #f to mint one.
Return the admin sturdyref."
  (define-values (_secrets-vat store)
    (spawn-persistent-vat secrets-env
                          (lambda ()
                            (spawn ^secrets-store))
                          memory-store))
  (define-values (vat mycapn netlayer)
    (make-node network-vat network "store"))
  (define cell (with-vat vat (spawn ^cell swiss-num)))
  (car (await-promise vat
         (lambda ()
           (serve-store mycapn (list netlayer) store cell)))))

(define (send-to sref name message . args)
  "Enliven SREF, a sturdyref or its string, from a new node called NAME
and send it MESSAGE with ARGS.  Return the answer."
  (define-values (vat mycapn _netlayer)
    (make-node network-vat network name))
  (define sturdyref
    (if (string? sref) (string->ocapn-id sref) sref))
  (await-promise vat
    (lambda ()
      (apply <- (<- mycapn 'enliven sturdyref) message args))))

(define (failed-send-to . args)
  "Like 'send-to', but return 'failed if the request breaks."
  (guard (_exception (#t 'failed))
    (apply send-to args)))

(define admin-sref (start-daemon #f))

(test-begin "grants")

(send-to admin-sref "admin-1" 'set "password" #vu8(1 2 3))
(send-to admin-sref "admin-2" 'set "dropped" #vu8(4))
(send-to admin-sref "admin-3" 'set "removed" #vu8(5))

(define grant-srefs
  (send-to admin-sref "admin-4" 'grant "password" "db1"))

(define dropped-srefs
  (send-to admin-sref "admin-5" 'grant "dropped" "db1"))

(define removed-srefs
  (send-to admin-sref "admin-6" 'grant "removed" "db1"))

(test-equal "a grant created through the front is fetched by another node"
  #vu8(1 2 3)
  (send-to (car grant-srefs) "db1-1" 'get))

(test-equal "granting again returns the same sturdyrefs"
  grant-srefs
  (send-to admin-sref "admin-7" 'grant "password" "db1"))

(test-equal "granting a missing secret returns #f"
  #f
  (send-to admin-sref "admin-8" 'grant "missing" "db1"))

(test-equal "a grant has no set"
  (list 'failed #vu8(1 2 3))
  (list (failed-send-to (car grant-srefs) "db1-2" 'set #vu8(9))
        (send-to (car grant-srefs) "db1-3" 'get)))

(test-equal "a grant follows later sets"
  #vu8(6 7)
  (begin
    (send-to admin-sref "admin-9" 'set "password" #vu8(6 7))
    (send-to (car grant-srefs) "db1-4" 'get)))

(test-equal "dropping a grant reports whether it existed"
  '(#t #f)
  (list (send-to admin-sref "admin-10" 'drop-grant "dropped" "db1")
        (send-to admin-sref "admin-11" 'drop-grant "dropped" "db1")))

(test-equal "removing a secret over the front"
  #t
  (send-to admin-sref "admin-12" 'remove "removed"))

(define restarted-admin-sref
  (start-daemon (ocapn-sturdyref-swiss-num admin-sref)))

(test-equal "the admin sturdyref survives a restart"
  (list (ocapn-id->string admin-sref) '("dropped" "password"))
  (list (ocapn-id->string restarted-admin-sref)
        (send-to admin-sref "admin-13" 'list)))

(test-equal "a grant sturdyref survives a restart"
  #vu8(6 7)
  (send-to (car grant-srefs) "db1-5" 'get))

(test-equal "a dropped grant is gone after a restart"
  'failed
  (failed-send-to (car dropped-srefs) "db1-6" 'get))

(test-equal "a removed secret's grant is gone after a restart"
  'failed
  (failed-send-to (car removed-srefs) "db1-7" 'get))

(test-end "grants")
