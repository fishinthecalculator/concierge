;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests actors)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins actor-lib methods)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins ocapn netlayer fake)
  #:use-module (fibers channels)
  #:use-module (concierge actors)
  #:use-module (concierge await)
  #:use-module (concierge daemon main)
  #:use-module (ice-9 receive)
  #:export (^unresponsive-store
            ^stub-netlayer
            make-node
            register-twice))

(define (^unresponsive-store _bcom)
  "A store that never answers: every message gets a promise that nothing
resolves."
  (lambda _
    (receive (vow _resolver)
        (spawn-promise-and-resolver)
      vow)))

;; mycapn holds at most one netlayer per name, so tests that need several
;; netlayers in one mycapn use this instead.
(define (^stub-netlayer _bcom name)
  "A netlayer called NAME that only knows its own location."
  (define location (make-ocapn-peer name "stub" #f))
  (methods
   ((netlayer-name) name)
   ((our-location) location)
   ((self-location? loc) (same-peer-location? location loc))
   ((setup _conn-establisher) #t)))

(define (make-node network-vat network name)
  "Spawn a vat with a fake netlayer called NAME on NETWORK, a
'^fake-network' living in NETWORK-VAT.  Return the vat, its mycapn, and
the netlayer."
  (define vat (spawn-vat #:name name))
  (define new-conn-ch (make-channel))
  (with-vat network-vat
    ($ network 'register name new-conn-ch))
  (define netlayer
    (with-vat vat
      (spawn ^fake-netlayer name network new-conn-ch)))
  (values vat (with-vat vat (spawn-mycapn netlayer)) netlayer))

(define (register-twice)
  "Register a store twice with two stub netlayers, using a new mycapn
each time like each start of the daemon.  Return both lists of
sturdyrefs."
  (define vat (spawn-vat))
  (define store (with-vat vat (spawn ^secrets-store)))
  (define swiss-num (with-vat vat (spawn ^cell)))
  (define netlayers
    (with-vat vat
      (list (spawn ^stub-netlayer 'stub-a)
            (spawn ^stub-netlayer 'stub-b))))
  (define (register)
    (await-promise vat
      (lambda ()
        (register-store (apply spawn-mycapn netlayers)
                        netlayers store swiss-num))))
  (define first (register))
  (values first (register)))
