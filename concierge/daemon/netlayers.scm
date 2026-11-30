;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge daemon netlayers)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins actor-lib common)
  #:use-module (goblins ocapn netlayer libp2p)
  #:use-module (ice-9 exceptions)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-9)
  #:use-module (concierge errors)
  #:export (&unsupported-netlayer-error
            unsupported-netlayer-error?
            unsupported-netlayer-error-name
            supported-netlayers
            netlayers-env
            netlayer-for))

;; Raised when asked for a netlayer the daemon does not support.
(define-exception-type &unsupported-netlayer-error &concierge-error
  make-unsupported-netlayer-error
  unsupported-netlayer-error?
  (name unsupported-netlayer-error-name))

(define (unsupported-netlayer-error name)
  (make-exception
   (make-unsupported-netlayer-error name)
   (make-exception-with-message "Unsupported netlayer")
   (make-exception-with-irritants (list name))))

;; A netlayer the daemon can host the store on.  ENV is its persistence
;; env and SPAWN a thunk that spawns it.
(define-record-type <netlayer-type>
  (netlayer-type name env spawn)
  netlayer-type?
  (name netlayer-type-name)
  (env netlayer-type-env)
  (spawn netlayer-type-spawn))

(define %netlayer-types
  (list (netlayer-type 'libp2p libp2p-netlayer-env
                       (lambda () (spawn ^libp2p-netlayer)))))

(define supported-netlayers
  (map netlayer-type-name %netlayer-types))

(define (netlayer-type-ref name)
  "Return the netlayer type called NAME, or raise an
'&unsupported-netlayer-error' if NAME is not supported."
  (or (find (lambda (type) (eq? (netlayer-type-name type) name))
            %netlayer-types)
      (raise-exception (unsupported-netlayer-error name))))

;; Persistence env of every netlayer, plus common-env for the '^cell'
;; that keeps the libp2p netlayer.  It includes every netlayer, so restoring
;; works whichever netlayers are requested.
(define netlayers-env
  (apply persistence-env-compose
         common-env
         (map netlayer-type-env %netlayer-types)))

(define (netlayer-for name libp2p-netlayer)
  "Return the netlayer called NAME.  Call it from the network vat.

Netlayers are spawned afresh on each start, so the daemon only uses the
netlayers it is asked for.  libp2p is the exception:
the libp2p daemon generates its private key and the netlayer has no
method to read it back, so we cannot rebuild it with the same identity.
Instead, reuse it from LIBP2P-NETLAYER, a '^cell', or spawn it and keep
it there.  Once used, it is restored on
every start, even when it is not requested, though it only serves CapTP when
it is."
  (define type (netlayer-type-ref name))
  (define (spawn-netlayer)
    ((netlayer-type-spawn type)))
  (if (eq? name 'libp2p)
      (or ($ libp2p-netlayer)
          (let ((netlayer (spawn-netlayer)))
            ($ libp2p-netlayer netlayer)
            netlayer))
      (spawn-netlayer)))
