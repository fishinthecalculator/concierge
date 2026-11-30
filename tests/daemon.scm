;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 Giacomo Leidi <giacomo.leidi@suse.com>

(define-module (tests daemon)
  #:use-module (goblins)
  #:use-module (goblins persistence-store memory)
  #:use-module (concierge actors)
  #:use-module (srfi srfi-11)
  #:use-module (srfi srfi-64))

(test-begin "daemon")

(test-equal "set a secret and get it back"
  "secret"
  (let-values (((vat store)
                (spawn-persistent-vat secrets-env
                                      (lambda ()
                                        (spawn ^secrets-store))
                                      (make-memory-store))))
    (with-vat vat
      ($ store 'set "password" "secret"))
    (with-vat vat
      ($ ($ store 'get "password") 'get))))

(test-end "daemon")
