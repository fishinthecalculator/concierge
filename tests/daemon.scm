;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests daemon)
  #:use-module (goblins)
  #:use-module (goblins persistence-store bloblin)
  #:use-module (goblins persistence-store memory)
  #:use-module (concierge actors)
  #:use-module (concierge daemon main)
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

;; Call THUNK with the environment variables in BINDINGS, an alist from
;; names to values (#f means unset), then restore the old values.
(define (with-environment bindings thunk)
  (define old
    (map (lambda (binding) (cons (car binding) (getenv (car binding))))
         bindings))
  (define (apply-bindings! bindings)
    (for-each (lambda (binding)
                (if (cdr binding)
                    (setenv (car binding) (cdr binding))
                    (unsetenv (car binding))))
              bindings))
  (dynamic-wind
    (lambda () (apply-bindings! bindings))
    thunk
    (lambda () (apply-bindings! old))))

(define (call-with-temporary-directory proc)
  (let ((directory (mkdtemp (string-append (or (getenv "TMPDIR") "/tmp")
                                           "/concierge-test-XXXXXX"))))
    (dynamic-wind
      (const #t)
      (lambda () (proc directory))
      (lambda () (system* "rm" "-rf" directory)))))

(define (spawn-store-vat directory)
  (spawn-persistent-vat secrets-env
                        (lambda ()
                          (spawn ^secrets-store))
                        (make-bloblin-store directory)))

(test-equal "remove reports whether the name existed"
  '(#t #f #f)
  (let-values (((vat store)
                (spawn-persistent-vat secrets-env
                                      (lambda ()
                                        (spawn ^secrets-store))
                                      (make-memory-store))))
    (with-vat vat
      ($ store 'set "password" "secret"))
    (list (with-vat vat ($ store 'remove "password"))
          (with-vat vat ($ store 'remove "password"))
          (with-vat vat ($ store 'get "password")))))

(test-equal "the CLI value wins over the environment"
  "/cli"
  (with-environment '(("CONCIERGE_STATE_DIRECTORY" . "/env")
                      ("XDG_STATE_HOME" . "/xdg"))
    (lambda () (state-directory "/cli"))))

(test-equal "CONCIERGE_STATE_DIRECTORY wins over XDG_STATE_HOME"
  "/env"
  (with-environment '(("CONCIERGE_STATE_DIRECTORY" . "/env")
                      ("XDG_STATE_HOME" . "/xdg"))
    (lambda () (state-directory #f))))

(test-equal "the default is under XDG_STATE_HOME"
  "/xdg/concierge"
  (with-environment '(("CONCIERGE_STATE_DIRECTORY" . "")
                      ("XDG_STATE_HOME" . "/xdg"))
    (lambda () (state-directory ""))))

(test-equal "without XDG_STATE_HOME, the default is under HOME"
  "/home/user/.local/state/concierge"
  (with-environment '(("CONCIERGE_STATE_DIRECTORY" . #f)
                      ("XDG_STATE_HOME" . "")
                      ("HOME" . "/home/user"))
    (lambda () (state-directory))))

(test-equal "a secret survives a restart"
  "secret"
  (call-with-temporary-directory
   (lambda (directory)
     (let-values (((vat store) (spawn-store-vat directory)))
       (with-vat vat
         ($ store 'set "password" "secret")))
     (let-values (((vat store) (spawn-store-vat directory)))
       (with-vat vat
         ($ ($ store 'get "password") 'get))))))

(test-end "daemon")
