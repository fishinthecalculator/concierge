;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests daemon)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins actor-lib methods)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins persistence-store bloblin)
  #:use-module (goblins persistence-store memory)
  #:use-module (concierge actors)
  #:use-module (concierge daemon main)
  #:use-module (fibers conditions)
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

(define (^stub-netlayer _bcom name)
  "A netlayer called NAME that only knows its own location."
  (define location (make-ocapn-peer name "stub" #f))
  (methods
   ((netlayer-name) name)
   ((our-location) location)
   ((self-location? loc) (same-peer-location? location loc))
   ((setup _conn-establisher) #t)))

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

(test-equal "one sturdyref per netlayer, sharing a swiss number"
  '((stub-a stub-b) #t #t)
  (let* ((vat (spawn-vat))
         (store (with-vat vat (spawn ^secrets-store)))
         (swiss-num (with-vat vat (spawn ^cell)))
         (netlayers (with-vat vat
                      (list (spawn ^stub-netlayer 'stub-a)
                            (spawn ^stub-netlayer 'stub-b))))
         (register
          ;; Each call uses a new mycapn, like each start of the daemon.
          (lambda ()
            (await vat
                   (lambda ()
                     (register-store (apply spawn-mycapn netlayers)
                                     netlayers store swiss-num)))))
         (first (register))
         (again (register))
         (swiss-nums (map ocapn-sturdyref-swiss-num first)))
    (list (map (compose ocapn-peer-transport ocapn-sturdyref-peer) first)
          (equal? (car swiss-nums) (cadr swiss-nums))
          (equal? first again))))

(test-end "daemon")
