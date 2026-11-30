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
  #:use-module (concierge await)
  #:use-module (ice-9 receive)
  #:use-module (srfi srfi-64))

(test-begin "daemon")

(test-equal "set a secret and get it back"
  "secret"
  (receive (vat store)
      (spawn-persistent-vat secrets-env
                            (lambda ()
                              (spawn ^secrets-store))
                            (make-memory-store))
    (with-vat vat
      ($ store 'set "password" "secret"))
    (with-vat vat
      ($ ($ store 'get "password") 'get))))

;; Return a 'getenv' replacement that looks names up in BINDINGS, an
;; alist from names to values.  Names that are missing are unset.
(define (environment bindings)
  (lambda (name)
    (assoc-ref bindings name)))

(define (call-with-temporary-directory proc)
  "Call PROC with a new temporary directory and delete the directory
when PROC returns or exits non-locally."
  (define directory
    (mkdtemp (string-append (or (getenv "TMPDIR") "/tmp")
                            "/concierge-test-XXXXXX")))
  (dynamic-wind
    (const #t)
    (lambda () (proc directory))
    (lambda () (system* "rm" "-rf" directory))))

(define (spawn-store-vat directory)
  "Spawn a persistent vat with a '^secrets-store', kept in a Bloblin
store in DIRECTORY.  Return the vat and the store."
  (spawn-persistent-vat secrets-env
                        (lambda ()
                          (spawn ^secrets-store))
                        (make-bloblin-store directory)))

(test-equal "remove reports whether the name existed"
  '(#t #f #f)
  (receive (vat store)
      (spawn-persistent-vat secrets-env
                            (lambda ()
                              (spawn ^secrets-store))
                            (make-memory-store))
    (with-vat vat
      ($ store 'set "password" "secret"))
    (list (with-vat vat ($ store 'remove "password"))
          (with-vat vat ($ store 'remove "password"))
          (with-vat vat ($ store 'get "password")))))

(test-equal "the CLI value wins over the environment"
  "/cli"
  (state-directory "/cli"
                   #:getenv (environment '(("CONCIERGE_STATE_DIRECTORY" . "/env")
                                           ("XDG_STATE_HOME" . "/xdg")))))

(test-equal "CONCIERGE_STATE_DIRECTORY wins over XDG_STATE_HOME"
  "/env"
  (state-directory #f
                   #:getenv (environment '(("CONCIERGE_STATE_DIRECTORY" . "/env")
                                           ("XDG_STATE_HOME" . "/xdg")))))

(test-equal "the default is under XDG_STATE_HOME"
  "/xdg/concierge"
  (state-directory ""
                   #:getenv (environment '(("CONCIERGE_STATE_DIRECTORY" . "")
                                           ("XDG_STATE_HOME" . "/xdg")))))

(test-equal "without XDG_STATE_HOME, the default is under HOME"
  "/home/user/.local/state/concierge"
  (state-directory #:getenv (environment '(("XDG_STATE_HOME" . "")
                                           ("HOME" . "/home/user")))))

(test-equal "a secret survives a restart"
  "secret"
  (call-with-temporary-directory
   (lambda (directory)
     (receive (vat store) (spawn-store-vat directory)
       (with-vat vat
         ($ store 'set "password" "secret")))
     (receive (vat store) (spawn-store-vat directory)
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

(test-equal "one sturdyref per netlayer, sharing a swiss number"
  '((stub-a stub-b) #t #t)
  (receive (first again) (register-twice)
    (define swiss-nums (map ocapn-sturdyref-swiss-num first))
    (list (map (compose ocapn-peer-transport ocapn-sturdyref-peer) first)
          (equal? (car swiss-nums) (cadr swiss-nums))
          (equal? first again))))

(test-end "daemon")
