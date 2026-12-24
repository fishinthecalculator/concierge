;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests store)
  #:use-module (goblins)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins persistence-store memory)
  #:use-module (concierge actors)
  #:use-module (concierge store main)
  #:use-module (concierge unix-domain-socket)
  #:use-module (concierge utils)
  #:use-module (ice-9 receive)
  #:use-module (srfi srfi-64)
  #:use-module (tests actors)
  #:use-module (tests utils))

(test-begin "store")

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

(test-equal "CONCIERGE_INTRO_SOCKET wins over XDG_RUNTIME_DIR"
  "/env.sock"
  (intro-socket-file #:config-value ""
                     #:getenv (environment '(("CONCIERGE_INTRO_SOCKET" . "/env.sock")
                                             ("XDG_RUNTIME_DIR" . "/run")))))

(test-equal "CONCIERGE_INTRO_SOCKET wins over the configuration file"
  "/env.sock"
  (intro-socket-file #:config-value "/config.sock"
                     #:getenv (environment '(("CONCIERGE_INTRO_SOCKET" . "/env.sock")))))

(test-equal "the configuration file wins over XDG_RUNTIME_DIR"
  "/config.sock"
  (intro-socket-file #:config-value "/config.sock"
                     #:getenv (environment '(("XDG_RUNTIME_DIR" . "/run")))))

(test-equal "the default intro socket is under XDG_RUNTIME_DIR"
  "/run/concierge/intro.sock"
  (intro-socket-file #:getenv (environment '(("XDG_RUNTIME_DIR" . "/run")))
                     #:fallback-directory "/state"))

(test-equal "without XDG_RUNTIME_DIR, the intro socket is in the given directory"
  "/state/intro.sock"
  (intro-socket-file #:getenv (environment '(("XDG_RUNTIME_DIR" . "")))
                     #:fallback-directory "/state"))

(test-equal "without a directory, the intro socket is in the state directory"
  "/xdg/concierge/intro.sock"
  (intro-socket-file #:getenv (environment '(("XDG_STATE_HOME" . "/xdg")))))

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

(test-equal "one sturdyref per netlayer, sharing a swiss number"
  '((stub-a stub-b) #t #t)
  (receive (first again) (register-twice)
    (define swiss-nums (map ocapn-sturdyref-swiss-num first))
    (list (map (compose ocapn-peer-transport ocapn-sturdyref-peer) first)
          (equal? (car swiss-nums) (cadr swiss-nums))
          (equal? first again))))

(test-end "store")
