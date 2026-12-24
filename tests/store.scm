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
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 receive)
  #:use-module ((srfi srfi-1) #:select (every filter))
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

(define (compare-and-set-results)
  "Run a sequence of compare-and-set requests on a new store.  Return
what each returned, then the final value."
  (receive (vat store)
      (spawn-persistent-vat secrets-env
                            (lambda ()
                              (spawn ^secrets-store))
                            (make-memory-store))
    (with-vat vat
      (list ($ store 'compare-and-set "password" #f #vu8(1))
            ;; It exists now, so it can't be created again.
            ($ store 'compare-and-set "password" #f #vu8(2))
            ($ store 'compare-and-set "password" #vu8(9) #vu8(2))
            ($ store 'compare-and-set "password" #vu8(1) #vu8(2))
            ;; A missing secret only matches #f.
            ($ store 'compare-and-set "missing" #vu8(1) #vu8(2))
            ($ store 'get "missing")
            ($ ($ store 'get "password") 'get)))))

(test-equal "compare-and-set only replaces the expected value"
  '(#t #f #f #t #f #f #vu8(2))
  (compare-and-set-results))

(test-assert "compare-and-set rejects an invalid name"
  (receive (vat store)
      (spawn-persistent-vat secrets-env
                            (lambda ()
                              (spawn ^secrets-store))
                            (make-memory-store))
    (with-vat vat
      (guard (exception ((invalid-secret-name-error? exception) #t))
        ($ store 'compare-and-set "a/../b" #f #vu8(1))
        #f))))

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

(test-assert "path-like secret names are valid"
  (every valid-secret-name?
         '("keycloak" "wireguard/peer1" "a.b_c-D9" "..a" "a..b" "a/.b/c")))

(test-assert "names in any script are valid"
  (every valid-secret-name?
         '("تفاح"                       ; Arabic, apple (tuffah)
           "苹果"                       ; Chinese, apple (pingguo)
           "マンゴー"                   ; Japanese, mango (mangoo), ends with the
                                        ; Lm prolonged sound mark
           "ვაშლი/მსხალი"               ; Georgian, apple/pear (vashli/mskhali)
           "яблоко"                     ; Russian, apple (yabloko)
           "केला"                       ; Hindi, banana (kela), with combining
                                        ; vowel signs
           "תפוח"                       ; Hebrew, apple (tapuach)
           "توت\u200cفرنگی"             ; Persian, strawberry (tut-farangi),
                                        ; with a ZWNJ
           "١٢٣"                        ; Arabic-Indic digits 1 2 3
           "p\u00eache"                 ; French, peach, precomposed ê (NFC)
           "Яблоко/苹果-バナナ_ვაშლი.تفاح")))  ; apple, apple, banana, apple, apple

(test-equal "names that are not safe paths are invalid"
  '()
  (filter valid-secret-name?
          (list "" "/" "/a" "a/" "a//b" "." ".." "a/./b" "a/../b" "../a"
                "a b" "a\nb" "a\\b" "a:b" 'a #f)))

(test-equal "names that are not NFC, or have spaces, symbols, or format characters, are invalid"
  '()
  (filter valid-secret-name?
          (list "pe\u0302che"         ; French peach, decomposed ê (NFD)
                "\u3075\u3099\u3069\u3046" ; Japanese grape (budou), decomposed (NFD)
                "a\u202eb"            ; right-to-left override
                "a\u200bb"            ; zero width space
                "a\u00a0b"            ; no-break space
                "苹果\u3000香蕉"       ; Chinese apple, ideographic space, banana
                "苹果？"               ; Chinese apple, fullwidth question mark
                "груша€")))           ; Russian pear (grusha), currency sign

(test-equal "a secret with a non-Latin name survives a restart"
  '("secret" ("ვაშლი/მსხალი"))
  (call-with-temporary-directory
   (lambda (directory)
     (receive (vat store) (spawn-store-vat directory)
       (with-vat vat
         ($ store 'set "ვაშლი/მსხალი" "secret")))
     (receive (vat store) (spawn-store-vat directory)
       (with-vat vat
         (list ($ ($ store 'get "ვაშლი/მსხალი") 'get)
               ($ store 'list)))))))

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
