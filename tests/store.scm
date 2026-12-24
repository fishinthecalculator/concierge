;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests store)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins persistence-store memory)
  #:use-module (concierge actors)
  #:use-module (concierge store config)
  #:use-module (concierge store main)
  #:use-module (concierge unix-domain-socket)
  #:use-module (concierge utils)
  #:use-module ((ice-9 binary-ports) #:select (put-bytevector))
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 ftw)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module (ice-9 textual-ports)
  #:use-module ((rnrs bytevectors)
                #:select (bytevector? bytevector-length string->utf8))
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

(define (spawn-memory-store-vat)
  "Spawn a persistent vat with a new '^secrets-store', kept in memory.
Return the vat and the store."
  (spawn-persistent-vat secrets-env
                        (lambda ()
                          (spawn ^secrets-store))
                        (make-memory-store)))

(define (grant-twice-and-missing)
  "Grant the same name and label twice, then a missing name.  Return
whether both grants are equal, whether the swiss number is 32 bytes,
and the result for the missing name."
  (receive (vat store) (spawn-memory-store-vat)
    (with-vat vat
      ($ store 'set "password" "secret")
      (match (list ($ store 'share "password" "db1")
                   ($ store 'share "password" "db1"))
        (((and first (swiss-num . _)) again)
         (list (equal? first again)
               (and (bytevector? swiss-num)
                    (= 32 (bytevector-length swiss-num)))
               ($ store 'share "missing" "db1")))))))

(test-equal "grant is idempotent and #f for a missing name"
  '(#t #t #f)
  (grant-twice-and-missing))

(define (grant-follows-sets)
  "Return what a grant reads before and after a set, and whether sending
it 'set fails."
  (receive (vat store) (spawn-memory-store-vat)
    (with-vat vat
      ($ store 'set "password" "secret")
      (match ($ store 'share "password" "db1")
        ((_ . grant)
         (define before ($ grant 'get))
         ($ store 'set "password" "new")
         (list before
               ($ grant 'get)
               (guard (_exception (#t 'failed))
                 ($ grant 'set "forged"))))))))

(test-equal "a grant follows later sets and has no set"
  '("secret" "new" failed)
  (grant-follows-sets))

(define* (rejected-labels labels #:optional (method 'share))
  "Return the labels in LABELS that METHOD, 'share or 'revoke, rejects
with &invalid-grant-label-error."
  (receive (vat store) (spawn-memory-store-vat)
    (with-vat vat
      ($ store 'set "password" "secret")
      (filter (lambda (label)
                (guard (exception ((invalid-grant-label-error? exception) #t))
                  ($ store method "password" label)
                  #f))
              labels))))

(define %invalid-labels
  (list "" 'db1 #f
        "pe\u0302che"                   ; French peach, decomposed ê (NFD)
        "db1\tweb1" "db1\nweb1" "db1\x7f" "db1\x85" "db1\u2028web1"
        "db1\u2029web1"
        ;; Georgian, apple (vashli), with a carriage return.
        "ვაშლი\r"))

(test-equal "share and revoke reject labels that are empty, not strings, not NFC, or have control characters or line separators"
  (list %invalid-labels %invalid-labels)
  (list (rejected-labels %invalid-labels)
        (rejected-labels %invalid-labels 'revoke)))

(test-equal "share accepts labels in any script"
  '()
  (rejected-labels '("ვაშლი"            ; Georgian, apple (vashli)
                     "苹果 香蕉"          ; Chinese, apple banana (pingguo
                                        ; xiangjiao), with a space
                     "яблоко"           ; Russian, apple (yabloko)
                     "تفاح")))          ; Arabic, apple (tuffah)

(define (revoke-results)
  "Share two labels, revoke one twice.  Return what each revoke returned
and how many grants are left."
  (receive (vat store) (spawn-memory-store-vat)
    (with-vat vat
      ($ store 'set "password" "secret")
      ($ store 'share "password" "db1")
      ($ store 'share "password" "web1")
      (list ($ store 'revoke "password" "db1")
            ($ store 'revoke "password" "db1")
            ($ store 'revoke "missing" "db1")
            (length ($ store 'grants))))))

(test-equal "revoke reports whether the grant existed"
  '(#t #f #f 1)
  (revoke-results))

(define (remove-drops-grants)
  "Grant a secret, remove it, and set it again.  Return the grants left
after the removal and whether a new grant gets a new swiss number."
  (receive (vat store) (spawn-memory-store-vat)
    (with-vat vat
      ($ store 'set "password" "secret")
      (match ($ store 'share "password" "db1")
        ((old-swiss-num . _)
         ($ store 'remove "password")
         (define left ($ store 'grants))
         ($ store 'set "password" "secret")
         (match ($ store 'share "password" "db1")
           ((new-swiss-num . _)
            (list left (equal? old-swiss-num new-swiss-num)))))))))

(test-equal "remove drops a secret's grants"
  '(() #f)
  (remove-drops-grants))

(define (grants-after-restart)
  "Grant a secret, restart the store from a Bloblin store, and return
whether 'grants and 'share still give the same swiss number, and what
the restored grant reads."
  (call-with-temporary-directory
   (lambda (directory)
     (define swiss-num
       (receive (vat store) (spawn-store-vat directory)
         (with-vat vat
           ($ store 'set "ვაშლი/მსხალი" "secret") ; Georgian, apple/pear
                                                  ; (vashli/mskhali)
           (car ($ store 'share "ვაშლი/მსხალი" "苹果"))))) ; Chinese, apple
                                                         ; (pingguo)
     (receive (vat store) (spawn-store-vat directory)
       (with-vat vat
         (match ($ store 'grants)
           (((restored-swiss-num . grant))
            (list (equal? swiss-num restored-swiss-num)
                  (equal? swiss-num
                          (car ($ store 'share "ვაშლი/მსხალი" "苹果")))
                  ($ grant 'get)))))))))

(test-equal "grants survive a restart"
  '(#t #t "secret")
  (grants-after-restart))

(define (file-contents file)
  "Return the contents of FILE, decoded as UTF-8."
  (call-with-input-file file get-string-all #:encoding "UTF-8"))

(define (directory-files directory)
  "Return the names of the files in DIRECTORY, sorted."
  (scandir directory (lambda (name) (not (member name '("." ".."))))))

(define (write-atomically-twice)
  "Write a file atomically under a non-Latin name, then replace it.
Return what each write left in the file, the file's mode, and the files
in the directory."
  (call-with-temporary-directory
   (lambda (directory)
     ;; Chinese, apple (pingguo).
     (define file (string-append directory "/苹果.sturdyref"))
     (define (write-text text)
       (call-with-atomic-output-file file
         (lambda (port)
           (put-bytevector port (string->utf8 text))))
       (file-contents file))
     (list (write-text "first\n")
           (write-text "second\n")
           (stat:perms (stat file))
           (directory-files directory)))))

(test-equal "an atomic write creates or replaces a file readable only by its owner"
  (list "first\n" "second\n" #o600 '("苹果.sturdyref"))
  (write-atomically-twice))

(define (failed-atomic-write)
  "Write a file, then try to replace it with a write that fails halfway.
Return what the failure raised, what the file holds, and the files in
the directory."
  (call-with-temporary-directory
   (lambda (directory)
     (define file (string-append directory "/admin.sturdyref"))
     (define (write-text text fail?)
       (call-with-atomic-output-file file
         (lambda (port)
           (put-bytevector port (string->utf8 text))
           (when fail?
             (raise-exception 'failed)))))
     (write-text "old\n" #f)
     (list (guard (exception ((eq? exception 'failed) exception))
             (write-text "new\n" #t))
           (file-contents file)
           (directory-files directory)))))

(test-equal "a failed atomic write leaves the old file and no temporary file"
  '(failed "old\n" ("admin.sturdyref"))
  (failed-atomic-write))

(define (written-sturdyrefs)
  "Write two sturdyrefs to a sturdyref file and return its contents."
  (call-with-temporary-directory
   (lambda (directory)
     (define file (string-append directory "/admin.sturdyref"))
     (write-sturdyref-file
      file
      (map (lambda (transport)
             (make-ocapn-sturdyref (make-ocapn-peer transport "stub" #f)
                                   #vu8(1 2 3)))
           '(stub-a stub-b)))
     (file-contents file))))

(test-equal "the sturdyref file has one sturdyref per line"
  "ocapn://stub.stub-a/s/AQID\nocapn://stub.stub-b/s/AQID\n"
  (written-sturdyrefs))

(define (host-options . arguments)
  "Return the sturdyref-file and config-file options parsed from the
command line 'concierge-store host ARGUMENTS...'."
  (define options
    (getopt-config-auto (cons* "concierge-store" "host" arguments)
                        %configuration))
  (map (lambda (name) (option-ref options name))
       '(sturdyref-file config-file)))

(test-equal "host takes a sturdyref file and a configuration file"
  '("/state/admin.sturdyref" "/etc/苹果.scm") ; Chinese, apple (pingguo)
  (host-options "--sturdyref-file=/state/admin.sturdyref"
                "--config-file=/etc/苹果.scm"))

(test-equal "host has no sturdyref file or configuration file by default"
  '(#f #f)
  (host-options))

(test-equal "empty values mean no sturdyref file and the default configuration file"
  '(#f #f)
  (host-options "--sturdyref-file=" "--config-file="))

(test-end "store")
