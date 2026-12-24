;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests config-file)
  #:use-module (config)
  #:use-module ((concierge config) #:select (%configuration))
  #:use-module (concierge config-file)
  #:use-module (concierge main)
  #:use-module (concierge recipients)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 receive)
  #:use-module ((rage) #:select (generate-identity))
  #:use-module (srfi srfi-64)
  #:use-module (tests utils))

(test-begin "config-file")

(define (call-with-config-file name content proc)
  (call-with-temporary-directory
   (lambda (directory)
     (define file (string-append directory "/" name))
     (call-with-output-file file
       (lambda (port)
         (display content port))
       #:encoding "UTF-8")
     (proc file))))

(define (raised-predicate thunk)
  (guard (exception
          ((config-file-error? exception) 'config-file-error)
          ((invalid-setting-error? exception) 'invalid-setting-error))
    (thunk)
    'none))

(define (load-raises name content)
  (call-with-config-file name content
    (lambda (file)
      (raised-predicate (lambda () (load-config-file 'concierge file))))))

(define (existing files)
  (lambda (file)
    (and (member file files) #t)))

(define %scheme-configuration
  "(concierge
    (netlayers
     `((uds . ,(uds-config
                (intro-socket \"/run/intro.sock\"))))))")

(define %wisp-configuration
  "concierge
  netlayers
    list
      cons 'uds
        uds-config
          intro-socket \"/run/intro.sock\"
")

(test-equal "the configuration file is under XDG_CONFIG_HOME"
  "/xdg/concierge/concierge.scm"
  (config-file-location 'concierge
   #:getenv (environment '(("XDG_CONFIG_HOME" . "/xdg")
                           ("HOME" . "/home/user")))
   #:file-exists? (existing '("/xdg/concierge/concierge.scm"))))

(test-equal "without XDG_CONFIG_HOME, the configuration file is under HOME"
  "/home/user/.config/concierge/concierge.scm"
  (config-file-location 'concierge
   #:getenv (environment '(("XDG_CONFIG_HOME" . "")
                           ("HOME" . "/home/user")))
   #:file-exists? (existing '("/home/user/.config/concierge/concierge.scm"))))

(test-equal "a Wisp configuration file is used when there is no Scheme one"
  "/xdg/concierge/concierge.w"
  (config-file-location 'concierge
   #:getenv (environment '(("XDG_CONFIG_HOME" . "/xdg")))
   #:file-exists? (existing '("/xdg/concierge/concierge.w"))))

(test-equal "the Scheme configuration file wins over the Wisp one"
  "/xdg/concierge/concierge.scm"
  (config-file-location 'concierge
   #:getenv (environment '(("XDG_CONFIG_HOME" . "/xdg")))
   #:file-exists? (existing '("/xdg/concierge/concierge.w"
                              "/xdg/concierge/concierge.scm"))))

(test-equal "a malformed configuration file raises &config-file-error"
  'config-file-error
  (load-raises "concierge.scm" "(concierge"))

(test-equal "a file that returns no configuration raises &config-file-error"
  'config-file-error
  (load-raises "concierge.scm" "42"))

(test-equal "an empty configuration file raises &config-file-error"
  'config-file-error
  (load-raises "concierge.scm" ""))

(test-equal "a bad intro socket raises &invalid-setting-error"
  'invalid-setting-error
  (load-raises "concierge.scm"
               "(uds-config (intro-socket 42))"))

(define (store-load-raises content)
  (call-with-config-file "concierge-store.scm" content
    (lambda (file)
      (raised-predicate
       (lambda () (load-config-file 'concierge-store file))))))

(test-equal "the store rejects the client's record"
  'config-file-error
  (store-load-raises "(concierge)"))

(test-equal "the client rejects the store's record"
  'config-file-error
  (load-raises "concierge.scm" "(concierge-store)"))

(test-equal "netlayers that are not an alist raise &invalid-setting-error"
  'invalid-setting-error
  (load-raises "concierge.scm" "(concierge (netlayers \"uds\"))"))

(test-equal "an unknown netlayer raises &invalid-setting-error"
  'invalid-setting-error
  (load-raises "concierge.scm"
               "(concierge (netlayers `((carrier-pigeon . ,(uds-config)))))"))

(test-equal "a netlayer with the wrong record raises &invalid-setting-error"
  'invalid-setting-error
  (load-raises "concierge.scm" "(concierge (netlayers '((uds . 42))))"))

(define (run-client-with-config content)
  "Run 'concierge store list' with the configuration file CONTENT, whose
store file holds the sturdyref of a store on the unix-domain-socket
netlayer.  Return the exit code and what was printed to stderr."
  (call-with-temporary-directory
   (lambda (directory)
     (define store-file (string-append directory "/admin.sturdyref"))
     (call-with-output-file store-file
       (lambda (port)
         (display "ocapn://abc.unix-domain-socket/s/xyz?k=t\n" port))
       #:encoding "UTF-8")
     (call-with-config-file "concierge.scm"
         (string-append "(define store-file \"" store-file "\")\n"
                        content)
       (lambda (file)
         (exit-code-and-errors
          (lambda (error-port)
            (with-error-to-port error-port
              (lambda ()
                (main "store" "list"
                      (getopt-config '("concierge" "store" "list")
                                     %configuration)
                      #:config-file file
                      #:getenv (const #f)))))))))))

(define (match-config-error result text)
  (and (= 2 (car result))
       (string-contains (cadr result) text)
       #t))

;; CONCIERGE_INTRO_SOCKET wins over the configuration file.
(when (getenv "CONCIERGE_INTRO_SOCKET")
  (test-skip 1))
(test-assert "the client uses the intro socket from the configuration file"
  (match-config-error
   (run-client-with-config
    "(concierge
      (store-file store-file)
      (netlayers
       `((uds . ,(uds-config
                  (intro-socket \"/nonexistent/intro.sock\"))))))")
   "Cannot reach the intro server: /nonexistent/intro.sock"))

(test-assert "the client reports a malformed configuration file"
  (match-config-error
   (run-client-with-config "(concierge")
   "Cannot load the configuration file"))

(test-equal "store-file and preferred-netlayers are validated"
  '(invalid-setting-error invalid-setting-error invalid-setting-error none)
  (map (lambda (content)
         (load-raises "concierge.scm" content))
       '("(concierge (store-file \"\"))"
         "(concierge (preferred-netlayers '(iroh iroh)))"
         "(concierge (preferred-netlayers \"iroh\"))"
         ;; Georgian, apple (vashli), in the path.
         "(concierge (store-file \"/etc/ვაშლი/admin.sturdyref\")
                     (preferred-netlayers '(unix-domain-socket iroh)))")))

(define (load-under-latin-1 file)
  "Load FILE as the client's configuration file while the default port
encoding, which comes from the locale, is Latin-1, and return its intro
socket."
  (with-fluids ((%default-port-encoding "ISO-8859-1"))
    (configured-intro-socket (load-config-file 'concierge file))))

(test-equal "a configuration file is read as UTF-8 whatever the locale"
  "/run/ვაშლი/intro.sock"
  (call-with-config-file "concierge.scm"
      "(concierge
        (netlayers
         `((uds . ,(uds-config
                    (intro-socket \"/run/ვაშლი/intro.sock\"))))))"
    load-under-latin-1))

;;; The recipients file.

(define %key-text
  (receive (_identity recipient)
      (generate-identity)
    recipient))

(define %ssh-host-key
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKNaBL8KtzjakACcQdZeE76ApPu9sQcSaS3qLeOUsUR2")

(define (recipients-load-raises content)
  (call-with-config-file "recipients.scm" content
    (lambda (file)
      (raised-predicate
       (lambda () (load-config-file 'concierge-recipients file))))))

(define (resolve-with-file content texts)
  "Write CONTENT to a recipients file and resolve TEXTS with it.  Return
the keys as text, or the symbol naming the exception raised."
  (call-with-config-file "recipients.scm" content
    (lambda (file)
      (guard (exception
              ((unknown-recipient-error? exception) 'unknown-recipient-error)
              ((invalid-recipient-error? exception) 'invalid-recipient-error))
        (map recipient->string (resolve-recipients texts file))))))

(test-equal "aliases are normalized to NFC"
  (list %key-text)
  ;; Japanese "budou" (grape), written with a combining dakuten in the
  ;; file and precomposed on the command line.
  (resolve-with-file
   (string-append
    "(concierge-recipients
      (recipients `((\"\\u3075\\u3099どう\" . ,(recipient \""
    %key-text "\")))))")
   '("ぶどう")))

(test-equal "keys need no recipients file"
  (list %key-text)
  (map recipient->string
       (resolve-recipients (list %key-text) "/nonexistent/recipients.scm")))

(test-equal "an unknown alias is reported"
  'unknown-recipient-error
  (resolve-with-file "(concierge-recipients)" '("banana")))

(test-equal "a malformed key on the command line is reported"
  'invalid-recipient-error
  (resolve-with-file "(concierge-recipients)" '("age1abc")))

(test-equal "a malformed key in the recipients file is reported"
  'invalid-setting-error
  (recipients-load-raises
   "(concierge-recipients (recipients `((\"a\" . ,(recipient \"age1abc\")))))"))

(test-equal "a malformed SSH host key in the recipients file is reported"
  'invalid-setting-error
  (recipients-load-raises
   "(concierge-recipients
     (recipients `((\"a\" . ,(ssh-host-key \"ssh-rsa AAAA\")))))"))

(test-equal "an alias may only appear once"
  'invalid-setting-error
  (recipients-load-raises
   (string-append
    "(concierge-recipients
      (recipients `((\"a\" . ,(recipient \"" %key-text "\"))
                    (\"a\" . ,(recipient \"" %key-text "\")))))")))

(test-equal "the recipients file must return its own record"
  'config-file-error
  (recipients-load-raises "(concierge)"))

(test-end "config-file")
