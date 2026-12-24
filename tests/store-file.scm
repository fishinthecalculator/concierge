;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests store-file)
  #:use-module (goblins ocapn ids)
  #:use-module (concierge cli store-file)
  #:use-module (concierge config-file)
  #:use-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:use-module (srfi srfi-64)
  #:use-module (tests utils))

(test-begin "store-file")

(define %uds-sref "ocapn://abc.unix-domain-socket/s/0Gw1T0I4y5_kp5UxnGL1I6i82apOOMNctA4Xobo1dj8?k=t")
(define %iroh-sref
  "ocapn://ee9da4d450d0a4f4428215dd266014804958dbfca7873abbfacaad3b14f48fb2.iroh/s/0Gw1T0I4y5_kp5UxnGL1I6i82apOOMNctA4Xobo1dj8?relay=https%3A%2F%2Frelay.example%2F")
(define %fake-sref "ocapn://store.fake/s/0Gw1T0I4y5_kp5UxnGL1I6i82apOOMNctA4Xobo1dj8")

;; Return a thunk returning a 'concierge' record with STORE-FILE, which
;; fails the test if it is called while FORBIDDEN? is true.
(define* (configuration-thunk store-file #:key forbidden?)
  (lambda ()
    (when forbidden?
      (raise-exception (make-exception-with-message "configuration loaded")))
    (concierge (store-file store-file))))

(test-equal "--store-file wins, without loading the configuration file"
  "/cli"
  (store-file-location "/cli"
                       (configuration-thunk "/config" #:forbidden? #t)
                       #:getenv (environment
                                 '(("CONCIERGE_STORE_FILE" . "/env")))))

(test-equal "CONCIERGE_STORE_FILE comes next, then the configuration file"
  '("/env" "/config" "/config" #f)
  (list (store-file-location #f (configuration-thunk "/config"
                                                     #:forbidden? #t)
                             #:getenv (environment
                                       '(("CONCIERGE_STORE_FILE" . "/env"))))
        (store-file-location #f (configuration-thunk "/config")
                             #:getenv (environment '()))
        ;; Empty values count as unset.
        (store-file-location "" (configuration-thunk "/config")
                             #:getenv (environment
                                       '(("CONCIERGE_STORE_FILE" . ""))))
        (store-file-location #f (configuration-thunk #f)
                             #:getenv (environment '()))))

(define (call-with-store-file content proc)
  "Write CONTENT to a store file in a directory with a non-Latin name and
call PROC with the file's name."
  (call-with-temporary-directory
   (lambda (directory)
     ;; Georgian, apple (vashli).
     (define subdirectory (string-append directory "/ვაშლი"))
     (define file (string-append subdirectory "/admin.sturdyref"))
     (mkdir subdirectory)
     (call-with-output-file file
       (lambda (port) (display content port))
       #:encoding "UTF-8")
     (proc file))))

(define (store-file-reason thunk)
  "Return the description of the &store-file-error THUNK raises, without
the file's name, or 'none."
  (guard (exception
          ((store-file-error? exception)
           (cadr (exception-irritants exception))))
    (thunk)
    'none))

(test-equal "read every sturdyref, skipping blank lines"
  (list %iroh-sref %uds-sref)
  (call-with-store-file (string-append %iroh-sref "\n\n  " %uds-sref "  \n")
    (lambda (file)
      (map ocapn-id->string (read-store-file file)))))

(test-equal "a missing, empty, or malformed store file is refused"
  '("No such file or directory"
    "it holds no sturdyref"
    "\"not a sturdyref\" is not a sturdyref")
  (list (store-file-reason
         (lambda () (read-store-file "/nonexistent/admin.sturdyref")))
        (call-with-store-file "\n"
          (lambda (file)
            (store-file-reason (lambda () (read-store-file file)))))
        (call-with-store-file (string-append %uds-sref "\nnot a sturdyref\n")
          (lambda (file)
            (store-file-reason (lambda () (read-store-file file)))))))

(define* (chosen srefs preferences #:key forbidden?)
  "Return the sturdyref string choose-sturdyref picks among SREFS, strings,
with PREFERENCES.  Fail if it asks for the preferences while FORBIDDEN?
is true."
  (ocapn-id->string
   (choose-sturdyref "admin.sturdyref" (map string->ocapn-id srefs)
                     (lambda ()
                       (when forbidden?
                         (raise-exception
                          (make-exception-with-message "preferences asked")))
                       preferences))))

(test-equal "the preferred netlayer wins"
  (list %uds-sref %iroh-sref)
  (list (chosen (list %iroh-sref %uds-sref) '(unix-domain-socket iroh))
        (chosen (list %uds-sref %iroh-sref) '(iroh))))

(test-equal "without a preference for them, the file order wins"
  (list %iroh-sref %uds-sref)
  (list (chosen (list %iroh-sref %uds-sref) '())
        (chosen (list %uds-sref %iroh-sref) '(carrier-pigeon))))

(test-equal "one usable sturdyref needs no preference"
  %uds-sref
  (chosen (list %fake-sref %uds-sref) '() #:forbidden? #t))

(test-equal "a store file with no supported netlayer is refused"
  "it holds no sturdyref for a netlayer this client supports"
  (store-file-reason (lambda () (chosen (list %fake-sref) '()))))

(test-end "store-file")
