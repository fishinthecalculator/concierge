;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

;;; A system test for (concierge-services), in a virtual machine.  It is not
;;; part of 'make check'.  Run it with:
;;;
;;;   guix build -L .guix/modules -f .guix/system-test.scm
;;;
;;; It needs KVM to run in reasonable time.

(use-modules (gnu packages base)
             (gnu services)
             (gnu services base)
             (gnu services shepherd)
             (gnu system)
             (gnu system file-systems)
             (gnu system shadow)
             (gnu system vm)
             (gnu tests)
             (guix gexp)
             (concierge)
             (concierge-services))

;; The service account that consumes the secret.
(define %account "myapp")

;; The secret's name: Georgian for "apple" (vashli), under "db/".
(define %secret "db/ვაშლი")

(define %value "first value")
(define %rotated-value "rotated value")

;; Where the admin script writes the grant's sturdyrefs, one file per
;; netlayer.  Only this test reads them at service start: a real
;; configuration holds the sturdyref itself, but here it is only known once
;; the store runs in the VM.
(define %grant-file "/var/lib/myapp-grant")
(define %iroh-grant-file "/var/lib/myapp-iroh-grant")

;; Return a gexp reading the sturdyref in FILE.
(define (grant-in file)
  #~(call-with-input-file #$file
      (@ (ice-9 rdelim) read-line)))

;; Where the fetch services write the secret, in their account's directory.
(define (secret-file file-name)
  (string-append %concierge-secrets-directory "/" %account "/" file-name))

(define %myapp-account
  (list (user-group (name %account) (system? #t))
        (user-account
         (name %account)
         (group %account)
         (system? #t)
         (home-directory "/var/empty")
         (shell (file-append (@ (gnu packages admin) shadow)
                             "/sbin/nologin")))))

;; A service holding the secret in its environment, as a real service would.
(define %myapp-service
  (shepherd-service
   (provision '(myapp))
   (requirement (concierge-shepherd-requirement))
   (auto-start? #f)
   (respawn? #f)
   (documentation "Sleep with a secret in the environment.")
   (start #~(lambda arguments
              ;; Build the constructor at start, when the grant exists.
              (apply (make-forkexec-constructor
                      #$(concierge-exec-command
                         (list (file-append coreutils "/bin/sleep")
                               "infinity")
                         #:account %account
                         #:environment `(("DB_PASSWORD"
                                          . ,(grant-in %grant-file))))
                      #:user #$%account
                      #:group #$%account
                      #:log-file "/var/log/myapp.log"
                      #$@(concierge-forkexec-arguments))
                     arguments)))
   (stop #~(make-kill-destructor))))

;; Return a fetch service, started by the test, that writes the secret to
;; FILE-NAME using the grant sturdyref in GRANT-FILE over NETLAYER.
(define (myapp-fetch-service provision grant-file file-name netlayer)
  (shepherd-service
   (inherit (concierge-fetch-shepherd-service
             #:provision (list provision)
             #:account %account
             #:grant (grant-in grant-file)
             #:file-name file-name
             #:netlayer netlayer))
   (auto-start? #f)))

(define %myapp-file-service
  (myapp-fetch-service 'myapp-file %grant-file "db-password"
                       'unix-domain-socket))

;; The client and the store are two processes of the same machine, so this
;; checks the iroh netlayer without a relay.
(define %myapp-iroh-file-service
  (myapp-fetch-service 'myapp-iroh-file %iroh-grant-file "db-password-iroh"
                       'iroh))

(define %concierge-os
  (operating-system
    (inherit
     (simple-operating-system
      (service concierge-store-service-type
               (concierge-store-configuration
                (netlayers '(iroh unix-domain-socket))))
      ;; iroh requires 'networking'.
      (simple-service 'qemu-networking static-networking-service-type
                      (list %qemu-static-networking))
      (service concierge-identities-service-type)
      (simple-service 'myapp-identity concierge-identities-service-type
                      (list %account))
      (simple-service 'myapp-account account-service-type %myapp-account)
      (simple-service 'myapp shepherd-root-service-type
                      (list %myapp-service %myapp-file-service
                            %myapp-iroh-file-service))))
    (file-systems (cons %concierge-secrets-file-system
                        %base-file-systems))))

;; Run as root in the VM.  The secret's name and value are in this file so
;; that they reach concierge as UTF-8 bytes, whatever the VM's locale.
(define %admin-script
  (mixed-text-file "concierge-admin"
                   "set -e
export PATH=/run/current-system/profile/bin
export CONCIERGE_INTRO_SOCKET=" %default-intro-socket "
concierge=" (file-append concierge.git "/bin/concierge") "
herd=/run/current-system/profile/bin/herd
admin=--identity-directory=/root/admin-identity
# One store file per netlayer, so each command picks its netlayer without
# a configuration file.
grep unix-domain-socket /var/lib/concierge/admin.sturdyref > /root/uds.sturdyref
grep '[.]iroh/' /var/lib/concierge/admin.sturdyref > /root/iroh.sturdyref
export CONCIERGE_STORE_FILE=/root/uds.sturdyref
case $1 in
  set)
    printf %s \"$2\" | $concierge secret set $admin '" %secret "'
    grant=$($concierge secret share --label=" %account " '" %secret "')
    printf '%s\\n' \"$grant\" | grep unix-domain-socket > " %grant-file "
    printf '%s\\n' \"$grant\" | grep '[.]iroh/' > " %iroh-grant-file "
    ;;
  get-iroh)
    $concierge secret get --store-file=/root/iroh.sturdyref $admin '" %secret "'
    ;;
  wait)
    # Wait until the store answers on the unix-domain-socket netlayer.
    for i in $(seq 60); do
      if $concierge store list > /dev/null 2>&1; then exit 0; fi
      sleep 1
    done
    exit 1
    ;;
  enroll)
    recipient=$($herd recipients concierge-identities | sed -n 's/^.*" %account " \\(cpk:[^ ]*\\).*$/\\1/p')
    test -n \"$recipient\"
    $concierge secret get $admin '" %secret "' \\
      | $concierge secret set $admin --recipient=\"$recipient\" '" %secret "'
    ;;
esac
"))

(define (run-concierge-test)
  (define os
    (marionette-operating-system
     %concierge-os
     #:imported-modules '((gnu services herd))))

  (define vm
    (virtual-machine
     (operating-system os)
     (memory-size 1024)))

  (define test
    (with-imported-modules '((gnu build marionette))
      #~(begin
          (use-modules (srfi srfi-64)
                       (gnu build marionette))

          (define marionette
            (make-marionette (list #$vm)))

          (define (admin . arguments)
            (marionette-eval
             `(zero? (apply system* "/bin/sh" ,#$%admin-script ',arguments))
             marionette))

          (define (admin-output . arguments)
            ;; Return the standard output of the admin script, or #f if it
            ;; fails.
            (marionette-eval
             `(begin
                (use-modules (ice-9 popen)
                             (ice-9 textual-ports))
                (define port
                  (apply open-pipe* OPEN_READ "/bin/sh" ,#$%admin-script
                         ',arguments))
                (define output (get-string-all port))
                (and (zero? (status:exit-val (close-pipe port)))
                     output))
             marionette))

          (define (file-content file)
            ;; Return the content of FILE, or #f if it doesn't exist.
            (marionette-eval
             `(begin
                (use-modules (ice-9 textual-ports))
                (false-if-exception
                 (call-with-input-file ,file get-string-all)))
             marionette))

          (define (fetched service file)
            ;; Start SERVICE, a fetch service, afresh and return the content
            ;; of the FILE it writes, or #f if it fails.
            (marionette-eval `(false-if-exception (delete-file ,file))
                             marionette)
            (and (start service)
                 (file-content file)))

          (define (stop service)
            (marionette-eval
             `(begin
                (use-modules (gnu services herd))
                (stop-service ',service))
             marionette))

          (define (environ-of service)
            ;; Return the environment of SERVICE's process, as a string.
            (marionette-eval
             `(begin
                (use-modules (gnu services herd)
                             (ice-9 match)
                             (ice-9 textual-ports))
                (match (start-service ',service)
                  (#f #f)
                  (('service response-parts ...)
                   ;; Shepherd 1.0 describes the process as
                   ;; (process (version 0) (id PID) ...).
                   (match (assq-ref response-parts 'running)
                     ((('process . fields))
                      (call-with-input-file
                          (string-append "/proc/"
                                         (number->string
                                          (car (assq-ref fields 'id)))
                                         "/environ")
                        get-string-all
                        #:encoding "UTF-8"))))))
             marionette))

          (define (environ-has? value)
            ;; Wait until the myapp process is the exec'd program, then
            ;; check its environment.
            (let loop ((tries 60))
              (define environ (environ-of 'myapp))
              (cond
               ((and environ
                     (string-contains environ
                                      (string-append "DB_PASSWORD=" value)))
                #t)
               ((zero? tries) environ)
               (else (sleep 1) (loop (- tries 1))))))

          (define (start service)
            ;; Return #f if SERVICE fails to start.
            (marionette-eval
             `(begin
                (use-modules (gnu services herd))
                (with-exception-handler (const #f)
                  (lambda ()
                    (start-service ',service))
                  #:unwind? #t))
             marionette))

          (define (files-containing value)
            ;; Return the regular files, in the directories that persist or
            ;; hold runtime state, that contain VALUE.
            (marionette-eval
             `(begin
                (use-modules (ice-9 ftw)
                             (ice-9 binary-ports)
                             (ice-9 iconv)
                             (rnrs bytevectors)
                             (srfi srfi-1))
                ;; Compare bytes as Latin-1 strings: one character per byte.
                (define (bytes->string bytes)
                  (bytevector->string bytes "ISO-8859-1"))
                (define needle
                  (bytes->string (string->bytevector ,value "UTF-8")))
                (define (contains? file)
                  (define bytes
                    (false-if-exception
                     (call-with-input-file file get-bytevector-all
                                           #:binary #t)))
                  (and (bytevector? bytes)
                       (string-contains (bytes->string bytes) needle)
                       #t))
                (define (matches directory)
                  (file-system-fold
                   (const #t)
                   (lambda (file stat result)
                     (if (and (eq? 'regular (stat:type stat))
                              (contains? file))
                         (cons file result)
                         result))
                   (lambda (directory stat result) result)
                   (lambda (directory stat result) result)
                   (lambda (file stat result) result)
                   (lambda (file stat errno result) result)
                   '()
                   directory))
                (append-map matches
                            '("/var/lib" "/var/log" "/run" "/tmp" "/root"
                              "/etc")))
             marionette))

          (test-runner-current (system-test-runner #$output))
          (test-begin "concierge")

          (test-assert "store started"
            (wait-for-file "/var/lib/concierge/admin.sturdyref" marionette
                           #:timeout 120))

          (test-equal "state directory is private"
            #o700
            (marionette-eval
             '(logand (stat:perms (stat "/var/lib/concierge")) #o7777)
             marionette))

          (test-equal "intro socket directory is setgid for the clients"
            '(#o2750 "concierge-clients")
            (marionette-eval
             '(let ((info (stat "/run/concierge")))
                (list (logand (stat:mode info) #o7777)
                      (group:name (getgrgid (stat:gid info)))))
             marionette))

          (test-equal "identity directory belongs to the account"
            '(#o700 #$%account)
            (marionette-eval
             '(let ((info (stat #$(concierge-identity-directory %account))))
                (list (logand (stat:perms info) #o7777)
                      (passwd:name (getpwuid (stat:uid info)))))
             marionette))

          (test-assert "secrets file system is a tmpfs without swap"
            (marionette-eval
             '(begin
                (use-modules (ice-9 textual-ports))
                (define mounts
                  (call-with-input-file "/proc/mounts" get-string-all))
                (and (string-contains mounts
                                      "none /run/concierge-secrets tmpfs ")
                     (string-contains mounts "noswap")
                     #t))
             marionette))

          (test-assert "admin sets a secret and grants it"
            (admin "set" #$%value))

          (test-assert "not enrolled yet: fetching fails"
            (not (start 'myapp-file)))

          (test-assert "admin enrolls the account"
            (admin "enroll"))

          (test-equal "exec puts the secret in the environment"
            #t
            (environ-has? #$%value))

          (test-equal "no plaintext on disk"
            '()
            (files-containing #$%value))

          (test-assert "admin rotates the secret"
            (admin "set" #$%rotated-value))

          (test-equal "restart picks up the rotation"
            #t
            (begin
              (stop 'myapp)
              (environ-has? #$%rotated-value)))

          (test-equal "no rotated plaintext on disk"
            '()
            (files-containing #$%rotated-value))

          (test-assert "file fallback fetches the secret"
            (start 'myapp-file))

          (test-equal "fallback file has the value, readable only by the account"
            (list #$%rotated-value #o400 #$%account)
            (marionette-eval
             '(begin
                (use-modules (ice-9 textual-ports))
                (define file #$(secret-file "db-password"))
                (define info (stat file))
                (list (call-with-input-file file get-string-all)
                      (logand (stat:perms info) #o7777)
                      (passwd:name (getpwuid (stat:uid info)))))
             marionette))

          (test-equal "the plaintext scan finds the fallback file"
            '(#$(secret-file "db-password"))
            (files-containing #$%rotated-value))

          (test-equal "a client gets the secret over iroh"
            #$%rotated-value
            (admin-output "get-iroh"))

          (test-equal "a service fetches the secret through the iroh grant"
            #$%rotated-value
            (fetched 'myapp-iroh-file #$(secret-file "db-password-iroh")))

          (test-assert "the store restarts"
            (begin
              (marionette-eval
               '(begin
                  (use-modules (gnu services herd))
                  (restart-service 'concierge-store))
               marionette)
              (admin "wait")))

          (test-equal "the grant survives a store restart"
            #t
            (begin
              (stop 'myapp)
              (environ-has? #$%rotated-value)))

          ;; An iroh sturdyref holds the store's direct addresses, whose ports
          ;; change on every restart.  Old sturdyrefs keep working through the
          ;; relay, but the VM has no network, and guile-iroh can't pin a port.
          (test-expect-fail 1)
          (test-equal "the iroh grant survives a store restart"
            #$%rotated-value
            (fetched 'myapp-iroh-file #$(secret-file "db-password-iroh")))

          ;; Not a test: show the logs, to debug failures.
          (format #t "~a~%"
                  (marionette-eval
                   '(begin
                      (use-modules (ice-9 textual-ports))
                      (map (lambda (file)
                             (cons file
                                   (false-if-exception
                                    (call-with-input-file file
                                      get-string-all))))
                           '("/var/log/myapp.log"
                             "/var/log/concierge-store.log"
                             "/var/log/messages")))
                   marionette))

          (test-end))))

  (gexp->derivation "concierge-test" test))

(system-test
 (name "concierge")
 (description "Store a secret, enroll a service identity, run the service
with the secret in its environment, rotate it, fetch it into a file, fetch it
over iroh, and use the grants again after a store restart.")
 (value (run-concierge-test)))
