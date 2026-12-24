;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge-services)
  #:use-module (gnu home services)
  #:use-module (gnu packages admin)
  #:use-module (gnu services)
  #:use-module (gnu services configuration)
  #:use-module (gnu services shepherd)
  #:use-module (gnu system file-systems)
  #:use-module (gnu system shadow)
  #:use-module (guix diagnostics)
  #:use-module (guix gexp)
  #:use-module (guix i18n)
  #:use-module (guix records)
  #:use-module (ice-9 match)
  #:use-module (srfi srfi-1)
  #:use-module (concierge)
  #:export (%default-intro-socket
            %concierge-identities-directory
            %concierge-secrets-directory
            %concierge-secrets-file-system

            concierge-store-configuration
            concierge-store-configuration?
            concierge-store-configuration-package
            concierge-store-configuration-netlayers
            concierge-store-configuration-state-directory
            concierge-store-configuration-max-bloblin-files
            concierge-store-configuration-intro-socket
            concierge-store-configuration-log-file
            concierge-store-service-type

            concierge-identities-configuration
            concierge-identities-configuration?
            concierge-identities-configuration-package
            concierge-identities-configuration-accounts
            concierge-identities-service-type
            concierge-identity-directory

            home-concierge-configuration
            home-concierge-configuration?
            home-concierge-configuration-package
            home-concierge-service-type

            concierge-exec-command
            concierge-forkexec-arguments
            concierge-shepherd-requirement
            concierge-fetch-shepherd-service))

;;; Commentary:
;;;
;;; Guix System and Guix Home services that let Shepherd services consume
;;; concierge secrets through capabilities.  The configuration only holds
;;; references (grant sturdyrefs, variable names, accounts): values live in
;;; the concierge store and change with 'concierge secret set'.
;;;
;;; The concierge package is always referenced by store path because its guile-fibers
;;; conflicts with the one Shepherd propagates.
;;;
;;; Code:

(define %default-intro-socket
  ;; The intro server's socket for the unix-domain-socket netlayer.  Its
  ;; directory is setgid, with the group allowed to connect.
  "/run/concierge/intro.sock")

(define %concierge-identities-directory
  ;; Where each account listed in 'concierge-identities-service-type' gets
  ;; its identity, in a subdirectory named after it.
  "/var/lib/concierge-identities")

(define %concierge-secrets-directory
  ;; Where 'concierge-fetch-shepherd-service' writes secret files by
  ;; default, in a subdirectory per account.
  "/run/concierge-secrets")

(define %concierge-secrets-file-system
  ;; A tmpfs for 'concierge-fetch-shepherd-service', so that fetched values
  ;; never reach a disk.  Add it to the 'file-systems' of the operating
  ;; system.  'noswap' (Linux 6.4 or later) keeps them out of swap; a
  ;; tmpfs, unlike a ramfs, also has a size limit (by default, half of the
  ;; RAM), so a service can't fill the memory through it.
  (file-system
    (device "none")
    (mount-point %concierge-secrets-directory)
    (type "tmpfs")
    (options "mode=0755,noswap")
    (check? #f)
    (create-mount-point? #t)))

;; The group whose members can connect to the intro server.
(define %clients-group "concierge-clients")

;; The netlayers 'concierge-store host' accepts.  The list of
;; '(concierge store netlayers)' can't be used here: channel modules can't
;; load the package's modules.
(define %netlayers '(iroh unix-domain-socket))

;; 'formatted-message' is a macro, so this has to be one too.
(define-syntax-rule (configuration-error* message arguments ...)
  (raise-exception (formatted-message message arguments ...)))

(define (uds? netlayers)
  (and (memq 'unix-domain-socket netlayers) #t))


;;;
;;; Running a program as an account.
;;;

;; A gexp that defines 'run-as', for activation scripts and programs that
;; run as root.  (run-as ACCOUNT GROUPS ENVIRONMENT PROGRAM ARGUMENT ...)
;; runs PROGRAM as ACCOUNT, with the supplementary groups named in GROUPS
;; and the environment ENVIRONMENT plus HOME, from "/".  It returns two
;; values: the exit status, or #f if PROGRAM was killed, and the standard
;; output as a string.  Its standard error is inherited.  It needs the
;; modules (ice-9 match) and (ice-9 textual-ports).
(define %run-as
  #~(define (run-as account groups environment program . arguments)
      (define user (getpwnam account))
      (define ports (pipe))
      (define (child)
        (with-exception-handler
            (lambda (exception)
              (primitive-_exit 127))
          (lambda ()
            (close-port (car ports))
            (dup2 (fileno (cdr ports)) 1)
            (setgroups (list->vector
                        (map (lambda (group) (group:gid (getgr group)))
                             groups)))
            (setgid (passwd:gid user))
            (setuid (passwd:uid user))
            (chdir "/")
            (apply execle program
                   (cons (string-append "HOME=" (passwd:dir user))
                         environment)
                   program arguments))
          #:unwind? #t))
      (define (parent pid)
        (define output
          (begin
            (close-port (cdr ports))
            (get-string-all (car ports))))
        (close-port (car ports))
        (values (status:exit-val (cdr (waitpid pid))) output))
      (match (primitive-fork)
        (0 (child))
        (pid (parent pid)))))

;; Return the environment, a list of "NAME=VALUE" strings, that a client
;; needs to use NETLAYER with the intro server at INTRO-SOCKET.
(define (client-environment netlayer intro-socket)
  (match netlayer
    ('unix-domain-socket
     (list (string-append "CONCIERGE_INTRO_SOCKET=" intro-socket)))
    ('iroh '())))

(define (sanitize-netlayer netlayer)
  (if (memq netlayer %netlayers)
      netlayer
      (configuration-error* (G_ "~s: unsupported concierge netlayer, \
expected one of ~s")
                            netlayer %netlayers)))


;;;
;;; The store.
;;;

(define (sanitize-netlayers netlayers)
  (match netlayers
    (((? symbol?) ..1)
     (delete-duplicates (map sanitize-netlayer netlayers)))
    (_
     (configuration-error* (G_ "concierge-store-configuration: 'netlayers' \
must be a non-empty list of symbols, got ~s")
                           netlayers))))

(define (sanitize-max-bloblin-files value)
  (if (or (not (maybe-value-set? value))
          (and (exact-integer? value) (positive? value)))
      value
      (configuration-error* (G_ "concierge-store-configuration: \
'max-bloblin-files' must be a positive integer, got ~s")
                            value)))

(define (sanitize-absolute-file-name field)
  (lambda (value)
    (if (and (string? value) (string-prefix? "/" value))
        value
        (configuration-error* (G_ "concierge-store-configuration: '~a' must \
be an absolute file name, got ~s")
                              field value))))

(define-maybe/no-serialization integer)

(define-configuration/no-serialization concierge-store-configuration
  (package
   (file-like concierge.git)
   "The concierge package.")
  (netlayers
   (list-of-symbols '(iroh))
   "The netlayers to host the store on: @code{iroh},
@code{unix-domain-socket}, or both.  Use @code{unix-domain-socket} for
clients on the same machine, @code{iroh} for the others."
   (sanitizer sanitize-netlayers))
  (state-directory
   (string "/var/lib/concierge")
   "The directory where the store keeps its state.  The admin sturdyref is
written to @file{admin.sturdyref} in it."
   (sanitizer (sanitize-absolute-file-name 'state-directory)))
  (max-bloblin-files
   (maybe-integer)
   "How many state files to keep in each store.  Removed and overwritten
secrets, as ciphertext, stay readable in old files until they are deleted.
By default, every file is kept."
   (sanitizer sanitize-max-bloblin-files))
  (intro-socket
   (string %default-intro-socket)
   "The socket of the intro server, used by the @code{unix-domain-socket}
netlayer.  Its directory is made setgid, with group
@code{concierge-clients}: only that group's members can connect."
   (sanitizer (sanitize-absolute-file-name 'intro-socket)))
  (log-file
   (string "/var/log/concierge-store.log")
   "The log file of the store."
   (sanitizer (sanitize-absolute-file-name 'log-file))))

(define (concierge-store-accounts config)
  (list (user-group
         (name "concierge")
         (system? #t))
        (user-group
         (name %clients-group)
         (system? #t))
        (user-account
         (name "concierge")
         (group "concierge")
         (system? #t)
         (comment "Concierge secrets store")
         (home-directory "/var/empty")
         (shell (file-append shadow "/sbin/nologin")))))

(define (concierge-store-activation config)
  (match-record config <concierge-store-configuration>
    (netlayers state-directory intro-socket)
    (with-imported-modules '((guix build utils))
      #~(begin
          (use-modules (guix build utils))
          (define user (getpwnam "concierge"))
          (mkdir-p #$state-directory)
          (chown #$state-directory (passwd:uid user) (passwd:gid user))
          (chmod #$state-directory #o700)
          #$@(if (uds? netlayers)
                 (list
                  #~(begin
                      (define directory (dirname #$intro-socket))
                      (mkdir-p directory)
                      (chown directory (passwd:uid user)
                             (group:gid (getgr #$%clients-group)))
                      ;; setgid: the socket gets the clients' group.
                      (chmod directory #o2750)))
                 '())))))

;; Return the config file of the daemon, for the intro socket.
(define (concierge-store-config-file intro-socket)
  (plain-file "concierge-store.scm"
              (format #f "(concierge-store
 (netlayers `((uds . ,(uds-config (intro-socket ~s))))))~%"
                      intro-socket)))

(define (concierge-store-shepherd-services config)
  (match-record config <concierge-store-configuration>
    (package netlayers state-directory max-bloblin-files intro-socket
             log-file)
    (define sturdyref-file
      (string-append state-directory "/admin.sturdyref"))
    (define command
      `(,(file-append package "/bin/concierge-store")
        "host"
        ,(string-append "--state-directory=" state-directory)
        ,(string-append "--sturdyref-file=" sturdyref-file)
        ,@(map (lambda (netlayer)
                 (string-append "--netlayer=" (symbol->string netlayer)))
               netlayers)
        ,@(if (maybe-value-set? max-bloblin-files)
              (list (string-append "--max-bloblin-files="
                                   (number->string max-bloblin-files)))
              '())
        ,@(if (uds? netlayers)
              (list #~(string-append
                       "--config-file="
                       #$(concierge-store-config-file intro-socket)))
              '())))
    (list (shepherd-service
           (provision '(concierge-store))
           (requirement (if (memq 'iroh netlayers)
                            '(user-processes networking)
                            '(user-processes)))
           (documentation "Run the concierge secrets store.")
           (modules `((ice-9 match) ,@%default-modules))
           ;; The store counts as started only once it accepts connections,
           ;; so that its dependents, which Shepherd starts right after it
           ;; (also on 'herd restart concierge-store'), can reach it.  The
           ;; daemon writes the sturdyref file at that point.
           (start #~(lambda arguments
                      (define sturdyref-file #$sturdyref-file)
                      (define (alive? process)
                        (false-if-exception
                         (begin (kill (process-id process) 0) #t)))
                      ;; Wait up to SECONDS for the daemon to be ready, and
                      ;; return PROCESS, or #f if it died first.  'sleep'
                      ;; is Shepherd's, which yields to other fibers.
                      (define (wait-until-ready process seconds)
                        (match (list (file-exists? sturdyref-file)
                                     (alive? process)
                                     seconds)
                          ((#t _ _) process)
                          ((_ #f _) #f)
                          ((_ _ 0)
                           (format #t "concierge-store: not ready after waiting, starting its dependents anyway~%")
                           process)
                          (_
                           (sleep 1)
                           (wait-until-ready process (- seconds 1)))))
                      ;; Launch the daemon and wait for it, launching it
                      ;; again if it dies first, up to ATTEMPTS times: it
                      ;; sometimes crashes right after starting at boot.
                      (define (launch attempts)
                        (define process
                          (apply (make-forkexec-constructor
                                  (list #$@command)
                                  #:user "concierge"
                                  #:group "concierge"
                                  ;; The intro socket must be writable by
                                  ;; its group.
                                  #:file-creation-mask #o007
                                  #:log-file #$log-file)
                                 arguments))
                        (match (list (wait-until-ready process 120) attempts)
                          ((#f 1) #f)
                          ((#f _)
                           (format #t "concierge-store: died before it was ready, starting it again~%")
                           (launch (- attempts 1)))
                          ((ready _) ready)))
                      (when (file-exists? sturdyref-file)
                        (delete-file sturdyref-file))
                      (launch 3)))
           (stop #~(make-kill-destructor))))))

(define concierge-store-service-type
  (service-type
   (name 'concierge-store)
   (extensions
    (list (service-extension account-service-type
                             concierge-store-accounts)
          (service-extension activation-service-type
                             concierge-store-activation)
          (service-extension shepherd-root-service-type
                             concierge-store-shepherd-services)))
   (default-value (concierge-store-configuration))
   (description "Run the concierge secrets store as the @code{concierge}
account, and write its admin sturdyref to the state directory.")))


;;;
;;; Per-service identities.
;;;

(define (concierge-identity-directory account)
  "Return the directory of ACCOUNT's identity, as created by
'concierge-identities-service-type'."
  (string-append %concierge-identities-directory "/" account))

(define (sanitize-accounts accounts)
  (define (valid-account? account)
    (and (string? account)
         (not (member account '("" "." "..")))
         (not (string-index account #\/))))
  (define (duplicate? account)
    (> (count (lambda (other) (string=? account other)) accounts) 1))
  (match (list (find (negate valid-account?) accounts)
               (filter duplicate? (delete-duplicates accounts)))
    ((#f ()) accounts)
    ((#f duplicates)
     (configuration-error* (G_ "concierge-identities-service-type: \
accounts listed more than once: ~s")
                           duplicates))
    ((account _)
     (configuration-error* (G_ "~s: invalid account name for \
concierge-identities-service-type")
                           account))))

(define-configuration/no-serialization concierge-identities-configuration
  (package
   (file-like concierge.git)
   "The concierge package.")
  (accounts
   (list-of-strings '())
   "The accounts to give an identity.  Each one gets a key pair in
@file{/var/lib/concierge-identities/@var{account}}, created at activation by
a process running as the account, and readable only by it.  The accounts
must be declared elsewhere."
   (sanitizer sanitize-accounts)))

(define (concierge-identities-activation config)
  (match-record config <concierge-identities-configuration>
    (package accounts)
    (with-imported-modules '((guix build utils))
      #~(begin
          (use-modules (guix build utils)
                       (ice-9 match)
                       (ice-9 receive)
                       (ice-9 textual-ports)
                       (srfi srfi-1))
          #$%run-as
          (define base #$%concierge-identities-directory)
          (define recipients (string-append base "/recipients"))
          ;; Create ACCOUNT's identity if it has none, and return the line
          ;; "ACCOUNT age1...", or #f if it fails.
          (define (identity-line account)
            (define directory (string-append base "/" account))
            (define user (false-if-exception (getpwnam account)))
            (define (create)
              (mkdir-p directory)
              (chown directory (passwd:uid user) (passwd:gid user))
              (chmod directory #o700)
              (receive (status output)
                  (run-as account '() '()
                          #$(file-append package "/bin/concierge")
                          "identity" "show"
                          (string-append "--identity-directory=" directory))
                (match status
                  (0 (string-append account " " (string-trim-right output)))
                  (_
                   (format (current-error-port)
                           "concierge: cannot create the identity of \
account ~a~%"
                           account)
                   #f))))
            (if user
                (create)
                (begin
                  (format (current-error-port)
                          "concierge: no account named ~a, so it gets no \
identity~%"
                          account)
                  #f)))
          (mkdir-p base)
          (chmod base #o755)
          (call-with-output-file (string-append recipients ".new")
            (lambda (port)
              (format port "~{~a~%~}" (filter-map identity-line '#$accounts)))
            #:encoding "UTF-8")
          (rename-file (string-append recipients ".new") recipients)))))

(define (concierge-identities-shepherd-services config)
  (define recipients
    (string-append %concierge-identities-directory "/recipients"))
  (list (shepherd-service
         (provision '(concierge-identities))
         (requirement '())
         (documentation "Give access to the public keys of the concierge
identities of services.")
         (modules `((ice-9 textual-ports) ,@%default-modules))
         (start #~(const #t))
         (stop #~(const #f))
         (actions
          (list (shepherd-action
                 (name 'recipients)
                 (documentation "Print each account with a concierge
identity, followed by its public key, to use with 'concierge secret set
--recipient'.")
                 (procedure
                  #~(lambda (running . arguments)
                      (when (file-exists? #$recipients)
                        (display (call-with-input-file #$recipients
                                   get-string-all
                                   #:encoding "UTF-8")))
                      #t))))))))

(define (extend-concierge-identities config accounts)
  (concierge-identities-configuration
   (inherit config)
   (accounts (append (concierge-identities-configuration-accounts config)
                     accounts))))

(define concierge-identities-service-type
  (service-type
   (name 'concierge-identities)
   (extensions
    (list (service-extension activation-service-type
                             concierge-identities-activation)
          (service-extension shepherd-root-service-type
                             concierge-identities-shepherd-services)))
   (compose concatenate)
   (extend extend-concierge-identities)
   (default-value (concierge-identities-configuration))
   (description "Give each listed account a concierge identity, a key pair
readable only by the account.  Extensions are lists of accounts.  The
@code{recipients} action of the @code{concierge-identities} Shepherd service
prints their public keys.")))


;;;
;;; Guix Home.
;;;

(define-configuration/no-serialization home-concierge-configuration
  (package
   (file-like concierge.git)
   "The concierge package."))

(define (home-concierge-activation config)
  ;; Home activation gexps are spliced in an expression, so this one can't
  ;; use 'use-modules'.
  #~(let ()
      ;; Create the identity in $XDG_DATA_HOME/concierge/identity if there
      ;; is none, discarding the public key it prints.
      (define port
        ((@ (ice-9 popen) open-pipe*)
         OPEN_READ
         #$(file-append (home-concierge-configuration-package config)
                        "/bin/concierge")
         "identity" "show"))
      ((@ (ice-9 textual-ports) get-string-all) port)
      (unless (eqv? 0 (status:exit-val ((@ (ice-9 popen) close-pipe) port)))
        (format (current-error-port)
                "concierge: cannot create the identity~%"))))

(define home-concierge-service-type
  (service-type
   (name 'home-concierge)
   (extensions
    (list (service-extension home-activation-service-type
                             home-concierge-activation)))
   (default-value (home-concierge-configuration))
   (description "Create the user's concierge identity, in
@file{$XDG_DATA_HOME/concierge/identity}, so that Home Shepherd services can
use @code{concierge-exec-command} without @code{#:account}.")))


;;;
;;; Helpers for Shepherd services.
;;;

(define* (concierge-exec-command command
                                 #:key
                                 account
                                 (environment '())
                                 (package concierge.git)
                                 timeout)
  "Return a gexp for the command list of a 'make-forkexec-constructor' that
runs COMMAND, a list of strings, file-likes, or gexps, with secrets in its
environment.  ENVIRONMENT is an alist from a variable name to the sturdyref
of a grant, a string or a gexp.  The secrets are unsealed with ACCOUNT's
identity from 'concierge-identities-service-type', or, when ACCOUNT is #f,
with the default identity of the user running the command (for Guix Home).
TIMEOUT, if given, is the number of seconds to wait for the store."
  (define (valid-name? name)
    (and (string? name)
         (not (string-null? name))
         (not (string-index name #\=))))
  (define (env-option entry)
    (match entry
      (((? valid-name? name) . grant)
       #~(string-append "--env=" #$name "=" #$grant))
      (_
       (configuration-error* (G_ "concierge-exec-command: invalid \
environment entry ~s")
                             entry))))
  (when (null? command)
    (configuration-error* (G_ "concierge-exec-command: empty command")))
  (when (null? environment)
    (configuration-error* (G_ "concierge-exec-command: no environment \
variable to set")))
  #~(list #$(file-append package "/bin/concierge")
          "grant" "exec"
          #$@(if account
                 (list (string-append "--identity-directory="
                                      (concierge-identity-directory account)))
                 '())
          #$@(if timeout
                 (list (string-append "--timeout=" (number->string timeout)))
                 '())
          #$@(map env-option environment)
          "--"
          #$@command))

(define* (concierge-forkexec-arguments #:key
                                       (netlayer 'unix-domain-socket)
                                       (intro-socket %default-intro-socket)
                                       (environment-variables
                                        #~(default-environment-variables))
                                       home?)
  "Return the keyword arguments to splice into a 'make-forkexec-constructor'
call running a concierge client that reaches the store over NETLAYER.  For
'unix-domain-socket', they add the 'concierge-clients' group, which may
connect to the intro socket at INTRO-SOCKET, and point the client to it.
ENVIRONMENT-VARIABLES is a gexp for the rest of the environment.  When HOME?
is true, the service runs in Guix Home: Home Shepherd can't change groups,
so the user must be a member of 'concierge-clients'."
  (define environment
    (client-environment (sanitize-netlayer netlayer) intro-socket))
  `(,@(if (and (uds? (list netlayer)) (not home?))
          (list #:supplementary-groups #~'(#$%clients-group))
          '())
    ,@(if (null? environment)
          '()
          (list #:environment-variables
                #~(append '#$environment #$environment-variables)))))

(define* (concierge-shepherd-requirement #:key
                                         (netlayer 'unix-domain-socket)
                                         home?)
  "Return the Shepherd services that a service using concierge over
NETLAYER requires: the local store for 'unix-domain-socket', or networking
for 'iroh'.  When HOME? is true, return the empty list: Home services can't
require system ones."
  (match (list (sanitize-netlayer netlayer) home?)
    ((_ #t) '())
    (('unix-domain-socket _) '(concierge-store))
    (('iroh _) '(networking))))

(define* (concierge-fetch-shepherd-service #:key
                                           provision
                                           account
                                           grant
                                           file-name
                                           (directory
                                            (and account
                                                 (string-append
                                                  %concierge-secrets-directory
                                                  "/" account)))
                                           (mode #o400)
                                           (netlayer 'unix-domain-socket)
                                           (intro-socket
                                            %default-intro-socket)
                                           (package concierge.git)
                                           (requirement '())
                                           log-file)
  "Return a one-shot Shepherd service, providing PROVISION, that fetches the
secret behind GRANT, a sturdyref string or gexp, with ACCOUNT's identity and
writes it to FILE-NAME in DIRECTORY, with MODE.  DIRECTORY is created,
owned by ACCOUNT and readable only by it.  This is a fallback for consumers
that only read files: the value then sits in that file, so DIRECTORY should
be on a tmpfs, such as '%concierge-secrets-file-system'.  Prefer
'concierge-exec-command', which keeps it in memory."
  (define (check-string name value)
    (unless (and (string? value) (not (string-null? value)))
      (configuration-error* (G_ "concierge-fetch-shepherd-service: '~a' \
must be a non-empty string, got ~s")
                            name value)))
  (check-string 'account account)
  (check-string 'directory directory)
  (check-string 'file-name file-name)
  (when (string-index file-name #\/)
    (configuration-error* (G_ "concierge-fetch-shepherd-service: \
'file-name' must not contain a slash, got ~s")
                          file-name))
  (unless grant
    (configuration-error* (G_ "concierge-fetch-shepherd-service: no \
'grant'")))
  (unless (and (pair? provision) (every symbol? provision))
    (configuration-error* (G_ "concierge-fetch-shepherd-service: \
'provision' must be a list of symbols, got ~s")
                          provision))
  (define groups
    (if (uds? (list (sanitize-netlayer netlayer)))
        (list %clients-group)
        '()))
  (define program
    (program-file
     (string-append "concierge-fetch-" account)
     (with-imported-modules '((guix build utils))
       #~(begin
           (use-modules (guix build utils)
                        (ice-9 match)
                        (ice-9 receive)
                        (ice-9 textual-ports))
           #$%run-as
           (define user (getpwnam #$account))
           (mkdir-p #$directory)
           (chown #$directory (passwd:uid user) (passwd:gid user))
           (chmod #$directory #o700)
           (receive (status output)
               (run-as #$account '#$groups
                       '#$(client-environment netlayer intro-socket)
                       #$(file-append package "/bin/concierge")
                       "grant" "get"
                       (string-append "--identity-directory="
                                      #$(concierge-identity-directory
                                         account))
                       (string-append "--output=" #$directory "/"
                                      #$file-name)
                       #$(string-append "--mode="
                                        (number->string mode 8))
                       #$grant)
             (exit (eqv? status 0)))))))
  (shepherd-service
   (provision provision)
   (requirement (append (concierge-shepherd-requirement #:netlayer netlayer)
                        requirement))
   (one-shot? #t)
   (documentation (string-append "Fetch a concierge secret into "
                                 directory "/" file-name "."))
   (start #~(lambda _
              (zero? (status:exit-val
                      (spawn-command (list #$program)
                                     #$@(if log-file
                                            (list #:log-file log-file)
                                            '()))))))))

;;; concierge-services.scm ends here
