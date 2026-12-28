;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <therewasa@fishinthecalculator.me>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge main)
  #:use-module (config)
  #:use-module (goblins ocapn ids)
  #:use-module (concierge client)
  #:use-module (concierge config-file)
  #:use-module (concierge errors)
  #:use-module (concierge identity)
  #:use-module (concierge main errors)
  #:use-module (concierge cli exec)
  #:use-module (concierge cli operations)
  #:use-module (concierge cli store-file)
  #:use-module ((concierge utils) #:select (group-id user-id))
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module (srfi srfi-1)
  #:export (main))

(define (open-identity options)
  (load-identity #:directory (option-ref options 'identity-directory)
                 #:ssh-key-file (option-ref options 'ssh-host-key)))

;; Call THUNK and return its value.  If it raises a concierge error,
;; print it to the current error port and return 2.
(define (report-errors thunk)
  (guard (exception
          ((concierge-error? exception)
           (format (current-error-port) "~a\n"
                   (describe-exception exception))
           2))
    (thunk)))

(define* (main noun verb options
               #:key
               (config-file (config-file-location 'concierge))
               (recipients-file (config-file-location 'concierge-recipients))
               (command '())
               (getenv getenv))
  "Run the command NOUN VERB, such as \"secret\" \"get\", with OPTIONS
and return its exit code.  CONFIG-FILE is the configuration file and
RECIPIENTS-FILE the recipients file, or #f for none.  COMMAND is the
program and arguments 'grant exec' runs, the list of strings after
\"--\" on its command line.  GETENV looks up CONCIERGE_STORE_FILE; tests
can mock it.  Return 2 without connecting if the command needs a store
and no store file is given."
  (report-errors
   (lambda ()
     (match (list noun verb)
       (("identity" "show")
        (print-identity (open-identity options)))
       (("grant" "get")
        (run-grant-get options config-file))
       (("grant" "exec")
        (run-exec options command config-file))
       (((or "store" "secret") _)
        (connect-and-run noun verb options config-file recipients-file
                         getenv))
       (_
        (raise-exception (unknown-subcommand-error
                          (string-append noun " " verb))))))))

;; Return a vat and a list of vows for the objects at SREF-ARGS, the
;; sturdyref strings of grants, enlivened from that vat over one
;; connection (see 'enliven-all'), configured by CONFIG-FILE.
(define (enliven-sref-args sref-args config-file)
  (define sturdyrefs (map string->ocapn-id sref-args))
  (for-each (lambda (sref-arg)
              (format (current-error-port)
                      "Connecting to the store on ~a, this can take a while.\n"
                      sref-arg))
            (delete-duplicates sref-args))
  (enliven-all sturdyrefs #:config-file config-file))

;; Return the sturdyref of the store, from the store file given by
;; OPTIONS, GETENV, or CONFIG-FILE, which is only loaded if needed.
;; Raise &no-store-file-error if there is none.
(define (store-sturdyref options config-file getenv)
  (define (configuration)
    (load-config-file 'concierge config-file))
  (define file
    (store-file-location (option-ref options 'store-file) configuration
                         #:getenv getenv))
  (match file
    (#f (raise-exception (no-store-file-error)))
    (_
     (choose-sturdyref file (read-store-file file)
                       (lambda ()
                         (concierge-preferred-netlayers (configuration)))))))

;; Return a vat and a vow for the store at STURDYREF, enlivened from that
;; vat, configured by CONFIG-FILE.  The sturdyref is the capability to
;; administer the store, so only its transport is printed.
(define (enliven-store sturdyref config-file)
  (format (current-error-port)
          "Connecting to the store over ~a, this can take a while.\n"
          (sturdyref-transport sturdyref))
  (receive (vat vows)
      (enliven-all (list sturdyref) #:config-file config-file)
    (values vat (car vows))))

(define (run-grant-get options config-file)
  "Run 'grant get' with OPTIONS and return its exit code."
  (define grant-sref-arg (option-ref options '(grant)))
  (define output-file (option-ref options 'output))
  (define owner (option-ref options 'owner))
  (define group (option-ref options 'group))
  (define mode (option-ref options 'mode))
  (define (fetch)
    ;; Check the owner and group before creating an identity or
    ;; connecting.
    (define uid (if owner (user-id owner) -1))
    (define gid (if group (group-id group) -1))
    (define unseal (identity-unseal (open-identity options)))
    (receive (vat grant-vows)
        (enliven-sref-args (list grant-sref-arg) config-file)
      (fetch-secret vat (car grant-vows) unseal
                    #:output-file output-file
                    #:mode (or mode #o600)
                    #:owner uid
                    #:group gid
                    #:timeout (option-ref options 'timeout))))
  ;; guile-config requires the grant argument.
  (match (list output-file (or owner group mode))
    ((#f (not #f))
     (format (current-error-port)
             "--owner, --group, and --mode need --output.\n")
     2)
    (_ (fetch))))

(define (run-exec options command config-file)
  "Run 'grant exec' with OPTIONS and COMMAND, the program and its
arguments.  Return 2 if anything fails; on success, never return."
  (define variables (option-ref options 'env))
  (define (exec program arguments)
    ;; Taken before any vat runs: Goblins sets COLUMNS when it prints a
    ;; backtrace (goblins/utils/error-handling.scm).
    (define environment (environ))
    ;; Find the program before creating an identity or connecting.
    (define file (program-file program (getenv "PATH")))
    (define unseal (identity-unseal (open-identity options)))
    (receive (vat grant-vows)
        (enliven-sref-args (map cdr variables) config-file)
      (define secrets
        (fetch-environment vat (map cons (map car variables) grant-vows)
                           unseal
                           #:timeout (option-ref options 'timeout)))
      (execute file (cons program arguments)
               (exec-environment environment secrets))))
  (match (list variables command)
    ((() _)
     (format (current-error-port)
             "No grant given: pass --env=VARIABLE=GRANT.\n")
     2)
    ((_ ())
     (format (current-error-port)
             "No program given: pass -- PROGRAM [ARGUMENT]... last.\n")
     2)
    ((_ (program . arguments))
     (exec program arguments))))

(define (connect-and-run noun verb options config-file recipients-file
                         getenv)
  "Run the command NOUN VERB against the store given by the store file
and return its exit code."
  (define secret-name (option-ref options '(secret)))
  (define label (option-ref options 'label))
  (define timeout (option-ref options 'timeout))
  (define (connect)
    (enliven-store (store-sturdyref options config-file getenv)
                   config-file))
  (define (run-set vat secrets-store-vow)
    (define identity (open-identity options))
    (define recipients
      (resolve-recipients (option-ref options 'recipient) recipients-file))
    (set-secret vat secrets-store-vow
                (identity-seal identity) (identity-unseal identity)
                secret-name
                (read-secret-value (option-ref options 'file))
                #:recipients recipients
                #:exact? (option-ref options 'exact)
                #:timeout timeout))
  (define (run operation)
    (receive (vat secrets-store-vow)
        (connect)
      (operation vat secrets-store-vow)))
  ;; Only 'get' and 'set' need the identity, so the others never create
  ;; one.
  (match (list noun verb label)
    (("secret" (or "share" "revoke") #f)
     (format (current-error-port) "No label given: pass --label=LABEL.\n")
     2)
    (("store" "list" _)
     (run (lambda (vat vow)
            (list-secrets vat vow #:timeout timeout))))
    (("store" "grants" _)
     (run (lambda (vat vow)
            (list-grants vat vow #:timeout timeout))))
    (("secret" "get" _)
     (run (lambda (vat vow)
            (get-secret vat vow (identity-unseal (open-identity options))
                        secret-name
                        #:timeout timeout))))
    (("secret" "set" _)
     (run run-set))
    (("secret" "remove" _)
     (run (lambda (vat vow)
            (remove-secret vat vow secret-name #:timeout timeout))))
    (("secret" "share" _)
     (run (lambda (vat vow)
            (share-secret vat vow secret-name label #:timeout timeout))))
    (("secret" "revoke" _)
     (run (lambda (vat vow)
            (revoke-grant vat vow secret-name label #:timeout timeout))))
    (("secret" "grants" _)
     (run (lambda (vat vow)
            (list-secret-grants vat vow secret-name #:timeout timeout))))
    (_
     (raise-exception (unknown-subcommand-error
                       (string-append noun " " verb))))))
