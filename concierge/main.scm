;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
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

(define* (main subcommand options
               #:key
               (config-file (config-file-location 'concierge))
               (recipients-file (config-file-location 'concierge-recipients))
               (command '()))
  "Run SUBCOMMAND with OPTIONS and return its exit code.  CONFIG-FILE is
the configuration file and RECIPIENTS-FILE the recipients file, or #f
for none.  COMMAND is the program and arguments 'exec' runs, the list
of strings after \"--\" on its command line.  Return 2 without
connecting if SUBCOMMAND needs a store and none was given."
  (define secrets-store-sref-arg (option-ref options 'store))
  (report-errors
   (lambda ()
     (match (list subcommand secrets-store-sref-arg)
       (("identity" _)
        (print-identity (open-identity options)))
       ;; 'fetch' takes a grant, not a store.
       (("fetch" _)
        (run-fetch options config-file))
       ;; 'exec' takes grants, not a store.
       (("exec" _)
        (run-exec options command config-file))
       ((_ #f)
        (format (current-error-port)
                "No store given: pass --store=<sturdyref>.\n")
        2)
       (_
        (connect-and-run subcommand secrets-store-sref-arg options
                         config-file recipients-file))))))

;; Return a vat and a list of vows for the objects at SREF-ARGS,
;; sturdyref strings, enlivened from that vat over one connection (see
;; 'enliven-all'), configured by CONFIG-FILE.
(define (enliven-sref-args sref-args config-file)
  (define sturdyrefs (map string->ocapn-id sref-args))
  (for-each (lambda (sref-arg)
              (format (current-error-port)
                      "Connecting to the store on ~a, this can take a while.\n"
                      sref-arg))
            (delete-duplicates sref-args))
  (enliven-all sturdyrefs #:config-file config-file))

;; Return a vat and a vow for the object at SREF-ARG, a sturdyref string,
;; enlivened from that vat through a netlayer for its transport,
;; configured by CONFIG-FILE.
(define (enliven sref-arg config-file)
  (receive (vat vows)
      (enliven-sref-args (list sref-arg) config-file)
    (values vat (car vows))))

(define (run-fetch options config-file)
  "Run the 'fetch' subcommand with OPTIONS and return its exit code."
  (define grant-sref-arg (option-ref options 'grant))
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
    (receive (vat grant-vow)
        (enliven grant-sref-arg config-file)
      (fetch-secret vat grant-vow unseal
                    #:output-file output-file
                    #:mode (or mode #o600)
                    #:owner uid
                    #:group gid
                    #:timeout (option-ref options 'timeout))))
  (match (list grant-sref-arg output-file (or owner group mode))
    ((#f _ _)
     (format (current-error-port)
             "No grant given: pass --grant=<sturdyref>.\n")
     2)
    ((_ #f (not #f))
     (format (current-error-port)
             "--owner, --group, and --mode need --output.\n")
     2)
    (_ (fetch))))

(define (run-exec options command config-file)
  "Run the 'exec' subcommand with OPTIONS and COMMAND, the program and its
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

(define (connect-and-run subcommand secrets-store-sref-arg options
                         config-file recipients-file)
  "Run SUBCOMMAND against the store at SECRETS-STORE-SREF-ARG and return
its exit code."
  (define secret-name (option-ref options '(secret)))
  (define timeout (option-ref options 'timeout))
  (define-values (vat secrets-store-vow)
    (enliven secrets-store-sref-arg config-file))
  (define (run-set)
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
  ;; Only 'get' and 'set' need the identity, so the others never create
  ;; one.
  (match subcommand
    ("get"
     (get-secret vat secrets-store-vow
                 (identity-unseal (open-identity options))
                 secret-name
                 #:timeout timeout))
    ("set"
     (run-set))
    ("remove"
     (remove-secret vat secrets-store-vow secret-name
                    #:timeout timeout))
    ("list"
     (list-secrets vat secrets-store-vow #:timeout timeout))
    ("grant"
     (grant-secret vat secrets-store-vow secret-name
                   (option-ref options '(label))
                   #:timeout timeout))
    ("drop-grant"
     (drop-grant vat secrets-store-vow secret-name
                 (option-ref options '(label))
                 #:timeout timeout))
    (_
     (raise-exception (unknown-subcommand-error subcommand)))))
