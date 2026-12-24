;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge config-file)
  #:use-module (guix-lib guix records)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 format)
  #:use-module (ice-9 match)
  #:use-module (srfi srfi-1)
  #:use-module (system base language)
  #:use-module (concierge errors)
  #:use-module (concierge recipients)
  #:use-module (concierge utils)
  #:export (&config-file-error
            config-file-error?
            config-file-error
            &invalid-setting-error
            invalid-setting-error?
            invalid-setting-error
            &unknown-recipient-error
            unknown-recipient-error?
            unknown-recipient-error
            resolve-recipients

            concierge
            concierge?
            concierge-netlayers
            concierge-store-file
            concierge-preferred-netlayers
            concierge-store
            concierge-store?
            concierge-store-netlayers
            uds-config
            uds-config?
            uds-config-intro-socket
            concierge-recipients
            concierge-recipients?
            concierge-recipients-recipients
            recipient
            ssh-host-key

            config-file-location
            load-config-file
            configured-intro-socket))

;;; The configuration files of the client and the daemon, and the
;;; client's recipients file, which names recipients for 'set
;;; --recipient'.  A file whose name ends in ".w" is read as Wisp
;;; instead of Scheme.

;; Raised when the configuration file cannot be loaded.
(define-concierge-error (config-file-error file reason)
  "Return a &config-file-error for FILE, which could not be loaded for
REASON."
  "Cannot load the configuration file")

;; Raised when a field of a configuration record gets a bad value.
(define-concierge-error (invalid-setting-error field value)
  "Return an &invalid-setting-error for VALUE, given to the FIELD of a
configuration record."
  "Invalid value in the configuration file"
  (list field (format #f "~s" value)))

;; Raised when --recipient names neither a public key nor an alias from
;; the recipients file.
(define-concierge-error (unknown-recipient-error alias)
  "Return an &unknown-recipient-error for ALIAS."
  "Unknown recipient: not an age recipient, an SSH public key, or an \
alias in the recipients file")

(define (validator field valid?)
  "Return a 'sanitize' procedure for FIELD that returns its value if
VALID? accepts it and raises '&invalid-setting-error' otherwise."
  (lambda (value)
    (if (valid? value)
        value
        (raise-exception (invalid-setting-error field value)))))

(define-record-type* <uds-config>
  uds-config make-uds-config
  uds-config?
  (intro-socket uds-config-intro-socket
                (default #f)
                (sanitize (validator 'intro-socket
                                     (lambda (value)
                                       (or (not value) (string? value)))))))

(define %netlayer-configs
  ;; The keys allowed in the 'netlayers' alist, each with the predicate
  ;; for its configuration record.
  `((uds . ,uds-config?)))

(define (valid-netlayers? netlayers)
  "Return #t if NETLAYERS is an alist whose keys are in
%NETLAYER-CONFIGS, each mapped to a record of the matching type."
  (and (list? netlayers)
       (every (match-lambda
                (((? symbol? key) . value)
                 (match (assq-ref %netlayer-configs key)
                   (#f #f)
                   (valid? (valid? value))))
                (_ #f))
              netlayers)))

;; Return #t if NETLAYERS is a list of distinct symbols, the transports of
;; sturdyrefs such as 'iroh or 'unix-domain-socket.
(define (valid-preferred-netlayers? netlayers)
  (and (list? netlayers)
       (every symbol? netlayers)
       (= (length netlayers) (length (delete-duplicates netlayers)))))

(define-record-type* <concierge>
  concierge make-concierge
  concierge?
  (netlayers concierge-netlayers
             (default '())
             (sanitize (validator 'netlayers valid-netlayers?)))
  ;; The file holding the store's sturdyrefs, used when neither
  ;; --store-file nor CONCIERGE_STORE_FILE is given.
  (store-file concierge-store-file
              (default #f)
              (sanitize (validator 'store-file
                                   (lambda (value)
                                     (or (not value)
                                         (and (string? value)
                                              (not (string-null? value))))))))
  ;; When the store file has sturdyrefs for several netlayers, the
  ;; client uses the first netlayer of this list that it finds there.
  (preferred-netlayers concierge-preferred-netlayers
                       (default '())
                       (sanitize (validator 'preferred-netlayers
                                            valid-preferred-netlayers?))))

(define-record-type* <concierge-store>
  concierge-store make-concierge-store
  concierge-store?
  (netlayers concierge-store-netlayers
             (default '())
             (sanitize (validator 'netlayers valid-netlayers?))))

(define (recipient text)
  "Return the recipient TEXT stands for: an age recipient, as printed by
'concierge identity show', or an SSH public key.  Raise
&invalid-setting-error otherwise."
  (guard (exception
          ((invalid-recipient-error? exception)
           (raise-exception (invalid-setting-error 'recipient text))))
    (string->recipient text)))

(define (ssh-host-key line)
  "Return the recipient LINE stands for, an SSH public key such as
\"ssh-ed25519 AAAA...\", the same string as the 'host-key' of a Guix
'machine-ssh-configuration'.  Raise &invalid-setting-error otherwise."
  (define (invalid)
    (raise-exception (invalid-setting-error 'ssh-host-key line)))
  (if (and (string? line) (string-prefix? "ssh-" (string-trim line)))
      (guard (exception ((invalid-recipient-error? exception) (invalid)))
        (string->recipient line))
      (invalid)))

;; Return RECIPIENTS, an alist from labels to recipients, with every
;; label normalized to NFC.  Raise &invalid-setting-error if it is not such
;; an alist, a label is empty, or two labels are the same.
(define (sanitize-recipients recipients)
  (define (valid-entry? entry)
    (match entry
      (((? string? label) . (? recipient?))
       (not (string-null? label)))
      (_ #f)))
  (define normalized
    (and (list? recipients)
         (every valid-entry? recipients)
         (map (match-lambda
                ((label . key) (cons (string-normalize-nfc label) key)))
              recipients)))
  (if (and normalized
           (= (length normalized)
              (length (delete-duplicates (map car normalized)))))
      normalized
      (raise-exception (invalid-setting-error 'recipients recipients))))

(define-record-type* <concierge-recipients>
  concierge-recipients make-concierge-recipients
  concierge-recipients?
  (recipients concierge-recipients-recipients
              (default '())
              (sanitize sanitize-recipients)))

(define (program-config? program)
  "Return the predicate for the configuration record of PROGRAM,
'concierge, 'concierge-store, or 'concierge-recipients."
  (match program
    ('concierge concierge?)
    ('concierge-store concierge-store?)
    ('concierge-recipients concierge-recipients?)))

(define (default-config program)
  "Return the default configuration of PROGRAM, 'concierge,
'concierge-store, or 'concierge-recipients."
  (match program
    ('concierge (concierge))
    ('concierge-store (concierge-store))
    ('concierge-recipients (concierge-recipients))))

;; Return the base name of the configuration file of PROGRAM.
(define (program-file-name program)
  (match program
    ('concierge-recipients "recipients")
    (_ (symbol->string program))))

(define (config-netlayers configuration)
  "Return the 'netlayers' alist of CONFIGURATION, a 'concierge' or
'concierge-store' record."
  (match configuration
    ((? concierge?) (concierge-netlayers configuration))
    ((? concierge-store?) (concierge-store-netlayers configuration))))

(define* (config-file-location program #:key (getenv getenv)
                               (file-exists? file-exists?))
  "Return the name of the configuration file of PROGRAM, 'concierge,
'concierge-store, or 'concierge-recipients: NAME.scm or, if it does not
exist, NAME.w, where NAME is the program's name, or \"recipients\" for
the recipients file, in
$XDG_CONFIG_HOME/concierge, or in $HOME/.config/concierge when
XDG_CONFIG_HOME is not set.  Return #f if neither exists or HOME is not
set either.

GETENV and FILE-EXISTS? default to the usual Guile procedures.  They
can be used in tests to mock an environment and a file system."
  (match (xdg-directory "XDG_CONFIG_HOME" ".config" #:getenv getenv)
    (#f #f)
    (directory
     (find file-exists?
           (map (lambda (extension)
                  (string-append directory "/" (program-file-name program)
                                 extension))
                '(".scm" ".w"))))))

(define (file-language file)
  "Return the language FILE is written in, after its extension: Wisp
for \".w\", Scheme otherwise."
  (lookup-language (if (string-suffix? ".w" file) 'wisp 'scheme)))

(define (make-config-module)
  "Return a fresh module that uses (concierge config-file), to evaluate
a configuration file in."
  (define module (make-fresh-user-module))
  (eval '(use-modules (concierge config-file)) module)
  module)

(define* (eval-forms read port module #:optional last-value)
  "Read every form from PORT with READ, a language reader, evaluate it
in MODULE, and return the value of the last one, or LAST-VALUE if there
is none."
  (match (read port module)
    ((? eof-object?) last-value)
    (form (eval-forms read port module (eval form module)))))

(define (exception-reason exception)
  "Return a string describing EXCEPTION, raised while loading a
configuration file."
  (match exception
    ((and (? exception-with-message?) (? exception-with-irritants?))
     (apply format #f
            (exception-message exception)
            (exception-irritants exception)))
    (_ (format #f "~a" exception))))

(define (load-config-file program file)
  "Load FILE, the configuration file of PROGRAM, 'concierge,
'concierge-store, or 'concierge-recipients, and return the record it
returns, of the type named after PROGRAM.  Return the default configuration if FILE is #f.  Let
'&invalid-setting-error' through, and raise '&config-file-error' for any
other failure, including a file whose last expression is not a record
of that type."
  (define (load)
    ;; Like Guile's own source files, configuration files are UTF-8
    ;; whatever the locale, so non-Latin text reads the same everywhere.
    (call-with-input-file file
      (lambda (port)
        (eval-forms (language-reader (file-language file))
                    port (make-config-module)))
      #:encoding "UTF-8"))
  (match file
    (#f (default-config program))
    (_
     (match (guard (exception
                    ((invalid-setting-error? exception)
                     (raise-exception exception))
                    (#t
                     (raise-exception
                      (config-file-error file
                                         (exception-reason exception)))))
              (load))
       ((? (program-config? program) configuration) configuration)
       (value
        (raise-exception
         (config-file-error
          file
          (format #f "its last expression returns ~s, not a ~a record"
                  value program))))))))

(define (configured-intro-socket configuration)
  "Return the intro socket set in CONFIGURATION, a 'concierge' or
'concierge-store' record, or #f if it sets none."
  (match (assq-ref (config-netlayers configuration) 'uds)
    (#f #f)
    (uds (uds-config-intro-socket uds))))

(define (resolve-recipients texts recipients-file)
  "Return the recipients for TEXTS, a list of strings, each an age
recipient, an SSH public key, or an alias from RECIPIENTS-FILE, the
recipients file, or #f for none.  The file is only loaded if an alias is used.  Raise
&unknown-recipient-error for an alias the file lacks, and
&invalid-recipient-error for a malformed key."
  (define key-text? recipient-text?)
  (define aliases
    (if (every key-text? texts)
        '()
        (concierge-recipients-recipients
         (load-config-file 'concierge-recipients recipients-file))))
  (map (lambda (text)
         (if (key-text? text)
             (string->recipient text)
             (match (assoc text aliases)
               (#f (raise-exception (unknown-recipient-error text)))
               ((_ . key) key))))
       texts))
