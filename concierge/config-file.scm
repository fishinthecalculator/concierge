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
  #:use-module (concierge utils)
  #:export (&config-file-error
            config-file-error?
            config-file-error
            &invalid-setting-error
            invalid-setting-error?
            invalid-setting-error

            concierge
            concierge?
            concierge-netlayers
            concierge-store
            concierge-store?
            concierge-store-netlayers
            uds-config
            uds-config?
            uds-config-intro-socket

            config-file-location
            load-config-file
            configured-intro-socket))

;;; The configuration files of the client and the daemon.
;;; A file whose name ends in ".w" is read as Wisp instead of Scheme.

;; Raised when the configuration file cannot be loaded.
(define-exception-type &config-file-error &concierge-error
  make-config-file-error
  config-file-error?)

(define (config-file-error file reason)
  "Return a &config-file-error for FILE, which could not be loaded for
REASON."
  (make-exception
   (make-config-file-error)
   (make-exception-with-message "Cannot load the configuration file")
   (make-exception-with-irritants (list file reason))))

;; Raised when a field of a configuration record gets a bad value.
(define-exception-type &invalid-setting-error &concierge-error
  make-invalid-setting-error
  invalid-setting-error?)

(define (invalid-setting-error field value)
  "Return an &invalid-setting-error for VALUE, given to the FIELD of a
configuration record."
  (make-exception
   (make-invalid-setting-error)
   (make-exception-with-message "Invalid value in the configuration file")
   (make-exception-with-irritants (list field (format #f "~s" value)))))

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

(define-record-type* <concierge>
  concierge make-concierge
  concierge?
  (netlayers concierge-netlayers
             (default '())
             (sanitize (validator 'netlayers valid-netlayers?))))

(define-record-type* <concierge-store>
  concierge-store make-concierge-store
  concierge-store?
  (netlayers concierge-store-netlayers
             (default '())
             (sanitize (validator 'netlayers valid-netlayers?))))

(define (program-config? program)
  "Return the predicate for the configuration record of PROGRAM,
'concierge or 'concierge-store."
  (match program
    ('concierge concierge?)
    ('concierge-store concierge-store?)))

(define (default-config program)
  "Return the default configuration of PROGRAM, 'concierge or
'concierge-store."
  (match program
    ('concierge (concierge))
    ('concierge-store (concierge-store))))

(define (config-netlayers configuration)
  "Return the 'netlayers' alist of CONFIGURATION, a 'concierge' or
'concierge-store' record."
  (match configuration
    ((? concierge?) (concierge-netlayers configuration))
    ((? concierge-store?) (concierge-store-netlayers configuration))))

(define* (config-file-location program #:key (getenv getenv)
                               (file-exists? file-exists?))
  "Return the name of the configuration file of PROGRAM, 'concierge or
'concierge-store: PROGRAM.scm or, if it does not exist, PROGRAM.w, in
$XDG_CONFIG_HOME/concierge, or in $HOME/.config/concierge when
XDG_CONFIG_HOME is not set.  Return #f if neither exists or HOME is not
set either.

GETENV and FILE-EXISTS? default to the usual Guile procedures.  They
can be used in tests to mock an environment and a file system."
  (define (in-config-home config-home)
    (find file-exists?
          (map (lambda (extension)
                 (string-append config-home "/concierge/"
                                (symbol->string program) extension))
               '(".scm" ".w"))))
  (match (map non-empty (list (getenv "XDG_CONFIG_HOME") (getenv "HOME")))
    (((? string? config-home) _) (in-config-home config-home))
    ((#f (? string? home)) (in-config-home (string-append home "/.config")))
    ((#f #f) #f)))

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
  "Load FILE, the configuration file of PROGRAM, 'concierge or
'concierge-store, and return the record it returns, of the type named
after PROGRAM.  Return the default configuration if FILE is #f.  Let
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
