;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge config)
  #:use-module (config)
  #:use-module (config api)
  #:use-module (config licenses)
  #:use-module (config parser sexp)
  #:use-module (concierge hconfig)
  #:use-module ((concierge client) #:select (%default-timeout))
  #:use-module (concierge main)
  #:use-module ((concierge cli exec) #:select (valid-environment-variable-name?))
  #:use-module (concierge utils)
  #:use-module (srfi srfi-1)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:export (%configuration
            split-exec-command
            parse-options))

;; Return TEXT, a --env value, as a pair of the variable's name and the
;; grant's sturdyref, split at the first "=": a name has none, but a
;; sturdyref can.  Return TEXT itself if it has no "=".
(define (env-option->pair text)
  (match (string-index text #\=)
    (#f text)
    (index (cons (substring text 0 index) (substring text (1+ index))))))

;; Return #t if ENV, the handled --env values, is a list of pairs of a
;; valid variable name and a non-empty sturdyref, with no name twice.
(define (valid-env-options? env)
  (define (valid-pair? value)
    (match value
      (((? valid-environment-variable-name?) . (? string? grant))
       (not (string-null? grant)))
      (_ #f)))
  (and (list? env)
       (every valid-pair? env)
       (= (length env) (length (delete-duplicates (map car env))))))

(define %configuration
  (configuration
   (name 'concierge)
   (synopsis "The root configuration for concierge.")
   (description "Every subcommand exits with 0 on success, 1 for an invalid command line, 2 if it fails, and 3 if the secret or grant it was given does not exist.")
   (keywords
    (list
     (setting
      (name 'store)
      ;; An empty --store counts as no store at all.
      (handler (match-lambda
                 ("" #f)
                 (value value)))
      ;; guile-config also runs the test on the #f default.
      (test (lambda (value) (or (not value) (string? value))))
      (example "ocapn://ee9da4d450d0a4f4428215dd266014804958dbfca7873abbfacaad3b14f48fb2.iroh/s/0Gw1T0I4y5_kp5UxnGL1I6i82apOOMNctA4Xobo1dj8?relay=https%3A%2F%2Feuc1-1.relay.n0.iroh.link.%2F")
      (default #f)
      (synopsis "The sturdyref of the secrets store.")
      (description "The sturdyref of the secrets store, as an OCapN URL."))
     (setting
      (name 'timeout)
      (handler (lambda (value)
                 (or (string->number value) value)))
      (test (lambda (value)
              (and (real? value) (positive? value) (finite? value))))
      (example "60")
      (default %default-timeout)
      (synopsis "Seconds to wait for the store.")
      (description "How many seconds to wait for the connection to the store and the answer to the request, together, before giving up."))
     (setting
      (name 'identity-directory)
      (test (lambda (value) (or (not value) (string? value))))
      (example "/var/lib/concierge/identity")
      (default #f)
      (synopsis "Use the identity kept in DIRECTORY.")
      (description "The directory holding the identity to seal and unseal with, created on first use.  The default is $XDG_DATA_HOME/concierge/identity.  Cannot be combined with --ssh-host-key."))
     (setting
      (name 'ssh-host-key)
      (test (lambda (value) (or (not value) (string? value))))
      (example "/etc/ssh/ssh_host_ed25519_key")
      (default #f)
      (synopsis "Use the identity derived from an SSH key.")
      (description "An unencrypted ed25519 SSH private key, such as a host key, to derive the identity from, as ssh-to-age does.  Cannot be combined with --identity-directory."))))
   (subcommands
    (list
     (configuration
      (name 'get)
      (wanted '((keywords . (store timeout identity-directory ssh-host-key))))
      (arguments
       (list
        (argument
         (name 'secret) (test string?) (handler string-normalize-nfc)
         (synopsis "The name of the secret.")
         (example "keycloak"))))
      (synopsis "Print the value of a secret.")
      (description "Usage: concierge get --store=STORE SECRET.  Write the exact bytes of SECRET's value to stdout, followed by a newline only on a terminal.  Exit codes: 0 on success, 1 for an invalid command line, 2 if the request fails or this identity cannot open the value, and 3 if there is no secret named SECRET."))
     (configuration
      (name 'set)
      (wanted '((keywords . (store timeout identity-directory ssh-host-key))))
      (keywords
       (list
        (setting
         (name 'file)
         (test (lambda (value) (or (not value) (string? value))))
         (example "/path/to/keycloak-secret")
         (default #f)
         (synopsis "Read the value from FILE instead of stdin.")
         (description "The file holding the value of the secret.  Its bytes are stored exactly, including any trailing newline.  Without this option, the value is read from stdin."))
        (setting
         (name 'recipient)
         (merge-strategy cons)
         (handler (lambda (value)
                    (map string-normalize-nfc
                         (if (list? value) value (list value)))))
         (test (lambda (value)
                 (and (list? value) (every string? value))))
         (example "cpk:pCc1mZueU-xqLYbEpgum7EgSpU3o-VIsHkqEt4-BHTY")
         (default '())
         (synopsis "Also seal the value for RECIPIENT.  Repeat it to add several.")
         (description "A public key, as printed by 'concierge identity', or an alias from the recipients file, ~/.config/concierge/recipients.scm.  The value is always sealed for this identity too and, without --exact, for every recipient of the current value, so recipients are only added."))
        (switch
         (name 'exact)
         (test boolean?)
         (default #f)
         (synopsis "Seal only for this identity and the --recipient values.")
         (description "Drop every recipient of the current value that is not given with --recipient.  This identity is always kept, so it cannot lock itself out."))))
      (arguments
       (list
        (argument
         (name 'secret) (test valid-secret-name?) (handler string-normalize-nfc)
         (synopsis "The name of the secret.")
         (example "keycloak"))))
      (synopsis "Seal a value and store it as a secret.")
      (description "Usage: concierge set --store=STORE [--file=FILE] [--recipient=RECIPIENT]... [--exact] SECRET.  Read the value from stdin, or from FILE, seal it for this identity, for the recipients of the current value (unless --exact is given), and for every RECIPIENT, and store it as SECRET.  To change the recipients without retyping the value, pipe it from get: concierge get --store=STORE SECRET | concierge set --store=STORE --recipient=RECIPIENT SECRET.  A value written by someone else between the two requests is then lost.  Exit codes: 0 on success, 1 for an invalid command line, and 2 if the request fails or this identity cannot open the current value."))
     (configuration
      (name 'remove)
      (wanted '((keywords . (store timeout))))
      (arguments
       (list
        (argument
         (name 'secret) (test string?) (handler string-normalize-nfc)
         (synopsis "The name of the secret.")
         (example "keycloak"))))
      (synopsis "Remove a secret and its grants.")
      (description "Usage: concierge remove --store=STORE SECRET.  Exit codes: 0 on success, 1 for an invalid command line, 2 if the request fails, and 3 if there is no secret named SECRET."))
     (configuration
      (name 'grant)
      (wanted '((keywords . (store timeout))))
      (arguments
       (list
        (argument
         (name 'secret) (test string?) (handler string-normalize-nfc)
         (synopsis "First argument: the name of the secret.")
         (example "db/password"))
        (argument
         (name 'label) (test valid-grant-label?)
         (handler string-normalize-nfc)
         (synopsis "Second argument: the label of the grant.")
         (example "db1-myapp"))))
      (synopsis "Print the sturdyrefs of a read-only grant for a secret.")
      (description "Usage: concierge grant --store=STORE SECRET LABEL.  Print the sturdyrefs of LABEL's read-only grant for SECRET, one per line and one per netlayer of the store, creating the grant the first time.  Asking again prints the same sturdyrefs.  Exit codes: 0 on success, 1 for an invalid command line, 2 if the request fails, and 3 if there is no secret named SECRET."))
     (configuration
      (name 'drop-grant)
      (wanted '((keywords . (store timeout))))
      (arguments
       (list
        (argument
         (name 'secret) (test string?) (handler string-normalize-nfc)
         (synopsis "First argument: the name of the secret.")
         (example "db/password"))
        (argument
         (name 'label) (test string?) (handler string-normalize-nfc)
         (synopsis "Second argument: the label of the grant.")
         (example "db1-myapp"))))
      (synopsis "Drop a read-only grant for a secret.")
      (description "Usage: concierge drop-grant --store=STORE SECRET LABEL.  Drop LABEL's grant for SECRET.  Its sturdyrefs keep working until the store restarts.  Exit codes: 0 on success, 1 for an invalid command line, 2 if the request fails, and 3 if SECRET has no grant labeled LABEL."))
     (configuration
      (name 'fetch)
      (wanted '((keywords . (timeout identity-directory ssh-host-key))))
      (keywords
       (list
        (setting
         (name 'grant)
         ;; An empty --grant counts as no grant at all.
         (handler (match-lambda
                    ("" #f)
                    (value value)))
         (test (lambda (value) (or (not value) (string? value))))
         (example "ocapn://ee9da4d450d0a4f4428215dd266014804958dbfca7873abbfacaad3b14f48fb2.iroh/s/9h1kFZf3k6sV8ZqXyQ0m8m0d1oJ6c4V0r3sQx8yHn3U?relay=https%3A%2F%2Feuc1-1.relay.n0.iroh.link.%2F")
         (default #f)
         (synopsis "The sturdyref of a read-only grant for one secret.")
         (description "The sturdyref of a read-only grant for one secret, as an OCapN URL."))
        (setting
         (name 'output)
         (test (lambda (value) (or (not value) (string? value))))
         (example "/run/concierge/secrets/postgresql")
         (default #f)
         (synopsis "Write the value to FILE instead of stdout.")
         (description "The file to write the exact bytes of the value to.  It is replaced atomically, and missing parent directories are created with mode 755.  If fetching fails, an existing file is left alone.  Without this option, the value is written to stdout."))
        (setting
         (name 'owner)
         ;; Its first letter would clash with --output's or --grant's.
         (character #f)
         (test (lambda (value) (or (not value) (string? value))))
         (example "postgres")
         (default #f)
         (synopsis "Give the --output file to USER, a name or a user ID.")
         (description "The user owning the file given with --output, as a name or a numeric user ID.  By default, the file belongs to the user running the command."))
        (setting
         (name 'group)
         ;; Its first letter would clash with --output's or --grant's.
         (character #f)
         (test (lambda (value) (or (not value) (string? value))))
         (example "postgres")
         (default #f)
         (synopsis "Give the --output file to GROUP, a name or a group ID.")
         (description "The group of the file given with --output, as a name or a numeric group ID.  By default, the file gets the primary group of the user running the command."))
        (setting
         (name 'mode)
         ;; Only octal digits: string->number would honor a radix prefix
         ;; such as #x.
         (handler (lambda (value)
                    (if (and (not (string-null? value))
                             (string-every (string->char-set "01234567")
                                           value))
                        (string->number value 8)
                        value)))
         (test (lambda (value)
                 (or (not value)
                     (and (exact-integer? value) (<= 0 value #o777)))))
         (example "440")
         (default #f)
         (synopsis "Give the --output file the octal permissions MODE.")
         (description "The permissions of the file given with --output, in octal, from 0 to 777.  The default is 600."))))
      (synopsis "Fetch a secret through a read-only grant.")
      (description "Usage: concierge fetch --grant=GRANT [--output=FILE [--owner=USER] [--group=GROUP] [--mode=MODE]].  Exit codes: 0 on success, 1 for an invalid command line, and 2 if fetching, opening, or writing the value fails."))
     (configuration
      (name 'exec)
      (wanted '((keywords . (timeout identity-directory ssh-host-key))))
      (keywords
       (list
        (setting
         (name 'env)
         (merge-strategy cons)
         (handler (lambda (value)
                    (map env-option->pair
                         (if (list? value) value (list value)))))
         (test valid-env-options?)
         (example "DB_PASSWORD=ocapn://ee9da4d450d0a4f4428215dd266014804958dbfca7873abbfacaad3b14f48fb2.iroh/s/9h1kFZf3k6sV8ZqXyQ0m8m0d1oJ6c4V0r3sQx8yHn3U?relay=https%3A%2F%2Feuc1-1.relay.n0.iroh.link.%2F")
         (default '())
         (synopsis "Set VARIABLE to the secret GRANT gives access to.  Repeat it for several.")
         (description "VARIABLE, the name of an environment variable, then =, then the sturdyref of a read-only grant.  Each VARIABLE can be given once.  A variable of the same name in concierge's environment is replaced."))))
      (synopsis "Run a program with secrets in its environment.")
      (description "Usage: concierge exec --env=VARIABLE=GRANT... -- PROGRAM [ARGUMENT]...  Fetch the secret of every GRANT over one connection per store, open them, and replace concierge with PROGRAM, searched in $PATH unless it has a slash, with each VARIABLE set to its secret.  The values only exist in memory, but PROGRAM's children inherit them, and the owner of PROGRAM's process and root can read them in /proc.  A value with a NUL byte or invalid UTF-8 cannot be put in the environment.  Nothing runs unless every secret is fetched.  The command does not return on success.  Exit codes: 1 for an invalid command line, and 2 if a secret cannot be fetched, opened, or put in the environment, or PROGRAM cannot be run."))
     (configuration
      (name 'identity)
      (wanted '((keywords . (identity-directory ssh-host-key))))
      (synopsis "Print this identity's public key, to use with --recipient.")
      (description "Usage: concierge identity.  Exit codes: 0 on success, 1 for an invalid command line, and 2 if the identity cannot be loaded."))
     (configuration
      (name 'list)
      (wanted '((keywords . (store timeout))))
      (synopsis "Print the names of all secrets, one per line.")
      (description "Usage: concierge list --store=STORE.  Exit codes: 0 on success, even if there are no secrets, 1 for an invalid command line, and 2 if the request fails."))))
   (parser sexp-parser)
   (copyright %copyright)
   (version %version)
   (license %license)
   (author %author)))

(define (split-exec-command args)
  "Return two values: ARGS, a command line, and the list of the program
and arguments for 'exec'.  If the subcommand is \"exec\", ARGS is cut
at its first \"--\" and the list is what follows it: guile-config
would drop those surplus arguments.  Otherwise, ARGS is returned whole
with the empty list."
  (match args
    ((program "exec" . rest)
     (receive (options command)
         (break (lambda (arg) (string=? arg "--")) rest)
       (values (cons* program "exec" options)
               (match command
                 (() '())
                 ((_separator . command) command)))))
    (_ (values args '()))))

(define* (parse-options options #:key (command '()))
  "Run the subcommand selected by OPTIONS, a command line parsed by
guile-config, or print the help if there is none.  COMMAND is the program and arguments for
'exec' (see 'split-exec-command').  Return the exit code."
  (define full (full-command options))
  (match full
   (("concierge")
    (emit-help options))
   (_
    (main (second full) options #:command command))))
