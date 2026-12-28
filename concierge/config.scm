;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <therewasa@fishinthecalculator.me>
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

(define %sturdyref-example
  "ocapn://ee9da4d450d0a4f4428215dd266014804958dbfca7873abbfacaad3b14f48fb2.iroh/s/9h1kFZf3k6sV8ZqXyQ0m8m0d1oJ6c4V0r3sQx8yHn3U?relay=https%3A%2F%2Feuc1-1.relay.n0.iroh.link.%2F")

;; Return the 'secret' argument of a 'secret' verb, normalized to NFC and
;; accepted by VALID?.
(define (secret-argument valid?)
  (argument
   (name 'secret) (test valid?) (handler string-normalize-nfc)
   (synopsis "The name of the secret.")
   (example "db/password")))

;; Return the --label setting of 'secret share' or 'secret revoke',
;; normalized to NFC and accepted by VALID?.
(define (label-setting valid?)
  (setting
   (name 'label)
   (handler string-normalize-nfc)
   ;; guile-config also runs the test on the #f default.
   (test (lambda (value) (or (not value) (valid? value))))
   (example "db1-myapp")
   (default #f)
   (synopsis "The label of the grant.")
   (description "The label of the grant, any non-empty text without control characters such as tabs or newlines, or line or paragraph separators (U+2028, U+2029).  A secret has at most one grant per label.")))

(define %store-command
  (configuration
   (name 'store)
   (wanted '((keywords . (store-file timeout))))
   (synopsis "Commands for the store's administrator.")
   (description "They need the store file, which gives the capability to administer the whole store.")
   (subcommands
    (list
     (configuration
      (name 'list)
      (wanted '((keywords . (store-file timeout))))
      (synopsis "Print the names of all secrets, one per line.")
      (description "Usage: concierge store list [--store-file=FILE].  Exit codes: 0 on success, even if there are no secrets, 1 for an invalid command line, and 2 if the request fails."))
     (configuration
      (name 'grants)
      (wanted '((keywords . (store-file timeout))))
      (synopsis "Print every grant: a secret's name, a tab, and a label.")
      (description "Usage: concierge store grants [--store-file=FILE].  Print one grant per line, the name of its secret, a tab, and its label, sorted by name, then label.  Exit codes: 0 on success, even if there are no grants, 1 for an invalid command line, and 2 if the request fails."))))))

(define %secret-command
  (configuration
   (name 'secret)
   (wanted '((keywords . (store-file timeout identity-directory ssh-host-key))))
   (synopsis "Commands for the owners of secrets.")
   (description "They need the store file and a secret's name.  Only the identities a value is sealed for can open it.")
   (subcommands
    (list
     (configuration
      (name 'get)
      (wanted '((keywords . (store-file timeout identity-directory ssh-host-key))))
      (arguments (list (secret-argument string?)))
      (synopsis "Print the value of a secret.")
      (description "Usage: concierge secret get [--store-file=FILE] SECRET.  Write the exact bytes of SECRET's value to stdout, followed by a newline only on a terminal.  Exit codes: 0 on success, 1 for an invalid command line, 2 if the request fails or this identity cannot open the value, and 3 if there is no secret named SECRET."))
     (configuration
      (name 'set)
      (wanted '((keywords . (store-file timeout identity-directory ssh-host-key))))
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
         (example "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
         (default '())
         (synopsis "Also seal the value for RECIPIENT.  Repeat it to add several.")
         (description "A public key, as printed by 'concierge identity show', or an alias from the recipients file, ~/.config/concierge/recipients.scm.  The value is always sealed for this identity too and, without --exact, for every recipient of the current value, so recipients are only added."))
        (switch
         (name 'exact)
         (test boolean?)
         (default #f)
         (synopsis "Seal only for this identity and the --recipient values.")
         (description "Drop every recipient of the current value that is not given with --recipient.  This identity is always kept, so it cannot lock itself out."))))
      (arguments (list (secret-argument valid-secret-name?)))
      (synopsis "Seal a value and store it as a secret.")
      (description "Usage: concierge secret set [--store-file=FILE] [--file=FILE] [--recipient=RECIPIENT]... [--exact] SECRET.  Read the value from stdin, or from FILE, seal it for this identity, for the recipients of the current value (unless --exact is given), and for every RECIPIENT, and store it as SECRET.  To change the recipients without retyping the value, pipe it from get: concierge secret get SECRET | concierge secret set --recipient=RECIPIENT SECRET.  A value written by someone else between the two requests is then lost.  Exit codes: 0 on success, 1 for an invalid command line, and 2 if the request fails or this identity cannot open the current value."))
     (configuration
      (name 'remove)
      (wanted '((keywords . (store-file timeout))))
      (arguments (list (secret-argument string?)))
      (synopsis "Remove a secret and its grants.")
      (description "Usage: concierge secret remove [--store-file=FILE] SECRET.  Exit codes: 0 on success, 1 for an invalid command line, 2 if the request fails, and 3 if there is no secret named SECRET."))
     (configuration
      (name 'share)
      (wanted '((keywords . (store-file timeout))))
      (keywords (list (label-setting valid-grant-label?)))
      (arguments (list (secret-argument string?)))
      (synopsis "Create a read-only grant for a secret and print its sturdyrefs.")
      (description "Usage: concierge secret share [--store-file=FILE] --label=LABEL SECRET.  Print the sturdyrefs of LABEL's read-only grant for SECRET, one per line and one per netlayer of the store, creating the grant the first time.  Sharing again prints the same sturdyrefs.  A grant only gives the sealed value: to let its holder open it, also seal the secret for the holder's identity with 'concierge secret set --recipient'.  Exit codes: 0 on success, 1 for an invalid command line, 2 if the request fails or no label is given, and 3 if there is no secret named SECRET."))
     (configuration
      (name 'revoke)
      (wanted '((keywords . (store-file timeout))))
      (keywords (list (label-setting valid-grant-label?)))
      (arguments (list (secret-argument string?)))
      (synopsis "Revoke a read-only grant for a secret.")
      (description "Usage: concierge secret revoke [--store-file=FILE] --label=LABEL SECRET.  Revoke LABEL's grant for SECRET.  Its sturdyrefs keep working until the store restarts.  Exit codes: 0 on success, 1 for an invalid command line, 2 if the request fails or no label is given, and 3 if SECRET has no grant labeled LABEL."))
     (configuration
      (name 'grants)
      (wanted '((keywords . (store-file timeout))))
      (arguments (list (secret-argument string?)))
      (synopsis "Print the labels of a secret's grants, one per line.")
      (description "Usage: concierge secret grants [--store-file=FILE] SECRET.  Exit codes: 0 on success, even if there are no grants, 1 for an invalid command line, 2 if the request fails, and 3 if there is no secret named SECRET."))))))

(define %grant-command
  (configuration
   (name 'grant)
   (wanted '((keywords . (timeout identity-directory ssh-host-key))))
   (synopsis "Commands for the holders of read-only grants, such as services.")
   (description "They need the sturdyref of a grant, which only gives the sealed value: grant sturdyrefs can be public.  Opening the value needs an identity it is sealed for.")
   (subcommands
    (list
     (configuration
      (name 'get)
      (wanted '((keywords . (timeout identity-directory ssh-host-key))))
      (keywords
       (list
        (setting
         (name 'output)
         (test (lambda (value) (or (not value) (string? value))))
         (example "/run/concierge/secrets/postgresql")
         (default #f)
         (synopsis "Write the value to FILE instead of stdout.")
         (description "The file to write the exact bytes of the value to.  It is replaced atomically, and missing parent directories are created with mode 755.  If fetching fails, an existing file is left alone.  Without this option, the value is written to stdout."))
        (setting
         (name 'owner)
         ;; Its first letter would clash with --output's.
         (character #f)
         (test (lambda (value) (or (not value) (string? value))))
         (example "postgres")
         (default #f)
         (synopsis "Give the --output file to USER, a name or a user ID.")
         (description "The user owning the file given with --output, as a name or a numeric user ID.  By default, the file belongs to the user running the command."))
        (setting
         (name 'group)
         ;; Long only, like --owner.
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
      (arguments
       (list
        (argument
         (name 'grant)
         (test string?)
         (synopsis "The sturdyref of a read-only grant for one secret.")
         (example %sturdyref-example))))
      (synopsis "Print the value of the secret a read-only grant gives.")
      (description "Usage: concierge grant get [--output=FILE [--owner=USER] [--group=GROUP] [--mode=MODE]] GRANT.  Write the exact bytes of the value to stdout, followed by a newline only on a terminal, or to FILE.  Exit codes: 0 on success, 1 for an invalid command line, and 2 if fetching, opening, or writing the value fails."))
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
         (example (string-append "DB_PASSWORD=" %sturdyref-example))
         (default '())
         (synopsis "Set VARIABLE to the secret GRANT gives access to.  Repeat it for several.")
         (description "VARIABLE, the name of an environment variable, then =, then the sturdyref of a read-only grant.  Each VARIABLE can be given once.  A variable of the same name in concierge's environment is replaced."))))
      (synopsis "Run a program with secrets in its environment.")
      (description "Usage: concierge grant exec --env=VARIABLE=GRANT... -- PROGRAM [ARGUMENT]...  Fetch the secret of every GRANT over one connection per store, open them, and replace concierge with PROGRAM, searched in $PATH unless it has a slash, with each VARIABLE set to its secret.  The values only exist in memory, but PROGRAM's children inherit them, and the owner of PROGRAM's process and root can read them in /proc.  A value with a NUL byte or invalid UTF-8 cannot be put in the environment.  Nothing runs unless every secret is fetched.  The command does not return on success.  Exit codes: 1 for an invalid command line, and 2 if a secret cannot be fetched, opened, or put in the environment, or PROGRAM cannot be run."))))))

(define %identity-command
  (configuration
   (name 'identity)
   (wanted '((keywords . (identity-directory ssh-host-key))))
   (synopsis "Commands for this machine's identity, which need no store.")
   (description "An identity is the key pair values are sealed for.  Losing its directory loses every secret sealed only for it.")
   (subcommands
    (list
     (configuration
      (name 'show)
      (wanted '((keywords . (identity-directory ssh-host-key))))
      (synopsis "Print this identity's public key, to use with --recipient.")
      (description "Usage: concierge identity show.  Create the identity if it does not exist yet.  Exit codes: 0 on success, 1 for an invalid command line, and 2 if the identity cannot be loaded."))))))

(define %configuration
  (configuration
   (name 'concierge)
   (synopsis "Keep secrets sealed in a concierge store and hand them to services.")
   (description "Usage: concierge NOUN VERB [OPTION]... [ARGUMENT].  Each noun needs one capability: 'store' the store file, 'secret' the store file and a secret's name, 'grant' the sturdyref of a read-only grant, and 'identity' nothing.  Run 'concierge NOUN --help' for its verbs.  Every command exits with 0 on success, 1 for an invalid command line, 2 if it fails, and 3 if the secret or grant it was given does not exist.")
   (keywords
    (list
     (setting
      (name 'store-file)
      ;; -s is --ssh-host-key's.
      (character #f)
      ;; An empty --store-file counts as none.
      (handler (match-lambda
                 ("" #f)
                 (value value)))
      ;; guile-config also runs the test on the #f default.
      (test (lambda (value) (or (not value) (string? value))))
      (example "/var/lib/concierge/admin.sturdyref")
      (default #f)
      (synopsis "Read the store's sturdyrefs from FILE.")
      (description "The file holding the sturdyrefs of the store, one per line, such as the file the daemon writes with --sturdyref-file.  They give the capability to administer the store, so they are never taken from the command line.  The default is $CONCIERGE_STORE_FILE, then the store-file of the configuration file.  With several sturdyrefs, the configuration file's preferred-netlayers picks one."))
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
    (list %store-command %secret-command %grant-command %identity-command))
   (parser sexp-parser)
   (copyright %copyright)
   (version %version)
   (license %license)
   (author %author)))

(define (split-exec-command args)
  "Return two values: ARGS, a command line, and the list of the program
and arguments for 'grant exec'.  If the command is \"grant exec\", ARGS
is cut at its first \"--\" and the list is what follows it:
guile-config would drop those surplus arguments.  Otherwise, ARGS is
returned whole with the empty list."
  (match args
    ((program "grant" "exec" . rest)
     (receive (options command)
         (break (lambda (arg) (string=? arg "--")) rest)
       (values (cons* program "grant" "exec" options)
               (match command
                 (() '())
                 ((_separator . command) command)))))
    (_ (values args '()))))

(define* (parse-options options #:key (command '()))
  "Run the command selected by OPTIONS, a command line parsed by
guile-config, or print the help of the root or of a noun given without
a verb.  COMMAND is the program and arguments for 'grant exec' (see
'split-exec-command').  Return the exit code."
  (match (full-command options)
    (("concierge" noun verb)
     (main noun verb options #:command command))
    (_
     (emit-help options)
     0)))
