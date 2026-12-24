;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge config)
  #:use-module (config)
  #:use-module (config api)
  #:use-module (config licenses)
  #:use-module (config parser sexp)
  #:use-module (concierge hconfig)
  #:use-module (concierge main)
  #:use-module (concierge utils)
  #:use-module (srfi srfi-1)
  #:use-module (ice-9 match)
  #:export (%configuration
            parse-options))

(define %configuration
  (configuration
   (name 'concierge)
   (synopsis "The root configuration for concierge.")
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
         (example "keycloak"))))
      (synopsis "Configuration for the get sub-command."))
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
         (description "A public key, as printed by 'concierge identity', or an alias from the recipients file, ~/.config/concierge/recipients.scm.  The value is always sealed for this identity and for every recipient of the current value too, so recipients are only ever added."))))
      (arguments
       (list
        (argument
         (name 'secret) (test valid-secret-name?) (handler string-normalize-nfc)
         (example "keycloak"))))
      (synopsis "Configuration for the set sub-command."))
     (configuration
      (name 'remove)
      (wanted '((keywords . (store timeout))))
      (arguments
       (list
        (argument
         (name 'secret) (test string?) (handler string-normalize-nfc)
         (example "keycloak"))))
      (synopsis "Configuration for the remove sub-command."))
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
      (synopsis "Fetch a secret through a read-only grant."))
     (configuration
      (name 'identity)
      (wanted '((keywords . (identity-directory ssh-host-key))))
      (synopsis "Print this identity's public key, to use with --recipient."))
     (configuration
      (name 'list)
      (wanted '((keywords . (store timeout))))
      (synopsis "Configuration for the list sub-command."))))
   (parser sexp-parser)
   (copyright %copyright)
   (version %version)
   (license %license)
   (author %author)))

(define (parse-options options)
  (define command (full-command options))
  (match command
   (("concierge")
    (emit-help options))
   (_
    (main (second command) options))))
