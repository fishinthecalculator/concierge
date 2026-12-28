;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <therewasa@fishinthecalculator.me>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge store config)
  #:use-module (config)
  #:use-module (config api)
  #:use-module (config licenses)
  #:use-module (config parser sexp)
  #:use-module (ice-9 format)
  #:use-module (ice-9 match)
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-26)
  #:use-module (concierge config-file)
  #:use-module (concierge hconfig)
  #:use-module (concierge store netlayers)
  #:use-module (concierge store main)
  #:use-module ((concierge utils) #:select (non-empty))
  #:export (%configuration
            parse-options))

(define %configuration
  (configuration
   (name 'concierge-store)
   (synopsis "The root configuration for concierge-store.")
   (subcommands
    (list
     (configuration
      (name 'host)
      (keywords
       (list
        (setting
         (name 'state-directory)
         (handler identity)
         (test (lambda (value) (or (not value) (string? value))))
         (example "/var/lib/concierge")
         (default #f)
         (synopsis "The directory where the daemon keeps its state.")
         (description "The directory where the daemon persists its secrets.
It overrides the CONCIERGE_STATE_DIRECTORY environment variable.  The
default is $XDG_STATE_HOME/concierge, or ~/.local/state/concierge when
XDG_STATE_HOME is not set."))
        (setting
         (name 'max-bloblin-files)
         ;; Keep unparsable input as a string so that the test rejects it.
         (handler (lambda (value) (or (string->number value) value)))
         (test (lambda (value)
                 (or (not value)
                     (and (exact-integer? value) (positive? value)))))
         (example "3")
         (default #f)
         (synopsis "How many state files to keep.")
         (description "The maximum number of Bloblin files to keep in the state
directory.  Older files are deleted.  Removed secrets stay readable in
old files until they are deleted, so a small number limits how long
they linger on disk.  The default is to keep every file."))
        (setting
         (name 'netlayer)
         (merge-strategy cons)
         (handler (lambda (value)
                    (delete-duplicates
                     (map string->symbol
                          (if (list? value) value (list value))))))
         (test (lambda (value)
                 (and (pair? value)
                      (every (cut memq <> supported-netlayers) value))))
         (example "iroh")
         (default '(iroh))
         (synopsis "A netlayer to host the store on.  Repeat it to use several.")
         (description (string-append
                       "An OCapN netlayer clients can use to reach the store.
Repeat the option to host the store on several netlayers at once.
Supported netlayers: "
                       (string-join (map symbol->string supported-netlayers)
                                    ", ")
                       ".  The default is iroh.")))
        (setting
         (name 'sturdyref-file)
         (handler non-empty)
         (test (lambda (value) (or (not value) (string? value))))
         (example "/var/lib/concierge/admin.sturdyref")
         (default #f)
         (synopsis "Also write the store's sturdyrefs to this file.")
         (description "A file where the daemon writes the store's sturdyrefs, one
per line and in the order of the --netlayer options, once they are
ready.  The file is replaced atomically and only the daemon's user can
read it: anyone with a sturdyref controls every secret."))
        (setting
         (name 'config-file)
         (handler non-empty)
         (test (lambda (value) (or (not value) (string? value))))
         (example "/etc/concierge/concierge-store.scm")
         (default #f)
         (synopsis "The configuration file to use.")
         (description "The configuration file to read instead of
concierge-store.scm or concierge-store.w in $XDG_CONFIG_HOME/concierge
(~/.config/concierge when XDG_CONFIG_HOME is not set).  The daemon reads
it only when it uses the unix-domain-socket netlayer."))
        (switch
         (name 'list-netlayers)
         (test boolean?)
         (default #f)
         (synopsis "List the values --netlayer accepts, one per line, and exit."))))
      (synopsis "Configuration for the host sub-command."))))
   (parser sexp-parser)
   (copyright %copyright)
   (version %version)
   (license %license)
   (author %author)))

(define (parse-options options)
  (match (full-command options)
   (("concierge-store")
    (emit-help options))
   (("concierge-store" "host")
    (if (option-ref options 'list-netlayers)
        (list-netlayers)
        (main (option-ref options 'state-directory)
              #:max-bloblin-files (option-ref options 'max-bloblin-files)
              #:netlayers (option-ref options 'netlayer)
              #:config-file (or (option-ref options 'config-file)
                                (config-file-location 'concierge-store))
              #:sturdyref-file (option-ref options 'sturdyref-file))))))

(define* (list-netlayers #:optional (port (current-output-port)))
  "Print the names of the supported netlayers on PORT, one per line, and
return 0, the exit code."
  (format port "~{~a~%~}" supported-netlayers)
  0)
