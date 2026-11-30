;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge daemon main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins actor-lib common)
  #:use-module (goblins actor-lib joiners)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins persistence-store bloblin)
  #:use-module (goblins sleep-strategy lru)
  #:use-module (fibers conditions)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (concierge actors)
  #:use-module (concierge daemon netlayers)
  #:use-module (concierge errors)
  #:use-module (concierge utils)
  #:export (&state-directory-error
            state-directory-error?
            register-store
            state-directory
            main))

;; Raised when no state directory is configured.
(define-exception-type &state-directory-error &concierge-error
  make-state-directory-error
  state-directory-error?)

(define (state-directory-error)
  (make-exception
   (make-state-directory-error)
   (make-exception-with-message
    "Cannot find a state directory: set --state-directory, \
CONCIERGE_STATE_DIRECTORY, XDG_STATE_HOME, or HOME.")))

(define (register-store mycapn netlayers store swiss-num)
  "Register STORE with MYCAPN and return a promise for its sturdyrefs,
one for each netlayer in NETLAYERS and in the same order.

SWISS-NUM is a '^cell' that holds the store's swiss number.  If it is
empty, mint a new number and keep it there.  MYCAPN looks swiss
numbers up independently of the netlayer, so all the sturdyrefs share
the number and differ only in their location.  Reusing it on every
start keeps earlier sturdyrefs valid as long as the locations stay the
same.  This is supposed to be called from the vat of MYCAPN."
  (define number
    ($ ($ mycapn 'get-registry) 'register store ($ swiss-num)))
  ($ swiss-num number)
  (on (all-of* (map (lambda (netlayer) (<- netlayer 'our-location))
                    netlayers))
      (lambda (locations)
        (map (lambda (location) (make-ocapn-sturdyref location number))
             locations))
      #:promise? #t))

(define* (state-directory #:optional cli-value #:key (getenv getenv))
  "Return the directory where the daemon keeps its state.

Use the first non-empty value among CLI-VALUE, the
CONCIERGE_STATE_DIRECTORY environment variable, and
$XDG_STATE_HOME/concierge.  Fall back to $HOME/.local/state/concierge,
and raise a '&state-directory-error' if HOME is not set either.

GETENV is a procedure that defaults to the usual Guile behavior. It can be
used in tests to mock an environment."
  (define (non-empty value)
    (and value (not (string-null? value)) value))
  (define (in-state-home state-home)
    (string-append state-home "/concierge"))
  (match (map non-empty
              (list cli-value
                    (getenv "CONCIERGE_STATE_DIRECTORY")
                    (getenv "XDG_STATE_HOME")
                    (getenv "HOME")))
    (((? string? directory) _ _ _) directory)
    ((#f (? string? directory) _ _) directory)
    ((#f #f (? string? state-home) _) (in-state-home state-home))
    ((#f #f #f (? string? home))
     (in-state-home (string-append home "/.local/state")))
    ((#f #f #f #f) (raise-exception (state-directory-error)))))

(define* (main #:optional cli-state-directory
               #:key max-bloblin-files (netlayers '(libp2p))
               (output-port (current-output-port)))
  "Host the secrets store on NETLAYERS, a non-empty list of names from
'supported-netlayers', keeping its state in the directory chosen by
'state-directory' from CLI-STATE-DIRECTORY.  Keep at most
MAX-BLOBLIN-FILES state files per vat, or all of them if it is #f.

The secrets live in their own vat with sleepy actors, so idle secrets
stay on disk.  The network vat keeps the store's swiss number and the
libp2p netlayer."
  (define directory (state-directory cli-state-directory))
  (define (store-in name)
    (make-bloblin-store (string-append directory "/" name)
                        #:max-bloblin-files max-bloblin-files))
  (mkdir-p directory)
  (define-values (secrets-vat store)
    (spawn-persistent-vat
     secrets-env
     (lambda ()
       (spawn ^secrets-store))
     (store-in "secrets")
     #:name 'secrets
     #:sleep-strategy (sleep:lru)))
  (define-values (network-vat libp2p-netlayer swiss-num)
    (spawn-persistent-vat
     (persistence-env-compose common-env netlayers-env)
     (lambda ()
       (values (spawn ^cell) (spawn ^cell)))
     (store-in "network")
     #:name 'network))

  (with-vat network-vat
    (define hosted-netlayers
      (map (lambda (name)
             (netlayer-for name libp2p-netlayer))
           netlayers))
    (define mycapn (apply spawn-mycapn hosted-netlayers))
    (on (register-store mycapn hosted-netlayers store swiss-num)
        (lambda (srefs)
          (for-each
           (lambda (sref)
             (format output-port "Connect to: ~a\n" (ocapn-id->string sref)))
           srefs)
          (force-output output-port))))
  (wait (make-condition)))
