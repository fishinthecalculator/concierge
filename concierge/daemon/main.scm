;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge daemon main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins ocapn netlayer libp2p)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins persistence-store bloblin)
  #:use-module (goblins sleep-strategy lru)
  #:use-module (fibers conditions)
  #:use-module (concierge actors)
  #:use-module (concierge utils)
  #:export (state-directory
            main))

(define env
  (persistence-env-compose
   secrets-env
   captp-env libp2p-netlayer-env))

(define (non-empty-getenv name)
  "Return the value of the environment variable NAME, or #f if it is
unset or empty."
  (let ((value (getenv name)))
    (and value (not (string-null? value)) value)))

(define* (state-directory #:optional cli-value)
  "Return the directory where the daemon keeps its state.

Use the first non-empty value among CLI-VALUE, the
CONCIERGE_STATE_DIRECTORY environment variable, and
$XDG_STATE_HOME/concierge.  Fall back to $HOME/.local/state/concierge,
and raise an error if HOME is not set either."
  (define (in-state-home state-home)
    (string-append state-home "/concierge"))
  (cond ((and cli-value (not (string-null? cli-value))) cli-value)
        ((non-empty-getenv "CONCIERGE_STATE_DIRECTORY"))
        ((non-empty-getenv "XDG_STATE_HOME") => in-state-home)
        ((non-empty-getenv "HOME")
         => (lambda (home)
              (in-state-home (string-append home "/.local/state"))))
        (else
         (error "Cannot find a state directory: set --state-directory, \
CONCIERGE_STATE_DIRECTORY, XDG_STATE_HOME, or HOME."))))

(define* (main #:optional cli-state-directory
               #:key max-bloblin-files)
  "Host the secrets store, keeping its state in the directory chosen by
'state-directory' from CLI-STATE-DIRECTORY.  Keep at most
MAX-BLOBLIN-FILES state files per vat, or all of them if it is #f.

The secrets live in their own vat with sleepy actors, so idle secrets
stay on disk.  The netlayer, mycapn, and sturdyref actor live in a
second vat without a sleep strategy: the libp2p netlayer keeps its
sockets outside its portrait, so waking it up would register it with
the libp2p daemon again and break connections."
  (define directory (state-directory cli-state-directory))
  (define (store-in name)
    (make-bloblin-store (string-append directory "/" name)
                        #:max-bloblin-files max-bloblin-files))
  (mkdir-p directory)
  ;; Lets each vat persist and restore its refrs to the other vat.  It
  ;; is not persisted, and we drop it once both vats are up.
  (define registry
    (with-vat (spawn-vat #:name 'persistence-registry)
      (spawn ^persistence-registry)))
  (define-values (secrets-vat store)
    (spawn-persistent-vat
     secrets-env
     (lambda ()
       (spawn ^secrets-store))
     (store-in "secrets")
     #:name 'secrets
     #:persistence-registry registry
     #:sleep-strategy (sleep:lru)))
  (define-values (network-vat store-sref)
    (spawn-persistent-vat
     env
     (lambda ()
       (define libp2p-netlayer
         (spawn ^libp2p-netlayer))
       (define libp2p-mycapn
         (spawn-mycapn libp2p-netlayer))
       (spawn ^secrets-store-sref libp2p-mycapn libp2p-netlayer store))
     (store-in "network")
     #:name 'network
     #:persistence-registry registry))
  (set! registry #f)

  (with-vat network-vat
    (on (<- store-sref)
        (lambda (sref)
          (format #t "Connect to: ~a\n" (ocapn-id->string sref)))))
  (wait (make-condition)))
