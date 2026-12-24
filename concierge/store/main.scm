;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <goodoldpaul@autistici.org>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge store main)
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
  #:use-module (ice-9 match)
  #:use-module (concierge actors)
  #:use-module (concierge await)
  #:use-module (concierge config-file)
  #:use-module (concierge store intro-server)
  #:use-module (concierge store netlayers)
  #:use-module (concierge unix-domain-socket)
  #:use-module (concierge utils)
  #:export (register-store
            spawn-network-vat
            host-store
            main))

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

(define (spawn-network-vat store)
  "Spawn the network vat, persisted in STORE, or restore it from there.
Return the vat and its roots: a '^cell' for the libp2p netlayer, a
'^cell' for the store's swiss number, and a '^ghash' of netlayer
identities."
  (spawn-persistent-vat
   (persistence-env-compose common-env netlayers-env)
   (lambda ()
     (values (spawn ^cell) (spawn ^cell) (spawn ^ghash)))
   store
   #:name 'network))

(define* (host-store network-vat store names
                     #:key libp2p-netlayer swiss-num identities intro-socket
                     (error-port (current-error-port)))
  "Host STORE on the netlayers called NAMES and return its sturdyrefs,
one for each netlayer and in the same order.  Call it from outside any
vat: it blocks until the sturdyrefs are ready.

LIBP2P-NETLAYER, SWISS-NUM, and IDENTITIES are the roots of
NETWORK-VAT.  When NAMES includes
unix-domain-socket, start an intro server listening on the file
INTRO-SOCKET, and report on ERROR-PORT if the netlayer loses it."
  (define netlayers
    (with-vat network-vat
      (map (lambda (name)
             (netlayer-for name libp2p-netlayer identities))
           names)))
  (match (assq 'unix-domain-socket (map cons names netlayers))
    (#f #t)
    ((_ . netlayer)
     (serve-introductions network-vat netlayer
                          (with-vat network-vat
                            (identity-key identities
                                          'unix-domain-socket-intro-server))
                          intro-socket
                          #:error-port error-port)))
  (await-promise network-vat
    (lambda ()
      (register-store (apply spawn-mycapn netlayers)
                      netlayers store swiss-num))))

(define* (main #:optional cli-state-directory
               #:key max-bloblin-files (netlayers '(libp2p))
               (config-file (config-file-location 'concierge-store))
               (output-port (current-output-port)))
  "Host the secrets store on NETLAYERS, a non-empty list of names from
'supported-netlayers', keeping its state in the directory chosen by
'state-directory' from CLI-STATE-DIRECTORY.  Keep at most
MAX-BLOBLIN-FILES state files per vat, or all of them if it is #f.
CONFIG-FILE is the configuration file, or #f for none.  It is read only
when NETLAYERS includes unix-domain-socket, for the intro socket (see
'intro-socket-file').

The secrets live in their own vat with sleepy actors, so idle secrets
stay on disk.  The network vat keeps the store's swiss number, the
netlayers' identities, and the libp2p netlayer."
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
  (define-values (network-vat libp2p-netlayer swiss-num identities)
    (spawn-network-vat (store-in "network")))
  (define intro-socket
    (and (memq 'unix-domain-socket netlayers)
         (intro-socket-file
          #:config-value (configured-intro-socket
                          (load-config-file 'concierge-store config-file))
          #:fallback-directory directory)))
  (for-each
   (lambda (sref)
     (format output-port "Connect to: ~a\n" (ocapn-id->string sref)))
   (host-store network-vat store netlayers
               #:libp2p-netlayer libp2p-netlayer
               #:swiss-num swiss-num
               #:identities identities
               #:intro-socket intro-socket))
  (force-output output-port)
  (wait (make-condition)))
