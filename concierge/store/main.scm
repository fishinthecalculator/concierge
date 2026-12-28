;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2024 Giacomo Leidi <therewasa@fishinthecalculator.me>
;;; Copyright © 2026 SUSE LLC

(define-module (concierge store main)
  #:use-module (config)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins actor-lib common)
  #:use-module (goblins actor-lib joiners)
  #:use-module (goblins actor-lib methods)
  #:use-module (goblins ocapn captp)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins persistence-store bloblin)
  #:use-module ((goblins utils crypto) #:select (strong-random-bytes))
  #:use-module (goblins sleep-strategy lru)
  #:use-module (fibers conditions)
  #:use-module ((ice-9 binary-ports) #:select (put-bytevector))
  #:use-module (ice-9 format)
  #:use-module (ice-9 match)
  #:use-module ((rnrs bytevectors) #:select (string->utf8))
  #:use-module (concierge actors)
  #:use-module (concierge await)
  #:use-module (concierge config-file)
  #:use-module (concierge store intro-server)
  #:use-module (concierge store netlayers)
  #:use-module (concierge unix-domain-socket)
  #:use-module (concierge utils)
  #:export (register-object
            register-store
            ^store-front
            serve-store
            spawn-network-vat
            host-store
            write-sturdyref-file
            main))

(define (register-object mycapn netlayers object swiss-num)
  "Register OBJECT with MYCAPN under SWISS-NUM, a bytevector, and return
a promise for its sturdyrefs, one for each netlayer in NETLAYERS and in
the same order.

MYCAPN looks swiss numbers up independently of the netlayer, so all the
sturdyrefs share the number and differ only in their location.  If
OBJECT is already registered, its sturdyrefs use the number it has.
This is supposed to be called from the vat of MYCAPN."
  (define number
    ($ ($ mycapn 'get-registry) 'register object swiss-num))
  (on (all-of* (map (lambda (netlayer) (<- netlayer 'our-location))
                    netlayers))
      (lambda (locations)
        (map (lambda (location) (make-ocapn-sturdyref location number))
             locations))
      #:promise? #t))

(define (register-store mycapn netlayers store swiss-num)
  "Register STORE with MYCAPN and return a promise for its sturdyrefs,
one for each netlayer in NETLAYERS and in the same order.

SWISS-NUM is a '^cell' that holds the store's swiss number.  If it is
empty, mint a new number and keep it there.  Reusing it on every start
keeps earlier sturdyrefs valid as long as the locations stay the same.
This is supposed to be called from the vat of MYCAPN."
  (define number (or ($ swiss-num) (strong-random-bytes 32)))
  ($ swiss-num number)
  (register-object mycapn netlayers store number))

(define (^store-front _bcom store mycapn netlayers)
  "Construct the front of STORE, a '^secrets-store' in another vat: the
object the admin sturdyref designates.  It is not persisted: each start
spawns a new one, with MYCAPN and NETLAYERS.

Methods:
'get', 'set', 'compare-and-set', 'remove', 'list', 'revoke', and
'grant-labels': Forward to STORE.
'share name label': Ask STORE for the grant for NAME and LABEL, register
it with MYCAPN under the swiss number STORE minted, and return its
sturdyrefs as strings, one for each netlayer in NETLAYERS.  Return #f
if there is no secret named NAME."
  (define (sturdyref-strings grant)
    (match grant
      (#f #f)
      ((swiss-num . object)
       (on (register-object mycapn netlayers object swiss-num)
           (lambda (sturdyrefs)
             (map ocapn-id->string sturdyrefs))
           #:promise? #t))))
  (methods
   ((get name) (<- store 'get name))
   ((set name value) (<- store 'set name value))
   ((compare-and-set name expected value)
    (<- store 'compare-and-set name expected value))
   ((remove name) (<- store 'remove name))
   ((list) (<- store 'list))
   ((share name label)
    (on (<- store 'share name label) sturdyref-strings #:promise? #t))
   ((revoke name label) (<- store 'revoke name label))
   ((grant-labels #:optional name)
    (match name
      (#f (<- store 'grant-labels))
      (_ (<- store 'grant-labels name))))))

(define (serve-store mycapn netlayers store swiss-num)
  "Serve STORE through a new '^store-front' registered with MYCAPN, and
register every grant of STORE again under its swiss number.  Return a
promise for the front's sturdyrefs, one for each netlayer in NETLAYERS
and in the same order, that settles once every grant is registered.

SWISS-NUM is the '^cell' holding the store's swiss number (see
'register-store').  This is supposed to be called from the vat of
MYCAPN."
  (define front (spawn ^store-front store mycapn netlayers))
  (define (register-grant pair)
    (match pair
      ((number . grant)
       (register-object mycapn netlayers grant number))))
  (on (<- store 'grants)
      (lambda (grants)
        (on (all-of* (cons (register-store mycapn netlayers front swiss-num)
                           (map register-grant grants)))
            car
            #:promise? #t))
      #:promise? #t))

(define (spawn-network-vat store)
  "Spawn the network vat, persisted in STORE, or restore it from there.
Return the vat and its roots: a '^cell' for the store's swiss number and
a '^ghash' of netlayer identities."
  (spawn-persistent-vat
   (persistence-env-compose common-env netlayers-env)
   (lambda ()
     (values (spawn ^cell) (spawn ^ghash)))
   store
   #:name 'network))

(define* (host-store network-vat store names
                     #:key swiss-num identities intro-socket
                     (error-port (current-error-port)))
  "Host STORE on the netlayers called NAMES, through a '^store-front'
(see 'serve-store'), and return its sturdyrefs, one for each netlayer
and in the same order.  Call it from outside any vat: it blocks until
the sturdyrefs are ready and every grant is registered again.

SWISS-NUM and IDENTITIES are the roots of NETWORK-VAT.  When NAMES includes
unix-domain-socket, start an intro server listening on the file
INTRO-SOCKET, and report on ERROR-PORT if the netlayer loses it."
  (define netlayers
    (with-vat network-vat
      (map (lambda (name)
             (netlayer-for name identities))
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
      (serve-store (apply spawn-mycapn netlayers)
                   netlayers store swiss-num))))

(define (write-sturdyref-file file sturdyrefs)
  "Replace FILE, atomically, with STURDYREFS, one per line, readable only
by the current user."
  (call-with-atomic-output-file file
    (lambda (port)
      (put-bytevector port
                      (string->utf8
                       (format #f "~{~a~%~}"
                               (map ocapn-id->string sturdyrefs)))))))

(define* (main #:optional cli-state-directory
               #:key max-bloblin-files (netlayers '(iroh))
               (config-file (config-file-location 'concierge-store))
               sturdyref-file
               (output-port (current-output-port)))
  "Host the secrets store on NETLAYERS, a non-empty list of names from
'supported-netlayers', keeping its state in the directory chosen by
'state-directory' from CLI-STATE-DIRECTORY.  Keep at most
MAX-BLOBLIN-FILES state files per vat, or all of them if it is #f.
CONFIG-FILE is the configuration file, or #f for none.  It is read only
when NETLAYERS includes unix-domain-socket, for the intro socket (see
'intro-socket-file').  When STURDYREF-FILE is a file name, also write
the store's sturdyrefs there (see 'write-sturdyref-file').

The secrets live in their own vat with sleepy actors, so idle secrets
stay on disk.  The network vat keeps the store's swiss number and the
netlayers' identities."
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
  (define-values (network-vat swiss-num identities)
    (spawn-network-vat (store-in "network")))
  (define intro-socket
    (and (memq 'unix-domain-socket netlayers)
         (intro-socket-file
          #:config-value (configured-intro-socket
                          (load-config-file 'concierge-store config-file))
          #:fallback-directory directory)))
  (define sturdyrefs
    (host-store network-vat store netlayers
                #:swiss-num swiss-num
                #:identities identities
                #:intro-socket intro-socket))
  (when sturdyref-file
    (write-sturdyref-file sturdyref-file sturdyrefs))
  (for-each
   (lambda (sref)
     (format output-port "Connect to: ~a\n" (ocapn-id->string sref)))
   sturdyrefs)
  (force-output output-port)
  (wait (make-condition)))
