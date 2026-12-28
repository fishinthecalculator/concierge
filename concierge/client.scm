;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge client)
  #:use-module (goblins)
  #:use-module (goblins actor-lib cell)
  #:use-module (goblins actor-lib methods)
  #:use-module ((goblins actor-lib timers) #:select ((timeout . timeout-vow)))
  #:use-module (goblins ocapn captp)
  #:use-module ((goblins ocapn captp-types) #:select (captp-session-severed?))
  #:use-module (goblins ocapn ids)
  #:use-module (goblins ocapn netlayer unix-domain-socket)
  #:use-module ((iroh) #:select (generate-secret-key))
  #:use-module ((goblins-crypto-sealers) #:select (crypto-unseal-error?))
  #:use-module (concierge await)
  #:use-module (concierge client errors)
  #:use-module (concierge config-file)
  #:use-module (concierge identity)
  #:use-module (concierge netlayer iroh)
  #:use-module (concierge recipients)
  #:use-module (concierge unix-domain-socket)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module ((rnrs bytevectors) #:select (bytevector?))
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-9)
  #:export (%default-timeout
            %client-transports
            sturdyref-transport
            spawn-connection
            enliven-all
            unless-severed
            envelope
            envelope-value
            envelope-recipients
            unseal-value
            read-grant
            ^grant-reader
            open-grant
            grant?
            grant-value))

;;; Commentary:
;;;
;;; The client side of concierge, for programs that use its capabilities
;;; directly.  A program holding the sturdyref of a read-only grant reads
;;; the secret with a '^grant-reader' (from Goblins code) or with
;;; 'open-grant' and 'grant-value' (from plain Guile code).  Each read
;;; asks the store again, so it sees the latest value, and a reader opens
;;; a new connection when the store went away, for example because the
;;; daemon restarted.  The values only exist in the program's memory.
;;;
;;; The concierge command line is built on this module.
;;;
;;; Code:

;; How many seconds the client waits, by default, for the connection to
;; the store and the answer to its request, together.
(define %default-timeout 60)

(define (sturdyref-transport sturdyref)
  "Return the transport of STURDYREF, such as 'iroh."
  (ocapn-peer-transport (ocapn-sturdyref-peer sturdyref)))

;; Return a thunk that spawns, in the vat it is called from, a new
;; ^iroh-netlayer with a new identity.  The client only dials, so its
;; location needs no relay URL and the netlayer doesn't wait for one.
(define (iroh-netlayer-spawner)
  (lambda ()
    (spawn ^iroh-netlayer (generate-secret-key) #:online-timeout-ms 0)))

;; Connect to the intro server configured by CONFIG-FILE, raising
;; &intro-server-unreachable-error if that fails, and return a thunk that
;; spawns, in the vat it is called from, a ^unix-domain-socket-netlayer
;; using that connection.  The netlayer gets a new identity each time.
;; It must not be persisted: an intro server cannot register the same
;; peer twice.
(define (unix-domain-socket-netlayer-spawner config-file)
  (define sock
    (connect-intro-server
     (intro-socket-file
      #:config-value (configured-intro-socket
                      (load-config-file 'concierge config-file)))))
  (lambda ()
    (define netlayer (spawn ^unix-domain-socket-netlayer))
    ($ netlayer 'add-server sock)
    netlayer))

;; Each transport the client has a netlayer for, mapped to a procedure
;; that takes the configuration file and returns a spawner.
(define %spawner-makers
  `((iroh . ,(lambda (_config-file) (iroh-netlayer-spawner)))
    (unix-domain-socket . ,unix-domain-socket-netlayer-spawner)))

(define %client-transports
  ;; The transports, such as 'iroh, of the sturdyrefs the client can
  ;; enliven.
  (map car %spawner-makers))

;; Return a list of thunks, one for each transport of STURDYREFS, that
;; spawn a netlayer for it in the vat they are called from.  Connecting
;; to an intro server blocks and can fail, so it happens here, where an
;; error is raised as is, not in the vat, which would print a backtrace.
;; Raise &unsupported-transport-error for a transport the client has no
;; netlayer for.
(define (netlayer-spawners sturdyrefs config-file)
  (map (lambda (sturdyref)
         (define transport (sturdyref-transport sturdyref))
         (match (assq-ref %spawner-makers transport)
           (#f (raise-exception (unsupported-transport-error transport)))
           (make-spawner (make-spawner config-file))))
       (delete-duplicates sturdyrefs
                          (lambda (a b)
                            (eq? (sturdyref-transport a)
                                 (sturdyref-transport b))))))

;; Spawn a mycapn with the netlayers SPAWNERS spawn, in the current vat,
;; and return a list of vows for the objects at STURDYREFS.
(define (spawn-connection-with spawners sturdyrefs)
  (define mycapn
    (apply spawn-mycapn (map (lambda (spawn-netlayer) (spawn-netlayer))
                             spawners)))
  (map (lambda (sturdyref)
         (<- mycapn 'enliven sturdyref))
       sturdyrefs))

(define* (spawn-connection sturdyrefs
                           #:key (config-file
                                  (config-file-location 'concierge)))
  "Spawn, in the current vat, a new netlayer for each transport of
STURDYREFS, a list of OCapN sturdyrefs, and a mycapn using them, and
return a list of vows for the objects they designate.  mycapn opens
one session per peer, so objects of the same store share a connection.
CONFIG-FILE configures the unix-domain-socket netlayer.  This is
supposed to be called inside a vat; the connection to an intro server
blocks it briefly."
  (spawn-connection-with (netlayer-spawners sturdyrefs config-file)
                         sturdyrefs))

(define* (enliven-all sturdyrefs
                      #:key (config-file (config-file-location 'concierge)))
  "Spawn a vat and, in it, a connection to the objects at STURDYREFS, a
list of OCapN sturdyrefs, as 'spawn-connection' does.  Return the vat
and the list of vows for the objects.  This is supposed to be called
outside a vat, and raises errors in connecting to an intro server
directly."
  (define vat (spawn-vat))
  (define spawners (netlayer-spawners sturdyrefs config-file))
  (values vat
          (with-vat vat
            (spawn-connection-with spawners sturdyrefs))))

(define* (unless-severed vow make-request
                         #:key (timeout %default-timeout))
  "Call MAKE-REQUEST, a thunk returning a promise for a request to VOW, a
vow for a remote object such as the store or a grant, and return a
promise that settles like it.  If the CapTP session to the object
severs first, break the returned promise with
&store-connection-severed-error instead.  If neither happens within
TIMEOUT seconds, counted from this call, break it with
&store-timeout-error.  This is supposed to be called inside a vat."
  (define-values (answer-vow answer-resolver)
    (spawn-promise-and-resolver))
  ;; VOW is still unresolved while the client connects, so this one
  ;; deadline covers the connection and the request.
  (on (timeout-vow timeout)
      (lambda (_)
        (<-np answer-resolver 'break (store-timeout-error timeout))))
  (on vow
      (lambda (object)
        (on-sever object
                  (lambda (_shutdown-type reason)
                    (<-np answer-resolver 'break
                          (store-connection-severed-error reason))))))
  ;; A message sent to a remote object after the severance breaks with a
  ;; bare '<captp-session-severed>', which has no reason.  When
  ;; 'on-sever' fires first, the resolver ignores this second
  ;; resolution, so the reason is kept.
  (on (make-request)
      (lambda (value)
        (<-np answer-resolver 'fulfill value))
      #:catch
      (lambda (exception)
        (<-np answer-resolver 'break
              (if (captp-session-severed? exception)
                  (store-connection-severed-error)
                  exception))))
  answer-vow)

(define (envelope value recipients)
  "Return the envelope sealed for a secret: VALUE, a bytevector, with
RECIPIENTS, the public keys it is sealed for.  Recipients travel inside
the sealed value, so the store never learns them and cannot add one."
  (list 'concierge-secret-v1 value recipients))

(define (envelope-value opened)
  "Return the value in OPENED, an unsealed envelope.  Raise
&invalid-envelope-error if OPENED is not an envelope."
  (match opened
    (('concierge-secret-v1 (? bytevector? value) ((? recipient?) ...))
     value)
    (_ (raise-exception (invalid-envelope-error)))))

(define (envelope-recipients opened)
  "Return the recipients in OPENED, an unsealed envelope.  Raise
&invalid-envelope-error if OPENED is not an envelope."
  (match opened
    (('concierge-secret-v1 (? bytevector?) ((? recipient? recipients) ...))
     recipients)
    (_ (raise-exception (invalid-envelope-error)))))

(define (unseal-value unseal sealed-value)
  "Return a promise for the value in SEALED-VALUE, an envelope sealed by
the concierge command line, opened with the crypto unsealer UNSEAL.  It
breaks with &unseal-error or &invalid-envelope-error."
  (on (<- unseal sealed-value) envelope-value
      #:catch
      (lambda (exception)
        ;; The crypto sealers raise their own &crypto-unseal-error, which
        ;; carries no message.  Translate it to concierge's error.
        (raise-exception (if (crypto-unseal-error? exception)
                             (unseal-error)
                             exception)))
      #:promise? #t))

(define* (read-grant vow unseal #:key (timeout %default-timeout))
  "Return a promise for the value of the secret VOW, a vow for a
read-only grant, gives access to, opened with UNSEAL (see
'unseal-value').  The request gets TIMEOUT seconds (see
'unless-severed').  This is supposed to be called inside a vat."
  (on (unless-severed vow
        (lambda ()
          (<- vow 'get))
        #:timeout timeout)
      (lambda (sealed-value)
        (unseal-value unseal sealed-value))
      #:promise? #t))

;; Return #t if EXCEPTION, from a request, means the connection to the
;; store is gone or doesn't answer, so a new one could do better.
;; Goblins breaks a promise already resolved to a remote object with a
;; bare string when its session severs (goblins/core.scm).
(define (connection-lost? exception)
  (match exception
    ((? store-connection-severed-error?) #t)
    ((? store-timeout-error?) #t)
    ("Broken due to CapTP severance" #t)
    (_ #f)))

(define* (^grant-reader _bcom sturdyref unseal
                        #:key
                        (timeout %default-timeout)
                        (connect (lambda (sturdyref)
                                   (car (spawn-connection (list sturdyref))))))
  "Construct a reader for the secret the read-only grant at STURDYREF,
an OCapN sturdyref, gives access to, opened with the crypto unsealer
UNSEAL.  It is not persisted.

The reader connects on its first read.  CONNECT is a procedure that
takes STURDYREF and returns a vow for the grant over a new connection,
called inside the reader's vat; the default spawns new netlayers with
'spawn-connection'.

Methods:
'get': Return a promise for the secret's current value, a bytevector.
The request gets TIMEOUT seconds.  If the connection was severed or
timed out, the reader connects again and retries once, with TIMEOUT
seconds more, so a daemon restart doesn't break it.  The promise breaks
with the error of the last attempt: &store-connection-severed-error,
&store-timeout-error, &unseal-error if UNSEAL cannot open the value,
or &invalid-envelope-error if it is not in the format the concierge
command line writes."
  (define connection (spawn ^cell #f))
  (define (fresh-connection)
    (define vow (connect sturdyref))
    ($ connection vow)
    vow)
  (define (attempt vow retry?)
    (on (read-grant vow unseal #:timeout timeout)
        (lambda (value) value)
        #:catch
        (lambda (exception)
          (unless (connection-lost? exception)
            (raise-exception exception))
          ;; A concurrent read may have connected again already.
          (when (eq? ($ connection) vow)
            ($ connection #f))
          (if retry?
              (attempt (fresh-connection) #f)
              (raise-exception exception)))
        #:promise? #t))
  (methods
   ((get)
    (match ($ connection)
      ;; A new connection gets no retry: another one would fare no
      ;; better.
      (#f (attempt (fresh-connection) #f))
      (vow (attempt vow #t))))))

;; A grant opened by 'open-grant': a vat with a '^grant-reader' in it.
(define-record-type <grant>
  (make-grant vat reader)
  grant?
  (vat grant-vat)
  (reader grant-reader))

(define* (open-grant sturdyref
                     #:key
                     identity-directory
                     ssh-host-key
                     unseal
                     (timeout %default-timeout)
                     (config-file (config-file-location 'concierge))
                     (connect (lambda (sturdyref)
                                (car (spawn-connection
                                      (list sturdyref)
                                      #:config-file config-file)))))
  "Open the read-only grant at STURDYREF, an OCapN sturdyref or its
string, and return it, to read with 'grant-value'.  Nothing is fetched
yet.  This is supposed to be called outside a vat.

The value is opened with UNSEAL, a crypto unsealer, if given, and
otherwise with the identity in IDENTITY-DIRECTORY or derived from the
SSH key SSH-HOST-KEY, or the default identity (see 'load-identity').
TIMEOUT, CONFIG-FILE, and CONNECT are as for '^grant-reader' and
'spawn-connection'."
  (define sref
    (if (string? sturdyref) (string->ocapn-id sturdyref) sturdyref))
  (define unsealer
    (or unseal
        (identity-unseal
         (load-identity #:directory identity-directory
                        #:ssh-key-file ssh-host-key))))
  (define vat (spawn-vat))
  (make-grant vat
              (with-vat vat
                (spawn ^grant-reader sref unsealer
                       #:timeout timeout
                       #:connect connect))))

(define (grant-value grant)
  "Fetch the current value of the secret GRANT, from 'open-grant', gives
access to, and return it, a bytevector.  Block until it arrives,
connecting again once if the connection was lost (see '^grant-reader').
Raise the error of the last attempt if it fails.  This is supposed to
be called outside a vat."
  (await-promise (grant-vat grant)
    (lambda ()
      (<- (grant-reader grant) 'get))))
