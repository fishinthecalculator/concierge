;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge netlayer iroh)
  #:use-module (fibers channels)
  #:use-module (fibers conditions)
  #:use-module (goblins)
  #:use-module ((goblins vat) #:select (spawn-fibrous-vow))
  #:use-module (goblins inbox)
  #:use-module (goblins actor-lib io)
  #:use-module (goblins actor-lib methods)
  #:use-module (goblins contrib syrup)
  #:use-module (goblins ocapn ids)
  #:use-module (goblins utils hashmap)
  #:use-module (ice-9 binary-ports)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module (ice-9 threads)
  #:use-module (iroh)
  #:use-module (rnrs bytevectors)
  #:use-module (rnrs bytevectors gnu)
  #:use-module (srfi srfi-1)
  #:use-module (concierge errors)
  #:export (&iroh-frame-too-large-error
            iroh-frame-too-large-error?
            &iroh-wrong-netlayer-error
            iroh-wrong-netlayer-error?
            %iroh-alpn
            %max-frame-size
            encode-frame
            decode-frame
            address->location
            location->address
            ^iroh-netlayer
            iroh-netlayer-env))

;;; An OCapN netlayer over iroh (https://iroh.computer), built on guile-iroh.
;;;
;;; Like the relay and Noise netlayers of Goblins' main branch, this netlayer
;;; hands CapTP a message-io actor instead of a port: each connection is one
;;; iroh bi-stream carrying Syrup messages, each prefixed with its length.
;;; guile-iroh blocks the calling thread, so a reader thread and a writer
;;; thread per connection talk to the vat through fibers channels.
;;;
;;; iroh authenticates and encrypts connections: dialing a location connects
;;; only to the endpoint holding the secret key of its node id.

(define-exception-type &iroh-frame-too-large-error &concierge-error
  make-iroh-frame-too-large-error
  iroh-frame-too-large-error?)

(define (iroh-frame-too-large-error size)
  (make-exception
   (make-iroh-frame-too-large-error)
   (make-exception-with-message "iroh frame exceeds the maximum size")
   (make-exception-with-irritants (list size))))

(define-exception-type &iroh-wrong-netlayer-error &concierge-error
  make-iroh-wrong-netlayer-error
  iroh-wrong-netlayer-error?)

(define (iroh-wrong-netlayer-error transport)
  (make-exception
   (make-iroh-wrong-netlayer-error)
   (make-exception-with-message "Not an iroh location")
   (make-exception-with-irritants (list transport))))

;; Names the protocol inside QUIC.  Bump it when the framing changes.
(define %iroh-alpn "concierge/ocapn/0")

;; Same limit as Goblins' Noise netlayer.
(define %max-frame-size (- (ash 1 32) 1))

;; Up to how many bytes the reader thread asks iroh for at once.
(define %read-size 65536)


;;; Framing

;; Lengths use the byte-aligned varint of Goblins' Noise netlayer
;; (goblins/ocapn/netlayer/noise.scm on Goblins' main branch): below #x80 a
;; single byte, otherwise #x80 plus the count of little-endian bytes that
;; follow.

(define (put-varint port number)
  (match number
    ((? (lambda (n) (< n #x80))) (put-u8 port number))
    (_
     (let ((count (ash (+ (integer-length number) 7) -3)))
       (put-u8 port (logior #x80 count))
       (for-each (lambda (index)
                   (put-u8 port (logand #xff (ash number (* -8 index)))))
                 (iota count))))))

(define (encode-frame payload)
  "Return PAYLOAD, a bytevector, prefixed with its length."
  (define size (bytevector-length payload))
  (when (> size %max-frame-size)
    (raise-exception (iroh-frame-too-large-error size)))
  (call-with-output-bytevector
   (lambda (port)
     (put-varint port size)
     (put-bytevector port payload))))

(define (decode-varint buffer)
  (define available (bytevector-length buffer))
  (define (byte index) (bytevector-u8-ref buffer index))
  (match available
    (0 (values #f 0))
    (_
     (match (byte 0)
       ((? (lambda (prefix) (< prefix #x80)) prefix) (values prefix 1))
       (prefix
        (let ((count (logand #x7f prefix)))
          (if (< available (+ 1 count))
              (values #f 0)
              (values (fold (lambda (index number)
                              (logior number
                                      (ash (byte (+ 1 index)) (* 8 index))))
                            0
                            (iota count))
                      (+ 1 count)))))))))

(define (decode-frame buffer)
  (define available (bytevector-length buffer))
  (receive (size prefix-size) (decode-varint buffer)
    (match size
      (#f (values #f buffer))
      ((? (lambda (size) (> size %max-frame-size)))
       (raise-exception (iroh-frame-too-large-error size)))
      ((? (lambda (size) (< available (+ prefix-size size))))
       (values #f buffer))
      (_
       (define end (+ prefix-size size))
       (values (bytevector-slice buffer prefix-size size)
               (bytevector-slice buffer end (- available end)))))))

(define (bytevector-concatenate first second)
  (call-with-output-bytevector
   (lambda (port)
     (put-bytevector port first)
     (put-bytevector port second))))


;;; Locations

(define (address->location address)
  "Return the OCapN peer location of ADDRESS, an iroh address."
  (define hints
    (append (match (address-relay-url address)
              (#f '())
              (url `(("relay" . ,url))))
            (match (address-direct-addresses address)
              (() '())
              (addresses `(("addr" . ,(string-join addresses ",")))))))
  (make-ocapn-peer 'iroh (address-node-id address)
                   (fold (match-lambda*
                           (((key . value) map) (hashmap-set map key value)))
                         (make-hashmap)
                         hints)))

(define (location->address location)
  "Return the iroh address of LOCATION, an OCapN peer location."
  (define hints (or (ocapn-peer-hints location) (make-hashmap)))
  (unless (eq? (ocapn-peer-transport location) 'iroh)
    (raise-exception
     (iroh-wrong-netlayer-error (ocapn-peer-transport location))))
  (make-address (ocapn-peer-designator location)
                #:relay-url (hashmap-ref hints "relay" #f)
                #:direct-addresses
                (match (hashmap-ref hints "addr" #f)
                  (#f '())
                  (addresses (string-split addresses #\,)))))


;;; Threads

(define (in-thread thunk)
  (define channel (make-channel))
  (call-with-new-thread
   (lambda ()
     (put-message channel
                  (with-exception-handler
                      (lambda (exception) (cons 'raise exception))
                    (lambda () (cons 'return (call-with-values thunk list)))
                    #:unwind? #t))))
  (match (get-message channel)
    (('return . values*) (apply values values*))
    (('raise . exception) (raise-exception exception))))

(define (fibrous-in-thread thunk)
  (spawn-fibrous-vow (lambda () (in-thread thunk))))

(define (false-on-error thunk)
  (with-exception-handler (const #f) thunk #:unwind? #t))

(define (read-frames recv deliver)
  "Call DELIVER on the payload of each frame read from RECV, an iroh
recv-stream.  Return once the stream ends, fails, or holds a bad frame."
  (define (read-more buffer)
    (match (false-on-error (lambda () (recv-read recv %read-size)))
      ((? bytevector? bytes) (split (bytevector-concatenate buffer bytes)))
      (_ #f)))
  (define (split buffer)
    (match (false-on-error
            (lambda () (call-with-values (lambda () (decode-frame buffer)) cons)))
      (#f #f)
      ((#f . rest) (read-more rest))
      ((payload . rest)
       (deliver payload)
       (split rest))))
  (read-more #vu8()))

(define (write-frames send next-frame)
  "Write each frame NEXT-FRAME returns to SEND, an iroh send-stream, until it
returns the end-of-file object or a write fails.  Then finish SEND."
  (let loop ()
    (match (next-frame)
      ((? eof-object?) #t)
      (frame
       (when (false-on-error (lambda () (send-write send frame) #t))
         (loop)))))
  (false-on-error (lambda () (send-finish send))))


;;; Connections

(define (spawn-message-io connection send recv)
  "Spawn the message-io actor CapTP uses to talk over CONNECTION, whose
bi-stream is SEND and RECV."
  (define-values (incoming-enq incoming-deq incoming-stop?)
    (spawn-delivery-agent))
  (define-values (outgoing-enq outgoing-deq outgoing-stop?)
    (spawn-delivery-agent))
  (define writer
    (call-with-new-thread
     (lambda ()
       (write-frames send (lambda () (get-message outgoing-deq))))))
  (call-with-new-thread
   (lambda ()
     (read-frames recv (lambda (payload) (put-message incoming-enq payload)))
     (put-message outgoing-enq (eof-object))
     (join-thread writer)
     ;; No other thread uses CONNECTION anymore, as connection-close
     ;; requires.
     (connection-close connection)
     (put-message incoming-enq (eof-object))))
  (define incoming (spawn ^io incoming-deq))
  (define (^message-io bcom)
    (define closed-beh
      (methods
       ((read-message _unmarshallers) (eof-object))
       ((write-message _message _marshallers) *unspecified*)
       ((close) *unspecified*)))
    (methods
     ((read-message unmarshallers)
      (on ($ incoming (lambda (channel) (get-message channel)))
          (match-lambda
            ((? eof-object? eof)
             (<-np message-io 'close)
             eof)
            (payload (syrup-decode payload #:unmarshallers unmarshallers)))
          #:promise? #t))
     ((write-message message marshallers)
      (put-message outgoing-enq
                   (encode-frame
                    (syrup-encode message #:marshallers marshallers)))
      ;; put-message returns no value, but an actor must return one.
      *unspecified*)
     ((close)
      ;; The writer thread is gone and the end-of-file object was the last
      ;; incoming message, so nothing takes from the agents anymore.
      ($ incoming 'halt)
      (signal-condition! incoming-stop?)
      (signal-condition! outgoing-stop?)
      (bcom closed-beh))))
  (define message-io (spawn ^message-io))
  message-io)

(define (accept-connections endpoint accepted)
  "Accept connections on ENDPOINT until it closes, and put each connection
with its bi-stream, as a list, on the ACCEPTED channel."
  (match (endpoint-accept endpoint)
    (#f #f)
    (connection
     (call-with-new-thread
      (lambda ()
        (match (false-on-error
                (lambda ()
                  (call-with-values
                      (lambda () (connection-accept-stream connection))
                    list)))
          (#f (connection-close connection))
          ((send recv) (put-message accepted (list connection send recv))))))
     (accept-connections endpoint accepted))))


;;; Netlayer

(define-actor (^iroh-netlayer bcom secret-key #:key (online-timeout-ms 5000))
  "Spawn an iroh netlayer whose endpoint has SECRET-KEY, a string as returned
by guile-iroh's 'generate-secret-key'.  The endpoint
keeps its node id across restarts.

Before giving out its location, the netlayer waits up to ONLINE-TIMEOUT-MS
for the endpoint to reach a relay, so that the location carries the relay
URL.  Peers that are only dialed never need it and can pass 0."
  ;; The endpoint lives outside the portrait: restoring binds a new one.
  #:portrait (lambda () (list secret-key))
  (define endpoint (make-endpoint %iroh-alpn #:secret-key secret-key))
  (define our-location-vow
    (fibrous-in-thread
     (lambda ()
       (address->location
        (endpoint-address endpoint #:online-timeout-ms online-timeout-ms)))))
  (define-values (conn-establisher-vow conn-establisher-resolver)
    (spawn-promise-and-resolver))
  (define accepted (make-channel))

  (define (handle-next-connection conn-establisher)
    (on (spawn-fibrous-vow (lambda () (get-message accepted)))
        (match-lambda
          ((connection send recv)
           (<-np conn-establisher (spawn-message-io connection send recv) #f)
           (handle-next-connection conn-establisher)))))

  (methods
   ((netlayer-name) 'iroh)
   ((our-location) our-location-vow)
   ((self-location? location)
    (on our-location-vow
        (lambda (our-location) (same-peer-location? our-location location))
        #:promise? #t))
   ((setup conn-establisher)
    ($ conn-establisher-resolver 'fulfill conn-establisher)
    (call-with-new-thread (lambda () (accept-connections endpoint accepted)))
    (handle-next-connection conn-establisher))
   ((connect-to remote-peer)
    (define address (location->address remote-peer))
    (on (fibrous-in-thread
         (lambda ()
           (define connection (endpoint-connect endpoint address))
           (receive (send recv) (connection-open-stream connection)
             (list connection send recv))))
        (match-lambda
          ((connection send recv)
           ;; CapTP sends op:start-session first thing, and the remote side
           ;; only sees the stream once something is written to it.
           (<- conn-establisher-vow
               (spawn-message-io connection send recv)
               remote-peer)))
        #:promise? #t))))

(define iroh-netlayer-env
  (make-persistence-env
   `((((concierge netlayer iroh) ^iroh-netlayer) ,^iroh-netlayer))))
