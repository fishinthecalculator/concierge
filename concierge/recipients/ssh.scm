;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge recipients ssh)
  #:use-module ((goblins contrib base64)
                #:select (base64-alphabet base64-decode))
  #:use-module ((gnutls)
                #:select (digest/sha512 ecc-curve/x25519 hash-direct
                          import-raw-ecc-private-key
                          import-raw-ecc-public-key
                          private-key-derive-secret))
  #:use-module (concierge crypto hpke)
  #:use-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 match)
  #:use-module (ice-9 receive)
  #:use-module (ice-9 textual-ports)
  #:use-module ((rnrs bytevectors)
                #:select (bytevector-length bytevector-u32-ref
                          bytevector-uint-ref bytevector->u8-list endianness
                          string->utf8 u8-list->bytevector
                          uint-list->bytevector utf8->string))
  #:use-module ((scheme base) #:select (bytevector-copy))
  #:use-module (srfi srfi-1)
  #:use-module (srfi srfi-26)
  #:export (&invalid-ssh-key-error
            invalid-ssh-key-error?
            &encrypted-ssh-key-error
            encrypted-ssh-key-error?
            ssh-host-key->recipient
            ssh-private-key->keys
            ssh-private-key-file->keys))

;;; Recipients derived from ed25519 SSH keys, as ssh-to-age does: the
;;; public key is mapped from the Edwards curve to the Montgomery curve,
;;; and the private key is the clamped first half of the SHA-512 hash of
;;; the ed25519 seed (RFC 8032, section 5.1.5).  So a host's recipient
;;; can be computed from its SSH host key, before the host even boots.

;; Raised when an SSH key cannot be read or is not an ed25519 key.
(define-exception-type &invalid-ssh-key-error &concierge-error
  make-invalid-ssh-key-error
  invalid-ssh-key-error?)

(define (invalid-ssh-key-error . irritants)
  (make-exception
   (make-invalid-ssh-key-error)
   (make-exception-with-message "Invalid ed25519 SSH key")
   (make-exception-with-irritants irritants)))

;; Raised when an SSH private key is protected by a passphrase.
(define-exception-type &encrypted-ssh-key-error &concierge-error
  make-encrypted-ssh-key-error
  encrypted-ssh-key-error?)

(define (encrypted-ssh-key-error cipher)
  (make-exception
   (make-encrypted-ssh-key-error)
   (make-exception-with-message
    "Cannot use an SSH key protected by a passphrase")
   (make-exception-with-irritants (list cipher))))

;; Return TEXT decoded from standard, padded base64, or #f if it is not
;; valid base64.
(define (decode-base64 text)
  ;; base64-decode reports bad input with a plain 'error'.
  (guard (_ (#t #f))
    (base64-decode text #:alphabet base64-alphabet #:padding? #t)))

;;; The SSH wire format (RFC 4251, section 5).

;; Return the big-endian 32-bit integer at OFFSET in BYTES and the offset
;; after it.  Raise &invalid-ssh-key-error if BYTES is too short.
(define (read-uint32 bytes offset)
  (unless (<= (+ offset 4) (bytevector-length bytes))
    (raise-exception (invalid-ssh-key-error "truncated data")))
  (values (bytevector-u32-ref bytes offset (endianness big))
          (+ offset 4)))

;; Return the SSH string at OFFSET in BYTES, as a bytevector, and the
;; offset after it.  Raise &invalid-ssh-key-error if BYTES is too short.
(define (read-ssh-string bytes offset)
  (receive (length start)
      (read-uint32 bytes offset)
    (unless (<= (+ start length) (bytevector-length bytes))
      (raise-exception (invalid-ssh-key-error "truncated data")))
    (values (bytevector-copy bytes start (+ start length))
            (+ start length))))

;; Return a list of the COUNT SSH strings at OFFSET in BYTES and the
;; offset after them.
(define (read-ssh-strings bytes offset count)
  (match count
    (0 (values '() offset))
    (_ (receive (first next)
           (read-ssh-string bytes offset)
         (receive (rest end)
             (read-ssh-strings bytes next (- count 1))
           (values (cons first rest) end))))))

(define ed25519-type (string->utf8 "ssh-ed25519"))

;;; From Edwards to Montgomery (RFC 7748, section 4.1).

(define field-prime (- (expt 2 255) 19))

;; Return the X25519 public key for POINT, an encoded ed25519 public key:
;; u = (1 + y) / (1 - y), modulo 2^255 - 19.  Raise &invalid-ssh-key-error
;; if POINT is not a canonical encoding.
(define (edwards->montgomery point)
  (define (inverse n)
    (modulo-expt n (- field-prime 2) field-prime))
  ;; The top bit is the sign of x, which the Montgomery form drops.
  (define y
    (logand (bytevector-uint-ref point 0 (endianness little)
                                 %x25519-key-length)
            (- (expt 2 255) 1)))
  (unless (< y field-prime)
    (raise-exception (invalid-ssh-key-error "non-canonical public key")))
  (uint-list->bytevector
   (list (modulo (* (+ 1 y) (inverse (modulo (- 1 y) field-prime)))
                 field-prime))
   (endianness little)
   %x25519-key-length))

;; Return the ed25519 public key in BLOB, an SSH public key blob.  Raise
;; &invalid-ssh-key-error if it is not an ed25519 key.
(define (ed25519-public-key blob)
  (receive (fields end)
      (read-ssh-strings blob 0 2)
    (match fields
      (((? (cut equal? <> ed25519-type))
        (? (lambda (key) (= (bytevector-length key) %x25519-key-length))
           key))
       (unless (= end (bytevector-length blob))
         (raise-exception (invalid-ssh-key-error "trailing data")))
       key)
      ((type _)
       (raise-exception
        (invalid-ssh-key-error "not an ed25519 key" (utf8->string type)))))))

(define (ssh-host-key->recipient line)
  "Return the X25519 recipient derived from LINE, an ed25519 SSH public
key as written in an authorized_keys file or by 'ssh-keyscan':
\"ssh-ed25519 AAAA...\", optionally followed by a comment.  Raise
&invalid-ssh-key-error if LINE is not such a key."
  (match (and (string? line) (string-tokenize line))
    (("ssh-ed25519" encoded . _)
     (match (decode-base64 encoded)
       (#f (raise-exception (invalid-ssh-key-error "invalid base64")))
       (blob (edwards->montgomery (ed25519-public-key blob)))))
    (_ (raise-exception (invalid-ssh-key-error line)))))

;;; SSH private keys (the openssh-key-v1 format, PROTOCOL.key in
;;; OpenSSH's sources).

(define openssh-magic (string->utf8 "openssh-key-v1\x00"))
(define pem-begin "-----BEGIN OPENSSH PRIVATE KEY-----")
(define pem-end "-----END OPENSSH PRIVATE KEY-----")

;; Return the bytes inside the OpenSSH PEM armor of TEXT.
(define (pem-body text)
  (define lines (map string-trim-both (string-split text #\newline)))
  (match (member pem-begin lines)
    ((_ . after-begin)
     (match (list-index (cut string=? pem-end <>) after-begin)
       (#f (raise-exception (invalid-ssh-key-error "no end marker")))
       (end
        (or (decode-base64 (string-concatenate (take after-begin end)))
            (raise-exception (invalid-ssh-key-error "invalid base64"))))))
    (#f (raise-exception
         (invalid-ssh-key-error "not an OpenSSH private key")))))

;; Return SCALAR, 32 bytes, clamped as an X25519 private key (RFC 7748,
;; section 5).
(define (clamp scalar)
  (define octets (bytevector->u8-list scalar))
  (u8-list->bytevector
   (append (list (logand (first octets) 248))
           (drop-right (cdr octets) 1)
           (list (logior (logand (last octets) 127) 64)))))

(define x25519-base-point
  (uint-list->bytevector '(9) (endianness little) %x25519-key-length))

;; Return the X25519 public key of PRIVATE-KEY: its product with the base
;; point.
(define (x25519-public-key private-key)
  (private-key-derive-secret
   (import-raw-ecc-private-key ecc-curve/x25519 x25519-base-point #f
                               private-key)
   (import-raw-ecc-public-key ecc-curve/x25519 x25519-base-point #f)))

;; Return the X25519 key pair derived from SECTION, the decrypted private
;; section of an openssh-key-v1 key with one ed25519 key.
(define (private-section-keys section)
  (receive (check-1 offset-1)
      (read-uint32 section 0)
    (receive (check-2 offset-2)
        (read-uint32 section offset-1)
      (unless (= check-1 check-2)
        (raise-exception (invalid-ssh-key-error "corrupted private key")))
      (receive (fields _end)
          (read-ssh-strings section offset-2 3)
        (match fields
          (((? (cut equal? <> ed25519-type)) public secret)
           ;; SECRET is the 32-byte seed followed by the public key.
           (unless (and (= (bytevector-length public) %x25519-key-length)
                        (= (bytevector-length secret)
                           (* 2 %x25519-key-length))
                        (equal? (bytevector-copy secret %x25519-key-length)
                                public))
             (raise-exception (invalid-ssh-key-error "corrupted private key")))
           (derived-keys public (bytevector-copy secret 0 %x25519-key-length)))
          ((type . _)
           (raise-exception
            (invalid-ssh-key-error "not an ed25519 key"
                                   (utf8->string type)))))))))

;; Return the X25519 public and private keys derived from the ed25519
;; key pair ED25519-PUBLIC and SEED.  Raise &invalid-ssh-key-error if they
;; do not match.
(define (derived-keys ed25519-public seed)
  (define private-key
    (clamp (bytevector-copy (hash-direct digest/sha512 seed)
                            0 %x25519-key-length)))
  (define public-key (edwards->montgomery ed25519-public))
  (unless (equal? (x25519-public-key private-key) public-key)
    (raise-exception
     (invalid-ssh-key-error "the public key does not match the private key")))
  (values public-key private-key))

(define (ssh-private-key->keys text)
  "Return the X25519 public and private keys derived from TEXT, an
unencrypted ed25519 SSH private key in the OpenSSH format, as two
32-byte bytevectors.  Raise &encrypted-ssh-key-error if the key is
protected by a passphrase and &invalid-ssh-key-error if it is not an
ed25519 key or is malformed."
  (define body (pem-body text))
  (define magic-length (bytevector-length openssh-magic))
  (unless (and (>= (bytevector-length body) magic-length)
               (equal? (bytevector-copy body 0 magic-length) openssh-magic))
    (raise-exception (invalid-ssh-key-error "not an OpenSSH private key")))
  (receive (header offset)
      (read-ssh-strings body magic-length 3)
    (match header
      ((cipher _kdf _kdf-options)
       (unless (equal? cipher (string->utf8 "none"))
         (raise-exception (encrypted-ssh-key-error (utf8->string cipher))))))
    (receive (count after-count)
        (read-uint32 body offset)
      (unless (= count 1)
        (raise-exception (invalid-ssh-key-error "expected one key" count)))
      (receive (keys _end)
          (read-ssh-strings body after-count 2)
        (match keys
          ((_public-blob section)
           (private-section-keys section)))))))

(define (ssh-private-key-file->keys file)
  "Like 'ssh-private-key->keys', for the key in FILE.  Raise
&invalid-ssh-key-error if FILE cannot be read."
  (define (system-error-reason exception)
    (match (exception-args exception)
      ((_subr _message _arguments (errno)) (strerror errno))
      (_ "cannot read the file")))
  (ssh-private-key->keys
   (guard (exception
           ((eq? (exception-kind exception) 'system-error)
            (raise-exception
             (invalid-ssh-key-error file (system-error-reason exception)))))
     (call-with-input-file file get-string-all #:encoding "UTF-8"))))
