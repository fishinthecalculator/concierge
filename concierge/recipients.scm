;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge recipients)
  #:use-module ((goblins contrib base64)
                #:select (base64-url-alphabet base64-decode base64-encode))
  #:use-module (concierge crypto hpke)
  #:use-module (concierge errors)
  #:use-module (ice-9 exceptions)
  #:use-module ((rnrs bytevectors) #:select (bytevector? bytevector-length))
  #:export (&invalid-recipient-error
            invalid-recipient-error?
            recipient?
            recipient->string
            string->recipient))

;; Raised when a string is not a recipient in the "cpk:" format.
(define-exception-type &invalid-recipient-error &concierge-error
  make-invalid-recipient-error
  invalid-recipient-error?)

(define (invalid-recipient-error text)
  (make-exception
   (make-invalid-recipient-error)
   (make-exception-with-message
    "Invalid recipient: expected \"cpk:\" followed by a public key")
   (make-exception-with-irritants (list text))))

(define recipient-prefix "cpk:")

(define (recipient? value)
  "Return #t if VALUE is a recipient: an X25519 public key, as a 32-byte
bytevector."
  (and (bytevector? value)
       (= (bytevector-length value) %x25519-key-length)))

(define (recipient->string recipient)
  "Return RECIPIENT, an X25519 public key, as text: \"cpk:\" followed by
the key in unpadded base64url."
  (string-append recipient-prefix
                 (base64-encode recipient
                                #:alphabet base64-url-alphabet
                                #:padding? #f)))

;; Return TEXT decoded from unpadded base64url, or #f if it is not valid
;; base64url.
(define (decode-base64url text)
  ;; base64-decode reports bad input with a plain 'error'.
  (guard (_ (#t #f))
    (base64-decode text #:alphabet base64-url-alphabet #:padding? #f)))

(define (string->recipient text)
  "Return the X25519 public key TEXT stands for, as written by
'recipient->string'.  Raise &invalid-recipient-error if TEXT is not in
that format."
  (define key
    (and (string? text)
         (string-prefix? recipient-prefix text)
         (decode-base64url
          (string-drop text (string-length recipient-prefix)))))
  ;; Encoding the key again catches non-canonical text, such as stray
  ;; low bits in the last character.
  (if (and (recipient? key)
           (string=? (recipient->string key) text))
      key
      (raise-exception (invalid-recipient-error text))))
