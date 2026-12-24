;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests recipients ssh)
  #:use-module (goblins)
  #:use-module (concierge errors)
  #:use-module (concierge identity)
  #:use-module (concierge recipients)
  #:use-module (concierge recipients ssh)
  #:use-module (ice-9 exceptions)
  #:use-module (ice-9 receive)
  #:use-module ((rnrs bytevectors) #:select (bytevector-length))
  #:use-module (srfi srfi-64)
  #:use-module (tests utils))

;;; Fixtures: SSH keys generated with ssh-keygen for these tests only.

(define %ssh-private-key
  "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCjWgS/Crc42pAAnEHWXhO+gKT7vbEHEmkt6i3jlLFEdgAAAIiTZkEpk2ZB
KQAAAAtzc2gtZWQyNTUxOQAAACCjWgS/Crc42pAAnEHWXhO+gKT7vbEHEmkt6i3jlLFEdg
AAAEBIxcqddApx2CzeldgyQGhktt+aaP9F4swBga/TovfN7qNaBL8KtzjakACcQdZeE76A
pPu9sQcSaS3qLeOUsUR2AAAABHRlc3QB
-----END OPENSSH PRIVATE KEY-----
")

(define %ssh-public-key
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKNaBL8KtzjakACcQdZeE76ApPu9sQcSaS3qLeOUsUR2 test")

;; The same key as computed by ssh-to-age 1.3.0, from both the public
;; and the private key: 'ssh-to-age -i' printed
;; age15snntxvmnef7c63dsmz2vzaxa3yp9f2daru4ytq7f2zt0rupr5mqjq55s9,
;; whose bech32 payload is the X25519 key re-encoded here.
(define %ssh-recipient "cpk:pCc1mZueU-xqLYbEpgum7EgSpU3o-VIsHkqEt4-BHTY")

;; Protected by the passphrase "pw".
(define %encrypted-ssh-private-key
  "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABA+oWV+48
+9z2fTwNP4wWFIAAAAIAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAILKN03EjKJHeGe84
O9Dh1lZXPLAmqDXhMlww+RALCNpWAAAAoCC55P+ybWmt58JI21DoLHbDBecILsc0TbCkOI
rVJ4aGtVIE6onoXTGymIe8eApzepAWm89NO+fC7+6+rw45F2OgkeMmy0dNqeSKKMqNFtPM
186aMx8o6qY2ST+PY/wMozc1iAtvvYAhhuVq0n5Hlmcys9Uu3EkVKwjj++gXPahoLIHcj2
A/FYPl5WNBbEBuolg7J/nFKRW2+9C8zyEMVt4=
-----END OPENSSH PRIVATE KEY-----
")

;; An RSA public key blob.
(define %rsa-blob
  "AAAAB3NzaC1yc2EAAAADAQABAAAAgQCqQO8+txzkY2NbqNjK/xj8IKiGxbFM5YaRnBs1ckOGC2iDp8r/6BMTiZyZ4Aal9asDm+nFHIIykoO8Mc7KMeZa5gfQzSfVD06Fgs65c8Gd0uTiNIHaAeeul5mgQUcyVpaAnjDUwferOBvMqCvuQ1Su6Cx0GNsbuSVcyfXwtqO6+Q==")

(define (raised thunk)
  "Call THUNK and return the symbol naming the SSH key exception it
raises, or 'none."
  (guard (exception
          ((encrypted-ssh-key-error? exception) 'encrypted-ssh-key-error)
          ((invalid-ssh-key-error? exception) 'invalid-ssh-key-error))
    (thunk)
    'none))

(define (call-with-key-file text proc)
  "Write TEXT to a temporary file and call PROC with its name."
  (call-with-temporary-directory
   (lambda (directory)
     (define file (string-append directory "/key"))
     (call-with-output-file file
       (lambda (port) (display text port))
       #:encoding "UTF-8")
     (proc file))))

(define (ssh-identity-round-trip file)
  "Seal a value with the identity derived from the SSH key in FILE, then
unseal it with a second identity derived from the same file.  Return
the unsealed value and the identity's public key, as text."
  (define first (spawn-ssh-identity-vat file))
  (define-values (sealed public-keys)
    (with-vat (identity-vat first)
      (values ($ (identity-seal first) "concierge")
              ($ (identity-seal first)))))
  (define second (spawn-ssh-identity-vat file))
  (list (with-vat (identity-vat second)
          ($ (identity-unseal second) sealed))
        (map recipient->string public-keys)))

(test-begin "recipients-ssh")

(test-equal "an SSH host key maps to the recipient ssh-to-age computes"
  %ssh-recipient
  (recipient->string (ssh-host-key->recipient %ssh-public-key)))

(test-equal "an SSH host key needs no comment"
  %ssh-recipient
  (recipient->string
   (ssh-host-key->recipient
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKNaBL8KtzjakACcQdZeE76ApPu9sQcSaS3qLeOUsUR2")))

(test-equal "an RSA host key is refused"
  '(invalid-ssh-key-error invalid-ssh-key-error)
  (list (raised (lambda ()
                  (ssh-host-key->recipient
                   (string-append "ssh-rsa " %rsa-blob))))
        (raised (lambda ()
                  (ssh-host-key->recipient
                   (string-append "ssh-ed25519 " %rsa-blob))))))

(test-equal "a truncated SSH host key is refused"
  'invalid-ssh-key-error
  (raised (lambda () (ssh-host-key->recipient "ssh-ed25519 AAAA"))))

(test-equal "an SSH private key derives the keys of its public key"
  (list %ssh-recipient #t)
  (receive (public-key private-key)
      (ssh-private-key->keys %ssh-private-key)
    (list (recipient->string public-key)
          (= 32 (bytevector-length private-key)))))

(test-equal "an encrypted SSH private key is refused"
  'encrypted-ssh-key-error
  (raised (lambda () (ssh-private-key->keys %encrypted-ssh-private-key))))

(test-equal "an SSH public key is not a private key"
  'invalid-ssh-key-error
  (raised (lambda () (ssh-private-key->keys %ssh-public-key))))

(test-equal "a missing SSH key file is reported"
  "Invalid ed25519 SSH key: /nonexistent/key: No such file or directory."
  (guard (exception
          ((invalid-ssh-key-error? exception)
           (describe-exception exception)))
    (ssh-private-key-file->keys "/nonexistent/key")))

(test-equal "an identity derived from an SSH key unseals what it sealed"
  (list "concierge" (list %ssh-recipient))
  (call-with-key-file %ssh-private-key ssh-identity-round-trip))

(test-end "recipients-ssh")
