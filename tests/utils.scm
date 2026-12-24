;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests utils)
  #:use-module (goblins)
  #:use-module (goblins persistence-store bloblin)
  #:use-module (concierge actors)
  #:use-module (ice-9 ftw)
  #:use-module (ice-9 iconv)
  #:use-module (ice-9 textual-ports)
  #:use-module (srfi srfi-1)
  #:export (environment
            contains-text?
            directory-contains-text?
            make-temporary-directory
            call-with-temporary-directory
            spawn-store-vat
            exit-code-and-errors
            %ssh-public-key
            %ssh-private-key
            %encrypted-ssh-private-key
            %ssh-rsa-public-key))

;; Return a 'getenv' replacement that looks names up in BINDINGS, an
;; alist from names to values.  Names that are missing are unset.
(define (environment bindings)
  (lambda (name)
    (assoc-ref bindings name)))

;; Return TEXT's UTF-8 bytes as a string of one character per byte, to
;; search bytes decoded as Latin-1.
(define (text->latin-1 text)
  (bytevector->string (string->bytevector text "UTF-8") "ISO-8859-1"))

(define (contains-text? bytevector text)
  "Return #t if the UTF-8 encoding of the string TEXT occurs anywhere in
BYTEVECTOR."
  ;; Latin-1 maps every byte to one character, so any bytes decode.
  (and (string-contains (bytevector->string bytevector "ISO-8859-1")
                        (text->latin-1 text))
       #t))

(define (directory-contains-text? directory text)
  "Return #t if the UTF-8 encoding of the string TEXT occurs in a file
directly inside DIRECTORY."
  (define (file-contains-text? name)
    (string-contains
     (call-with-input-file (string-append directory "/" name)
       get-string-all
       #:encoding "ISO-8859-1")
     (text->latin-1 text)))
  (and (any file-contains-text?
            (scandir directory
                     (lambda (name)
                       (not (member name '("." ".."))))))
       #t))

(define (make-temporary-directory)
  "Create a new temporary directory and return its name."
  (mkdtemp (string-append (or (getenv "TMPDIR") "/tmp")
                          "/concierge-test-XXXXXX")))

(define (call-with-temporary-directory proc)
  "Call PROC with a new temporary directory and delete the directory
when PROC returns or exits non-locally."
  (define directory (make-temporary-directory))
  (dynamic-wind
    (const #t)
    (lambda () (proc directory))
    (lambda () (system* "rm" "-rf" directory))))

(define (spawn-store-vat directory)
  "Spawn a persistent vat with a '^secrets-store', kept in a Bloblin
store in DIRECTORY.  Return the vat and the store."
  (spawn-persistent-vat secrets-env
                        (lambda ()
                          (spawn ^secrets-store))
                        (make-bloblin-store directory)))

(define (exit-code-and-errors proc)
  "Call PROC with a string port for errors.  Return a list of the exit
code it returns and what it printed to the port."
  (define error-port (open-output-string))
  (define code (proc error-port))
  (list code (get-output-string error-port)))

;;; Throwaway SSH keys, generated for the tests with ssh-keygen.

;; An ed25519 public key, with its comment.
(define %ssh-public-key
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICe8pGOzRF2xr6At23zeGTHvSIrpSs6FvW93qE7Yrver concierge test")

;; Its private key, unencrypted.
(define %ssh-private-key
  "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAnvKRjs0Rdsa+gLdt83hkx70iK6UrOhb1vd6hO2K73qwAAAJh8cewbfHHs
GwAAAAtzc2gtZWQyNTUxOQAAACAnvKRjs0Rdsa+gLdt83hkx70iK6UrOhb1vd6hO2K73qw
AAAEBPNf7VdCCnN5mU8JwiQHkh5Lf9j+qSA8dBkpeZUUNCRye8pGOzRF2xr6At23zeGTHv
SIrpSs6FvW93qE7YrverAAAADmNvbmNpZXJnZSB0ZXN0AQIDBAUGBw==
-----END OPENSSH PRIVATE KEY-----
")

;; Another ed25519 private key, protected by a passphrase.
(define %encrypted-ssh-private-key
  "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDH89pRjz
N8F90FXXyD3ZeGAAAAIAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIG5pfxaByUeCbVdy
/f5QGIT06D1IYI/d7KVKsXLvhq0cAAAAkFPbvWfJyqIt7EdcRU3AZi9zY33vfEZtK0LXkr
N91VORcKv+aSem/mdTo+Ut/1PUVBOLoWnxw76c9Bh2FvL3B7gS+YYMCitNdG5XQnSVS+a6
NiUNoVwHgD+LsYheRJKEQso+IMRPQqeCi0NKsUKfyxJTp1QQYuGFJUfbiFN0lHWXLcjJej
SH4QDnIaDYb458lw==
-----END OPENSSH PRIVATE KEY-----
")

;; An RSA public key.
(define %ssh-rsa-public-key
  "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCOd6huYdN8jut9NEiNZ2JaNjjKAt7nC3ORWhUZJjq3OI5QE8s/A6sqnalekoPQjvztjl5pNgjTc/XFYzce3+69xbl9s2nEnU4LVOl9LheoPajapQENef8nEKmiKbx1p74D49KjUFbX3qng8IrauN5FzKuYPPXBncPHbaeU9bH/AtCoTte/DyJd999oyrwmp8lNKtQCiJfaO3kz7/Y0uDi5RXiQ3q2ehQecoeH8/hbZ9FP6Rl0SSeGnlZfSJ9aCfzUjSkRH57zm9j0f9MmamvzdQhRvC3MqYgT5jq/oO62cEVCXB6HEBaU3So3sfo44SM6xfQXrdcK3DDcXO6x5arwv rsa")
