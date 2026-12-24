;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (tests utils)
  #:use-module (goblins)
  #:use-module (goblins persistence-store bloblin)
  #:use-module (concierge actors)
  #:export (environment
            make-temporary-directory
            call-with-temporary-directory
            spawn-store-vat
            exit-code-and-errors))

;; Return a 'getenv' replacement that looks names up in BINDINGS, an
;; alist from names to values.  Names that are missing are unset.
(define (environment bindings)
  (lambda (name)
    (assoc-ref bindings name)))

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
