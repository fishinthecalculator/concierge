;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge utils)
  #:export (mkdir-p
            valid-secret-name?))

(define (mkdir-p directory)
  "Create DIRECTORY and any missing parents, accessible only to the
current user."
  (unless (file-exists? directory)
    (mkdir-p (dirname directory))
    (mkdir directory #o700)))

(define (valid-secret-name? name)
  "Return #t if NAME can name a secret: a string without newlines, so
that 'list' can print one name per line."
  (and (string? name)
       (not (string-index name #\newline))))
