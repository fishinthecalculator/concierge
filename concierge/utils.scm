;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

(define-module (concierge utils)
  #:export (mkdir-p))

(define (mkdir-p directory)
  "Create DIRECTORY and any missing parents, accessible only to the
current user."
  (unless (file-exists? directory)
    (mkdir-p (dirname directory))
    (mkdir directory #o700)))
