;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Copyright © 2026 SUSE LLC

;;; Per-directory local variables for GNU Emacs.

((scheme-mode
  . ((eval . (put 'await-promise 'scheme-indent-function 1))
     (eval . (put 'await-request 'scheme-indent-function 1))
     (eval . (put 'call-with-atomic-output-file 'scheme-indent-function 1))
     (eval . (put 'call-with-system-error 'scheme-indent-function 1))
     (eval . (put 'store-request 'scheme-indent-function 2))
     (eval . (put 'unless-severed 'scheme-indent-function 1)))))
