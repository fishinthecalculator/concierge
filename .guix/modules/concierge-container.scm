;;; SPDX-License-Identifier: GPL-3.0-or-later

(define-module (concierge-container)
  #:use-module (guix gexp)
  #:use-module (gnu)
  #:use-module (gnu services)
  #:use-module (gnu services desktop)
  #:use-module (gnu services networking)
  #:use-module (small-guix services spritely)
  #:use-module (concierge))

(define-public concierge-system
  (operating-system
    (bootloader
     ;; Dummy bootloader
     (bootloader-configuration
      (bootloader grub-bootloader)))
    (file-systems
     %base-file-systems)
    (host-name "concierge-system")
    (packages
     (list concierge.git))

    (services
      (list
       (service dhcp-client-service-type)
       (service spritely-libp2p-daemon-service-type)
       (service udev-service-type)))))
