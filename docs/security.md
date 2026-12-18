# Security posture

- **Verified TLS** to the callback (rustls, CA delivered on the cmdline); no
  insecure-skip-verify on the report/bootstrap path.
- The **target image is integrity-checked by content digest**, not TLS: it may
  be served over plain HTTP and is gated by `beskar7.target-digest`; the inspector
  never boots a non-matching image. It writes the image to disk as it downloads it,
  so after a mismatch the bytes already written stay on the disk: it reports the
  failure, injects no join secret, registers no boot entry and stops without
  rebooting, but it does not make the disk unbootable. Beskar7's
  [security policy](https://github.com/beskar7/beskar7/blob/main/SECURITY.md#known-limitations-by-design-not-vulnerabilities)
  says how to handle such a host.
- The **join secret** is written only to a `0600`/root file on the verified
  `COS_OEM` partition (or, for `beskar7.layout=generic`, to `user-data` on the
  `CIDATA` config drive the inspector adds to the target disk; vfat has no file
  modes, so it is readable by whoever can mount the drive), held in zeroizing buffers, and pinned out of swap with
  `mlockall`. The bearer token, boot nonce, full cmdline, and user-data are never
  logged.
- Device identity is re-verified (`st_rdev`) before every destructive write, so a
  repointed `/dev` node cannot redirect the image or the join secret.
